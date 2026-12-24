// test-suite CLI — detects the stack in working-directory, resolves the repo's own test command
// (detect.mjs), runs it, parses pass/fail counts, renders a GitHub step-summary table, mirrors a
// compact run log to STDOUT (so `gh run view --log` can answer "did my tests actually run?"), and
// exits non-zero ONLY when a test FAILED AND fail-on-fail is set. A repo with no test config
// PASSES green (never blocks a repo that has no tests yet). Air-gapped: runs only the repo's own
// command. Mirrors seo-aeo/check.mjs + security-baseline/scan.mjs shape.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import {
  STATUS, safe, resolveCommand, parseCounts, verdict, parseTestFileList, phpunitRuns, isolationPlan, defectLine,
  SUMMARY_CAP, fitReport,
} from './detect.mjs';

const env = process.env;
const WD = path.resolve(env.WORKING_DIRECTORY || '.');
const STACK = (env.STACK || 'auto').trim();
const TEST_COMMAND = (env.TEST_COMMAND || '').trim();
// A true/false input, in any case. Any other value reads as false, so a typo never newly blocks, and is
// reported: a caller who wrote `yes` believes the gate is on.
const badInputs = [];
function flag(input, raw) {
  const v = (raw || '').trim().toLowerCase();
  if (v && v !== 'true' && v !== 'false') badInputs.push(`${input} is "${safe(raw.trim(), 40)}", neither true nor false: read as false`);
  return v === 'true';
}
const FAIL_ON_FAIL = flag('fail-on-fail', env.FAIL_ON_FAIL);
const ISOLATE = flag('isolate-files', env.ISOLATE_FILES);
const FAIL_ON_ISOLATION = flag('fail-on-isolation', env.FAIL_ON_ISOLATION);

// The step summary is written only when there is one; a local run prints the job-log mirror (say(),
// below) and nothing else. `/dev/stdout` as the summary (the old fallback, and a local idiom) means
// none. Appending the summary there printed it after the log lines, a FAIL's output tail and verdict
// a second time; and on Linux, where opening /dev/stdout re-opens fd 1, the open fails ENXIO when
// stdout is a socket (what node's child_process hands a child), so the run crashed. Same rule as
// v1.16.0/v1.18.0/v1.19.1.
const summaryFile = env.GITHUB_STEP_SUMMARY && env.GITHUB_STEP_SUMMARY !== '/dev/stdout' ? env.GITHUB_STEP_SUMMARY : '';
const lines = [];
const note = (s = '') => lines.push(s);
// Job-log verdict icons. no-stack / no-tests are ⚠️ rather than ✅ ON PURPOSE: both exit 0 (the
// "a repo without tests is never blocked" floor stands), but nothing was verified — rendering
// them as a green tick is the false-green this mirror exists to expose.
const ICON = { pass: '✅', fail: '❌', 'no-tests': '⚠️', 'no-stack': '⚠️', error: '❌' };
const runUrl = `${env.GITHUB_SERVER_URL || 'https://github.com'}/${env.GITHUB_REPOSITORY || ''}/actions/runs/${env.GITHUB_RUN_ID || ''}`;

const MODE = FAIL_ON_FAIL ? 'block-on-fail' : 'report-only';
const ISO_MODE = ISOLATE ? ` · isolate-files=${FAIL_ON_ISOLATION ? 'block' : 'report-only'}` : '';
// A fault means a check did not run, so it blocks whenever a check the caller made blocking could
// not run: the suite under fail-on-fail, or isolate-files under fail-on-isolation. Unset inputs
// leave it equal to FAIL_ON_FAIL.
const FAULT_BLOCKS = FAIL_ON_FAIL || (ISOLATE && FAIL_ON_ISOLATION);
const WD_REL = safe(path.relative(process.cwd(), WD) || '.', 120);
const TAIL_LINES = 20;
const tailOf = (out, n = TAIL_LINES) => String(out).split('\n').filter((l) => l.trim()).slice(-n);

// ---------- job-log mirror (stdout) ----------
// The step summary is only readable in the web UI, so a green run used to leave the JOB LOG
// empty — `gh run view --log` could not tell a real green suite from a silent "no stack to test"
// false-green. Every terminal path now prints one `test-suite: status=…` line, and the runner's
// own output is tailed here on SUCCESS as well as failure (proof the suite ran is the point).
// fs.writeSync, not console.log: process.stdout writes are ASYNC on macOS pipes (synchronous on
// Linux/Windows), and every path here ends in process.exit(), which does not drain a pending
// async write. CI runs on Linux so it would be safe there, but the verdict line must never be
// the thing that goes missing — that is the bug this mirror exists to fix.
const say = (s = '') => { try { fs.writeSync(1, `${s}\n`); } catch { console.log(s); } };

// Captured runner output is defanged TWICE on its way to the job log: safe() strips CR/LF and
// markdown structure (the summary-spoofing guard), and every echoed line is printed behind a
// gutter. GitHub parses a log line as a workflow command only when the line STARTS with `::`, so
// the gutter makes an `::error::` / `::stop-commands::` embedded in a hostile test name or file
// path inert instead of letting it forge an annotation — safe() guards markdown, and knows
// nothing about workflow commands. Our own `::group::` markers are code-controlled, never input.
const GUTTER = '│ ';
function echoTail(tail) {
  if (!tail.length) return;
  say(`::group::test output — last ${tail.length} line(s)`);
  for (const l of tail) say(GUTTER + safe(l, 300));
  say('::endgroup::');
}

// A report over SUMMARY_CAP is cut for the summary alone (fitReport, ./detect.mjs): GitHub drops a
// summary over 1 MiB, and the isolate-files table has a row per test file that fails alone. A fault in
// that cut costs the run its summary, never its exit code, and is one plain log line after the verdict.
function flush() {
  if (!summaryFile) return;
  let text = lines.join('\n') + '\n';
  if (Buffer.byteLength(text) > SUMMARY_CAP) {
    try { text = fitReport(lines, runUrl); } catch (e) {
      say(`test-suite: the report is over the step summary's limit and could not be cut, so the summary does not carry it; the job log above holds every row (${safe(String((e && e.message) || e), 160)})`);
      return;
    }
  }
  fs.appendFileSync(summaryFile, text);
}

// Single exit funnel: guarantees the job log carries a verdict line on EVERY path, including the
// early green ones (no-stack / no-tests) that are the easiest to mistake for "tests ran". The line
// goes out before the summary write, so when that write is what throws, the verdict is already in
// the log; the throw then takes the crash path at the bottom.
function finish(status, detail, code) {
  say(`test-suite: ${ICON[status] || ''} status=${status} — ${detail}`);
  flush();
  process.exit(code);
}

// Resolve a PM/runner binary to an absolute path so a spawn without a shell still finds it; falls
// back to npm for a node package-script when the chosen PM isn't on PATH (corepack-less runner).
function onPath(bin) {
  const r = spawnSync(process.platform === 'win32' ? 'where' : 'command', process.platform === 'win32' ? [bin] : ['-v', bin], { encoding: 'utf8', shell: true });
  return r.status === 0 && (r.stdout || '').trim() ? (r.stdout || '').trim().split('\n')[0] : '';
}

function runCommand(argv, cwd) {
  // No shell: argv is a fixed, code-resolved vector (never interpolated from page/tool input),
  // so there is nothing to quote and no injection surface.
  const r = spawnSync(argv[0], argv.slice(1), {
    cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 30 * 60 * 1000,
    env: { ...env, CI: 'true', FORCE_COLOR: '0' },
  });
  const out = (r.stdout || '') + '\n' + (r.stderr || '');
  if (r.error && r.error.code === 'ENOENT') return { exit: 127, out, missing: true };
  return { exit: r.status == null ? 1 : r.status, out, missing: false, signal: r.signal || null };
}

// A test-command override is run via the shell (it may be a compound like `pnpm test:ci`); detect
// resolution returns a fixed argv vector run without a shell.
function runShell(cmd, cwd) {
  const r = spawnSync(cmd, { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 30 * 60 * 1000, shell: true, env: { ...env, CI: 'true', FORCE_COLOR: '0' } });
  const out = (r.stdout || '') + '\n' + (r.stderr || '');
  return { exit: r.status == null ? 1 : r.status, out, missing: false, signal: r.signal || null };
}

// isolate-files: PHPUnit LOADS every test file before it RUNS any, so what one file's harness
// defines is there for all of them, whatever the order, and a file that forgot to require the
// harness it needs passes in the full suite. `--list-test-files` names exactly the files the run
// loads; each is then run alone, exit code authoritative. A listing that names no file is a fault,
// never "nothing failed". So is a per-file run that would load more than its file: a test-command
// that names a path of its own (`php phpunit.phar tests`) keeps loading it beside every file.
function runIsolation(plan) {
  const exec = (c) => (c.shell ? runShell(c.shell, WD) : runCommand(c.argv, WD));
  const real = (p) => { try { return fs.realpathSync(p); } catch { return path.resolve(WD, p); } };
  say(`test-suite: isolate-files — listing with ${safe(plan.label, 160)} --list-test-files, then running each file alone`);
  const listed = exec(plan.list);
  const files = parseTestFileList(listed.out);
  if (listed.exit !== 0 || !files || !files.length) {
    const why = !files ? `it exited ${listed.exit} with no "Available test files:" list` : !files.length ? 'it listed no test file' : `it exited ${listed.exit}`;
    return { state: 'error', files: 0, failing: [], reason: `${plan.label} --list-test-files did not list the test files: ${why}. isolate-files needs a PHPUnit that has --list-test-files` };
  }
  const runs = phpunitRuns(listed.out);
  if (runs > 1) {
    return { state: 'error', files: 0, failing: [], reason: `the command runs PHPUnit more than once (${runs} runs in its listing), and only one run's files can be read from it. Give isolate-files one PHPUnit run per step` };
  }
  const probed = parseTestFileList(exec(plan.probe(files[0])).out);
  if (!probed || probed.length !== 1 || real(probed[0]) !== real(files[0])) {
    return { state: 'error', files: 0, failing: [], reason: `${plan.label} with one test file appended would load ${probed ? probed.length : 'an unlisted set of'} files, not that one: the command already selects tests of its own, a path or a directory, so no run would be alone. Drop them from test-command` };
  }
  const base = real(WD);
  const failing = [];
  for (const f of files) {
    const r = exec(plan.file(f));
    if (r.exit !== 0) failing.push({ file: path.relative(base, f) || f, exit: r.exit, why: defectLine(r.out) });
  }
  return { state: failing.length ? 'fail' : 'pass', files: files.length, failing };
}

// The summary section, and the job log's list of files that fail alone (behind the gutter: a test
// file's path and its output are repo-controlled).
function renderIsolation(iso) {
  note('**Each test file alone** (`isolate-files`)');
  note('');
  if (iso.state === 'skipped') { note(`- ⚠️ skipped — ${safe(iso.reason, 240)}`); note(''); return; }
  if (iso.state === 'error') { note(`- ❌ ${safe(iso.reason, 240)}`); note(''); return; }
  if (iso.state === 'pass') { note(`- ✅ each of ${iso.files} test file(s) passes alone`); note(''); return; }
  note(`- ❌ ${iso.failing.length} of ${iso.files} test file(s) fail alone. Each passed in the full suite, so it depends on something another test file loads or leaves behind: PHPUnit loads every file before it runs any, which neither the full suite nor \`--order-by=random\` can show.`);
  note('');
  note('| file | exit | why |');
  note('| --- | ---: | --- |');
  for (const f of iso.failing) note(`| \`${safe(f.file, 120)}\` | ${f.exit} | ${safe(f.why, 200)} |`);
  note('');
  say(`::group::test files that fail alone — ${iso.failing.length} of ${iso.files}`);
  for (const f of iso.failing) say(`${GUTTER}${safe(f.file, 160)} — exit ${f.exit} — ${safe(f.why, 240)}`);
  say('::endgroup::');
}

(async () => {
  note('## 🧪 test-suite — per-stack test run');
  note('');
  note(`- mode: ${FAIL_ON_FAIL ? '**BLOCK on test failure**' : 'report-only (never blocks)'}`);
  if (ISOLATE) note(`- isolate-files: ${FAIL_ON_ISOLATION ? '**BLOCK on a file that fails alone**' : 'report-only (never blocks)'}`);
  note(`- working dir: \`${WD_REL}\``);
  for (const b of badInputs) { note(`- ⚠️ ${b}`); say(`test-suite: ⚠️ ${b}`); }

  if (!fs.existsSync(WD)) {
    note(`- ❌ working-directory \`${safe(WD)}\` does not exist`);
    note('');
    note('**status: error**');
    note(FAULT_BLOCKS ? 'BLOCKED — working-directory missing.' : 'report-only — would BLOCK under fail-on-fail.');
    finish('error', `working-directory ${safe(WD)} does not exist${FAULT_BLOCKS ? '' : ' — report-only, would BLOCK under fail-on-fail:true'}`, FAULT_BLOCKS ? 1 : 0);
  }

  let label, runner, stack, exit, out, argvRun = null;

  if (TEST_COMMAND) {
    // Explicit override — stack detection is for the label only.
    const res = resolveCommand(WD, STACK);
    stack = res.stack;
    label = TEST_COMMAND;
    runner = 'override';
    note(`- stack: ${stack === 'none' ? 'none (override)' : `**${stack}**`} · command: \`${safe(TEST_COMMAND, 160)}\` (override)`);
    note('');
    say(`test-suite: mode=${MODE}${ISO_MODE} · working-dir=${WD_REL} · stack=${stack} (override) · command=${safe(TEST_COMMAND, 160)}`);
    const r = runShell(TEST_COMMAND, WD);
    exit = r.exit; out = r.out;
  } else {
    const res = resolveCommand(WD, STACK);
    stack = res.stack;
    if (res.stack === 'none') {
      note(`- stack: none — ${safe(res.reason, 160)}`);
      note('');
      note('| stack | tests | result |');
      note('| --- | --- | --- |');
      note('| none | — | ⚠️ no stack to test — **nothing ran** |');
      note('');
      note('**status: no-stack**');
      note('PASS (exit 0) — no test stack detected, so **nothing ran** — this is green even under `fail-on-fail: true`. If this repo does have tests, set `test-command:`: auto-detect only finds framework-shaped suites (a root `package.json` / `composer.json`), not plain scripts.');
      // Loud in the job log on purpose: this is the false-green shape — green with fail-on-fail:
      // true and NO suite executed. A repo whose tests are plain scripts needs `test-command:`.
      finish('no-stack', `PASS — no stack detected, NOTHING RAN (${safe(res.reason, 160)}). Set \`test-command:\` if this repo does have tests.`, 0);
    }
    if (res.error) {
      // The manifest is there and does not parse: whether it configures a suite is unknown, so this is
      // a fault, never the green "no tests configured" below.
      const why = safe(res.error, 200);
      note(`- stack: **${stack}** — ❌ ${why}`);
      note('');
      note('**status: error**');
      note(FAULT_BLOCKS ? `BLOCKED — ${why}. Nothing ran.` : `report-only — ${why}. Nothing ran; would BLOCK under fail-on-fail.`);
      finish('error', FAULT_BLOCKS ? `BLOCKED — ${why}, NOTHING RAN` : `report-only — ${why}, NOTHING RAN — would BLOCK under fail-on-fail:true`, FAULT_BLOCKS ? 1 : 0);
    }
    if (!res.command) {
      // Stack present but NO test config — green PASS, never a block.
      note(`- stack: **${stack}**${res.pm ? ` (${res.pm})` : ''} — no tests configured`);
      note(`- ${safe(res.reason, 200)}`);
      note('');
      note('| stack | tests | result |');
      note('| --- | --- | --- |');
      note(`| ${stack} | — | ⚠️ no tests configured — **nothing ran** |`);
      note('');
      note('**status: no-tests**');
      note('PASS (exit 0) — no test suite configured for this stack, so **nothing ran** (a repo without tests is not blocked). If this repo does have tests the resolver could not see them — set `test-command:` to force the real run.');
      finish('no-tests', `PASS — stack ${stack} but no suite configured, NOTHING RAN (${safe(res.reason, 160)}). Set \`test-command:\` if this repo does have tests.`, 0);
    }

    label = res.label; runner = res.runner;
    note(`- stack: **${stack}**${res.pm ? ` (${res.pm})` : ''} · command: \`${safe(label, 160)}\``);
    if (res.warning) {
      const why = `${safe(res.warning, 200)} — running the vendored ${safe(runner, 20)} instead`;
      note(`- ⚠️ ${why}`);
      say(`test-suite: ⚠️ ${why}`);
    }
    note('');

    // For a node package-script, if the chosen PM isn't on PATH degrade to npm (corepack-less
    // runner) — the script body is the same regardless of which PM invokes `run test`.
    let argv = res.command;
    if (res.stack === 'node' && runner === 'package-script') {
      const pm = argv[0];
      if (pm !== 'npm' && !onPath(pm)) { argv = ['npm', 'run', 'test']; note(`- ℹ️ \`${pm}\` not on PATH — degraded to \`npm run test\``); }
    }
    // Echoed AFTER the PM-degrade check so the job log names the command actually executed.
    say(`test-suite: mode=${MODE}${ISO_MODE} · working-dir=${WD_REL} · stack=${stack}${res.pm ? ` (${res.pm})` : ''} · command=${safe(argv.join(' '), 160)}`);
    const r = runCommand(argv, WD);
    exit = r.exit; out = r.out; argvRun = argv;
    if (r.missing) {
      note(`- ❌ test runner not found on PATH (\`${safe(argv[0])}\`) — install it in a prior step (e.g. \`${stack === 'node' ? 'npm ci' : 'composer install'}\`)`);
      note('');
      note('**status: error**');
      note(FAULT_BLOCKS ? 'BLOCKED — test runner missing.' : 'report-only — would BLOCK under fail-on-fail.');
      finish('error', `test runner not found on PATH (${safe(argv[0])}) — install it in a prior step${FAULT_BLOCKS ? '' : ' · report-only, would BLOCK under fail-on-fail:true'}`, FAULT_BLOCKS ? 1 : 0);
    }
  }

  const counts = parseCounts(out, runner);
  const status = verdict(exit, counts);
  const countsLine = [
    counts.passed != null ? `${counts.passed} passed` : null,
    counts.failed != null ? `${counts.failed} failed` : null,
    counts.skipped ? `${counts.skipped} skipped` : null,
    counts.total != null ? `${counts.total} total` : null,
  ].filter(Boolean).join(', ') || 'counts unparsed';

  // ---- summary table ----
  const cell = (n) => (n == null ? '—' : String(n));
  note('| stack | command | passed | failed | skipped | total | exit |');
  note('| --- | --- | ---: | ---: | ---: | ---: | ---: |');
  note(`| ${safe(stack, 12)} | \`${safe(label, 60)}\` | ${cell(counts.passed)} | ${cell(counts.failed)} | ${cell(counts.skipped)} | ${cell(counts.total)} | ${exit} |`);
  note('');

  // ---- a short tail of the runner output (defanged) ----
  // Summary: only on failure — a green table needs no evidence pane. Job log: ALWAYS, because
  // "the suite really executed" is exactly what the log could not previously show.
  const tail = tailOf(out);
  if (status === STATUS.FAIL && tail.length) {
    note('<details><summary>last lines of test output</summary>');
    note('');
    note('```');
    for (const l of tail) note(safe(l, 300));
    note('```');
    note('</details>');
    note('');
  }
  echoTail(tail);

  // ---- each test file alone (isolate-files) ----
  // Only after a GREEN suite: a red one is already the verdict, and a file that fails alone beside
  // it would say nothing the failure does not.
  let iso = null;
  if (ISOLATE) {
    const plan = isolationPlan({ stack, testCommand: TEST_COMMAND, argv: argvRun, runner });
    if (!plan) iso = { state: 'error', reason: `it runs PHPUnit test files one at a time, and stack ${stack} has none — set \`stack: php\` for a PHPUnit suite, or drop isolate-files` };
    else if (status !== STATUS.PASS) iso = { state: 'skipped', reason: 'the suite failed, so its files were not run alone' };
    else iso = runIsolation(plan);
    renderIsolation(iso);
  }

  // ---- verdict ----
  const failedN = counts.failed != null ? counts.failed : (status === STATUS.FAIL ? '≥1' : 0);
  if (status === STATUS.FAIL) {
    note(`**status: ${status}**`);
    if (FAIL_ON_FAIL) {
      note(`BLOCKED — ${failedN} test failure(s) (exit ${exit}). Fix the failing tests above.`);
      finish(status, `BLOCKED — ${failedN} test failure(s) · ${countsLine} · exit ${exit}`, 1);
    }
    note(`report-only — ${failedN} test failure(s) (exit ${exit}) would BLOCK under \`fail-on-fail: true\`.`);
    finish(status, `report-only — ${failedN} test failure(s) · ${countsLine} · exit ${exit} — would BLOCK under fail-on-fail:true`, 0);
  }
  if (iso && (iso.state === 'fail' || iso.state === 'error')) {
    const isoStatus = iso.state === 'fail' ? STATUS.FAIL : STATUS.ERROR;
    const named = iso.state === 'fail'
      ? iso.failing.slice(0, 10).map((f) => safe(f.file, 120)).join(', ') + (iso.failing.length > 10 ? `, and ${iso.failing.length - 10} more` : '')
      : '';
    const what = iso.state === 'fail'
      ? `the suite is green (${countsLine}) but ${iso.failing.length} of ${iso.files} test file(s) fail when run alone: ${named}`
      : `the suite is green (${countsLine}) but isolate-files could not run: ${safe(iso.reason, 240)}`;
    note(`**status: ${isoStatus}**`);
    if (FAIL_ON_ISOLATION) {
      note(`BLOCKED — ${what}.`);
      finish(isoStatus, `BLOCKED — ${what}`, 1);
    }
    note(`report-only — ${what}. This would BLOCK under \`fail-on-isolation: true\`.`);
    finish(isoStatus, `report-only — ${what} — would BLOCK under fail-on-isolation:true`, 0);
  }
  const isoPass = iso && iso.state === 'pass' ? ` · each of ${iso.files} test file(s) passes alone` : '';
  note(`**status: ${status}**`);
  note(`PASS — suite green${counts.passed != null ? ` (${counts.passed} passed${counts.skipped ? `, ${counts.skipped} skipped` : ''})` : ''}${isoPass ? `, and each of ${iso.files} test file(s) passes alone` : ''}.`);
  finish(status, `PASS — suite green · ${countsLine} · exit ${exit}${isoPass}`, 0);
})().catch((e) => {
  note(`- ❌ test-suite crashed: ${safe(String(e && e.stack || e), 400)}`);
  note('');
  note('**status: error**');
  // An unwritable summary lands here too, and finish()'s flush then throws again, inside this
  // handler: unguarded, node exits 1 with a bare stack whatever fail-on-fail says. By then finish()
  // has put the crash line in the log, so the exit is all that is left to do. A caller that asked
  // isolate-files to block is owed a block too: a crash means it was not verified.
  const code = FAULT_BLOCKS ? 1 : 0;
  try { finish('error', `test-suite crashed: ${safe(String(e && e.message || e), 200)}`, code); } catch { process.exit(code); }
});
