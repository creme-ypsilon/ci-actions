// Pure, network-free core for the test-suite action: stack detection, test-command resolution,
// and pass/fail-count parsing. Kept side-effect-free (only reads the filesystem it's told to)
// so scripts/selftest.mjs can exercise every branch offline against fixture dirs. Mirrors the
// pure-engine split used by seo-aeo (checks.mjs) and security-baseline (tiers.mjs).
import fs from 'node:fs';
import path from 'node:path';

export const STATUS = { PASS: 'pass', FAIL: 'fail', NO_TESTS: 'no-tests', NO_STACK: 'no-stack', ERROR: 'error' };

// Neutralize tool-controlled strings before they reach the markdown step-summary: strip CR/LF +
// markdown-structural chars and cap length, so a hostile test name / file path can't forge a
// verdict line or inject an image beacon into the job summary (report-spoofing guard — same
// posture as seo-aeo's safe()).
export const safe = (s, max = 220) =>
  String(s == null ? '' : s).replace(/[\r\n]+/g, ' ').replace(/[`|<>[\]()]/g, '').slice(0, max);

const exists = (p) => { try { return fs.existsSync(p); } catch { return false; } };

// A manifest is { value } when it parses, {} when there is none, and { error } when it is there and
// cannot be read: "no tests configured" is a green verdict, so a broken manifest must never read as it.
// npm accepts a leading UTF-8 BOM; composer refuses one, so only package.json has it stripped (`bom`).
function readManifest(dir, name, { bom = false } = {}) {
  const file = path.join(dir, name);
  if (!exists(file)) return {};
  try {
    const text = fs.readFileSync(file, 'utf8');
    return { value: JSON.parse(bom ? text.replace(/^\uFEFF/, '') : text) };
  } catch (e) { return { error: `${name} ${e instanceof SyntaxError ? 'does not parse' : 'cannot be read'}: ${(e && e.message) || e}` }; }
}

// ---------- stack detection ----------
// auto: node if package.json, else php if composer.json, else none. An explicit `stack` skips
// detection. Returns one of 'node' | 'php' | 'none'.
export function detectStack(dir, requested = 'auto') {
  const want = (requested || 'auto').trim().toLowerCase();
  if (want === 'node' || want === 'php' || want === 'none') return want;
  if (exists(path.join(dir, 'package.json'))) return 'node';
  if (exists(path.join(dir, 'composer.json'))) return 'php';
  return 'none';
}

// ---------- package-manager detection (node) ----------
// Prefer the PM the repo actually uses (lockfile / packageManager field), else npm. We only ever
// pick a PM that's plausibly present; the CLI degrades to npm if the chosen one isn't on PATH.
export function detectNodePM(dir, pkg) {
  const field = pkg && typeof pkg.packageManager === 'string' ? pkg.packageManager.split('@')[0].trim() : '';
  if (field === 'pnpm' || field === 'yarn' || field === 'npm' || field === 'bun') return field;
  if (exists(path.join(dir, 'pnpm-lock.yaml'))) return 'pnpm';
  if (exists(path.join(dir, 'yarn.lock'))) return 'yarn';
  if (exists(path.join(dir, 'bun.lock')) || exists(path.join(dir, 'bun.lockb'))) return 'bun';
  return 'npm';
}

// Does this node project actually have a real (non-placeholder) `test` script? The npm-init
// default `"test": "echo \"Error: no test specified\" && exit 1"` is NOT a configured suite — a
// repo carrying only that placeholder must be treated as "no tests" (green), never as a failure.
export function hasRealTestScript(pkg) {
  const t = pkg && pkg.scripts && typeof pkg.scripts.test === 'string' ? pkg.scripts.test.trim() : '';
  if (!t) return false;
  if (/no test specified/i.test(t)) return false;          // npm-init placeholder
  if (/^(echo\b.*&&\s*)?exit\s+1\s*$/i.test(t)) return false; // bare `exit 1` stub
  return true;
}

const hasDep = (pkg, name) =>
  !!(pkg && ((pkg.dependencies && pkg.dependencies[name]) || (pkg.devDependencies && pkg.devDependencies[name])));

// ---------- node command resolution ----------
// Prefer a real package.json "test" script via the repo's PM; else fall back to a known runner
// that's declared as a dependency (vitest → `npx vitest run`). No test config → null (the caller
// renders "no tests configured" and PASSES green).
export function resolveNodeCommand(dir, pkg, pm) {
  if (hasRealTestScript(pkg)) {
    const runner = { pnpm: ['pnpm', 'run', 'test'], yarn: ['yarn', 'run', 'test'], bun: ['bun', 'run', 'test'], npm: ['npm', 'run', 'test'] }[pm] || ['npm', 'run', 'test'];
    return { argv: runner, label: `${pm} run test`, runner: 'package-script' };
  }
  if (hasDep(pkg, 'vitest')) return { argv: ['npx', '--no-install', 'vitest', 'run'], label: 'npx vitest run', runner: 'vitest' };
  return null;
}

// ---------- php command resolution ----------
// composer "test" script → `composer test`; else pest/phpunit binary if vendored. No config → null.
export function resolvePhpCommand(dir, composer = readManifest(dir, 'composer.json').value) {
  const scripts = composer && composer.scripts ? composer.scripts : {};
  if (scripts && Object.prototype.hasOwnProperty.call(scripts, 'test')) {
    return { argv: ['composer', 'run', '--no-interaction', 'test'], label: 'composer test', runner: 'composer-script' };
  }
  if (exists(path.join(dir, 'vendor/bin/pest'))) return { argv: ['vendor/bin/pest'], label: 'vendor/bin/pest', runner: 'pest' };
  if (exists(path.join(dir, 'vendor/bin/phpunit'))) return { argv: ['vendor/bin/phpunit'], label: 'vendor/bin/phpunit', runner: 'phpunit' };
  return null;
}

// ---------- top-level resolution ----------
// Returns { stack, command|null, runner, label, reason } — command:null means "no tests
// configured" for that stack (→ green PASS at the CLI), reason explains why. `error` beside it means
// the manifest is there and does not parse: a fault, not a green. `warning` is the same parse error
// on a PHP stack that still has a vendored runner to run.
export function resolveCommand(dir, requested = 'auto') {
  const stack = detectStack(dir, requested);
  if (stack === 'none') return { stack, command: null, reason: 'no package.json or composer.json detected — no stack to test' };
  if (stack === 'node') {
    const manifest = readManifest(dir, 'package.json', { bom: true });
    if (manifest.error) return { stack, command: null, error: manifest.error, reason: manifest.error };
    const pkg = manifest.value || {};
    const pm = detectNodePM(dir, pkg);
    const cmd = resolveNodeCommand(dir, pkg, pm);
    if (!cmd) return { stack, command: null, pm, reason: 'no "test" script and no known test runner (vitest) in dependencies' };
    return { stack, command: cmd.argv, runner: cmd.runner, label: cmd.label, pm };
  }
  // php
  const { value: composer = null, error } = readManifest(dir, 'composer.json');
  const cmd = resolvePhpCommand(dir, composer);
  if (!cmd && error) return { stack, command: null, error, reason: error };
  if (!cmd) return { stack, command: null, reason: 'no composer "test" script and no vendor/bin/pest|phpunit' };
  return { stack, command: cmd.argv, runner: cmd.runner, label: cmd.label, ...(error ? { warning: error } : {}) };
}

// ---------- pass/fail-count parsing ----------
// Best-effort, runner-aware extraction of {passed, failed, skipped, total} from combined
// stdout+stderr. The AUTHORITATIVE pass/fail signal is always the process EXIT CODE (the caller
// uses it for the verdict); these counts only enrich the summary table, so an unparsed runner
// degrades to nulls, never to a wrong verdict.
export function parseCounts(output, runner = '') {
  const text = String(output || '');
  const num1 = (s, re) => { const m = String(s).match(re); return m ? parseInt(m[1], 10) : null; };
  let passed = null, failed = null, skipped = null, total = null;

  // --- PHPUnit (distinct format: "Tests: N, ... Failures: N, Errors: N" or "OK (N tests, ...)"). ---
  // Matched FIRST so its `Tests:` line never collides with vitest's `Tests` summary line below.
  const puLine = text.match(/^.*\bTests:\s*\d+,.*$/im);
  if (puLine) {
    const puTotal = num1(puLine[0], /Tests:\s*(\d+)/i);
    const f = (num1(puLine[0], /Failures:\s*(\d+)/i) || 0) + (num1(puLine[0], /Errors:\s*(\d+)/i) || 0);
    if (puTotal != null) return { passed: Math.max(0, puTotal - f), failed: f, skipped: num1(puLine[0], /Skipped:\s*(\d+)/i), total: puTotal };
  }
  const ok = text.match(/OK\s*\((\d+)\s+tests?/i);
  if (ok) { const n = parseInt(ok[1], 10); return { passed: n, failed: 0, skipped: null, total: n }; }

  // --- bun native test runner (`bun test`): bare " N pass" / " N fail" / " N skip" / " N todo"
  // summary lines plus "Ran N tests across M files." — none carry the "N passed/N failed" tokens
  // the vitest/jest/pest block below keys on. Whole-line anchors keep "pass" from ever matching
  // inside vitest's "N passed", and skip the " N expect() calls" line by construction.
  const bunPass = num1(text, /^\s*(\d+)\s+pass\s*$/m);
  const bunFail = num1(text, /^\s*(\d+)\s+fail\s*$/m);
  if (bunPass != null || bunFail != null) {
    const bunSkip = num1(text, /^\s*(\d+)\s+skip\s*$/m);
    const bunTodo = num1(text, /^\s*(\d+)\s+todo\s*$/m);
    const bunSkipped = bunSkip == null && bunTodo == null ? null : (bunSkip || 0) + (bunTodo || 0);
    const bunTotal = num1(text, /^Ran\s+(\d+)\s+tests?\s+across\s+\d+\s+files?/im)
      ?? (bunPass || 0) + (bunFail || 0) + (bunSkipped || 0);
    return { passed: bunPass, failed: bunFail, skipped: bunSkipped, total: bunTotal };
  }

  // --- vitest / jest / pest: parse the CANONICAL summary line only. ---
  // vitest:  "      Tests  1 failed | 1 passed (2)"   (NB: a sibling "Test Files …" line carries
  //           the same N-passed/(N) tokens, so matching the whole text would pick the wrong line.)
  // pest:    "  Tests:  1 failed, 9 passed (40 assertions)"
  // jest:    "Tests:       1 failed, 2 passed, 3 total"
  const summaryLines = text.split('\n').filter((l) => /(^|\s)Tests:?\s+\d/.test(l) && !/Test Files/i.test(l));
  const line = summaryLines.length ? summaryLines[summaryLines.length - 1] : '';
  if (line) {
    failed = num1(line, /(\d+)\s+failed/i);
    passed = num1(line, /(\d+)\s+passed/i);
    skipped = num1(line, /(\d+)\s+(?:skipped|todo|pending)/i);
    total = num1(line, /(\d+)\s+total/i) ?? num1(line, /\((\d+)\)\s*$/);
  }

  if (total == null && (passed != null || failed != null)) total = (passed || 0) + (failed || 0) + (skipped || 0);
  return { passed, failed, skipped, total };
}

// Final verdict from the exit code + parsed counts. Exit code is authoritative: a non-zero exit
// is a FAIL even if we couldn't parse a failure count (e.g. a compile error before any test ran).
export function verdict(exitCode, counts) {
  if (exitCode === 0) return STATUS.PASS;
  if (counts && counts.failed != null && counts.failed > 0) return STATUS.FAIL;
  return STATUS.FAIL; // any non-zero exit is a failure
}

// ---------- each test file alone (isolate-files, PHPUnit) ----------
// PHPUnit LOADS every test file before it RUNS any, so a function or class that one file's harness
// defines is present for every test in the run, whatever the order. A file that forgot to require
// the harness it needs passes in the full suite and fails alone; --order-by=random reorders
// execution, not loading, so only running each file on its own can show it.

// POSIX single-quoting for one word of a shell command line (the test-command override runs via
// a shell, and a test file's path is repo-controlled).
export const shellQuote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

// The files `--list-test-files` names, in its order: PHPUnit prints its banner, then
// "Available test files:" and one " - <absolute path>" line per file. null when that header is
// missing (not PHPUnit, or a PHPUnit without the option), so the caller fails closed rather than
// running no file and calling that clean.
export function parseTestFileList(output) {
  const lines = String(output || '').split(/\r?\n/);
  const at = lines.findIndex((l) => /^Available test files:\s*$/.test(l));
  if (at < 0) return null;
  const files = [];
  for (const l of lines.slice(at + 1)) {
    const m = l.match(/^ - (.+?)\s*$/);
    if (m) files.push(m[1]);
    else if (l.trim()) break;
  }
  return files;
}

// How many times the listing command ran PHPUnit: its listings or its banners, whichever is more (in
// `phpunit -c a.xml && phpunit -c b.xml` only the last run takes the option). Over one, the list
// parsed above is one run's, and the other run's files would go untried behind a green.
export function phpunitRuns(output) {
  const count = (re) => (String(output || '').match(re) || []).length;
  return Math.max(count(/^Available test files:\s*$/gm), count(/^PHPUnit \d\S* by Sebastian Bergmann\b/gm));
}

// How to list the test files and run one of them with the command the suite ran: the test-command
// override is a shell string, so the option or the quoted path is appended to it; a resolved argv
// takes them as arguments, after `--` for a composer script. null for a stack with no per-file mode.
// `probe` lists what a per-file run would load. It must be that one file: a command that already
// names a path (`php phpunit.phar tests`) runs that path too, so every "alone" run would be the
// whole suite and pass.
export function isolationPlan({ stack, testCommand, argv, runner }) {
  if (stack !== 'php') return null;
  if (testCommand) {
    return {
      label: testCommand,
      list: { shell: `${testCommand} --list-test-files` },
      probe: (f) => ({ shell: `${testCommand} ${shellQuote(f)} --list-test-files` }),
      file: (f) => ({ shell: `${testCommand} ${shellQuote(f)}` }),
    };
  }
  if (!Array.isArray(argv) || !argv.length) return null;
  const base = runner === 'composer-script' ? [...argv, '--'] : [...argv];
  return {
    label: argv.join(' '),
    list: { argv: [...base, '--list-test-files'] },
    probe: (f) => ({ argv: [...base, f, '--list-test-files'] }),
    file: (f) => ({ argv: [...base, f] }),
  };
}

// The line that says WHY a file failed alone. PHPUnit prints each defect as "N) Class::method"
// followed by its message ("Error: Call to undefined function wp_json_encode()"); without one, the
// last non-empty line (the "Tests: …" summary, or whatever a crash printed last).
export function defectLine(output) {
  const lines = String(output || '').split(/\r?\n/);
  const at = lines.findIndex((l) => /^\d+\) \S/.test(l));
  if (at >= 0) {
    const next = lines.slice(at + 1).find((l) => l.trim());
    if (next) return next.trim();
  }
  const rest = lines.filter((l) => l.trim());
  return rest.length ? rest[rest.length - 1].trim() : '';
}

// ---------- the step summary's cut (pure; run.mjs flush() calls it, selftest.mjs covers it) ----------

// GitHub drops a step summary over 1 MiB: the upload fails with an error annotation and the run shows
// none. The isolate-files table has a row per test file that fails alone, so until v1.29.9 the report
// went missing on the suites with the most such files: past ~7,000 at a typical 150 bytes a row, ~1,100
// at the 975 that safe()'s caps allow. A report over SUMMARY_CAP BYTES keeps every other line — the
// head, the counts table, the verdict — and as many WHOLE rows of that table as fit, in the listing's
// order; a note after the verdict counts the rows left out and gives the run URL, and the job log names
// every file. Bytes are never fewer than characters, so the cap holds however GitHub counts. Under the
// cap the report is `${lines.join('\n')}\n`, byte for byte, and so is one with no row to cut.
export const SUMMARY_CAP = 900000;
const ISOLATE_RULE = '| --- | ---: | --- |';
export function fitReport(lines, runUrl, cap = SUMMARY_CAP) {
  const whole = `${lines.join('\n')}\n`;
  const first = lines.indexOf(ISOLATE_RULE) + 1;
  let end = first;
  while (first && end < lines.length && lines[end].startsWith('| ')) end++;
  if (end === first || Buffer.byteLength(whole) <= cap) return whole;
  const size = (l) => Buffer.byteLength(l) + 1;
  const note = (n) => `(truncated — ${n} more rows; the full report is in the run log: ${runUrl})`;
  const rows = lines.slice(first, end);
  const fixed = [...lines.slice(0, first), ...lines.slice(end)];
  // What the rows may take once the fixed lines, the blank line and the longest note (every row left out) are paid for.
  let room = cap - fixed.reduce((s, l) => s + size(l), 0) - 1 - Buffer.byteLength(note(rows.length)) - 1;
  let k = 0;
  while (k < rows.length && (room -= size(rows[k])) >= 0) k++;
  return `${[...lines.slice(0, first), ...rows.slice(0, k), ...lines.slice(end), '', note(rows.length - k)].join('\n')}\n`;
}
