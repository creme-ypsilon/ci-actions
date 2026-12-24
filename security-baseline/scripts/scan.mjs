// security-baseline CLI — runs the air-gapped scanners, normalizes their output into findings,
// tiers them via the pure engine (tiers.mjs), renders a per-check report to GITHUB_STEP_SUMMARY and
// the same report to the job log, annotates each CRITICAL (`::error file=…,line=…::`), and exits
// non-zero under fail-on-critical only when a CRITICAL (T0, or a per-caller-promoted T1) fires, or
// when a scanner leg that could have produced one could not look (outcome.mjs) — a FAULT, reported
// as the gate's own, never as a finding and never as a PASS. Mirrors seo-aeo's check.mjs shape.
//
// EGRESS (honest enumeration — see README §Sovereignty): NO source ever leaves the runner.
//   - semgrep: --metrics=off (telemetry off). The default `p/security-audit` registry config is
//     a RULE-DEFINITION fetch (no code); vendor a local config to remove it. Custom rules/ are
//     vendored → zero fetch.
//   - gitleaks / hadolint: self-contained binaries, zero egress.
//   - trufflehog --only-verified: a test-auth to the credential's OWN provider (permitted) — opt
//     out with verified-secrets:off for a fully air-gapped runner.
//   - osv-scanner: sends package COORDINATES (name@version) to osv.dev — never your lockfile body.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { evaluate, parsePromote, safe, redact, annotations, canBeCritical, faultAnnotation, shortSha, repoRelative, reportBody } from './tiers.mjs';
import { firstPartyOwners, filterFirstPartyGha } from './firstparty.mjs';
import { argvTargets, findArgvSecrets, argvFinding } from './argv-secret.mjs';
import { HOOK_GREP, restGateCandidate, findRestGateCase, restGateFinding } from './rest-gate-case.mjs';
import { findWorkflowHardening, findCdnPins, findVendoredDrift, vendorTarget } from './workflow-hardening.mjs';
import { LEGS, semgrepOutcome, gitleaksOutcome, trufflehogOutcome, osvOutcome, hadolintOutcome, gitLogOutcome, scrub, errorLine } from './outcome.mjs';
import { readInputs } from './inputs.mjs';
import { isDockerfile, asArg, batches, needsStaging, asTypeScript, unreadTypes, ignoreTagLines, IGNORE_TAG } from './targets.mjs';

const env = process.env;
const ACTION_PATH = env.GITHUB_ACTION_PATH || path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const RULES_DIR = path.join(ACTION_PATH, 'rules');
const INPUTS = readInputs(env, { exists: fs.existsSync });
const { scope: SCAN_SCOPE, failOnCritical: FAIL_ON_CRITICAL, reportMode: REPORT_MODE, enableSca: ENABLE_SCA, enableHistory: ENABLE_HISTORY, verifiedSecrets: VERIFIED_SECRETS } = INPUTS;
const { promote, ignored } = parsePromote(env.CRITICAL_CHECKS || '');
// First-party owners for the GHA supply-chain rule = caller's owner ∪ THIS action's own owner ∪
// whatever the caller declares. The action's own owner is the 2026-08 addition: the fleet's callers
// no longer share an account with ci-actions, so deriving "first-party" from the caller alone would
// report every `mvalasis/ci-actions/<action>@v1` ref on the six migrated callers.
//
// The action's own owner has TWO sources with the same documented meaning, and both are read
// because GitHub documents NEITHER for the shape this runs in (a composite action's own step):
// ACTION_REPOSITORY is `${{ github.action_repository }}` handed over by action.yml, and
// GITHUB_ACTION_REPOSITORY is the runner's ambient copy — which survives only because action.yml
// deliberately does not write the `GITHUB_` name and shadow it (see the comment there). Either
// source being EMPTY (a local `./` invocation empties both — this repo's own smoke job) just drops
// out: firstPartyOwners() filters empties rather than admitting an ''-owner that matches all.
const FIRST_PARTY = firstPartyOwners({
  repository: env.GITHUB_REPOSITORY,
  actionRepository: env.ACTION_REPOSITORY || env.GITHUB_ACTION_REPOSITORY,
  extra: env.FIRST_PARTY_OWNERS,
});

const BIN = {
  semgrep: env.SEMGREP_BIN || 'semgrep',
  gitleaks: env.GITLEAKS_BIN || 'gitleaks',
  trufflehog: env.TRUFFLEHOG_BIN || 'trufflehog',
  osv: env.OSV_BIN || 'osv-scanner',
  hadolint: env.HADOLINT_BIN || 'hadolint',
};

// The report goes to the job LOG always, and to the step summary when there is one. The summary
// alone needs a signed-in browser: `gh run view --log-failed` showed only "exit code 1", the
// check-run API's `output` was empty, and a headless session learned THAT the gate blocked, never
// why (2026-09-23, portal-wp 739c623). The log is written through fd 1, never by opening
// /dev/stdout: on Linux that open fails (ENXIO) when stdout is a socket, which is what node's
// child_process hands a child. `/dev/stdout` as the summary (a documented local idiom) means none.
const summaryFile = env.GITHUB_STEP_SUMMARY && env.GITHUB_STEP_SUMMARY !== '/dev/stdout' ? env.GITHUB_STEP_SUMMARY : '';
const ANNOTATE = env.GITHUB_ACTIONS === 'true';   // runner commands are for the runner, not a local run
const say = (s = '') => { try { fs.writeSync(1, `${s}\n`); } catch { console.log(s); } };
const lines = [];
const note = (s = '') => lines.push(s);
const infra = [...INPUTS.odd];   // informational scanner notes (not findings, not faults)
// Scanner legs that could not look: { leg, reason }. Never a finding, and never read as "nothing
// found" — one whose checks can be CRITICAL for this caller takes the verdict away (see main).
const faults = [];
const couldNotLook = (leg, reason, log = []) => { if (!faults.some((f) => f.leg === leg)) faults.push({ leg, reason, log }); };
// safe() + redact() are imported from tiers.mjs (pure, selftest-covered disclosure guards).

// `signal` and `error` say a process never finished (a timeout, the output cap): outcome.mjs reads
// them before any output, which a killed scanner may have left half-written.
function run(bin, args, opts = {}) {
  const t0 = Date.now();
  try {
    const r = spawnSync(bin, args, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: opts.timeout || 300000, ...opts });
    if (r.error && r.error.code === 'ENOENT') return { missing: true, status: 127, signal: '', error: '', ms: 0, stdout: '', stderr: '' };
    return {
      missing: false, status: r.status == null ? 1 : r.status, signal: r.signal || '', ms: Date.now() - t0,
      error: r.error ? String(r.error.code || r.error.message || r.error) : '', stdout: r.stdout || '', stderr: r.stderr || '',
    };
  } catch (e) { return { missing: false, status: 1, signal: '', error: String(e && e.message || e), ms: Date.now() - t0, stdout: '', stderr: '' }; }
}
const have = (bin) => !run(bin, ['--version'], { timeout: 15000 }).missing;
const sh = (args) => { const r = run('git', args, { timeout: 30000 }); return r.status === 0 ? r.stdout.trim() : ''; };

// ---------- diff base + changed files ----------
function resolveBase() {
  if (env.BASE_REF) return env.BASE_REF.trim();
  if (env.GITHUB_BASE_REF) return `origin/${env.GITHUB_BASE_REF}`;
  // a multi-commit push: diff the whole pushed range (event.before), not just HEAD~1
  const before = env.GITHUB_EVENT_BEFORE || '';
  if (/^[0-9a-f]{40}$/.test(before) && before !== '0'.repeat(40) && run('git', ['cat-file', '-e', before]).status === 0) return before;
  // HEAD~1 is one commit, not the push: a new branch (event.before all zeros), a force-push whose old tip
  // the checkout no longer holds, or a local run. Said in the report (v1.32.0), never taken silently.
  const base = sh(['rev-parse', '--verify', '--quiet', 'HEAD~1']);
  if (base && SCAN_SCOPE === 'diff') {
    const why = !before ? 'no event.before' : /^0+$/.test(before) ? 'event.before is the all-zero sha, a new branch'
      : /^[0-9a-f]{40}$/.test(before) ? `event.before ${before.slice(0, 7)} is not in this checkout, as after a force-push` : 'event.before is not a sha';
    infra.push(`diff base: HEAD~1, so the range is the tip commit alone — ${why}; set base-ref to widen it`);
  }
  return base;
}
const BASE = resolveBase();
const DIFF = SCAN_SCOPE === 'diff' && BASE;
if (SCAN_SCOPE === 'diff' && !BASE) infra.push('scan-scope: diff found no base to compare with — a shallow checkout holds one commit; set fetch-depth: 0 — so the whole tree was scanned');
// The changed files are read with -z (v1.24.2), as every git path listing in this file is. Without
// it git's default core.quotePath prints a path holding a non-ASCII byte C-quoted, `"app/\316\261.php"`:
// no extension test matches it and no file exists by that name, so every diff-scoped leg dropped a
// Greek-named file unseen.
function changedFiles() {
  if (!DIFF) return null; // full tree
  const r = run('git', ['diff', '--name-only', '-z', '--diff-filter=d', `${BASE}...HEAD`], { timeout: 30000 });
  // A diff that failed is not a diff with nothing in it: every diff-scoped leg would grade an empty
  // list and call it clean. (A base named by base-ref or the PR is not verified to exist.)
  if (r.status !== 0 || r.error) {
    couldNotLook(LEGS.diff, `git diff ${safe(BASE, 60)}...HEAD failed, exit ${r.status}${errorLine(r.stderr) ? `: ${scrub(errorLine(r.stderr))}` : ''}`);
    return [];
  }
  return r.stdout.split('\0').filter(Boolean);
}
const CHANGED = changedFiles();
const byExt = (files, exts) => (files || []).filter((f) => exts.some((e) => f.toLowerCase().endsWith(e)) && fs.existsSync(f));

// ---------- semgrep ----------
// One semgrep leg. A leg that could not look is recorded as a fault and still hands back every
// finding it did report: a scanner that half-failed has not un-found anything.
// `names` gives a staged copy's own file back (stage, below): no copy's path reaches the report.
function semgrepRun(leg, configs, targets, { severities = [], names = new Map() } = {}) {
  const results = [], skipped = [];
  const args = ['scan', '--json', '--metrics=off', '--disable-version-check', '--quiet', '--no-git-ignore'];
  for (const s of severities) args.push('--severity', s);
  for (const c of configs) args.push('--config', c);
  for (const part of batches((targets || []).map(asArg))) {
    // --disable-nosem (v1.32.0): a finding a `nosemgrep` comment covers is kept instead of dropped; which one
    // it is, markSuppressed asks semgrep below, and collectSemgrep emits it as sast-suppressed.
    const o = semgrepOutcome(run(BIN.semgrep, [...args, '--disable-nosem', ...part], { timeout: 420000 }));
    if (!o.looked) couldNotLook(leg, `semgrep ${o.reason}`);
    if (o.looked) markSuppressed(leg, args, o.results);
    results.push(...o.results);
    skipped.push(...o.skipped.map((p) => names.get(p) || p));
  }
  for (const r of results) if (r && names.has(r.path)) r.path = names.get(r.path);
  if (skipped.length) infra.push(`${leg.name}: semgrep could not fully parse or finish ${skipped.length} file${skipped.length === 1 ? '' : 's'}, the rest were scanned — ${skipped.slice(0, 3).map((p) => safe(p, 80)).join(', ')}${skipped.length > 3 ? ', …' : ''}`);
  return { results };
}
// A .ts copy of every file semgrep would skip for its extension (needsStaging), in a directory of this
// run's: { targets, names }, `names` from a copy to its file. A tracked symlink is not followed. A rule's
// `paths:` sees a copy's name and none of its directories, wherever it lies outside the checkout.
function stage(files) {
  const targets = [], names = new Map();
  let dir = '', unread = 0;
  files.filter((f) => needsStaging(f) && fs.existsSync(f)).forEach((f, i) => {
    try {
      if (!fs.lstatSync(f).isFile()) return;
      const code = asTypeScript(f, fs.readFileSync(f, 'utf8'));
      if (code.trim() === '') return;
      if (!dir) {
        dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sb-stage-')));
        process.on('exit', () => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } });
      }
      const copy = path.join(dir, String(i), `${path.basename(f)}.ts`);
      fs.mkdirSync(path.dirname(copy));
      fs.writeFileSync(copy, code);
      targets.push(copy);
      names.set(copy, f);
    } catch { unread++; }
  });
  if (unread) for (const leg of [LEGS.community, LEGS.custom]) couldNotLook(leg, `${unread} .astro, .mts or .cts file(s) could not be read`);
  return { targets, names };
}
// The `.` walk of a full scan leaves out what .semgrepignore names, or without one semgrep's own list
// (its directories; selftest-semgrep.sh holds them to the pinned binary's). A copy is named outright, so
// its file is held to the same here.
const WALK_SKIPS = ['node_modules/', 'build/', 'dist/', 'vendor/', '.env/', '.venv/', '.tox/', '.npm/', '.yarn/', 'test/', 'tests/', 'testsuite/'];
function walked(files) {
  const rules = fs.existsSync('.semgrepignore') ? ['--exclude-from=.semgrepignore'] : WALK_SKIPS.map((d) => `--exclude=${d}`);
  const r = run('git', ['ls-files', '-z', '-c', '-i', ...rules], { timeout: 30000 });
  const skip = new Set(r.status === 0 ? r.stdout.split('\0') : []);
  return files.filter((f) => !skip.has(f));
}
// `rule` names the rule in annotations. A registry id is a dotted namespace worth keeping whole; a
// vendored rule's id arrives prefixed with its config's filesystem path (`home.runner.work.….rules.
// <id>`), so only the last segment is kept there — its checkId already says which pack it came from.
const sgFinding = (r, checkId) => ({
  checkId, tool: 'semgrep', rule: checkId === 'sast-critical' ? (r.check_id || '') : String(r.check_id || '').split('.').pop(),
  file: r.path, line: (r.start && r.start.line) || 0,
  cwe: (r.extra && r.extra.metadata && [].concat(r.extra.metadata.cwe || []).join(',')) || '',
  msg: (r.extra && r.extra.message) || r.check_id || '',
});

// A finding a `nosemgrep` comment would have removed (v1.32.0): semgrep, run with --disable-nosem, keeps it
// and marks nothing in its JSON — 1.178.0 has no `extra.is_ignored` on any result (measured on the runner by
// selftest-nosem.sh; the first reading of its formatter was wrong). So which result the comment covers is
// put to semgrep itself: the files the results name whose text says `nosem` (`nosemgrep`, `nosem`, with or
// without a rule id) are scanned ONCE MORE with the same arguments minus the flag, and a result of the first
// run the control run lacks is the suppression, marked `extra.is_ignored: true` here for emit() to read. It
// is emitted as `sast-suppressed` (T1 WARN, promotable), never under its own id: the scanned commit cannot
// silence a rule by annotating its line, the suppression is a visible finding naming the rule it suppresses,
// and a caller who wants none promotes the id. No file says `nosem` (the common case): one run, as before.
// A control run that could not look, or skipped one of those files, marks nothing there and leaves the leg
// at fault: a result nobody could classify is reported under its own id beside the fault, never silently —
// without that, a control run that answered nothing would read every finding as waived.
const resultPath = (r) => (r && typeof r.path === 'string' && r.path ? path.normalize(r.path) : '');
const resultKey = (r) => [r.check_id, resultPath(r), r.start && r.start.line, r.start && r.start.col, r.end && r.end.line, r.end && r.end.col].map((v) => (v == null ? '' : String(v))).join('|');
const mentionsNosem = (p) => { try { return /nosem/i.test(fs.readFileSync(p, 'utf8')); } catch { return true; } };   // unreadable here: let semgrep say
function markSuppressed(leg, args, results) {
  const files = [...new Set(results.map(resultPath).filter(Boolean))].filter(mentionsNosem);
  if (files.length === 0) return;
  const o = semgrepOutcome(run(BIN.semgrep, [...args, ...files.map(asArg)], { timeout: 420000 }));
  if (!o.looked) { couldNotLook(leg, `semgrep nosemgrep-control ${o.reason}`); return; }
  const unread = new Set(files.filter((f) => o.skipped.some((p) => path.normalize(String(p)) === f)));
  if (unread.size) couldNotLook(leg, `semgrep nosemgrep-control could not finish ${unread.size} file${unread.size === 1 ? '' : 's'} it had scanned — ${[...unread].slice(0, 3).map((p) => safe(p, 80)).join(', ')}${unread.size > 3 ? ', …' : ''}`);
  const kept = new Set(o.results.map(resultKey));
  for (const r of results) {
    const p = resultPath(r);
    if (p && files.includes(p) && !unread.has(p) && !kept.has(resultKey(r))) r.extra = { ...(r.extra || {}), is_ignored: true };
  }
}
const isIgnored = (r) => !!(r && r.extra && r.extra.is_ignored === true);
const suppressed = (r, checkId) => {
  const f = sgFinding(r, checkId);
  return { ...f, checkId: 'sast-suppressed', msg: `nosemgrep on this line suppresses ${checkId}${f.rule && f.rule !== checkId ? ` ${f.rule}` : ''} — ${f.msg}` };
};
const emit = (out, r, checkId) => out.push(isIgnored(r) ? suppressed(r, checkId) : sgFinding(r, checkId));

function collectSemgrep() {
  const out = [];
  const CODE = ['.php', '.phtml', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs'];
  // Both legs grade the copies (v1.34.0). The community leg blocks, so it was measured first: the 141
  // .astro files with code of the five Astro callers raise nothing in it, nor in the custom packs.
  const copies = stage(DIFF ? CHANGED || [] : walked(trackedFiles(LEGS.custom) || []));
  const sastTargets = [...(DIFF ? byExt(CHANGED, [...CODE, '.py', '.go', '.rb', '.java']) : ['.']), ...copies.targets];
  const codeTargets = [...(DIFF ? byExt(CHANGED, CODE) : ['.']), ...copies.targets];
  const unread = unreadTypes(DIFF ? CHANGED : []);
  if (unread) infra.push(`semgrep: changed files of a type no rule pack here reads, so not graded by them — ${unread}`);
  const ghaTargets = fs.existsSync('.github/workflows') ? ['.github/workflows'] : [];
  if (!have(BIN.semgrep)) {
    // Every leg that had something to grade could not look; one with nothing to grade missed nothing.
    for (const [leg, targets] of [[LEGS.community, sastTargets], [LEGS.custom, codeTargets], [LEGS.gha, ghaTargets]]) {
      if (targets.length) couldNotLook(leg, 'semgrep not installed');
    }
    return out;
  }
  // T0 — community ERROR on the diff (or full tree). This IS today's block, preserved.
  const community = semgrepRun(LEGS.community, INPUTS.semgrepConfigs, sastTargets, { severities: INPUTS.severities, names: copies.names });
  for (const r of community.results) emit(out, r, 'sast-critical');
  // T1/T2 — vendored custom rules (php/ts), diff-scoped (diff: only when code files changed; full:
  // ['.']); emit by metadata.checkId.
  const custom = semgrepRun(LEGS.custom, [path.join(RULES_DIR, 'wp-php.yaml'), path.join(RULES_DIR, 'astro-ts.yaml')], codeTargets, { names: copies.names });
  const said = new Set();   // two rules may share an id: a line is one finding of it
  for (const r of custom.results) {
    const id = r.extra && r.extra.metadata && r.extra.metadata.checkId;
    const key = [id, r.path, r.start && r.start.line, isIgnored(r)].join('\n');
    if (id && !said.has(key)) emit(out, r, id);
    said.add(key);
  }
  // GitHub Actions supply-chain — always over .github/workflows (small, high value).
  // The rule pack is static YAML and cannot know whose actions these are, so it flags the caller's
  // OWN shared actions too (55 `<owner>/ci-actions/<action>@v1` refs across the 10 callers). Those
  // are first-party and deliberately floating-tag-pinned by the fleet's versioning policy; drop
  // them here, where the owner set is knowable. Anything unrecoverable stays — see firstparty.mjs.
  const gha = semgrepRun(LEGS.gha, [path.join(RULES_DIR, 'gha.yaml')], ghaTargets);
  for (const r of filterFirstPartyGha(gha.results, FIRST_PARTY)) {
    const id = r.extra && r.extra.metadata && r.extra.metadata.checkId;
    if (id) emit(out, r, id);
  }
  return out;
}

// ---------- the git log each secret scanner reads (v1.20.1) ----------
// Both scanners read commits through a `git log -p` of their own, and both exit 0 having read nothing
// when it dies on an object the repository lacks or cannot read: gitleaks 8.30.1 with `[]` (`[git]
// fatal: …`, `0 commits scanned`), trufflehog 3.95.6 with no result (`chunks: 0`), under
// --fail-on-scan-errors too. So the range's own reads run that log first, in the same repository with
// the same env, output discarded (any size), and a log git cannot finish is could-not-look, never a
// PASS. As each scanner runs it (measured with a git on PATH that logged argv and env;
// selftest-pr-shape.sh pins both on the real binaries):
//   gitleaks    `git -C . log -p -U0 <--log-opts, split on spaces>` (every pass's opts carry --text), with the scanner's own env.
//   trufflehog  `git -C <repo> log --patch --full-history --date=iso-strict --pretty=fuller --notes
//               [--diff-filter=AM] <--branch>`, found on PATH and started with GIT_DIR=<repo>/.git as
//               its only variable; it reads to the root and stops itself at --since-commit, and adds
//               the filter only when it has none.
// A cheaper check is no substitute: `git rev-list --objects <range> | git cat-file --batch-check`
// passes on two failures that blind both scanners (measured): a blob the range's first patch reads
// from the base (a file's old side), and a blob whose header inflates but whose body does not.
// --text: a path .gitattributes marks `binary` (`*.pem binary`) prints "Binary files differ" with no patch
// text, so a key committed there is never read. Every history pass therefore adds --text to its log options.
const GITLEAKS_LOG = ['log', '-p', '-U0', '--text'];   // run from gitleaksView().source, with its env, as gitleaks runs it
// What gitleaks reads when given no --log-opts (--full-history --all), now explicit so --text can ride with it.
const GITLEAKS_ALL_HISTORY = '--full-history --all --text';
const TRUFFLEHOG_LOG = ['log', '--patch', '--full-history', '--date=iso-strict', '--pretty=fuller', '--notes'];
// git as Go starts it: looked up on PATH first (absolute entries), then run with the env it is given.
const GIT = (() => {
  for (const dir of String(env.PATH || '').split(path.delimiter)) {
    if (!path.isAbsolute(dir)) continue;
    const p = path.join(dir, 'git');
    try { if (fs.statSync(p).isFile()) { fs.accessSync(p, fs.constants.X_OK); return p; } } catch { /* next */ }
  }
  return 'git';
})();
// '' once git finished the log, else why it did not.
function logUnread(args, { bin = 'git', env: logEnv } = {}) {
  const o = gitLogOutcome(run(bin, args, { timeout: 300000, stdio: ['ignore', 'ignore', 'pipe'], ...(logEnv ? { env: logEnv } : {}) }));
  return o.read ? '' : o.reason;
}

// ---------- gitleaks (pattern secrets) ----------
// The report goes to a directory made for this one run. The old fixed name under the shared tmp
// (`gl-<hash of the args>.json`, the same on every run with the same base) could hand back a
// previous run's report, or one planted there, whenever this run wrote none.
// The configuration gitleaks runs with is this action's, never the scanned tree's (v1.32.0). gitleaks 8.30.1
// reads the tree under test three ways (cmd/root.go, detect/): without --config it loads a `.gitleaks.toml`
// found in its --source directory; it ALWAYS adds `<source>/.gitleaksignore` to whatever --gitleaks-ignore-path
// names (the flag's file, then the source's, every entry honoured — the flag replaces nothing); and a
// `gitleaks:allow` comment on the line removes the finding unless --ignore-gitleaks-allow. So a commit that
// added a key could add the file, or the comment, that silences it, and the range read as clean (measured on
// the binary: 2 findings to 0, exit 0, `[]`, with either file — the flag alone left the ignore hole open — and
// 1 to 0 with the comment). Every run therefore gets `--config`, the vendored copy of gitleaks' default rules
// (rules/gitleaks.toml, held to gitleaks-version by selftest-pins.sh); `--gitleaks-ignore-path`, a file of
// this run's: the base's `.gitleaksignore` (baseIgnore) and `ignore`, the run's own entries (collectGitleaks);
// and `--source`, an EMPTY directory of this run's, with GIT_DIR naming this checkout's repository, so the
// `git log` gitleaks runs there is this repository's and nothing of the checkout's is beside it (gitleaksView).
// The range's runs also pass --ignore-gitleaks-allow, and a finding whose line carries the comment is emitted
// as secret-suppressed, a WARN naming the rule (allowCommented, collectGitleaks); the history leg and a run
// with no base honour the comment as gitleaks does, as they honour the checkout's own ignore file.
let glView = null;
function gitleaksView() {
  if (glView) return glView;
  const gitDir = sh(['rev-parse', '--absolute-git-dir']);
  const source = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-gitleaks-source-'));
  process.on('exit', () => { try { fs.rmSync(source, { recursive: true, force: true }); } catch { /* best effort */ } });
  glView = { source, gitDir, env: (e) => ({ ...(e || env), GIT_DIR: gitDir, GIT_WORK_TREE: source }) };
  return glView;
}
function gitleaksRun(leg, extraArgs, { env: runEnv, ignore = [], what = 'gitleaks', allowComments = true } = {}) {
  const view = gitleaksView();
  if (!view.gitDir) { couldNotLook(leg, `${what} would read nothing: this checkout's git directory could not be resolved (git rev-parse --absolute-git-dir)`); return []; }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-gitleaks-'));
  try {
    const report = path.join(dir, 'report.json');
    const ignoreFile = path.join(dir, 'base.gitleaksignore');
    const base = baseIgnore().text;
    fs.writeFileSync(ignoreFile, `${base}${base && !base.endsWith('\n') ? '\n' : ''}${ignore.map((l) => `${l}\n`).join('')}`);
    const args = ['detect', '--source', view.source, '--redact', '--no-banner', '--config', path.join(RULES_DIR, 'gitleaks.toml'), '--gitleaks-ignore-path', ignoreFile,
      ...(allowComments ? [] : ['--ignore-gitleaks-allow']), '--report-format', 'json', '--report-path', report, '--exit-code', '0', ...extraArgs];
    const glEnv = view.env(runEnv);
    const r = run(BIN.gitleaks, args, { timeout: 300000, env: glEnv });
    let text = null;
    try { text = fs.readFileSync(report, 'utf8'); } catch { /* never written: gitleaksOutcome says why */ }
    const o = gitleaksOutcome(r, text);
    if (!o.looked) couldNotLook(leg, `${what} ${o.reason}`);
    if (!allowComments) for (const f of o.results) f.allowComment = allowCommented(f, glEnv);
    return o.results;
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
  }
}
// Whether the line a finding sits on carries a `gitleaks:allow` comment, read from the commit gitleaks named
// (its report carries no line text). A line git cannot show is taken as uncommented: the finding stays T0.
function allowCommented(f, glEnv) {
  if (!isSha(String(f.Commit || '').toLowerCase()) || !f.File || !(+f.StartLine > 0)) return false;
  const r = run('git', ['show', `${f.Commit}:${f.File}`], { timeout: 30000, env: glEnv });
  if (r.status !== 0 || r.error || r.signal) return false;
  const line = r.stdout.split('\n')[+f.StartLine - 1];
  return typeof line === 'string' && /gitleaks:allow/.test(line);
}
// The `.gitleaksignore` every gitleaks run of this scan honours (v1.32.0): on a diff run the BASE commit's
// copy, read from its tree — what the base already waived — and never the checkout's, so an entry the range
// adds or changes is not a suppression yet (it is a scan-config-changed WARN). Under scan-scope: full,
// which has no base, the checkout's own, as gitleaks itself would read it, and the report says so. `text`
// is the file as written, for gitleaks; `entries` its lines as gitleaks 8.30.1 reads them (trimmed, `#` a
// comment, blanks skipped), for pinnedToMerges. A base copy git cannot read honours nothing, and says so.
let ignoreRead = null;
function baseIgnore() {
  if (ignoreRead) return ignoreRead;
  let text = '', note = '';
  if (DIFF) {
    if (run('git', ['cat-file', '-e', `${BASE}:.gitleaksignore`], { timeout: 30000 }).status === 0) {
      const r = run('git', ['show', `${BASE}:.gitleaksignore`], { timeout: 30000 });
      if (r.status === 0 && !r.error && !r.signal) text = r.stdout;
      else note = `gitleaks: the base's .gitleaksignore could not be read, git show exit ${r.status}${errorLine(r.stderr) ? `: ${scrub(errorLine(r.stderr))}` : ''} — no entry of it is honoured`;
    }
  } else {
    try { text = fs.readFileSync('.gitleaksignore', 'utf8'); } catch { /* none: nothing to honour */ }
    if (text.trim()) note = "gitleaks: scan-scope: full has no base, so the .gitleaksignore honoured is the checkout's own";
  }
  const entries = text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  if (note) infra.push(note);
  else if (DIFF && entries.length) infra.push(`gitleaks: honouring the .gitleaksignore of the base, ${safe(BASE, 60)}, ${entries.length} entr${entries.length === 1 ? 'y' : 'ies'} — one the range adds or changes is not a suppression yet`);
  ignoreRead = { text, entries };
  return ignoreRead;
}
// Where a finding was introduced. gitleaks reads commit patches, so its file:line is the line in
// THAT commit — under scan-scope: full, often not the tip's (the literal may have moved since).
const inCommit = (f) => (shortSha(f.Commit) ? ` in commit ${shortSha(f.Commit)}` : '');
function collectGitleaks() {
  const out = [];
  const legs = [LEGS.gitleaks, ...(ENABLE_HISTORY ? [LEGS.gitleaksHistory] : [])];
  if (!have(BIN.gitleaks)) { for (const leg of legs) couldNotLook(leg, 'gitleaks not installed'); return out; }
  // gitleaks reads git history, and outside a repository it exits 0 with `[]` — clean, having read
  // nothing. (A diff range git cannot resolve does the same; the changed-file list faults on it first.)
  if (sh(['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']) === '') {
    for (const leg of legs) couldNotLook(leg, 'no git history here — not a git repository, or no commit — so gitleaks would read nothing');
    return out;
  }
  const inHistory = (f) => ({ checkId: 'secrets-history', tool: 'gitleaks', rule: f.RuleID || 'secret', file: f.File, line: f.StartLine || 0, commit: f.Commit, msg: `${f.RuleID || 'secret'} in history (${redact(f.Secret)})${inCommit(f)} — rotate at the provider, then scrub history`, cwe: 'CWE-798' });
  // T0 — diff range (today's block). `--log-opts BASE..HEAD` is `git log`'s range, and past a clock
  // skew git lists commits the base already holds in it (baseHolds, below). What gitleaks found in one
  // of those is pre-existing, so it is secrets-history and never blocks (v1.19.8). A finding with no
  // commit counts as the change's own, and so does one whose ancestry git cannot tell: that blocks,
  // and the leg could not look. Its log runs first (v1.20.1): the changed-file list reads the range's
  // two ends, and a commit between them git cannot read would leave gitleaks reading nothing and
  // reporting `[]`. The run goes ahead either way: what it did read before git died stands.
  const scoped = DIFF && BASE;
  if (scoped) {
    const why = logUnread(['-C', gitleaksView().source, ...GITLEAKS_LOG, `${BASE}..HEAD`], { env: gitleaksView().env() });
    if (why) couldNotLook(LEGS.gitleaks, `the range could not be read: git log -p -U0 --text ${safe(BASE, 60)}..HEAD, the log gitleaks reads, failed, ${why}`);
  }
  // A `gitleaks:allow` comment is honoured only where there is no base to have added it (allowComments: see gitleaksRun).
  const diff = gitleaksRun(LEGS.gitleaks, ['--log-opts', scoped ? `--text ${BASE}..HEAD` : GITLEAKS_ALL_HISTORY], { allowComments: !scoped });
  // …and what the range's merges add (mergePass), in a run of its own: each pass commit named with its
  // parent excluded, so the log prints it alone, read from the clone that holds it. gitleaks 8.30.1
  // exits 0 with `[]` when its `git log` dies ("0 commits scanned", said only in its log), so the same
  // log runs here first, its output discarded (any size): a pass commit gitleaks could not read is a
  // fault, never a PASS, and the range's own run above cannot be blinded by one.
  const own = new Map();
  if (scoped) {
    const mp = mergePass();
    if (mp.reason) couldNotLook(LEGS.gitleaks, mp.reason);
    if (mp.pairs.length) {
      const opts = mp.pairs.flatMap((p) => [p.tip, `^${p.since}`]);
      const passEnv = { ...env, GIT_ALTERNATE_OBJECT_DIRECTORIES: [mp.objects, env.GIT_ALTERNATE_OBJECT_DIRECTORIES].filter(Boolean).join(path.delimiter) };
      const pre = run('git', ['-C', gitleaksView().source, ...GITLEAKS_LOG, '--format=%H', ...opts], { env: gitleaksView().env(passEnv), timeout: 300000, stdio: ['ignore', 'ignore', 'pipe'] });
      if (pre.status !== 0 || pre.error || pre.signal) couldNotLook(LEGS.gitleaks, `what the range's merges add could not be read by gitleaks: git log of the pass's commits failed, exit ${pre.status}${errorLine(pre.stderr) ? `: ${scrub(errorLine(pre.stderr))}` : ''}`);
      else {
        for (const p of mp.pairs) own.set(p.tip, p.merge);
        diff.push(...gitleaksRun(LEGS.gitleaks, ['--log-opts', ['--text', ...opts].join(' ')], { env: passEnv, ignore: pinnedToMerges(mp.pairs), what: "gitleaks, on what the range's merges add,", allowComments: false }));
      }
    }
  }
  const past = new Set();
  let pastFindings = 0;
  for (const f of diff) {
    // A pass commit exists only in the clone: it is named, and asked about, as its merge.
    const merge = own.get(f.Commit);
    const id = String(merge || f.Commit || '').toLowerCase();
    const holds = scoped && isSha(id) ? baseHolds(id) : false;
    if (holds && holds.reason) couldNotLook(LEGS.gitleaks, holds.reason);
    if (holds === true) { past.add(id); pastFindings++; out.push(inHistory({ ...f, Commit: merge || f.Commit })); continue; }
    const where = merge ? ownChanges(merge) : inCommit(f), rule = f.RuleID || 'secret';
    // A `gitleaks:allow` comment on the added line (v1.32.0) is a WARN naming the rule it would have silenced,
    // never a silence: the range cannot waive its own key; a caller who wants none promotes the id.
    if (f.allowComment) out.push({ checkId: 'secret-suppressed', tool: 'gitleaks', rule, file: f.File, line: f.StartLine || 0, commit: merge || f.Commit, msg: `gitleaks:allow on this line suppresses secret-pattern ${rule} (${redact(f.Secret)})${where} — a waiver the range adds is a finding, not a silence`, cwe: 'CWE-798' });
    else out.push({ checkId: 'secret-pattern', tool: 'gitleaks', rule, file: f.File, line: f.StartLine || 0, commit: merge || f.Commit, msg: `${rule} (${redact(f.Secret)})${where}`, cwe: 'CWE-798' });
  }
  if (past.size) infra.push(`gitleaks: its range listed ${past.size === 1 ? 'a commit' : `${past.size} commits`} the base already holds, as git does past a clock skew, so the ${pastFindings === 1 ? 'finding there is' : `${pastFindings} findings there are`} pre-existing: secrets-history, not secret-pattern`);
  // T2 — full-history baseline (WARN; never blocks). Dedup against the diff hits by file+rule.
  // With no range the run above WAS the full history, and this one would repeat it to add nothing.
  if (ENABLE_HISTORY && scoped) {
    const seen = new Set(diff.map((f) => `${f.File}:${f.RuleID}`));
    for (const f of gitleaksRun(LEGS.gitleaksHistory, ['--log-opts', GITLEAKS_ALL_HISTORY])) {
      const k = `${f.File}:${f.RuleID}`; if (seen.has(k)) continue; seen.add(k);
      out.push(inHistory(f));
    }
  }
  return out;
}

// ---------- trufflehog (verified-live secrets) ----------
const isSha = (s) => /^[0-9a-f]{40}([0-9a-f]{24})?$/.test(s);
// The commits the verified probe walks, handed over as commit ids, never as ref names.
// trufflehog does not scan a range. It clones `file://.` (it does not trust this checkout's git
// config), walks `git log` in that clone from --branch (from every ref without it), newest commit
// date first, and stops at --since-commit. Both halves failed every pull_request run (v1.19.6):
//   - A ref NAME resolves in trufflehog's clone, not here. actions/checkout leaves a PR detached on
//     refs/remotes/pull/N/merge with no local branch, and the clone files every ref of the checkout
//     under refs/remotes/origin/ (origin/main arrives as refs/remotes/origin/remotes/origin/main).
//     So `origin/main`, the PR base, never resolved: exit 0 having scanned nothing until v1.19.0, a
//     FAULT on every PR run since.
//   - Walked from that test merge, the base branch's tip comes before every PR commit dated earlier
//     than it, so a PR behind its base would scan nothing and pass. Walked from the PR's own head,
//     the stop is where the PR left its base: exactly the PR's commits when its branch is linear.
// Off a pull_request (a push, a dispatch, a local run) the walk starts at HEAD.
// One walk covers the range only while it is linear (v1.19.7). Past a merge it holds both parents
// and takes the newer first, so it reaches its stop before the other side's commits dated earlier:
// the commits of a PR branch that merged its base in, and on a push those of a branch merged onto
// the base. Measured on the fleet's runs since each caller adopted the gate, 19 of the 56 whose
// range held a merge skipped commits. So the range is walked from every segment tip: the head, and
// each in-range parent of an in-range merge, each back to where it left the base. A walk holds one
// commit, and so cannot stop, until it reaches its first merge or leaves the range, and every
// commit of the range sits on such a run below some tip: together the walks cover the range
// whatever the dates. gitleaks' `BASE..HEAD` range, the T0 pattern floor, is the same range.
// Where the range ends, shared with mergePass (once a run): the PR's own head when the checkout holds
// it, else HEAD. Past a pull_request's PR head, HEAD is GitHub's test merge, never the author's.
let headOfRange = null;
function rangeHead() {
  if (headOfRange) return headOfRange;
  let head = '', note = '';
  const pr = String(env.PR_HEAD_SHA || '').trim().toLowerCase();
  if (isSha(pr)) {
    if (run('git', ['merge-base', '--is-ancestor', pr, 'HEAD'], { timeout: 30000 }).status === 0) head = pr;
    else note = `trufflehog: the PR head ${pr.slice(0, 7)} is not in this checkout, so the walk starts at HEAD`;
  }
  if (!head) head = sh(['rev-parse', '--verify', '--quiet', 'HEAD^{commit}']);
  headOfRange = isSha(head) ? { head, note, testMerge: isSha(pr) && head !== pr ? head : '' } : { note, reason: 'no commit checked out to walk from' };
  return headOfRange;
}
function trufflehogRange() {
  const h = rangeHead();
  if (h.note) infra.push(h.note);
  if (h.reason) return { reason: h.reason };
  const { head } = h;
  const stopFor = (tip) => {
    const r = run('git', ['merge-base', BASE, tip], { timeout: 30000 });
    const since = r.status === 0 ? r.stdout.trim() : '';
    if (isSha(since)) return { since };
    const err = errorLine(r.stderr);
    // A git that timed out or was killed never answered, which is not "no common commit" (run()
    // reports its exit as 1, with nothing on stderr).
    const died = r.error === 'ETIMEDOUT' ? 'timed out' : r.signal ? `killed by ${r.signal}` : r.error ? safe(r.error, 40) : '';
    const why = died || (err ? `exit ${r.status}: ${scrub(err)}` : r.status === 1 ? 'they share no commit' : `exit ${r.status}`);
    return { disjoint: !died && r.status === 1 && !err, reason: `no commit to stop the walk at: git merge-base ${safe(BASE, 60)} ${tip.slice(0, 7)} failed, ${why}` };
  };
  const first = stopFor(head);
  if (first.reason) return first;
  // The range, each commit with its parents. Past a clock skew this lists some base commits too
  // (see baseHolds below), which only adds walks that stop at once.
  const r = run('git', ['rev-list', '--parents', `${BASE}..${head}`], { timeout: 60000 });
  if (r.status !== 0 || r.error || r.signal) return { reason: `git rev-list ${safe(BASE, 60)}..${head.slice(0, 7)} failed, exit ${r.status}${errorLine(r.stderr) ? `: ${scrub(errorLine(r.stderr))}` : ''}` };
  const parents = new Map(r.stdout.split('\n').filter(Boolean).map((l) => { const [c, ...ps] = l.trim().split(/\s+/); return [c, ps]; }));
  const tips = new Set([head]);
  for (const ps of parents.values()) if (ps.length > 1) for (const p of ps) if (parents.has(p)) tips.add(p);
  const walks = [{ tip: head, since: first.since }];
  for (const tip of [...tips].slice(1)) {
    // A tip that shares no commit with the base (an unrelated history merged in) has all of its
    // history in the range: it is walked to its root, with no --since-commit.
    const s = stopFor(tip);
    if (s.reason && !s.disjoint) return s;
    walks.push({ tip, since: s.since || '' });
  }
  const merges = [...parents.values()].filter((ps) => ps.length > 1).length;
  return { walks, merges };
}
// Whether the base already holds a commit, asked of git by ancestry, once per commit. The range
// list is no test for it: `git rev-list BASE..head` stops walking the base's side once that side's
// commits are dated older than everything left on the other, so past a clock skew it lists base
// commits as new (measured on git 2.54: seven base commits dated before the fork put the fork in the
// range). true or false, or the reason git could not answer.
const held = new Map();
const baseHolds = (c) => {
  if (!held.has(c)) {
    const r = run('git', ['merge-base', '--is-ancestor', c, BASE], { timeout: 30000 });
    const answered = !r.signal && !r.error && (r.status === 0 || r.status === 1);
    held.set(c, answered ? r.status === 0
      : { reason: `git merge-base --is-ancestor ${c.slice(0, 7)} ${safe(BASE, 60)} failed, ${r.signal ? `killed by ${r.signal}` : r.error ? safe(r.error, 40) : `exit ${r.status}`}${errorLine(r.stderr) ? `: ${scrub(errorLine(r.stderr))}` : ''} — so its key counts as new` });
  }
  return held.get(c);
};
// ONE clone serves every walk and the merge pass: the clone trufflehog makes of `file://.` on each
// run (same refspec), made once, on first use, and without a worktree, then named with
// --trust-local-git-config, under which trufflehog scans the repository it is given in place.
// Nothing of the checkout's git config reaches a clone, so trusting it trusts only what `git clone`
// wrote. With no index, trufflehog's staged-changes pass reads nothing, as on a clean checkout. The
// directory's name must not start with `trufflehog`: after a scan trufflehog deletes the repository
// it read when its path starts with $TMPDIR/trufflehog (its own clones' prefix; measured on
// 3.95.6), which would take the clone away from every walk after the first. It is removed when the
// scan exits: gitleaks reads the merge pass's commits in it before trufflehog runs.
// Every object a walk reads must be in the clone itself: trufflehog resolves commits in the
// repository it is given and does not read an alternate object directory (3.95.6: "unable to resolve
// commit: object not found"). So git runs for the clone without the variables that point it at other
// object stores: through an inherited alternate, git would skip an object it can already see there,
// in the clone and in the merge pass alike, and trufflehog's `git log` would die on it and exit 0.
const OWN_OBJECTS = Object.fromEntries(Object.entries(env).filter(([k]) => !/^GIT_(DIR|WORK_TREE|INDEX_FILE|OBJECT_DIRECTORY|ALTERNATE_OBJECT_DIRECTORIES|COMMON_DIR)$/.test(k)));
let cloned = null;
function checkoutClone() {
  if (cloned) return cloned;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sb-trufflehog-'));
  process.on('exit', () => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ } });
  const clone = path.join(dir, 'repo');
  const c = run('git', ['clone', '--quiet', '--no-checkout', '-c', 'remote.origin.fetch=+refs/*:refs/remotes/origin/*', `file://${process.cwd()}`, clone], { timeout: 300000, env: OWN_OBJECTS });
  cloned = c.status !== 0 || c.error || c.signal
    ? { reason: `git clone of the checkout for trufflehog failed, exit ${c.status}${errorLine(c.stderr) ? `: ${scrub(errorLine(c.stderr))}` : ''}` }
    : { clone };
  return cloned;
}
// Each range walk's log runs first, in the clone, as trufflehog runs it, over `<tip> ^<since>`: the
// walk's commits the base does not hold, rather than trufflehog's read to its own stop. That is enough
// (v1.20.1): a walk is one chain of range commits from its tip until its first merge, read before
// anything the base holds can come up, and every range commit sits on such a chain of some walk. So
// a log that dies before trufflehog reaches a range commit dies on a range commit, which this reads.
// Cloning already fails on an object the checkout lacks or cannot read (upload-pack reads every one,
// and a lazy fetch is off there); this catches what goes wrong in the clone itself. A pass walk's log
// ran in mergePass. The walk goes ahead either way: what it did read before git died stands.
// One trufflehog run, and one more on an exit it gave for no reason it named (#24: the same sha cleared
// on rerun, on a walk nobody could fault by hand). A timeout or a kill is not retried: it would only
// spend the job again. What a faulted attempt reported stands: a live key does not wait for a clean run.
function trufflehogWalk(args, what) {
  const first = trufflehogOutcome(run(BIN.trufflehog, args, { timeout: 300000 }));
  if (first.looked || !first.retry) return first;
  const again = trufflehogOutcome(run(BIN.trufflehog, args, { timeout: 300000 }));
  if (again.looked) infra.push(`trufflehog${what} ${first.reason} on its first run, clean on the retry; its log: ${first.log.slice(-3).join(' / ') || 'empty'}`);
  return { ...again, results: [...first.results, ...again.results] };
}
function walkRange(leg, walks, flags) {
  const c = checkoutClone();
  if (c.reason) { couldNotLook(leg, c.reason); return []; }
  const results = [];
  const asTrufflehog = { env: { GIT_DIR: path.join(c.clone, '.git') }, bin: GIT };
  walks.forEach((w, i) => {
    const which = walks.length > 1 ? ` walk ${i + 1} of ${walks.length}, ${w.merge ? `of what merge ${w.merge.slice(0, 7)} adds` : `from ${w.tip.slice(0, 7)}`},` : '';
    if (!w.merge) {
      const why = logUnread(['-C', c.clone, ...TRUFFLEHOG_LOG, ...(w.since ? [w.tip, `^${w.since}`] : ['--diff-filter=AM', w.tip])], asTrufflehog);
      if (why) couldNotLook(leg, `trufflehog${which} could not read its walk: git log --patch ${w.tip.slice(0, 7)}${w.since ? ` ^${w.since.slice(0, 7)}` : ''}, the log trufflehog reads, failed in the clone, ${why}`);
    }
    const o = trufflehogWalk(['git', `file://${c.clone}`, '--trust-local-git-config', ...flags, '--branch', w.tip, ...(w.since ? ['--since-commit', w.since] : [])], which);
    if (!o.looked) couldNotLook(leg, `trufflehog${which} ${o.reason}`, o.log);
    results.push(...o.results);
  });
  return results;
}
function collectTrufflehog() {
  const out = [];
  if (!VERIFIED_SECRETS) { infra.push('verified-secrets:off — live-credential probe disabled (gitleaks pattern floor still blocks)'); return out; }
  const scoped = DIFF && !!BASE;
  const leg = scoped ? LEGS.trufflehog : LEGS.trufflehogHistory;
  if (!have(BIN.trufflehog)) { couldNotLook(leg, 'trufflehog not installed — verified-secrets: off runs without it, on the gitleaks pattern floor'); return out; }
  // CRITICAL `secret-verified` is the DIFF-scoped check: the walks (trufflehogRange) cover the NEW
  // commits, so it can only fire on a just-added live key (never pre-existing state). When there
  // is no diff range (scan-scope:full, or an unresolved base), the verified probe widens to full
  // history — a pre-existing live key must NOT block, so those are emitted as WARN `secrets-history`
  // (loud, but a history finding can't be a merge precondition). The raw value of a LIVE secret is
  // NEVER printed (not even redacted) — detector + file:line is enough.
  // --fail-on-scan-errors: without it, a scan that failed inside (a --since-commit it cannot
  // resolve) exits 0, having scanned nothing.
  const flags = ['--only-verified', '--no-update', '--json', '--fail-on-scan-errors'];
  let range = null, results;
  const own = new Map();
  if (scoped) {
    range = trufflehogRange();
    if (range.reason) { couldNotLook(leg, range.reason); return out; }
    if (range.walks.length > 1) infra.push(`trufflehog: the range holds ${range.merges} merge${range.merges === 1 ? '' : 's'}, so it was walked from ${range.walks.length} segment tips, each back to where it left the base${range.walks.some((w) => !w.since) ? ', or to its root where it shares no commit with the base' : ''}`);
    const c = checkoutClone();
    if (c.reason) { couldNotLook(leg, c.reason); return out; }
    // What the range's merges add: one more walk each, of the pass's one commit (mergePass).
    const mp = mergePass();
    if (mp.reason) couldNotLook(leg, mp.reason);
    for (const p of mp.pairs) own.set(p.tip, p.merge);
    results = walkRange(leg, [...range.walks, ...mp.pairs.map(({ tip, since, merge }) => ({ tip, since, merge }))], flags);
  } else {
    const o = trufflehogWalk(['git', 'file://.', ...flags], '');
    if (!o.looked) couldNotLook(leg, `trufflehog ${o.reason}`, o.log);
    results = o.results;
  }
  if (scoped) out.push(...ignoredByTag());
  const seen = new Set();
  for (const obj of results) {
    if (obj.Verified !== true) continue;
    const g = (obj.SourceMetadata && obj.SourceMetadata.Data && obj.SourceMetadata.Data.Git) || {};
    // A line of the merge pass's commit is the merge's own: it is named, and graded, as the merge.
    const merge = own.get(String(g.commit || '').toLowerCase());
    const commit = merge || g.commit;
    // Two walks that meet report the commits they share twice.
    const key = [g.commit, g.file, g.line, obj.DetectorName].join('\n');
    if (seen.has(key)) continue;
    seen.add(key);
    // A walk stops at a commit the base holds, but only once it gets there: a skewed commit date, or
    // a second merge base, can take it through older base commits first. What it found in a commit
    // the base holds is pre-existing, so it warns and never blocks. A finding without a commit id
    // counts as the change's own (trufflehog names staged content `Staged`; a clone with no index has
    // none), and so does one whose ancestry git could not tell: that blocks, and the leg could not look.
    // A pass commit exists only in the clone: it is asked about as its merge, which the checkout holds.
    const id = String(commit || '').toLowerCase();
    const holds = scoped && isSha(id) ? baseHolds(id) : false;
    if (holds && holds.reason) couldNotLook(leg, holds.reason);
    const fresh = scoped && holds !== true;
    out.push({
      checkId: fresh ? 'secret-verified' : 'secrets-history', tool: 'trufflehog', rule: obj.DetectorName || 'secret',
      file: g.file || '(history)', line: g.line || 0, commit, cwe: 'CWE-798',
      msg: `🔴 VERIFIED-LIVE ${obj.DetectorName || 'secret'}${merge ? ownChanges(merge) : shortSha(g.commit) ? ` in commit ${shortSha(g.commit)}` : ''} — ROTATE NOW${fresh ? '' : ' (pre-existing in history — WARN, not a block; rotate then scrub history)'}`,
    });
  }
  return out;
}

// trufflehog drops a finding, verified or not, whose line holds `trufflehog:ignore` (its engine.go at
// 3.95.6; no flag turns that off): the third waiver the scanned commit could write for itself, after
// gitleaks:allow and nosemgrep. The probe cannot say what it dropped, so each line the range adds with
// the tag is reported, a merge's own lines included, and no value is read. Asked of git's log directly:
// -G prints only the files whose patch touches the tag, so the common range prints nothing.
function ignoredByTag() {
  const log = ['-c', 'core.quotePath=false', 'log', '-p', '-U0', '--text', '--no-color', '--no-ext-diff', '--no-textconv', '--format=commit %H', '-G', IGNORE_TAG];
  let r = run('git', [...log, '--remerge-diff', `${BASE}..HEAD`], { timeout: 120000 });
  if (r.status !== 0) r = run('git', [...log, `${BASE}..HEAD`], { timeout: 120000 });   // git before 2.35 has no --remerge-diff
  if (r.status !== 0 || r.error || r.signal) { couldNotLook(LEGS.ignoreTag, `git log over ${safe(BASE, 60)}..HEAD failed, exit ${r.status}`); return []; }
  return ignoreTagLines(r.stdout).filter((h) => baseHolds(h.commit) !== true).map((h) => ({
    checkId: 'secret-suppressed', tool: 'trufflehog', rule: IGNORE_TAG, file: h.file, line: h.line, commit: h.commit, cwe: 'CWE-798',
    msg: `${IGNORE_TAG} on this line hides a live key there from the verified probe${shortSha(h.commit) ? ` in commit ${shortSha(h.commit)}` : ''} — a waiver the range adds is a finding, not a silence`,
  }));
}

// ---------- what a merge commit adds (v1.20.0) ----------
// Both secret legs read commits as `git log -p` prints them, gitleaks over `BASE..HEAD` and trufflehog
// on each walk, and `git log -p` prints no patch for a merge. So what only a merge commit adds, a
// conflict resolution or an edit made while merging, was read by neither: measured on gitleaks 8.30.1
// and trufflehog 3.95.6, beside a control commit both reported. Of the 76 merges the 11 callers made
// after adopting the gate, 17 added lines found in neither parent (673 lines, on 5 callers).
// Each in-range merge is merged again from its parents, in the checkout's clone, by `git merge-tree
// --write-tree`: git's own merge, conflict markers and all (an octopus one head at a time onto the
// merge of those before it, as git's octopus strategy merges). A merge whose tree differs from that
// re-merge is handed to both legs as ONE ordinary commit, whose parent holds the re-merge and whose
// tree is the merge's. Its patch is what `git show --remerge-diff` prints for the merge, and never
// either parent's commits: a finding in it is the merge's own, new in the range, and blocks.
//   - Why not `--remerge-diff` itself: gitleaks' parser stops at the `remerge CONFLICT` header lines
//     and names each conflicted file `b/<path>`, which path allowlists and .gitleaksignore entries
//     match on, and an octopus merge gets no patch at all. trufflehog takes no log options.
//   - Why in the clone: trufflehog walks it, and sees only the objects it holds (OWN_OBJECTS); git
//     writes into it whatever it lacks. gitleaks' git reads the clone as an alternate.
//   - GitHub's test merge is never merged again: it is GitHub's own, and where its result differed
//     from git's, the parents' lines would be handed over as the merge's.
const PASS_ID = {
  GIT_AUTHOR_NAME: 'security-baseline', GIT_AUTHOR_EMAIL: 'security-baseline@invalid', GIT_AUTHOR_DATE: '@0 +0000',
  GIT_COMMITTER_NAME: 'security-baseline', GIT_COMMITTER_EMAIL: 'security-baseline@invalid', GIT_COMMITTER_DATE: '@0 +0000',
};
let mergesRead = null;
function mergePass() {
  if (mergesRead) return mergesRead;
  const done = (o) => (mergesRead = { pairs: [], ...o });
  const h = rangeHead();
  if (h.reason) return done({ reason: h.reason });
  const r = run('git', ['rev-list', '--merges', '--parents', `${BASE}..${h.head}`], { timeout: 60000 });
  if (r.status !== 0 || r.error || r.signal) return done({ reason: `git rev-list --merges ${safe(BASE, 60)}..${h.head.slice(0, 7)} failed, exit ${r.status}${errorLine(r.stderr) ? `: ${scrub(errorLine(r.stderr))}` : ''}` });
  // `git rev-list BASE..head` lists commits the base holds past a clock skew (see baseHolds): a merge
  // the base already holds is pre-existing, and what it added is never read as new.
  const merges = r.stdout.split('\n').filter(Boolean).map((l) => l.trim().split(/\s+/)).filter(([m]) => m !== h.testMerge && baseHolds(m) !== true);
  if (!merges.length) return done({});
  const lost = (why) => done({ reason: `what ${merges.length === 1 ? "the range's merge adds" : `the range's ${merges.length} merges add`} could not be read: ${why}` });
  const c = checkoutClone();
  if (c.reason) return lost(c.reason);
  const git = (args, opts = {}) => run('git', args, { cwd: c.clone, env: { ...OWN_OBJECTS, ...PASS_ID }, timeout: 300000, ...opts });
  const failure = (res, what) => `${what} failed, exit ${res.status}${errorLine(res.stderr) ? `: ${scrub(errorLine(res.stderr))}` : ''}`;
  const commitTree = (tree, parents, msg) => {
    const res = git(['commit-tree', '--no-gpg-sign', tree, ...parents.flatMap((p) => ['-p', p]), '-m', msg]);
    const sha = res.stdout.trim();
    return res.status === 0 && !res.signal && isSha(sha) ? { sha } : { reason: failure(res, 'git commit-tree') };
  };
  const pairs = [];
  for (const [merge, ...parents] of merges) {
    let at = parents[0], tree = '';
    for (let i = 1; i < parents.length; i++) {
      // Exit 1 is a merge with conflicts, its markers in the tree; above that, git could not merge.
      const m = git(['merge-tree', '--write-tree', '--no-messages', '--allow-unrelated-histories', at, parents[i]]);
      tree = (m.stdout.split('\n')[0] || '').trim();
      if (m.status > 1 || m.error || m.signal || !isSha(tree)) return lost(failure(m, `git merge-tree for merge ${merge.slice(0, 7)}`));
      if (i < parents.length - 1) {
        const step = commitTree(tree, [at, parents[i]], `security-baseline: octopus step of ${merge}`);
        if (step.reason) return lost(step.reason);
        at = step.sha;
      }
    }
    const mine = git(['rev-parse', '--verify', '--quiet', `${merge}^{tree}`]);
    if (!isSha(mine.stdout.trim())) return lost(failure(mine, `git rev-parse ${merge.slice(0, 7)}^{tree}`));
    if (mine.stdout.trim() === tree) continue;   // nothing git's own merge lacks
    const since = commitTree(tree, [], `security-baseline: git's own merge of ${merge}'s parents`);
    if (since.reason) return lost(since.reason);
    const tip = commitTree(mine.stdout.trim(), [since.sha], `security-baseline: what ${merge} adds`);
    if (tip.reason) return lost(tip.reason);
    pairs.push({ merge, tip: tip.sha, since: since.sha });
  }
  // trufflehog exits 0 having read nothing when its `git log` dies on an object it lacks (3.95.6,
  // --fail-on-scan-errors or not): the log it runs is run here first on every pass commit, its
  // output discarded (any size).
  if (pairs.length) {
    const log = git(['log', '-p', '-U0', '--format=%H', ...pairs.flatMap((p) => [p.tip, `^${p.since}`])], { stdio: ['ignore', 'ignore', 'pipe'] });
    if (log.status !== 0 || log.error || log.signal) return lost(failure(log, "git log of the pass's commits"));
  }
  const n = merges.length, k = pairs.length;
  const held = `merges: the range holds ${n} merge${n === 1 ? '' : 's'}`;
  infra.push(k === 0 ? `${held}, and ${n === 1 ? 'it adds nothing' : 'none adds anything'} to git's own merge of ${n === 1 ? 'its' : 'their'} parents`
    : `${held}; ${n === 1 ? 'it adds' : k === 1 ? '1 adds' : `${k} add`} lines of ${k === 1 ? 'its' : 'their'} own, a conflict resolution or an edit made while merging, read as one commit ${k === 1 ? '' : 'each '}from git's own merge of the parents to the merge`);
  return done({ pairs, objects: path.join(c.clone, '.git', 'objects') });
}
// gitleaks pins a finding to the commit it read the line in: for a merge's own lines, the pass's
// commit, never the merge. So an entry of the BASE's .gitleaksignore (baseIgnore; never the checkout's,
// v1.32.0) pinned to one of the range's merges (`<merge>:<file>:<rule-id>:<line>`, the fleet's only form)
// is pinned again to that commit; four fields are a commit's.
function pinnedToMerges(pairs) {
  const tipOf = new Map(pairs.map((p) => [p.merge, p.tip]));
  const out = [];
  for (const l of baseIgnore().entries) {
    const s = l.split(':');
    if (s.length === 4 && tipOf.has(s[0])) out.push([tipOf.get(s[0]), ...s.slice(1)].join(':'));
  }
  return out;
}
const ownChanges = (merge) => ` in merge ${shortSha(merge)}'s own changes`;

// ---------- osv-scanner (dependency / SCA) ----------
// osv-scanner v2 emits results[].packages[].groups[] with a computed numeric `max_severity`
// (CVSS, e.g. "9.2") — one group per vuln/alias cluster. Tier by that score; never block (WARN).
function scaCheckId(score, ids = []) {
  // A MAL- advisory says the package itself is malware. It carries no CVSS, which would read as "high".
  if (ids.some((id) => /^MAL-/i.test(String(id)))) return 'sca-critical';
  if (score >= 9.0) return 'sca-critical';
  if (score >= 7.0) return 'sca-high';
  if (score >= 4.0) return 'sca-moderate';
  if (score > 0) return 'sca-low';
  return 'sca-high'; // no CVSS → conservative WARN (still non-blocking)
}
// The npm and composer lockfile names deps-currency looks for (its LOCK_NAMES): the fleet's ecosystems.
const LOCKFILE_NAMES = new Set(['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb', 'composer.lock']);
function collectOsv() {
  const out = [];
  if (!ENABLE_SCA) return out;
  if (!have(BIN.osv)) { couldNotLook(LEGS.osv, 'osv-scanner not installed — enable-sca: false runs without it'); return out; }
  // The tracked npm/composer lockfiles, so that an exit 128 with one osv-scanner did not read is not
  // taken for a tree with nothing to audit. node_modules is left out because osv-scanner skips it
  // too. A failed listing leaves the list empty: only osv's own extraction error then speaks.
  const ls = run('git', ['ls-files', '-z'], { timeout: 30000 });
  const lockfiles = ls.status === 0 && !ls.error
    ? ls.stdout.split('\0').filter((f) => LOCKFILE_NAMES.has(path.basename(f)) && !/(^|\/)node_modules\//.test(f))
    : [];
  const root = process.cwd();   // getcwd() resolves symlinks, as the paths osv-scanner prints do
  // The repository root in that same real-path space, for `file=`: GITHUB_WORKSPACE need not be real,
  // and left unresolved it would hold none of the paths osv prints. Unset (a local run), the cwd.
  const ws = env.GITHUB_WORKSPACE || root;
  let workspace;
  try { workspace = fs.realpathSync(ws); } catch { workspace = path.resolve(ws); }
  const o = osvOutcome(run(BIN.osv, ['scan', 'source', '--recursive', '--format', 'json', '.'], { timeout: 300000 }), { lockfiles, root });
  if (!o.looked) couldNotLook(LEGS.osv, `osv-scanner ${o.reason}`);
  for (const res of o.results) {
    const src = (res.source && res.source.path) || '';
    // Located once, for the report row and the annotation alike: `file` is relative to the workspace,
    // '' outside it, where `source` (osv's own path) is named instead (v1.29.7).
    const file = repoRelative(src, { workdir: root, workspace });
    for (const pkg of (res.packages || [])) {
      const name = (pkg.package && pkg.package.name) || '?';
      const ver = (pkg.package && pkg.package.version) || '?';
      for (const g of (pkg.groups || [])) {
        const score = parseFloat(g.max_severity || '0') || 0;
        const ids = (g.ids || []).slice(0, 3).join(', ');
        out.push({ checkId: scaCheckId(score, [...(g.ids || []), ...(g.aliases || [])]), tool: 'osv-scanner', rule: ids, file, source: src, line: 0, msg: `${name}@${ver} — ${ids}${score ? ` (CVSS ${score})` : ' (no CVSS)'} — present-in-tree, reachability unknown`, cwe: 'CWE-1395' });
      }
    }
  }
  return out;
}

// ---------- hadolint (Dockerfile lint — conditional) ----------
function collectHadolint() {
  const out = [];
  const targets = ((DIFF ? CHANGED : trackedFiles(LEGS.hadolint)) || []).filter((f) => isDockerfile(f) && fs.existsSync(f));
  if (targets.length === 0) return out;
  if (!have(BIN.hadolint)) { couldNotLook(LEGS.hadolint, 'hadolint not installed, with a Dockerfile in scope'); return out; }
  for (const df of targets) {
    const o = hadolintOutcome(run(BIN.hadolint, ['--format', 'json', asArg(df)], { timeout: 60000 }));
    if (!o.looked) couldNotLook(LEGS.hadolint, `hadolint ${o.reason} on ${safe(df, 80)}`);
    for (const h of o.results) if (h.level === 'error' || h.level === 'warning') out.push({ checkId: 'dockerfile-lint', tool: 'hadolint', rule: h.code || '', file: df, line: h.line || 0, msg: `${h.code}: ${h.message}`, cwe: 'CWE-1395' });
  }
  return out;
}

// ---------- argv-secret (a secret spelled into a child's argv) — zero egress ----------
// The matcher is argv-secret.mjs, shared with this repo's own lint. Scripts are graded on the diff
// (or the whole tree), like the custom rule packs; `.github` YAML on EVERY run, like gha.yaml: a
// workflow is small, rarely edited, and a leak there runs on every push, so a diff-only pass would
// never report one that predates the check. Only tracked files are read. A tree it cannot list, or a
// file it cannot read, is a scanner note — never a silent "clean" for what it did not see.
function collectArgvSecret() {
  const out = [];
  const ls = run('git', ['ls-files', '-z'], { timeout: 30000 });
  if (ls.status !== 0 || ls.error) { couldNotLook(LEGS.argvSecret, `git ls-files failed, exit ${ls.status} — no file was graded for secrets in argv`); return out; }
  const tracked = ls.stdout.split('\0').filter(Boolean);
  const headOf = (f) => {
    try {
      const fd = fs.openSync(f, 'r');
      try { const b = Buffer.alloc(256); return b.subarray(0, fs.readSync(fd, b, 0, 256, 0)).toString('utf8'); } finally { fs.closeSync(fd); }
    } catch { return ''; }
  };
  const targets = argvTargets({ changed: DIFF ? CHANGED : null, tracked, headOf });
  if (targets.length === 0) infra.push('argv-secret: nothing in scope to grade — no changed script and no .github YAML');
  let unread = 0, big = 0;
  for (const { file, lang } of targets) {
    let src;
    try {
      const st = fs.lstatSync(file);
      if (!st.isFile()) continue;   // a tracked symlink is not followed out of the tree
      if (st.size > 2 * 1024 * 1024) { big++; continue; }
      src = fs.readFileSync(file, 'utf8');
    } catch { unread++; continue; }
    if (src.includes('\0')) continue;   // binary, not a script
    for (const hit of findArgvSecrets(src, lang)) out.push(argvFinding(file, hit));
  }
  if (unread) infra.push(`argv-secret: ${unread} file(s) could not be read — not graded`);
  if (big) infra.push(`argv-secret: ${big} file(s) over 2 MB skipped — not graded`);
  return out;
}

// ---------- workflow hardening + vendor pins — zero egress ----------
// Like argv-secret's .github pass, both grade the whole tree on every run: a workflow that predates
// the check still runs on every push, and deps.json can only be judged against every file it records.
const trackedFiles = (leg) => {
  const ls = run('git', ['ls-files', '-z'], { timeout: 30000 });
  if (ls.status !== 0 || ls.error) { couldNotLook(leg, `git ls-files failed, exit ${ls.status} — nothing was listed to grade`); return null; }
  return ls.stdout.split('\0').filter(Boolean);
};
// A tracked regular file under `max` as a Buffer; null for anything else. `seen` counts the files it refused.
const readTracked = (file, seen, max = 2 * 1024 * 1024) => {
  try {
    const st = fs.lstatSync(file);
    if (!st.isFile()) return null;
    if (st.size > max) { seen.big++; return null; }
    return fs.readFileSync(file);
  } catch { seen.unread++; return null; }
};
function collectWorkflowHardening() {
  const out = [];
  const tracked = trackedFiles(LEGS.workflowHardening);
  if (!tracked) return out;
  const seen = { big: 0, unread: 0 };
  for (const file of tracked.filter((f) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(f))) {
    const src = readTracked(file, seen);
    if (src != null) for (const f of findWorkflowHardening(src.toString('utf8'))) out.push({ ...f, file });
  }
  if (seen.big || seen.unread) couldNotLook(LEGS.workflowHardening, `${seen.big + seen.unread} workflow file(s) could not be read`);
  return out;
}
function collectVendorPins() {
  const out = [];
  const tracked = trackedFiles(LEGS.vendorPins);
  if (!tracked) return out;
  let deps = null;
  if (tracked.includes('deps.json')) {
    try { deps = JSON.parse(fs.readFileSync('deps.json', 'utf8')); } catch (e) {
      couldNotLook(LEGS.vendorPins, `deps.json could not be parsed: ${scrub(e.message, 100)}`);
      return out;
    }
  }
  const seen = { big: 0, unread: 0 };
  for (const file of tracked.filter(vendorTarget)) {
    const src = readTracked(file, seen);
    if (src != null) for (const f of findCdnPins(src.toString('utf8'), deps)) out.push({ ...f, file });
  }
  // A hash has no use for the cap a text search needs: a vendored bundle over 2 MB is hashed whole.
  out.push(...findVendoredDrift(deps, tracked, (f) => readTracked(f, seen, Infinity)));
  if (seen.big || seen.unread) infra.push(`vendor-pin: ${seen.big + seen.unread} file(s) not graded, over 2 MB or unreadable`);
  return out;
}

// ---------- wp-rest-gate-case (a REST gate a re-cased route walks past) — zero egress ----------
// The matcher is rest-gate-case.mjs. A gate is graded as a whole — its registration, its callback
// and one level of helper may sit in three files — so the tracked tree is searched every run and the
// diff scope keeps a finding when any of those files changed. A diff that touches no PHP grades
// nothing. git grep exits 1 for "no match"; any other failure is could-not-look, never "no gate", and
// so is a file it found but could not grade (unreadable, over 2 MB, or one the parser gave up on).
function collectRestGateCase() {
  const out = [];
  const leg = LEGS.restGateCase;
  if (DIFF && !(CHANGED || []).some((f) => /\.php$/i.test(f))) return out;
  const grep = (re, what) => {
    const r = run('git', ['grep', '-l', '-z', '-I', '-i', '-E', re, '--', '*.php'], { timeout: 60000 });
    if (r.status === 1 && !r.error && !r.signal && !/^(fatal|error)\b/im.test(r.stderr || '')) return [];
    if (r.status !== 0 || r.error || r.signal) {
      couldNotLook(leg, `git grep for ${what} failed, exit ${r.status}${errorLine(r.stderr) ? `: ${scrub(errorLine(r.stderr))}` : ''}`);
      return null;
    }
    return r.stdout.split('\0').filter(Boolean);
  };
  const unread = [], big = [];
  let failed = false;
  const read = (files) => {
    const got = [];
    for (const file of files || []) {
      if (!restGateCandidate(file)) continue;
      try {
        const st = fs.lstatSync(file);
        if (!st.isFile()) continue;   // a tracked symlink is not followed out of the tree
        if (st.size > 2 * 1024 * 1024) { big.push(file); continue; }
        const src = fs.readFileSync(file, 'utf8');
        if (!src.includes('\0')) got.push({ file, src });
      } catch { unread.push(file); }
    }
    return got;
  };
  const hooked = grep(HOOK_GREP, 'the REST hooks');
  if (hooked === null) return out;
  const sources = read(hooked);
  if (sources.length === 0) return out;
  // The files that may define these functions — PHP names are case-insensitive, hence -i above.
  const resolve = (names) => {
    const files = new Set();
    const word = names.filter((n) => /^[A-Za-z_\x80-￿][A-Za-z0-9_\x80-￿]*$/.test(n));
    for (let i = 0; i < word.length && !failed; i += 100) {
      const got = grep(`function[[:space:]]+&?[[:space:]]*(${word.slice(i, i + 100).join('|')})[[:space:]]*\\(`, 'the gate functions');
      if (got === null) { failed = true; break; }
      got.forEach((f) => files.add(f));
    }
    return read([...files]);
  };
  // A resolve that failed is could-not-look (set in grep); what was graded is still reported.
  const { hits, notes, unparsed } = findRestGateCase(sources, { resolve });
  const changed = new Set(DIFF ? CHANGED : []);
  for (const hit of hits) {
    if (DIFF && ![hit.file, hit.gateFile, ...hit.regFiles].some((f) => changed.has(f))) continue;
    out.push(restGateFinding(hit));
  }
  for (const n of notes) infra.push(`wp-rest-gate-case: ${n}`);
  const ungraded = [...unread, ...big, ...unparsed];
  if (ungraded.length) {
    const why = [[unread, 'unreadable'], [big, 'over 2 MB'], [unparsed, 'unparseable']].filter(([l]) => l.length).map(([l, w]) => `${l.length} ${w}`).join(', ');
    const n = ungraded.length;
    couldNotLook(leg, `${n} PHP file${n === 1 ? ' that may hold a REST gate was' : 's that may hold a REST gate were'} not graded — ${why}: ${ungraded.slice(0, 3).map((f) => safe(f, 80)).join(', ')}${n > 3 ? ', …' : ''}`);
  }
  return out;
}

// ---------- scan-config-changed: a scanner's own configuration, changed in the range (v1.32.0) ----------
// A diff that adds or edits a `.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`, `osv-scanner.toml` or
// `.hadolint.yaml` is changing what the scanners may say about it. gitleaks no longer reads the range's two
// (gitleaksRun); osv-scanner and hadolint read theirs from the checkout. semgrep reads `.semgrepignore` only
// where it walks a directory, so not in diff scope: each changed file is named, and a named file is scanned
// whatever that file says, over 1 MB too (measured on 1.178.0). Each such file is one WARN naming it, so a
// suppression is reviewed as one, and a caller promotes the id to refuse one outright. Diff scope only: a
// full scan has no range. A deleted file is not listed (the changed-file list excludes deletions): fewer
// suppressions, not more.
const SCAN_CONFIG = new Set(['.gitleaks.toml', '.gitleaksignore', '.semgrepignore', 'osv-scanner.toml', '.hadolint.yaml', '.hadolint.yml']);
function collectScanConfig() {
  const out = [];
  if (!DIFF) return out;
  for (const f of CHANGED || []) {
    const name = path.basename(f);
    if (!SCAN_CONFIG.has(name)) continue;
    out.push({ checkId: 'scan-config-changed', tool: 'git diff', rule: name, file: f, line: 0, cwe: 'CWE-693', msg: `${name} changed in this range: a scanner's own configuration, which may silence a finding — review the suppression before merging` });
  }
  return out;
}

// Report lines already echoed to the job log, so the crash path's re-flush echoes only the new ones.
// The log goes first: when the summary write is what throws, the report is already readable.
let echoed = 0;
function flush() {
  for (; echoed < lines.length; echoed++) say(lines[echoed]);
  if (summaryFile) fs.appendFileSync(summaryFile, lines.join('\n') + '\n');
}

// ============================ main ============================
(async () => {
  note('## 🔒 security-baseline — air-gapped SAST · secrets · SCA · supply-chain');
  note('');
  note(`- mode: ${REPORT_MODE ? '**⚠️ REPORT-MODE — NOT enforcing**' : (FAIL_ON_CRITICAL ? '**BLOCK on critical**' : 'report-only')}`);
  note(`- scope: ${DIFF ? `diff (\`${safe(BASE)}\`…HEAD, ${CHANGED ? CHANGED.length : 0} changed file(s))` : 'full tree'}`);
  if (promote.length) note(`- promoted to critical (this caller): \`${promote.join('`, `')}\``);
  if (ignored.length) note(`- ⚠️ ignored \`critical-checks\` (not promotable T1 ids): \`${ignored.join('`, `')}\``);
  // Print the owner set: "why is MY org's action not flagged?" (and its inverse) must be answerable
  // from the report alone, without reading the source of the filter that made the decision.
  if (FIRST_PARTY.size) note(`- first-party owners (exempt from \`gha-unpinned-action\`): \`${[...FIRST_PARTY].map((o) => safe(o, 40)).join('`, `')}\``);
  note('');

  // Each collector with the legs it runs. A collector that throws looked at nothing it had not
  // already returned, so its legs could not look: a crash is never a quiet scanner note.
  const collectors = [
    [collectSemgrep, [LEGS.community, LEGS.custom, LEGS.gha]],
    [collectGitleaks, [LEGS.gitleaks, ...(ENABLE_HISTORY ? [LEGS.gitleaksHistory] : [])]],
    [collectScanConfig, [LEGS.scanConfig]],
    [collectTrufflehog, !VERIFIED_SECRETS ? [] : [DIFF && BASE ? LEGS.trufflehog : LEGS.trufflehogHistory]],
    [collectOsv, ENABLE_SCA ? [LEGS.osv] : []],
    [collectHadolint, [LEGS.hadolint]],
    [collectArgvSecret, [LEGS.argvSecret]],
    [collectRestGateCase, [LEGS.restGateCase]],
    [collectWorkflowHardening, [LEGS.workflowHardening]],
    [collectVendorPins, [LEGS.vendorPins]],
  ];
  let findings = [];
  for (const [collect, legs] of collectors) {
    try { findings = findings.concat(collect()); } catch (e) {
      for (const leg of legs) couldNotLook(leg, `${collect.name} crashed: ${scrub(String(e && e.message || e), 120)}`);
    }
  }

  const { graded, crit, warn, info, blocked } = evaluate(findings, { failOnCritical: FAIL_ON_CRITICAL, reportMode: REPORT_MODE, promote });
  // The legs that could not look AND could have found a CRITICAL here: they take the verdict away.
  const blind = faults.filter((f) => canBeCritical(f.leg.checks, promote));
  const faulted = blind.length > 0 && FAIL_ON_CRITICAL && !REPORT_MODE;

  // ---- report, grouped by check, criticals first (reportBody, ./tiers.mjs) ----
  for (const l of reportBody({ graded, crit, warn, info, faults, blind, infra })) note(l);
  // Every verdict leaves through here: the report, then one annotation per leg that could not look
  // and could have blocked, then one per CRITICAL — `::error` when this run exits non-zero,
  // `::warning` when it only reports (report-mode, fail-on-critical: false).
  const level = blocked || faulted ? 'error' : 'warning';
  const finish = (code) => {
    flush();
    if (ANNOTATE) {
      const lost = blind.map((f) => faultAnnotation(f.leg.name, f.reason, level));
      for (const a of [...lost, ...annotations(graded, level, Math.max(0, 10 - lost.length))]) say(a);
    }
    process.exit(code);
  };
  const blindly = `${blind.length} scanner leg(s) that could have blocked could not look (${blind.map((f) => f.leg.name).join(', ')})`;
  if (REPORT_MODE && (crit > 0 || blind.length)) {
    if (crit > 0) note(`⚠️ REPORT-MODE — ${crit} critical finding(s) would BLOCK if enforcing. ${safe(env.REPORT_MODE_REASON || '')}`);
    if (blind.length) note(`⚠️ REPORT-MODE — ${blindly}; enforcing, this run would FAULT.`);
    finish(0);
  }
  if (blocked) {
    note(`BLOCKED — ${crit} critical finding(s). Fix the ❌ items, or waive with documented rationale.`);
    if (blind.length) note(`…and ${blindly}, so the list above may be incomplete.`);
    finish(1);
  }
  if (faulted) { note(`FAULT — ${blindly}. No verdict: a tool fault in security-baseline, not a finding about this repository.`); finish(1); }
  if (crit > 0) note(`report-only — ${crit} critical finding(s) would BLOCK under \`fail-on-critical: true\`.`);
  if (blind.length) note(`report-only — ${blindly}; under \`fail-on-critical: true\` this run would FAULT.`);
  if (!crit && !blind.length) note(`PASS — no critical findings.${faults.length ? ` ${faults.length} scanner leg(s) that only warn here could not look (above).` : ''}`);
  finish(0);
})().catch((e) => {
  note(`- ❌ security-baseline crashed: ${safe(String(e && e.stack || e), 400)}`);
  // flush() echoes to the log before it touches the summary, so when the summary sink is what failed,
  // this line still reaches the log — and the exit stays the caller's setting, not an unhandled throw.
  try { flush(); } catch { /* summary sink unwritable; the job log already has the report */ }
  process.exit(FAIL_ON_CRITICAL && !REPORT_MODE ? 1 : 0);
});
