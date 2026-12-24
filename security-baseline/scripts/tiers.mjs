// security-baseline tier engine — PURE functions, no network, no process exit, no I/O.
// The CLI (scan.mjs) runs the scanners, normalizes their output into findings, and calls
// evaluate(); selftest.mjs unit-tests this module offline against canned tool output.
//
// SEVERITY MODEL (mirrors seo-aeo's T0/T1/T2, but BLOCK-BY-DEFAULT — security-baseline is the
// fleet's one always-on gate, so unlike seo-aeo it does NOT default to report-only):
//   T0 CRITICAL — always blocks (when fail-on-critical, the default). Tiny core: the two
//     checks that block TODAY (semgrep community ERROR on diff; gitleaks pattern on diff) plus
//     ONE added signal, a verified-live secret (a provider just authenticated it → ~zero FP).
//   T1 promotable-WARN — reports; a caller ELEVATES any id to CRITICAL via `critical-checks`.
//   T2 advisory — reports (WARN/INFO); never promotable (too FP-heavy or purely informational).
import { isAbsolute, relative, resolve, sep } from 'node:path';

export const SEV = { CRIT: 'critical', WARN: 'warn', INFO: 'info', OK: 'ok' };

// checkId → { tier, sev }. The single source of truth for tiering. A finding's checkId (set by
// the tool adapter in scan.mjs) maps here to its DEFAULT severity; promotion can lift a T1 WARN
// to CRITICAL. An unknown checkId defaults to T1 WARN (a new custom rule can never newly-block).
export const CHECKS = {
  // ---- T0: always CRITICAL (the blocking core) ----
  'sast-critical':   { tier: 'T0', sev: SEV.CRIT },  // semgrep community rules @ ERROR, diff scope (today's block)
  'secret-pattern':  { tier: 'T0', sev: SEV.CRIT },  // gitleaks pattern detect, diff scope (today's block)
  'secret-verified': { tier: 'T0', sev: SEV.CRIT },  // trufflehog --only-verified, diff range (ADDED; ~zero FP)

  // ---- T1: promotable WARN (dependency / SCA) ----
  'sca-critical': { tier: 'T1', sev: SEV.WARN },
  'sca-high':     { tier: 'T1', sev: SEV.WARN },

  // ---- T1: promotable WARN (custom WP/PHP rules) ----
  'wp-nonce-missing':   { tier: 'T1', sev: SEV.WARN },
  'wp-cap-missing':     { tier: 'T1', sev: SEV.WARN },
  'wp-sql-unprepared':  { tier: 'T1', sev: SEV.WARN },
  'wp-sql-from-request': { tier: 'T1', sev: SEV.WARN }, // request data in a query's text (taint)
  'wp-unserialize':     { tier: 'T1', sev: SEV.WARN },
  'wp-file-include':    { tier: 'T1', sev: SEV.WARN },
  'wp-code-exec':       { tier: 'T1', sev: SEV.WARN },  // request data run as a command or as code (taint)
  'wp-ssrf':            { tier: 'T1', sev: SEV.WARN },  // the request picks the host of a server-side call (taint)
  'wp-tls-verify-off':  { tier: 'T1', sev: SEV.WARN },
  'wp-rest-error-detail': { tier: 'T1', sev: SEV.WARN },
  'wp-rest-error-detail-laundered': { tier: 'T1', sev: SEV.WARN }, // laundered CWE-209 (taint/heuristic); separate id so promoting wp-rest-error-detail doesn't auto-promote these
  'wp-weak-crypto':     { tier: 'T1', sev: SEV.WARN },
  'turnstile-test-key': { tier: 'T1', sev: SEV.WARN },
  'wp-rest-gate-case':  { tier: 'T1', sev: SEV.WARN },  // a REST gate that tests the route case-sensitively — WP routes match /i (rest-gate-case.mjs)

  // ---- T1: promotable WARN (custom Astro/TS/RN rules) ----
  'ts-dangerous-html':    { tier: 'T1', sev: SEV.WARN },
  'ts-eval':              { tier: 'T1', sev: SEV.WARN },
  'ts-child-process':     { tier: 'T1', sev: SEV.WARN },
  'ts-public-secret-leak':{ tier: 'T1', sev: SEV.WARN },
  'ts-ssrf':              { tier: 'T1', sev: SEV.WARN },
  'ts-open-redirect':     { tier: 'T1', sev: SEV.WARN },
  'ts-secret-in-log':     { tier: 'T1', sev: SEV.WARN },
  'rn-insecure-storage':  { tier: 'T1', sev: SEV.WARN },
  'rn-cleartext-http':    { tier: 'T1', sev: SEV.WARN },

  // ---- T1: promotable WARN (GitHub Actions supply-chain) ----
  'gha-unpinned-action':  { tier: 'T1', sev: SEV.WARN },
  'gha-script-injection': { tier: 'T1', sev: SEV.WARN },
  'gha-pr-target':        { tier: 'T1', sev: SEV.WARN },

  // ---- T1: promotable WARN (what a workflow lacks, and third-party code; workflow-hardening.mjs) ----
  'wf-no-permissions': { tier: 'T1', sev: SEV.WARN },  // no top-level permissions: inherits the repository default
  'wf-cancel-deploy':  { tier: 'T1', sev: SEV.WARN },  // cancel-in-progress: true on a workflow that deploys
  'wf-ssh-keyscan':    { tier: 'T1', sev: SEV.WARN },  // trust on first use instead of a tracked known_hosts
  'wf-secret-in-run':  { tier: 'T1', sev: SEV.WARN },  // ${{ secrets.* }} expanded inside a run: block
  'vendor-pin':        { tier: 'T1', sev: SEV.WARN },  // third-party code that disagrees with deps.json, or a CDN load with no integrity

  // ---- T1: promotable WARN (the scanned commit configuring its own scanner, v1.32.0) ----
  'sast-suppressed':     { tier: 'T1', sev: SEV.WARN },  // a semgrep finding a nosemgrep comment on its line would have removed; reported under --disable-nosem
  'secret-suppressed':   { tier: 'T1', sev: SEV.WARN },  // a gitleaks finding a gitleaks:allow comment on its added line would have removed; the range's runs pass --ignore-gitleaks-allow; and an added line holding trufflehog:ignore
  'scan-config-changed': { tier: 'T1', sev: SEV.WARN },  // .gitleaks.toml / .gitleaksignore / .semgrepignore / osv-scanner.toml / .hadolint.yaml added or changed in the range

  // ---- T1: promotable WARN (secrets / supply chain / IaC) ----
  'argv-secret':       { tier: 'T1', sev: SEV.WARN },  // a -H/--header value expanding a *TOKEN*/*SECRET*/*KEY*/*PASS* variable into a child's argv (argv-secret.mjs)
  'secret-worktree':   { tier: 'T1', sev: SEV.WARN },  // gitleaks --no-git over .env / wp-config in the tree
  'license-denied':    { tier: 'T1', sev: SEV.WARN },
  'dockerfile-lint':   { tier: 'T1', sev: SEV.WARN },

  // ---- T2: advisory, NEVER promotable ----
  'sca-moderate':      { tier: 'T2', sev: SEV.INFO },
  'sca-low':           { tier: 'T2', sev: SEV.INFO },
  'wp-unescaped-output': { tier: 'T2', sev: SEV.WARN }, // syntactic XSS heuristic — too FP-heavy to promote
  'wp-rest-wp-error-detail': { tier: 'T2', sev: SEV.WARN }, // WP_Error msg in a REST/AJAX body — usually the intended message, never promote
  'ts-cors-wildcard':  { tier: 'T2', sev: SEV.WARN },
  'secrets-history':   { tier: 'T2', sev: SEV.WARN },   // full-history secret baseline — clearing needs history rewrite, never a merge precondition
  'lockfile-integrity':{ tier: 'T2', sev: SEV.INFO },
  'iac-misconfig':     { tier: 'T2', sev: SEV.WARN },
};

export const T0_CHECKS = new Set(Object.keys(CHECKS).filter((k) => CHECKS[k].tier === 'T0'));
export const T1_CHECKS = new Set(Object.keys(CHECKS).filter((k) => CHECKS[k].tier === 'T1'));
export const T2_CHECKS = new Set(Object.keys(CHECKS).filter((k) => CHECKS[k].tier === 'T2'));

export const isKnown = (id) => Object.prototype.hasOwnProperty.call(CHECKS, id);
export const isPromotable = (id) => T1_CHECKS.has(id);
export function baseSev(id) { return (CHECKS[id] || { sev: SEV.WARN }).sev; }

// Parse the `critical-checks` input (comma/space separated) → { promote, ignored }.
// Only T1 ids are honored; T0 ids are already critical, T2, reserved and unknown ids are
// reported-and-ignored (so a caller can never silently make a T2 advisory or a typo into a blocking
// gate, nor be told that an id no scanner emits now blocks).
export function parsePromote(raw) {
  const ids = String(raw || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  const honored = (id) => T1_CHECKS.has(id) && !RESERVED_CHECKS.has(id);
  const promote = ids.filter(honored);
  const ignored = ids.filter((id) => !honored(id));
  return { promote: [...new Set(promote)], ignored: [...new Set(ignored)] };
}

// Core evaluation. `findings` is a flat list of { checkId, file, line, msg, tool, cwe } objects
// (NO sev — severity is derived here from checkId + promotion, so a tool can never mis-tier).
// Returns the graded findings + tally + block decision. Pure; no exit, no print.
export function evaluate(findings, opts = {}) {
  const failOnCritical = opts.failOnCritical !== false; // default TRUE (block-by-default)
  const reportMode = opts.reportMode === true;          // escape hatch: report even T0
  const promoteSet = new Set((opts.promote || []).filter((id) => T1_CHECKS.has(id)));

  const graded = findings.map((f) => {
    let sev = baseSev(f.checkId);
    if (sev === SEV.WARN && promoteSet.has(f.checkId)) sev = SEV.CRIT;
    return { ...f, sev, tier: (CHECKS[f.checkId] || { tier: 'T1' }).tier, promoted: sev === SEV.CRIT && baseSev(f.checkId) === SEV.WARN };
  });

  const crit = graded.filter((f) => f.sev === SEV.CRIT).length;
  const warn = graded.filter((f) => f.sev === SEV.WARN).length;
  const info = graded.filter((f) => f.sev === SEV.INFO).length;
  const blocked = crit > 0 && failOnCritical && !reportMode;
  return { graded, crit, warn, info, blocked, reportMode, promoted: [...promoteSet] };
}

// Could any of these checkIds be CRITICAL for this caller — a T0, or a T1 it promoted? A scanner leg
// that could not look is judged by this: its silence would have laundered a verdict only if what it
// missed could have blocked. A leg that can only ever warn here is reported, never a fault.
export function canBeCritical(checkIds, promote = []) {
  const promoted = new Set((promote || []).filter((id) => T1_CHECKS.has(id)));
  return (checkIds || []).some((id) => T0_CHECKS.has(id) || promoted.has(id));
}

// Group graded findings by checkId for a compact report.
export function groupByCheck(graded) {
  const m = new Map();
  for (const f of graded) {
    if (!m.has(f.checkId)) m.set(f.checkId, []);
    m.get(f.checkId).push(f);
  }
  return m;
}

export function sevRank(s) { return { critical: 0, warn: 1, info: 2, ok: 3 }[s] ?? 9; }

// Presentation helpers (pure, selftest-covered). `safe` neutralizes tool-controlled strings
// before they reach the markdown summary (strip CR/LF + markdown-structural chars + cap length)
// so a hostile file path / rule message can't forge a verdict line or inject an image beacon.
// `redact` keeps only first4…last4 of a secret so a raw credential NEVER reaches a (public) job
// summary — the disclosure guard.
export const safe = (s, max = 200) => String(s == null ? '' : s)
  .replace(/[\r\n]+/g, ' ')
  .replace(/[`|<>[\]()]/g, '')   // markdown-structural chars incl parens (no forged links)
  .replace(/:\/\//g, '[:]//')    // defang URLs so a tool-controlled path can't auto-link/beacon
  .slice(0, max);
export const redact = (s) => { const v = String(s == null ? '' : s); return v.length <= 12 ? '****' : `${v.slice(0, 4)}…${v.slice(-4)}`; };

// Workflow-command encoding — @actions/core's escaping, restated so the action stays dependency-free.
// Data may not carry a line break (a new line is a new command); a property value may not carry `:`
// or `,` either (they delimit properties). Without it a hostile path like `x.php,line=1::forged`
// rewrites the annotation, and one carrying `\n::stop-commands::…` switches command processing off.
export const escapeData = (s) => String(s == null ? '' : s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
export const escapeProperty = (s) => escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

// osv-scanner names a lockfile by its absolute real path (`/home/runner/work/<r>/<r>/apps/web/
// package-lock.json`). The report row and the annotation name it relative to the workspace — the
// repository root, which is what `file=` means to the runner. A lockfile outside the workspace names no
// file of this repository: '' (no `file=`; the row and the message name osv's path, kept as `source`).
// Restated from deps-currency's engine.mjs, so the action stays dependency-free; the selftest holds
// the two to the same answers. Pure: scan.mjs resolves the workspace's symlinks, as osv does its paths.
export function repoRelative(source, { workdir = '.', workspace = '.' } = {}) {
  if (!source) return '';
  const rel = relative(resolve(workspace), resolve(workdir, String(source)));
  if (!rel || rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel)) return '';
  return rel.split(sep).join('/');
}

// One annotation per CRITICAL finding, so the check-run API and `gh run view` name the file, line and
// rule without the step summary (which the API does not serve). The message is `<checkId> <rule> at
// <file>:<line>` and NEVER `msg` — for a secret, msg carries the redacted value, and an annotation
// identifies a secret by rule id alone. The location is repeated in the message because the job log
// shows an annotation as its message only; `file=`/`line=` reach the annotation, not the log line.
// A secret found in git history also names its commit (shortSha): its line is that commit's line,
// which under scan-scope: full is often not the tip's. An SCA lockfile outside the workspace has no
// `file`: its message names osv-scanner's own path (`source`), and it gets no `file=`.
export function annotation(f, level = 'error') {
  const file = String(f.file || '');
  const line = Number.isInteger(+f.line) && +f.line > 0 ? +f.line : 0;
  const isPath = file !== '' && !/^\(.*\)$/.test(file);            // '(history)' is not a path
  const props = [];
  if (isPath) props.push(`file=${escapeProperty(file)}`);
  if (isPath && line) props.push(`line=${line}`);
  props.push(`title=${escapeProperty(`security-baseline ${f.checkId}`)}`);
  const at = isPath ? ` at ${file}${line ? `:${line}` : ''}` : f.source ? ` at ${f.source}` : '';
  const where = at + (shortSha(f.commit) ? ` in commit ${shortSha(f.commit)}` : '');
  return `::${level} ${props.join(',')}::${escapeData(safe(`${f.checkId} ${f.rule || ''}`.trim() + where, 300))}`;
}
// A full commit sha, shortened; '' for anything else (a non-git scan, or the all-zero sha).
export const shortSha = (sha) => (/^[0-9a-f]{40}$/i.test(String(sha || '')) && !/^0+$/.test(String(sha)) ? String(sha).slice(0, 7).toLowerCase() : '');

// The annotation lines for a graded run: CRITICALs only (T0, or a T1 this caller promoted — exactly what
// BLOCKED counts). `level` is 'error' when the run blocks, 'warning' when it only reports (report-mode,
// fail-on-critical:false). GitHub keeps 10 annotations per level per step, so past `cap` one line says
// how many were left out; the report lists every finding either way.
export function annotations(graded, level = 'error', cap = 10) {
  const crits = graded.filter((f) => f.sev === SEV.CRIT);
  const out = crits.slice(0, cap).map((f) => annotation(f, level));
  if (crits.length > cap) out.push(`security-baseline: ${crits.length - cap} more critical finding(s) not annotated (GitHub keeps 10 per step) — the report above lists them all.`);
  return out;
}

// A scanner leg that could not look, as one annotation, so a headless reader learns why a run has no
// verdict the way it learns why one blocked. No file=: the fault is the gate's, not a line's.
export function faultAnnotation(name, reason, level = 'error') {
  return `::${level} title=${escapeProperty('security-baseline could not look')}::${escapeData(safe(`${name} could not look — ${reason}`, 300))}`;
}

// The report's body, as scan.mjs writes it between the head and the verdict: the findings grouped by
// check, criticals first, GROUP_ROWS rows a group and then how many more; the scanner legs that could
// not look; the scanner notes; the totals line. `faults` are { leg, reason, log? }, `blind` the ones of them
// that could have produced a CRITICAL here. Pure, so the selftest can render the worst case it allows
// and hold it under GitHub's 1 MiB step-summary limit.
export const ICON = { critical: '❌', warn: '⚠️', info: 'ℹ️', ok: '✅' };
// 12 rows a group (15 until v1.32.0, 13 until v1.34.0): every emittable id at safe()'s caps must render
// under 900,000 bytes, and each release added ids; selftest.mjs holds the worst case.
export const GROUP_ROWS = 12;
export function reportBody({ graded, crit, warn, info, faults = [], blind = [], infra = [] }) {
  const lines = [];
  const note = (s = '') => lines.push(s);
  const groups = [...groupByCheck(graded)].sort((a, b) => sevRank(baseOf(a[1])) - sevRank(baseOf(b[1])));
  if (graded.length === 0) {
    note(faults.length ? '- no findings from the scanners that looked — the legs that could not are listed below.' : '- ✅ no findings across SAST, secrets, SCA, and CI supply-chain.');
    note('');
  } else {
    for (const [checkId, fs_] of groups) {
      const sev = fs_[0].sev;
      const tier = (CHECKS[checkId] || { tier: 'T1' }).tier;
      note(`### ${ICON[sev] || ICON.warn} \`${safe(checkId, 60)}\` · ${tier} · ${fs_.length} finding(s)`);
      for (const f of fs_.slice(0, GROUP_ROWS)) note(`- ${ICON[f.sev] || ICON.warn} ${safe(f.file || f.source)}${Number.isFinite(+f.line) && +f.line > 0 ? ':' + (+f.line) : ''} — ${safe(f.msg, 220)}${f.cwe ? ` _(${safe(f.cwe, 16)})_` : ''}`);
      if (fs_.length > GROUP_ROWS) note(`- …and ${fs_.length - GROUP_ROWS} more`);
      note('');
    }
  }
  // ❌ a leg that could have produced a CRITICAL for this caller; ⚠️ one whose checks only warn here.
  if (faults.length) {
    note(`### ${blind.length ? ICON.critical : ICON.warn} could not look · ${faults.length} scanner leg(s) — a tool fault, not a finding`);
    for (const f of faults) {
      const can = blind.includes(f);
      note(`- ${can ? ICON.critical : ICON.warn} ${safe(f.leg.name, 80)} — ${safe(f.reason, 240)}${can ? '' : ' (its checks only warn for this caller: reported, not a fault)'}`);
      if (f.log && f.log.length) { note(`  its last ${f.log.length} log line(s), tokens cut:`); for (const l of f.log) note(`  - ${safe(l, 200)}`); }
    }
    note('');
  }
  if (infra.length) { note('### ℹ️ scanner notes'); infra.forEach((m) => note(`- ${safe(m, 240)}`)); note(''); }
  note(`**critical: ${crit} · warnings: ${warn} · info: ${info}${faults.length ? ` · could not look: ${faults.length}` : ''}**`);
  return lines;
}
function baseOf(arr) { return arr[0] ? arr[0].sev : SEV.WARN; }

// RESERVED — declared in CHECKS so a FUTURE scanner can emit them with no engine change, but NO
// adapter emits them today (see README §Honest limits). secret-worktree is a *local* pre-push
// concern (a fresh CI checkout has no untracked/gitignored files to scan); license-denied /
// lockfile-integrity / iac-misconfig await a collector. The selftest asserts emitted ∪ reserved
// == all CHECKS, so a new id can never silently become a dead (or unintended-blocking) declaration.
export const RESERVED_CHECKS = new Set(['secret-worktree', 'license-denied', 'lockfile-integrity', 'iac-misconfig']);
