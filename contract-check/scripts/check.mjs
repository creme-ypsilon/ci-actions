// contract-check CLI — fetches each consumed WP/WC REST endpoint as raw JSON (the
// consumer's-eye view), runs the contract engine (checks.mjs), renders a per-endpoint
// report to GITHUB_STEP_SUMMARY and the same report to the job log, annotates each CRITICAL
// (`::error title=…::<check> at <endpoint>`), and exits non-zero only when a CRITICAL check
// fails AND fail-on-critical is set. Air-gapped: only touches the configured endpoints.
import fs from 'node:fs';
import path from 'node:path';
import { SEV, T1_CHECKS, analyzePayload, checkManifest, checkEndpointMap, safe, annotations } from './checks.mjs';
import { readFlag, readCount, readToken, tokenScope, followFetch, retryOnce } from './net.mjs';

const env = process.env;
const badInputs = [];
const FAIL_ON_CRITICAL = readFlag('fail-on-critical', env.FAIL_ON_CRITICAL, false, badInputs);
const MAX_ENDPOINTS = readCount('max-endpoints', env.MAX_ENDPOINTS, 25, 1, badInputs);
const VERIFY_TOKEN = readToken('verify-token', env.VERIFY_TOKEN, badInputs);
const CRITICAL_CHECKS = (env.CRITICAL_CHECKS || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);

// The report goes to the job LOG always, and to the step summary when there is one. The summary
// alone needs a signed-in browser: `gh run view --log-failed` showed only "exit code 1" and the
// check-run API's `output` was empty, so a headless reader learned THAT the gate blocked, never why
// (security-baseline, 2026-09-23 — ported here in v1.18.0). The log is written through fd 1, never
// by opening /dev/stdout: on Linux that open fails (ENXIO) when stdout is a socket, which is what
// node's child_process hands a child. `/dev/stdout` as the summary (a local idiom) means none.
const summaryFile = env.GITHUB_STEP_SUMMARY && env.GITHUB_STEP_SUMMARY !== '/dev/stdout' ? env.GITHUB_STEP_SUMMARY : '';
const ANNOTATE = env.GITHUB_ACTIONS === 'true';   // runner commands are for the runner, not a local run
const say = (s = '') => { try { fs.writeSync(1, `${s}\n`); } catch { console.log(s); } };
const lines = [];
const note = (s = '') => lines.push(s);
const ICON = { critical: '❌', warn: '⚠️', info: 'ℹ️', ok: '✅' };
// Every tallied finding with its location (the endpoint's name and URL); annotations() picks the
// CRITICALs out of it. safe() is imported from checks.mjs: every payload-controlled string in a
// report line goes through it, and every line starts with our text.
const graded = [];

const baseHeaders = {
  accept: 'application/json',
  'user-agent': 'Mozilla/5.0 (compatible; ci-actions-contract-check/1.0; +https://github.com/creme-ypsilon/ci-actions)',
};
// The WAF-bypass token + LiteSpeed cookie go ONLY to the configured endpoint hosts and their
// www/apex variants — never to a redirect target on another origin. undici forwards custom
// headers across cross-origin redirects (it only strips Cookie/Authorization), so net.mjs gates the
// token by host and scheme, and follows redirects MANUALLY to re-scope it per hop.
const TOKEN_HEADERS = VERIFY_TOKEN ? { 'x-verify-source': VERIFY_TOKEN, cookie: '_lscache_vary=1' } : {};
const scope = tokenScope();
const headersFor = (url) => (scope.allows(url) ? { ...baseHeaders, ...TOKEN_HEADERS } : { ...baseHeaders });

async function fetchJson(url) {
  const r = await retryOnce(() => followFetch(url, headersFor));
  if (r.error || r.redirectFault) return r;   // a chain that never lands has no body to parse
  let json, parseError;
  try { json = JSON.parse(r.body); } catch (e) { parseError = e.message || String(e); }
  return { status: r.status, finalUrl: r.finalUrl, redirected: r.redirected, json, parseError };
}

// ---- build the endpoint list: `endpoints` (name->url map) and/or a committed `manifest` file ----
// manifest schema: { "endpoints": [ { "name", "url", "required":[], "requiredNullable":[],
//   "types":{}, "invariants":[], "optional":[], "money":[], "slug":[], "nonEmpty":bool,
//   "expectFields":[], "allowExtra":bool } ] }
function loadEndpoints() {
  const items = [], problems = [];
  const read = (source, prefix, text, check) => {
    let doc;
    try { doc = JSON.parse(text()); } catch (e) { problems.push({ sev: SEV.CRIT, where: source, msg: `${prefix}: ${e.message}` }); return; }
    const got = check(doc);
    items.push(...got.items);
    problems.push(...got.problems.map((p) => ({ sev: p.sev, where: p.where ? `${source}, ${p.where}` : source, msg: `${source}${p.where ? `, ${p.where}` : ''}: ${p.msg}` })));
  };
  // 1) inline endpoints map (name -> url) — contract is then minimal (encoding/transport floors only)
  if (env.ENDPOINTS) read('the endpoints input', 'endpoints input is not valid JSON', () => env.ENDPOINTS, checkEndpointMap);
  // 2) committed manifest file (the rich contract source)
  if (env.MANIFEST) {
    const p = path.isAbsolute(env.MANIFEST) ? env.MANIFEST : path.join(env.GITHUB_WORKSPACE || process.cwd(), env.MANIFEST);
    read(`manifest ${env.MANIFEST}`, `manifest ${env.MANIFEST}`, () => fs.readFileSync(p, 'utf8'), checkManifest);
  }
  return { items, problems };
}

function sevRank(s) { return { critical: 0, warn: 1, info: 2, ok: 3 }[s] ?? 9; }
function rowIcon(findings) {
  if (findings.some((x) => x.sev === SEV.CRIT)) return ICON.critical;
  if (findings.some((x) => x.sev === SEV.WARN)) return ICON.warn;
  return ICON.ok;
}
// Report lines already echoed to the job log, so the crash path's re-flush echoes only the new ones.
// The log goes first: when the summary write is what throws, the report is already readable.
let echoed = 0;
function flush() {
  for (; echoed < lines.length; echoed++) say(lines[echoed]);
  if (summaryFile) fs.appendFileSync(summaryFile, lines.join('\n') + '\n');
}
// Every verdict leaves through here: the report, then one annotation per CRITICAL — `::error` when
// this run blocks, `::warning` when it only reports. A verdict exits 1 exactly when it blocks.
function finish(code) {
  flush();
  if (ANNOTATE) for (const a of annotations(graded, code === 1 ? 'error' : 'warning')) say(a);
  process.exit(code);
}

(async () => {
  const { items, problems } = loadEndpoints();
  const errors = problems.filter((p) => p.sev === SEV.CRIT), quirks = problems.filter((p) => p.sev === SEV.WARN);
  const inputGiven = !!(env.ENDPOINTS || env.MANIFEST);

  note('## 🔌 contract-check — WP/WC REST consumer-contract gate');
  note('');
  for (const b of badInputs) note(`- ⚠️ input \`${b.name}\` is "${safe(b.raw, 40)}" (want ${b.want}) — using ${b.used}`);

  for (const p of quirks) note(`- ⚠️ config — ${safe(p.msg, 300)}`);

  if (errors.length) {
    // 50 rows name the mistake; a generated manifest with one in every entry must not outgrow the summary.
    for (const p of errors.slice(0, 50)) note(`- ❌ **config error** — ${safe(p.msg, 300)}`);
    if (errors.length > 50) note(`- …and ${errors.length - 50} more config error(s)`);
    note('');
    note(`**critical: ${errors.length} · warnings: ${badInputs.length + quirks.length}**`);
    note(FAIL_ON_CRITICAL ? 'BLOCKED — bad config.' : 'report-only — would BLOCK under fail-on-critical.');
    errors.forEach((p) => graded.push({ id: 'config-error', sev: SEV.CRIT, where: p.where }));
    finish(FAIL_ON_CRITICAL ? 1 : 0);
  }
  if (!inputGiven) {
    // Green, and it guards nothing: an input that came out empty reads like a pass unless it is said out loud.
    note('- ⚠️ no `endpoints`/`manifest` configured — nothing to check (skipped)');
    flush();
    if (ANNOTATE) say('::warning title=contract-check::neither endpoints nor manifest is set, so nothing was checked');
    finish(0);
  }

  // One row per distinct contract: two entries naming one URL both run, on one fetch of it. The cap
  // counts URLs, so a second contract never pushes an endpoint out.
  const seen = new Set();
  let list = items.filter((e) => { const key = JSON.stringify([e.url, e.contract]); return !seen.has(key) && seen.add(key); });
  const urls = [...new Set(list.map((e) => e.url))];
  const truncated = urls.length > MAX_ENDPOINTS;
  const taken = new Set(urls.slice(0, MAX_ENDPOINTS));
  list = list.filter((e) => taken.has(e.url));
  list.forEach((e) => scope.add(e.url));

  if (list.length === 0) {
    note('- ❌ **no endpoints resolved** — `endpoints`/`manifest` was set but expanded to nothing.');
    note('');
    note('**critical: 1 · warnings: 0**');
    note(FAIL_ON_CRITICAL ? 'BLOCKED — gate checked nothing.' : 'report-only — would BLOCK under fail-on-critical.');
    graded.push({ id: 'no-endpoints-resolved', sev: SEV.CRIT, where: '' });
    finish(FAIL_ON_CRITICAL ? 1 : 0);
  }

  note(`- mode: ${FAIL_ON_CRITICAL ? '**BLOCK on critical**' : 'report-only (never blocks)'}`);
  note(`- endpoints checked: ${taken.size}${list.length > taken.size ? ` (${list.length} contracts)` : ''}${truncated ? ` (capped at max-endpoints=${MAX_ENDPOINTS})` : ''}`);
  if (CRITICAL_CHECKS.length) {
    const ok = CRITICAL_CHECKS.filter((c) => T1_CHECKS.has(c));
    const bad = CRITICAL_CHECKS.filter((c) => !T1_CHECKS.has(c));
    if (ok.length) note(`- promoted to critical (this caller): \`${ok.join('`, `')}\``);
    if (bad.length) note(`- ⚠️ ignored \`critical-checks\` (not promotable T1 checks): \`${bad.join('`, `')}\``);
  }
  note('');

  const promote = new Set(CRITICAL_CHECKS.filter((c) => T1_CHECKS.has(c)));
  const elevate = (finding) => (finding.sev === SEV.WARN && promote.has(finding.id)) ? { ...finding, sev: SEV.CRIT } : finding;

  let crit = 0, warn = badInputs.length + quirks.length, info = 0;
  const tally = (findings, where) => findings.forEach((x) => {
    graded.push({ ...x, where });
    if (x.sev === SEV.CRIT) crit++; else if (x.sev === SEV.WARN) warn++; else if (x.sev === SEV.INFO) info++;
  });

  note('### Endpoints');
  // An endpoint that did not answer is a WARN and is skipped, its reason (`HTTP 403`, `fetch failed`)
  // counted here. Some skipped: the rest were tested. EVERY endpoint skipped: no contract was checked,
  // and until v1.32.5 that run printed "PASS — every consumed payload still satisfies its contract" —
  // so it is the CRITICAL no-endpoints-tested, naming the reasons, as no-endpoints-resolved is above.
  const unread = new Map();
  const skip = (why) => { unread.set(why, (unread.get(why) || 0) + 1); warn++; };
  let tested = 0;
  const fetched = new Map();
  for (const ep of list) {
    if (!fetched.has(ep.url)) fetched.set(ep.url, await fetchJson(ep.url));
    const r = fetched.get(ep.url);
    if (r && r.error) {
      // a network/timeout error is infra, not a contract defect — downgrade to WARN so a
      // transient blip can't newly-block an enforcing caller (mirrors seo-aeo).
      note(`- ⚠️ **${safe(ep.name)}** — fetch failed (${safe(r.error, 120)}) — infra issue, not a contract defect (not counted as critical)`);
      skip('fetch failed'); continue;
    }
    // WAF/auth challenge OR a transient server error: infra-WARN, never a contract break.
    if ([401, 403, 408, 425, 429].includes(r.status) || (r.status >= 500 && r.status < 600)) {
      note(`- ⚠️ **${safe(ep.name)}** — origin returned HTTP ${r.status} (WAF/bot-challenge or transient origin error) — set \`verify-token\` if WAF-fronted; infra-WARN, not critical`);
      skip(`HTTP ${r.status}`); continue;
    }
    tested++;
    const res = analyzePayload({ name: ep.name, url: ep.url, status: r.status, redirectFault: r.redirectFault, json: r.json, parseError: r.parseError, contract: ep.contract });
    res.findings = res.findings.map(elevate);
    tally(res.findings, ep.name && ep.name !== ep.url ? `${ep.name} (${ep.url})` : ep.url);
    const fails = res.findings.filter((x) => x.sev !== SEV.OK);
    const head = `${rowIcon(res.findings)} **${safe(ep.name)}** — [${safe(ep.url)}](${safe(ep.url)})  \`HTTP ${r.status}\`${r.redirected ? ` · ↪ ${safe(r.finalUrl)}` : ''}`;
    note(`- ${head}`);
    if (fails.length) {
      for (const x of fails.sort((a, b) => sevRank(a.sev) - sevRank(b.sev))) note(`  - ${ICON[x.sev]} \`${x.id}\` — ${safe(x.msg, 300)}`);
    } else {
      // both presence tiers are asserted, so count both — otherwise a manifest that moved fields
      // to `requiredNullable` would report a SHRINKING check count while checking strictly more.
      const nullableN = (ep.contract.requiredNullable || []).length;
      const reqN = (ep.contract.required || []).length + nullableN;
      note(`  - ✅ ${reqN} required field(s) present & typed${nullableN ? ` (${nullableN} nullable)` : ''} · money/encoding invariants hold`);
    }
  }
  if (!tested) {
    note(`- ❌ **no endpoints tested** — not one endpoint answered (${[...unread].map(([why, n]) => `${why} ×${n}`).join(', ')}), so no contract was checked: a PASS would prove nothing. Set \`verify-token\` if the API is WAF-fronted.`);
    tally([{ id: 'no-endpoints-tested', sev: SEV.CRIT }], '');
  }

  // ---- verdict ----
  // With nothing tested, no-endpoints-tested is the one critical, and no payload changed: the verdict says so.
  note('');
  note(`**critical: ${crit} · warnings: ${warn} · info: ${info}**`);
  if (crit > 0 && FAIL_ON_CRITICAL) { note(tested ? `BLOCKED — ${crit} critical contract break(s). A consumed payload changed shape/price/encoding. Fix the ❌ items above.` : 'BLOCKED — gate tested nothing: not one endpoint answered.'); finish(1); }
  if (crit > 0) note(tested ? `report-only — ${crit} critical contract break(s) would BLOCK under \`fail-on-critical: true\`.` : 'report-only — gate tested nothing; would BLOCK under `fail-on-critical: true`.');
  else note(tested < list.length ? `PASS — every payload that answered still satisfies its contract; ${list.length - tested} endpoint(s) did not answer (⚠️ above).` : 'PASS — every consumed payload still satisfies its contract.');
  finish(0);
})().catch((e) => {
  note(`- ❌ contract-check crashed: ${safe(String(e && e.stack || e), 400)}`);
  // flush() echoes to the log before it touches the summary, so when the summary sink is what failed,
  // this line still reaches the log — and the exit stays the caller's setting, not an unhandled throw.
  try { flush(); } catch { /* summary sink unwritable; the job log already has the report */ }
  process.exit(FAIL_ON_CRITICAL ? 1 : 0);
});
