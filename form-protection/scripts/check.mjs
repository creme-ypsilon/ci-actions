// form-protection CLI — fetches live URLs JS-disabled, finds bot-widget forms
// (checks.mjs), then live-probes each resolved submit endpoint with a tokenless
// and a junk-token POST. Renders a per-page + per-endpoint report to
// GITHUB_STEP_SUMMARY and the same report to the job log, annotates each CRITICAL
// (`::error title=…::<check> at <url>`), and exits non-zero only when a CRITICAL
// check fails AND fail-on-critical is set. Air-gapped: only touches the target site.
//
// Read-safe by design: probes send a MINIMAL body (no real-looking fields), so
// even a skip-verifying endpoint falls through to its own field validation
// instead of creating a record — see buildProbeBody in checks.mjs.
import fs from 'node:fs';
import {
  SEV, analyzeForms, parseEndpointMap, buildProbeBody, judgeProbe, safe, annotations, SUMMARY_CAP, fitReport,
} from './checks.mjs';
import { readFlag, readCount, readUrls, readToken, tokenScope, readBody, followFetch, retryOnce } from './net.mjs';
import { expandSitemap } from './sitemap.mjs';

const env = process.env;
const badInputs = [];
const FAIL_ON_CRITICAL = readFlag('fail-on-critical', env.FAIL_ON_CRITICAL, false, badInputs);
const MAX_URLS = readCount('max-urls', env.MAX_URLS, 15, 1, badInputs);
const VERIFY_TOKEN = readToken('verify-token', env.VERIFY_TOKEN, badInputs);
const SUBMIT_PROBE = readFlag('submit-probe', env.SUBMIT_PROBE, true, badInputs);
const ENDPOINT_MAP = parseEndpointMap(env.FORM_ENDPOINTS || '');
const EXTRA_TEST_KEYS = (env.TEST_SITEKEYS || '').split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);

// The report goes to the job LOG always, and to the step summary when there is one.
// The summary alone needs a signed-in browser: `gh run view --log-failed` showed only
// "exit code 1" and the check-run API's `output` was empty, so a headless reader learned
// THAT the gate blocked, never why (security-baseline, 2026-09-23 — ported here in
// v1.18.0). The log is written through fd 1, never by opening /dev/stdout: on Linux that
// open fails (ENXIO) when stdout is a socket, which is what node's child_process hands a
// child. `/dev/stdout` as the summary (a local idiom) means none.
const summaryFile = env.GITHUB_STEP_SUMMARY && env.GITHUB_STEP_SUMMARY !== '/dev/stdout' ? env.GITHUB_STEP_SUMMARY : '';
const ANNOTATE = env.GITHUB_ACTIONS === 'true';   // runner commands are for the runner, not a local run
const say = (s = '') => { try { fs.writeSync(1, `${s}\n`); } catch { console.log(s); } };
// What a cut step summary points to for every row.
const runUrl = `${env.GITHUB_SERVER_URL || 'https://github.com'}/${env.GITHUB_REPOSITORY || ''}/actions/runs/${env.GITHUB_RUN_ID || ''}`;
const lines = [];
const note = (s = '') => lines.push(s);
const ICON = { critical: '❌', warn: '⚠️', info: 'ℹ️', ok: '✅' };
// Every tallied finding with its location (the page, or the probed endpoint + probe kind);
// annotations() picks the CRITICALs out of it. safe() is imported from checks.mjs: every
// page-controlled string in a report line goes through it, and every line starts with our text.
const graded = [];

const baseHeaders = { 'user-agent': 'Mozilla/5.0 (compatible; ci-actions-form-protection/1.0; +https://github.com/creme-ypsilon/ci-actions)' };
// WAF-bypass token + LiteSpeed cookie go ONLY to the configured host(s) and
// their www/apex variants — never to an off-host redirect target (undici keeps
// custom headers across cross-origin redirects, so net.mjs scopes them by host
// and scheme, and follows page redirects manually).
const TOKEN_HEADERS = VERIFY_TOKEN ? { 'x-verify-source': VERIFY_TOKEN, cookie: '_lscache_vary=1' } : {};
const scope = tokenScope();
for (const u of [...readUrls(env.URLS), env.SITEMAP_URL || '']) scope.add(u);
const headersFor = (url, extra = {}) => ({ ...baseHeaders, ...(scope.allows(url) ? TOKEN_HEADERS : {}), ...extra });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const fetchPage = (url) => retryOnce(() => followFetch(url, headersFor));
// A probe's answer is judged on its first MiB: a reject page is far smaller, and its signature may sit
// past any shorter cut.
const PROBE_CAP = 1024 * 1024;

// The Origin a browser puts on the form's POST: the page the form sits on, else the endpoint's own.
// Without it a site that refuses a cross-site POST (a same-origin check on Origin/Sec-Fetch-Site that
// answers 403 before the bot challenge runs) refuses the probe at the wrong layer — a false red
// whenever the entry sets `expect` (v1.32.2).
function originFor(page, endpoint) {
  for (const u of [page, endpoint]) { try { const o = new URL(u).origin; if (o && o !== 'null') return o; } catch { /* next */ } }
  return '';
}

// POST probes never follow redirects (a 3xx answer is itself a verdict input).
async function postProbe(url, { body, contentType }, origin = '') {
  return retryOnce(async () => {
    const r = await fetch(url, {
      method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(25000),
      headers: headersFor(url, { 'content-type': contentType, ...(origin ? { origin } : {}) }),
      body,
    });
    return { status: r.status, body: new TextDecoder().decode(await readBody(r, PROBE_CAP, { truncate: true })) };
  });
}

// Report lines already echoed to the job log, so the crash path's re-flush echoes only the new ones.
// The log goes first: when the summary write is what throws, the report is already readable. A report
// over SUMMARY_CAP is cut for the summary alone (fitReport); a fault in that cut costs the run its
// summary, never its exit code, and is one plain log line, not an annotation (GitHub keeps 10 per
// level, the CRITICALs').
let echoed = 0;
function flush() {
  for (; echoed < lines.length; echoed++) say(lines[echoed]);
  if (!summaryFile) return;
  let text = lines.join('\n') + '\n';
  if (Buffer.byteLength(text) > SUMMARY_CAP) {
    try { text = fitReport(lines, runUrl); } catch (e) {
      say(`form-protection: the report is over the step summary's limit and could not be cut, so the summary does not carry it; the job log above holds every row (${safe(String((e && e.message) || e), 160)})`);
      return;
    }
  }
  fs.appendFileSync(summaryFile, text);
}
// Every verdict leaves through here: the report, then one annotation per CRITICAL — `::error` when
// this run blocks, `::warning` when it only reports. A verdict exits 1 exactly when it blocks.
function finish(code) {
  flush();
  if (ANNOTATE) for (const a of annotations(graded, code === 1 ? 'error' : 'warning')) say(a);
  process.exit(code);
}

(async () => {
  let urls = readUrls(env.URLS);   // the caller's own first, so a long sitemap never pushes them past max-urls
  let sitemap = { urls: [], dead: '', problems: [] };
  const inputGiven = !!(env.URLS || env.SITEMAP_URL);
  if (env.SITEMAP_URL) { sitemap = await expandSitemap(env.SITEMAP_URL, fetchPage); urls.push(...sitemap.urls); }
  urls = [...new Set(urls.map((u) => u.trim()).filter(Boolean))];
  const truncated = urls.length > MAX_URLS;
  urls = urls.slice(0, MAX_URLS);

  // Each child sitemap whose pages are missing from this run, a row of its own.
  const noteChildren = () => {
    if (!sitemap.problems.length) return;
    note('### Sitemap');
    for (const p of sitemap.problems) note(`- ⚠️ ${safe(p.where)} — ${safe(p.why, 160)}; its pages were not checked`);
    note('');
  };

  note('## 🛡️ form-protection — bot-gate enforced end-to-end');
  note('');
  for (const b of badInputs) note(`- ⚠️ input \`${b.name}\` is "${safe(b.raw, 40)}" (want ${b.want}) — using ${b.used}`);

  if (!inputGiven) {
    // Green, and it guards nothing: an input that came out empty reads like a pass unless it is said out loud.
    note('- ⚠️ no `urls`/`sitemap-url` configured — nothing to check (skipped)');
    flush();
    if (ANNOTATE) say('::warning title=form-protection::neither urls nor sitemap-url is set, so nothing was checked');
    finish(0);
  }
  if (urls.length === 0) {
    note('- ❌ **no URLs resolved** — `sitemap-url`/`urls` was set but expanded to nothing (the gate checked zero pages).' + (sitemap.dead ? ` ${safe(env.SITEMAP_URL)}: ${safe(sitemap.dead, 160)}` : ''));
    note('');
    noteChildren();
    note(`**critical: 1 · warnings: ${badInputs.length + sitemap.problems.length}**`);
    note(FAIL_ON_CRITICAL ? 'BLOCKED — gate checked nothing.' : 'report-only — would BLOCK under fail-on-critical.');
    graded.push({ id: 'no-urls-resolved', sev: SEV.CRIT, where: env.SITEMAP_URL || '' });
    finish(FAIL_ON_CRITICAL ? 1 : 0);
  }

  note(`- mode: ${FAIL_ON_CRITICAL ? '**BLOCK on critical**' : 'report-only (never blocks)'}`);
  note(`- pages checked: ${urls.length}${truncated ? ` (capped at max-urls=${MAX_URLS} of ${sitemap.urls.length} in sitemap — partial coverage)` : ''}`);
  note(`- submit probe: ${SUBMIT_PROBE ? 'on (tokenless + junk-token POST per endpoint)' : '**off** — sitekey checks only, server-side verification NOT asserted'}`);
  const badEntries = ENDPOINT_MAP.filter((e) => e.error);
  // Beside pages that were checked, a sitemap nobody could read is infra, as a page is; one that was read
  // and lists none is the site's.
  const sitemapSev = sitemap.unread ? SEV.WARN : SEV.CRIT;
  if (sitemap.dead) note(`- ${ICON[sitemapSev]} **${sitemap.unread ? 'sitemap not read' : 'no URLs resolved'}** — \`sitemap-url\` ${safe(env.SITEMAP_URL)} yielded no page (${safe(sitemap.dead, 160)}); only \`urls\` was checked`);
  for (const b of badEntries) note(`- ⚠️ unparseable \`form-endpoints\` line (want \`selector => endpoint [mode=json] [token=…] [expect=…]\`): \`${safe(b.error, 120)}\``);
  const entryName = (e) => `form-endpoints entry "${e.selector} => ${e.endpoint}"`;
  const entryFaults = ENDPOINT_MAP.flatMap((e) => (e.faults || []).map((x) => ({ ...x, where: entryName(e) })));
  for (const x of entryFaults) note(`- ${ICON[x.sev]} ${x.sev === SEV.CRIT ? '**config error** — ' : ''}${safe(x.where, 160)}: ${safe(x.msg, 200)}`);
  note('');

  let crit = 0, warn = badInputs.length, info = 0;
  const tally = (findings, where, rule) => findings.forEach((x) => {
    graded.push({ ...x, where, rule });
    if (x.sev === SEV.CRIT) crit++; else if (x.sev === SEV.WARN) warn++; else if (x.sev === SEV.INFO) info++;
  });
  warn += badEntries.length + sitemap.problems.length;
  if (sitemap.dead) tally([{ id: 'no-urls-resolved', sev: sitemapSev }], env.SITEMAP_URL);
  for (const x of entryFaults) tally([x], x.where);
  const sevRank = (s) => ({ critical: 0, warn: 1, info: 2, ok: 3 }[s] ?? 9);
  const renderFindings = (findings, indent = '  ') => {
    for (const x of findings.filter((y) => y.sev !== SEV.OK).sort((a, b) => sevRank(a.sev) - sevRank(b.sev))) {
      note(`${indent}- ${ICON[x.sev]} \`${x.id}\` — ${safe(x.msg, 400)}`);
    }
  };

  noteChildren();

  // ---- per-page: widget + sitekey checks, collect probe surfaces ----
  note('### Pages');
  const surfaces = [], matched = new Set();
  // A page that did not load is a WARN and is skipped, its reason (`HTTP 403`, `fetch failed`) counted
  // here. Some pages skipped: the rest were tested. EVERY page skipped: no sitekey was graded and no
  // endpoint probed, and until v1.32.5 that run printed PASS — so it is the CRITICAL no-pages-tested,
  // naming the reasons, as no-urls-resolved is above.
  const unread = new Map();
  const skip = (why) => { unread.set(why, (unread.get(why) || 0) + 1); warn++; };
  let tested = 0;
  for (const url of urls) {
    const r = await fetchPage(url);
    if (r.error) { note(`- ⚠️ ${safe(url)} — fetch failed (${safe(r.error, 120)}) — infra issue, not a content defect (not counted as critical)`); skip('fetch failed'); continue; }
    // WAF/auth challenge or transient origin error: infra-WARN, never a content verdict.
    if ([401, 403, 408, 425, 429].includes(r.status) || (r.status >= 500 && r.status < 600)) {
      note(`- ⚠️ ${safe(url)} — origin returned HTTP ${r.status} (WAF/bot-challenge or transient origin error) — set \`verify-token\` if WAF-fronted; infra-WARN, not critical`);
      skip(`HTTP ${r.status}`); continue;
    }
    if (!(r.status >= 200 && r.status < 300)) {
      note(`- ⚠️ ${safe(url)} — HTTP ${r.status} (${r.redirectFault || 'page missing?'}) — nothing to check here; fix the wired URL`);
      skip(`HTTP ${r.status}`); continue;
    }
    tested++;
    const { findings, surfaces: pageSurfaces, gatedForms, usedEntries } = analyzeForms({ requestUrl: url, finalUrl: r.finalUrl, html: r.body, endpointMap: ENDPOINT_MAP, extraTestKeys: EXTRA_TEST_KEYS });
    tally(findings, url);
    surfaces.push(...pageSurfaces);
    usedEntries.forEach((e) => matched.add(e));
    const icon = findings.some((x) => x.sev === SEV.CRIT) ? ICON.critical : findings.some((x) => x.sev === SEV.WARN) ? ICON.warn : ICON.ok;
    note(`- ${icon} [${safe(url)}](${safe(url)})  \`HTTP ${r.status}\` · ${gatedForms} gated form(s)${pageSurfaces.length > gatedForms ? ` · ${pageSurfaces.length} endpoints` : ''}`);
    if (findings.filter((x) => x.sev !== SEV.OK).length) renderFindings(findings, '  ');
    else if (pageSurfaces.length) note(`  - ✅ ${pageSurfaces.map((s) => `${safe(s.form, 60)} → ${safe(s.endpoint, 100)}`).join(' · ')}`);
  }
  if (!tested) {
    note(`- ❌ **no pages tested** — not one page loaded (${[...unread].map(([why, n]) => `${why} ×${n}`).join(', ')}), so no sitekey was graded and no endpoint probed: a PASS would prove nothing. Set \`verify-token\` if the site is WAF-fronted, or fix the wired URLs.`);
    tally([{ id: 'no-pages-tested', sev: SEV.CRIT }], '');
  } else {
    // An entry that matched nowhere probed nothing: until now a drifted selector left no trace.
    for (const e of ENDPOINT_MAP.filter((x) => !x.error && !x.unusable && !matched.has(x))) {
      const x = { id: 'endpoint-unmatched', sev: SEV.WARN, msg: `${entryName(e)} matched no form on any page checked, so its endpoint was not probed (a drifted selector, or its page is not wired${unread.size ? ' or did not load' : ''})` };
      note(`- ${ICON[x.sev]} \`${x.id}\` — ${safe(x.msg, 400)}`);
      tally([x], entryName(e));
    }
  }

  // ---- submit probes: dedupe endpoints across pages, POST twice each ----
  if (SUBMIT_PROBE) {
    note('');
    note('### Submit probes (tokenless + junk-token POST must hard-reject)');
    const byEndpoint = new Map();
    for (const s of surfaces) {
      // fields is part of the key: two forms can share an endpoint but carry
      // different routing discriminators (agency-site contact vs employer formType).
      const key = `${s.endpoint} ${s.mode} ${s.tokenField} ${s.alsoField || ''} ${s.expect} ${JSON.stringify(s.fields || {})}`;
      if (!byEndpoint.has(key)) byEndpoint.set(key, { ...s, forms: [] });
      byEndpoint.get(key).forms.push(`${s.form} @ ${s.page}`);
    }
    if (!byEndpoint.size) { note('- no probe-able endpoints resolved (no gated forms found, or all lacked an endpoint)'); }
    for (const surface of byEndpoint.values()) {
      note(`- **${safe(surface.endpoint, 160)}** (${surface.mode}${surface.expect ? `, expect="${safe(surface.expect, 40)}"` : ''}) ← ${safe([...new Set(surface.forms)].join(' · '), 220)}`);
      for (const kind of ['tokenless', 'junk-token']) {
        const r = await postProbe(surface.endpoint, buildProbeBody(surface, kind), originFor(surface.base, surface.endpoint));
        if (r.error) { note(`  - ⚠️ ${kind} POST — network error (${safe(r.error, 120)}); probe inconclusive`); warn++; continue; }
        const verdict = judgeProbe({ kind, status: r.status, body: r.body, expect: surface.expect, endpoint: surface.endpoint });
        tally([verdict], surface.endpoint, kind);
        note(`  - ${ICON[verdict.sev]} ${verdict.sev === SEV.OK ? safe(verdict.msg, 300) : `\`${verdict.id}\` — ${safe(verdict.msg, 400)}`}`);
        await sleep(700);
      }
    }
  }

  // ---- verdict ----
  note('');
  note(`**critical: ${crit} · warnings: ${warn} · info: ${info}**`);
  if (crit > 0 && FAIL_ON_CRITICAL) { note(`BLOCKED — ${crit} critical check(s) failed. Fix the ❌ items above.`); finish(1); }
  if (crit > 0) note(`report-only — ${crit} critical check(s) would BLOCK under \`fail-on-critical: true\`.`);
  else note('PASS — no critical issues.');
  finish(0);
})().catch((e) => {
  note(`- ❌ form-protection crashed: ${safe(String(e && e.stack || e), 400)}`);
  // flush() echoes to the log before it touches the summary, so when the summary sink is what failed,
  // this line still reaches the log — and the exit stays the caller's setting, not an unhandled throw.
  try { flush(); } catch { /* summary sink unwritable; the job log already has the report */ }
  process.exit(FAIL_ON_CRITICAL ? 1 : 0);
});
