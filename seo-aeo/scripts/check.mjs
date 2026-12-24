// seo-aeo CLI — fetches live URLs JS-disabled (the crawler's-eye view), runs the
// check engine (checks.mjs), renders a per-page report to GITHUB_STEP_SUMMARY and the
// same report to the job log, annotates each CRITICAL (`::error title=…::<check> at <url>`),
// and exits non-zero only when a CRITICAL check fails AND fail-on-critical is set.
// Air-gapped: only touches the target site (no SaaS, no telemetry).
import fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import {
  SEV, T1_CHECKS, analyzePage, analyzeRobots, analyzeSitemap, analyzeLlms, analyzeRedirects,
  safe, annotations, SUMMARY_CAP, fitReport, spreadSample, parseTemplateMap, samplePerTemplate,
  analyzeSitemapLastmod, analyzeAiUaProbe,
} from './checks.mjs';
import {
  analyzeAgentHome, analyzeWebmcp, analyzeMarkdownNegotiation, analyzeMarkdown404, analyzeContentSignal,
  analyzeLlmsGuidance, parseSkillsIndex, gradeSkillArtifacts, analyzeArd, analyzeTrustPages,
  sameSite,
} from './agent.mjs';
import { readFlag, readCount, readUrls, readToken, tokenScope, locationOf, followFetch, retryOnce } from './net.mjs';
import { extractLocs, expandSitemap } from './sitemap.mjs';

const env = process.env;
const badInputs = [];
const FAIL_ON_CRITICAL = readFlag('fail-on-critical', env.FAIL_ON_CRITICAL, false, badInputs);
const MAX_URLS = readCount('max-urls', env.MAX_URLS, 15, 1, badInputs);
const VERIFY_TOKEN = readToken('verify-token', env.VERIFY_TOKEN, badInputs);
const SITEMAP_SAMPLE = readCount('sitemap-sample', env.SITEMAP_SAMPLE, 10, 0, badInputs);
const SAMPLE_PER_TEMPLATE = readCount('sample-per-template', env.SAMPLE_PER_TEMPLATE, 0, 0, badInputs);
const AI_UA_PROBE = readFlag('ai-ua-probe', env.AI_UA_PROBE, false, badInputs);
const AI_PROBE_UAS = [
  ['GPTBot', 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.3; +https://openai.com/gptbot)'],
  ['OAI-SearchBot', 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; OAI-SearchBot/1.3; +https://openai.com/searchbot)'],
  ['ClaudeBot', 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)'],
  ['PerplexityBot', 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)'],
];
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
// What a cut step summary points to for every row.
const runUrl = `${env.GITHUB_SERVER_URL || 'https://github.com'}/${env.GITHUB_REPOSITORY || ''}/actions/runs/${env.GITHUB_RUN_ID || ''}`;
const lines = [];
const note = (s = '') => lines.push(s);
const ICON = { critical: '❌', warn: '⚠️', info: 'ℹ️', ok: '✅' };
// Every tallied finding with its location (the page URL, or the origin for a site-file check);
// annotations() picks the CRITICALs out of it. safe() is imported from checks.mjs: every
// page-controlled string in a report line goes through it, and every line starts with our text.
const graded = [];
const norm2 = (u) => { try { const x = new URL(u); return (x.origin + x.pathname).replace(/\/+$/, '') || x.origin; } catch { return null; } };

const baseHeaders = { 'user-agent': 'Mozilla/5.0 (compatible; ci-actions-seo/1.0; +https://github.com/creme-ypsilon/ci-actions)' };
// The WAF-bypass token + LiteSpeed cookie go ONLY to the configured host(s) and their www/apex
// variants — never to a redirect/sitemap target on another origin. undici forwards custom
// headers across cross-origin redirects (it only strips Cookie/Authorization), so net.mjs
// gates the token by host and scheme, and follows page redirects manually to re-scope it per hop.
const TOKEN_HEADERS = VERIFY_TOKEN ? { 'x-verify-source': VERIFY_TOKEN, cookie: '_lscache_vary=1' } : {};
const scope = tokenScope();
for (const u of [...readUrls(env.URLS), env.SITEMAP_URL || '']) scope.add(u);
const headersFor = (url) => (scope.allows(url) ? { ...baseHeaders, ...TOKEN_HEADERS } : { ...baseHeaders });

// Each URL is fetched once a run and re-read from here: the page list, the sitemap's children and
// samples, a canonical target and the site files overlap. Another Accept is another question. The
// bytes are kept, not the text: they sit outside the heap, where a thousand pages would not fit.
const fetched = new Map();
const keyOf = (url, accept = '') => { let u = url; try { const x = new URL(url); x.hash = ''; u = x.href; } catch { /* as given */ } return `${accept} ${u}`; };
const reread = (r) => (r.error ? r : { ...r, body: new TextDecoder().decode(r.bytes) });
// `accept` sets the Accept header (the agent legs ask for text/markdown); `fresh` asks again.
async function fetchPage(url, { accept = '', fresh = false } = {}) {
  const key = keyOf(url, accept);
  if (!fresh && fetched.has(key)) return reread(fetched.get(key));
  const r = await retryOnce(() => followFetch(url, accept ? (u) => ({ ...headersFor(u), accept }) : headersFor));
  const { body, ...kept } = r;
  fetched.set(key, kept);
  // Where the redirects landed is a URL that was read too.
  if (!r.error && !r.redirectFault && r.redirected) fetched.set(keyOf(r.finalUrl, accept), { ...kept, redirected: false });
  return r;
}
const ok2xx = (s) => s >= 200 && s < 300;
// A WAF/bot challenge, a transient origin error or a network failure: the leg could not look. Never a
// verdict about the site — the per-page loop treats the same statuses as infra, not content.
const couldNotLook = (r) => (r.error ? `fetch failed (${safe(r.error, 100)})`
  : ([401, 403, 408, 425, 429].includes(r.status) || (r.status >= 500 && r.status < 600)) ? `HTTP ${r.status}` : '');

// One answer, its redirect not followed; each URL is asked once here too, or not at all when a page
// fetch already had its answer.
const hops = new Map();
function firstAnswer(url) {
  const page = fetched.get(keyOf(url));
  if (page && !page.error && !page.redirected) return { status: page.status, location: null };
  if (!hops.has(url)) hops.set(url, (async () => {
    const r = await fetch(url, { headers: headersFor(url), redirect: 'manual', signal: AbortSignal.timeout(12000) });
    await r.body?.cancel();
    return { status: r.status, location: locationOf(r.headers) };
  })());
  return hops.get(url);
}
// Manual redirect chain (≤5 hops) for one host variant.
async function probeRedirect(label, host, startUrl) {
  const chain = [];
  let url = startUrl;
  try {
    for (let i = 0; i < 5; i++) {
      const { status, location } = await firstAnswer(url);
      chain.push({ url, status, location });
      if (status >= 300 && status < 400 && location) { url = new URL(location, url).href; continue; }
      break;
    }
    return { label, host, variant: startUrl, chain };
  } catch (e) { return { label, host, variant: startUrl, error: e.message }; }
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
      say(`seo-aeo: the report is over the step summary's limit and could not be cut, so the summary does not carry it; the job log above holds every row (${safe(String((e && e.message) || e), 160)})`);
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
  const templates = parseTemplateMap(env.TEMPLATE_MAP);
  let templateGroups = 0;
  if (env.SITEMAP_URL) {
    sitemap = await expandSitemap(env.SITEMAP_URL, (url, fresh) => fetchPage(url, { fresh }), SAMPLE_PER_TEMPLATE ? 50 : 5);
    if (SAMPLE_PER_TEMPLATE) {
      const s = samplePerTemplate(sitemap.urls, SAMPLE_PER_TEMPLATE, templates.rules);
      templateGroups = s.groups;
      urls.push(...s.urls);
    } else urls.push(...sitemap.urls);
  }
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

  note('## 🔎 seo-aeo — SEO + AEO/GEO gate (JS-disabled crawler view)');
  note('');
  for (const b of badInputs) note(`- ⚠️ input \`${b.name}\` is "${safe(b.raw, 40)}" (want ${b.want}) — using ${b.used}`);

  if (!inputGiven) {
    // Green, and it guards nothing: an input that came out empty reads like a pass unless it is said out loud.
    note('- ⚠️ no `urls`/`sitemap-url` configured — nothing to check (skipped)');
    flush();
    if (ANNOTATE) say('::warning title=seo-aeo::neither urls nor sitemap-url is set, so nothing was checked');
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
  if (templateGroups) note(`- sampled: up to ${SAMPLE_PER_TEMPLATE} per template across ${templateGroups} template(s), from ${sitemap.urls.length} sitemap URLs`);
  // Beside pages that were checked, a sitemap nobody could read is infra, as a page is; one that was read
  // and lists none is the site's.
  const sitemapSev = sitemap.unread ? SEV.WARN : SEV.CRIT;
  if (sitemap.dead) note(`- ${ICON[sitemapSev]} **${sitemap.unread ? 'sitemap not read' : 'no URLs resolved'}** — \`sitemap-url\` ${safe(env.SITEMAP_URL)} yielded no page (${safe(sitemap.dead, 160)}); only \`urls\` was checked`);
  if (templates.bad.length) note(`- ⚠️ ignored \`template-map\` line(s): ${templates.bad.map((b) => `\`${safe(b, 60)}\``).join(', ')}`);
  if (CRITICAL_CHECKS.length) {
    const ok = CRITICAL_CHECKS.filter((c) => T1_CHECKS.has(c));
    const bad = CRITICAL_CHECKS.filter((c) => !T1_CHECKS.has(c));
    if (ok.length) note(`- promoted to critical (this caller): \`${ok.join('`, `')}\``);
    if (bad.length) note(`- ⚠️ ignored \`critical-checks\` (not promotable T1 checks): \`${bad.join('`, `')}\``);
  }
  note('');

  const promote = new Set(CRITICAL_CHECKS.filter((c) => T1_CHECKS.has(c)));
  const elevate = (finding) => (finding.sev === SEV.WARN && promote.has(finding.id)) ? { ...finding, sev: SEV.CRIT } : finding;

  let crit = 0, warn = badInputs.length + sitemap.problems.length, info = 0;
  const tally = (findings, where) => findings.forEach((x) => {
    graded.push({ ...x, where });
    if (x.sev === SEV.CRIT) crit++; else if (x.sev === SEV.WARN) warn++; else if (x.sev === SEV.INFO) info++;
  });
  const renderFindings = (findings, indent = '  ') => {
    for (const x of findings.filter((y) => y.sev !== SEV.OK).sort((a, b) => sevRank(a.sev) - sevRank(b.sev))) {
      note(`${indent}- ${ICON[x.sev]} \`${x.id}\` — ${safe(x.msg, 300)}`);
    }
  };

  if (sitemap.dead) tally([{ id: 'no-urls-resolved', sev: sitemapSev }], env.SITEMAP_URL);
  noteChildren();

  // ---- per-page ----
  note('### Pages');
  const pages = [];
  // A page that did not load is a WARN and is skipped, its reason (`HTTP 403`, `fetch failed`) counted
  // here. Some pages skipped: the rest were tested. EVERY page skipped: no page check ran, and no site
  // check either (they run per origin of a page that loaded); until v1.32.5 that run printed PASS — so
  // it is the CRITICAL no-pages-tested, naming the reasons, as no-urls-resolved is above.
  const unread = new Map();
  const skip = (why) => { unread.set(why, (unread.get(why) || 0) + 1); warn++; };
  for (const url of urls) {
    const r = await fetchPage(url);
    if (r.error) { note(`- ⚠️ ${safe(url)} — fetch failed (${safe(r.error, 120)}) — infra issue, not a content defect (not counted as critical)`); skip('fetch failed'); continue; }
    // WAF/auth challenge OR a transient server-side error: never a CONTENT defect — downgrade
    // to infra-WARN so a 5xx/timeout blip can't newly-block an enforcing caller (the old
    // `curl -fsSL` gate swallowed every non-2xx as a soft WARN; match that). Genuine content
    // 404/410 still falls through to analyzePage → http-200 CRITICAL.
    if ([401, 403, 408, 425, 429].includes(r.status) || (r.status >= 500 && r.status < 600)) {
      note(`- ⚠️ ${safe(url)} — origin returned HTTP ${r.status} (WAF/bot-challenge or transient origin error) — set \`verify-token\` if WAF-fronted; infra-WARN, not critical`);
      skip(`HTTP ${r.status}`); continue;
    }
    const res = analyzePage({ requestUrl: url, finalUrl: r.finalUrl, status: r.status, redirectFault: r.redirectFault, headers: r.headers, html: r.body });
    res.findings = res.findings.map(elevate);
    pages.push(res);
    tally(res.findings, res.url);
    const fails = res.findings.filter((x) => x.sev !== SEV.OK);
    const head = `${pageIcon(res.findings)} [${safe(res.url)}](${safe(res.url)})  \`HTTP ${res.status}\`${res.pageType ? ` · ${res.pageType}` : ''}${r.redirected ? ` · ↪ ${safe(res.finalUrl)}` : ''}`;
    note(`- ${head}`);
    if (fails.length) renderFindings(res.findings, '  ');
    else note(`  - ✅ title (${res.titleLen}) · ${res.h1Count} h1 · canonical · indexable`);
  }
  if (!pages.length) {
    note(`- ❌ **no pages tested** — not one page loaded (${[...unread].map(([why, n]) => `${why} ×${n}`).join(', ')}), so no page or site check ran: a PASS would prove nothing. Set \`verify-token\` if the site is WAF-fronted.`);
    tally([{ id: 'no-pages-tested', sev: SEV.CRIT }], '');
  }

  // ---- site-level (per distinct origin) ----
  const origins = [...new Set(pages.map((p) => { try { return new URL(p.finalUrl).origin; } catch { return null; } }).filter(Boolean))];
  note('');
  note('### Site files & hygiene');
  const siteFiles = new Map();   // origin -> the robots/sitemap/llms responses, re-read by the agent legs
  for (const origin of origins) {
    note(`**${safe(origin)}**`);
    const hostFindings = [];

    const robotsResp = await fetchPage(origin + '/robots.txt');
    const robotsRes = analyzeRobots(robotsResp.error ? { status: 0, body: '' } : robotsResp);
    hostFindings.push(...robotsRes.findings);

    // sitemap: prefer a Sitemap: directive, else probe common paths
    let smResp = { status: 0, body: '' };
    const smCandidates = [...(robotsRes.robots?.sitemaps || []), origin + '/sitemap_index.xml', origin + '/sitemap.xml', origin + '/sitemap-index.xml'];
    for (const sm of smCandidates) { const rr = await fetchPage(sm); if (!rr.error && rr.status >= 200 && rr.status < 300 && /<(sitemapindex|urlset)\b/i.test(rr.body)) { smResp = rr; break; } }
    hostFindings.push(analyzeSitemap(smResp));

    hostFindings.push(...await sitemapDepth(smResp, new Set(sitemap.problems.map((p) => p.where))));

    const llmsResp = await fetchPage(origin + '/llms.txt');
    hostFindings.push(...analyzeLlms(llmsResp.error ? { status: 0, body: '' } : llmsResp));
    siteFiles.set(origin, { robotsResp, smResp, llmsResp });

    // redirect hygiene
    let host = ''; try { host = new URL(origin).host; } catch { /* skip */ }
    if (host) {
      const apex = host.replace(/^www\./, ''); const www = host.startsWith('www.') ? host : 'www.' + host;
      const probes = await Promise.all([
        probeRedirect('http', host, `http://${host}/`),
        probeRedirect('host', host, `https://${host === www ? apex : www}/`),
      ]);
      hostFindings.push(...analyzeRedirects(probes));
      if (AI_UA_PROBE) hostFindings.push(...analyzeAiUaProbe(...await probeAiUas(origin)));

      // trailing-slash consistency: toggle the slash on a sampled inner page; if BOTH forms
      // serve 200 (neither redirects to the other), the canonical form is ambiguous → advisory.
      const sample = pages.find((p) => { try { const u = new URL(p.finalUrl); return u.origin === origin && u.pathname.replace(/\/+$/, '') !== ''; } catch { return false; } });
      if (sample) {
        const u = new URL(sample.finalUrl);
        const toggled = u.pathname.endsWith('/') ? u.href.replace(/\/$/, '') : u.href + '/';
        const tp = await probeRedirect('slash', host, toggled);
        if (tp && !tp.error && tp.chain.length && tp.chain[0].status >= 200 && tp.chain[0].status < 300) {
          hostFindings.push({ id: 'trailing-slash', sev: SEV.INFO, msg: `both ${safe(sample.finalUrl)} and its ${u.pathname.endsWith('/') ? 'no-slash' : 'trailing-slash'} variant return 200 — pick one canonical form` });
        }
      }
    }

    const elevated = hostFindings.map(elevate);
    tally(elevated, origin);
    const nonOk = elevated.filter((x) => x.sev !== SEV.OK);
    if (nonOk.length) renderFindings(elevated);
    else note('  - ✅ robots.txt · sitemap · llms.txt · redirects — all clean');
  }

  // ---- agent readiness (per distinct origin) ----
  note('');
  note('### Agent readiness');
  note('_absent = ℹ️ (a roadmap item, never a defect) · present but broken = ⚠️_');
  for (const origin of origins) {
    note(`**${safe(origin)}**`);
    const found = (await agentReadiness(origin, siteFiles.get(origin))).map(elevate);
    tally(found, origin);
    if (found.some((x) => x.sev !== SEV.OK)) renderFindings(found);
    const inPlace = [...new Set(found.filter((x) => x.sev === SEV.OK).map((x) => x.id))];
    if (inPlace.length) note(`  - ✅ in place: \`${inPlace.join('`, `')}\``);
  }

  // ---- cross-page duplicate detection (group by canonical to exclude hreflang alternates) ----
  const crossPage = [];
  const cross = (id, msg) => crossPage.push({ id, sev: SEV.WARN, msg });
  for (const [field, label] of [['title', 'title'], ['desc', 'meta description']]) {
    const byVal = new Map();
    for (const p of pages) {
      const v = (p[field] || '').trim(); if (!v) continue;
      const key = (p.canonical || p.finalUrl);
      if (!byVal.has(v)) byVal.set(v, new Set());
      byVal.get(v).add(key);
    }
    for (const [v, keys] of byVal) if (keys.size > 1) cross(`duplicate-${field === 'title' ? 'title' : 'meta'}`, `${keys.size} pages share the same ${label}: "${safe(v, 60)}"`);
  }
  // hreflang reciprocity within the sampled set: if A lists B as an alternate but B (also in
  // the sample) doesn't link back, the cluster is non-reciprocal (Google ignores one-way pairs).
  const byUrl = new Map(pages.map((p) => [norm2(p.finalUrl), new Set((p.hreflang || []).map((h) => norm2(h.href)).filter(Boolean))]));
  for (const p of pages) {
    const a = norm2(p.finalUrl);
    for (const h of (p.hreflang || [])) {
      const b = norm2(h.href);
      if (b && b !== a && byUrl.has(b) && !byUrl.get(b).has(a)) cross('hreflang-reciprocity', `${safe(p.finalUrl)} lists ${safe(h.href)} as an alternate, but that page doesn't link back`);
    }
  }
  // canonical-target resolution: a canonical pointing to a same-host URL that doesn't 200 is a
  // real, silent defect (and not covered by linkcheck, which only walks <a>/<img>). Only fetch
  // when the canonical differs from the page itself; same-host only (no token leak); bounded+deduped.
  const canonTargets = new Map();
  for (const p of pages) {
    if (!p.canonical) continue;
    let cu, fu; try { cu = new URL(p.canonical, p.finalUrl); fu = new URL(p.finalUrl); } catch { continue; }
    if (cu.host !== fu.host || norm2(cu.href) === norm2(fu.href)) continue;
    if (!canonTargets.has(norm2(cu.href))) canonTargets.set(norm2(cu.href), cu.href);
  }
  for (const href of [...canonTargets.values()].slice(0, 10)) {
    const r = await fetchPage(href);
    if (r.error || !(r.status >= 200 && r.status < 300)) cross('canonical-resolve', `canonical target ${safe(href)} returned ${r.error ? 'a fetch error' : 'HTTP ' + r.status} (canonical points to a non-200 URL)`);
  }
  const crossFindings = [...new Map(crossPage.map((x) => [`${x.id}\n${x.msg}`, x])).values()].map(elevate);
  if (crossFindings.length) {
    note(''); note('### Cross-page & canonical resolution');
    tally(crossFindings, origins[0] || '');
    renderFindings(crossFindings);
  }

  // ---- verdict ----
  note('');
  note(`**critical: ${crit} · warnings: ${warn} · info: ${info}**`);
  if (crit > 0 && FAIL_ON_CRITICAL) { note(`BLOCKED — ${crit} critical check(s) failed. Fix the ❌ items above.`); finish(1); }
  if (crit > 0) note(`report-only — ${crit} critical check(s) would BLOCK under \`fail-on-critical: true\`.`);
  else note('PASS — no critical issues.');
  finish(0);
})().catch((e) => {
  note(`- ❌ seo-aeo crashed: ${safe(String(e && e.stack || e), 400)}`);
  // flush() echoes to the log before it touches the summary, so when the summary sink is what failed,
  // this line still reaches the log — and the exit stays the caller's setting, not an unhandled throw.
  try { flush(); } catch { /* summary sink unwritable; the job log already has the report */ }
  process.exit(FAIL_ON_CRITICAL ? 1 : 0);
});

// The whole sitemap, not its front: every urlset's <lastmod>, and a sample of its URLs spread from
// first to last. A URL that answered like a WAF is not a dead one, so only what looked is graded.
// `named` holds the children the Sitemap section already reported.
async function sitemapDepth(smResp, named) {
  if (!ok2xx(smResp.status)) return [];
  const sets = [], lost = [];
  if (/<sitemapindex\b/i.test(smResp.body)) {
    const children = extractLocs(smResp.body);
    for (const child of children.slice(0, 50)) {
      const c = await fetchPage(child);
      if (!c.error && ok2xx(c.status)) sets.push(c.body);
      else if (!named.has(child)) lost.push({ id: 'sitemap-child', sev: SEV.WARN, msg: `child sitemap ${safe(child, 160)} was not read: ${couldNotLook(c) || `HTTP ${c.status}`}` });
    }
    if (children.length > 50) lost.push({ id: 'sitemap-child', sev: SEV.INFO, msg: `${children.length - 50} of ${children.length} child sitemaps were not read: past the first 50` });
  } else sets.push(smResp.body);
  const out = [...lost, ...analyzeSitemapLastmod(sets)];
  const locs = [...new Set(sets.flatMap(extractLocs))];
  const sample = spreadSample(locs, SITEMAP_SAMPLE);
  if (!sample.length) return out;
  const dead = [];
  let looked = 0;
  for (const u of sample) {
    const r = await fetchPage(u);
    if (couldNotLook(r)) continue;
    looked++;
    if (!ok2xx(r.status)) dead.push(`${safe(u, 120)} HTTP ${r.status}`);
  }
  // None answered: INFO, which a promotion does not raise, since a refusal is no verdict about the sitemap.
  if (!looked) out.push({ id: 'sitemap-url-status', sev: SEV.INFO, msg: `none of the ${sample.length} sitemap URLs sampled across ${locs.length} could be read (refused, or no answer), so their status was not graded` });
  else if (dead.length) out.push({ id: 'sitemap-url-status', sev: SEV.WARN, msg: `${dead.length} of ${looked} sitemap URLs sampled across ${locs.length} did not answer 200: ${dead.slice(0, 5).join(', ')}` });
  else out.push({ id: 'sitemap-url-status', sev: SEV.OK, msg: `${looked} of ${locs.length} sitemap URLs sampled, all 200` });
  return out;
}

// `/` once per answer-bot UA and once from the default UA, none with the WAF token: the token is what
// a real bot does not have. One hop, as a refusal is the first answer an edge gives.
async function probeAiUas(origin) {
  const one = async (ua) => {
    try { const r = await fetch(`${origin}/`, { headers: { 'user-agent': ua }, redirect: 'manual', signal: AbortSignal.timeout(25000) }); await r.arrayBuffer(); return { status: r.status }; }
    catch (e) { return { error: e.message || String(e) }; }
  };
  const base = await one(baseHeaders['user-agent']);
  const bots = [];
  for (const [bot, ua] of AI_PROBE_UAS) bots.push({ bot, ...await one(ua) });
  return [base, bots];
}

// ---- agent readiness for one origin: fetch the agent-facing surface, agent.mjs grades it ----
// Same origin only (a skill on another host is listed, never fetched). A leg that could not look is a
// WARN under that leg's id: listed, and a fault that blocks only where the caller promoted the id —
// a promoted check never passes on a response it never got.
async function agentReadiness(origin, { robotsResp, smResp, llmsResp }) {
  const out = [];
  const cnl = (id, what, why) => out.push({ id, sev: SEV.WARN, msg: `could not look at ${what}: ${why} — not a verdict about the site (set verify-token if WAF-fronted)` });
  let host = ''; try { host = new URL(origin).host; } catch { /* none */ }

  // the homepage as a browser asks for it: Link headers, the Markdown alternate, WebMCP
  const home = await fetchPage(origin + '/', { accept: 'text/html' });
  let mdAlternate = '';
  if (couldNotLook(home)) cnl('agent-webmcp', 'the homepage (Link headers, WebMCP)', couldNotLook(home));
  else if (ok2xx(home.status)) {
    const h = analyzeAgentHome({ finalUrl: home.finalUrl, headers: home.headers, html: home.body });
    out.push(...h.findings);
    mdAlternate = h.mdAlternate;
    const bundles = [];
    for (const src of h.scripts) { const b = await fetchPage(src); if (!b.error && ok2xx(b.status)) bundles.push({ url: src, body: b.body }); }
    out.push(...analyzeWebmcp({ toolForms: h.toolForms, webmcpInline: h.webmcpInline, bundles }));
  }

  // the homepage as an agent asks for it, then a path that cannot exist, asked the same way
  const md = await fetchPage(origin + '/', { accept: 'text/markdown' });
  let adopted = false;
  if (couldNotLook(md)) cnl('agent-markdown', 'the homepage with Accept: text/markdown', couldNotLook(md));
  else {
    out.push(...analyzeMarkdownNegotiation(md, { mdAlternate }));
    adopted = ok2xx(md.status) && /^text\/markdown\b/i.test(String(md.headers['content-type'] || '').trim());
  }
  const m404 = await fetchPage(`${origin}/__seo-aeo-404-probe-${randomBytes(6).toString('hex')}`, { accept: 'text/markdown' });
  if (couldNotLook(m404)) cnl('agent-markdown-404', 'a nonexistent path', couldNotLook(m404));
  else out.push(...analyzeMarkdown404(m404, { adopted }));

  // robots.txt Content Signals + the llms.txt agent section: the files the site loop already fetched
  if (couldNotLook(robotsResp)) cnl('agent-content-signal', '/robots.txt', couldNotLook(robotsResp));
  else out.push(...analyzeContentSignal(ok2xx(robotsResp.status) && !/<html|<!doctype/i.test(robotsResp.body.slice(0, 200)) ? robotsResp.body : ''));
  out.push(...analyzeLlmsGuidance(llmsResp.error ? { status: 0 } : llmsResp));

  // the Agent Skills discovery index, then each skill it lists (capped; the digest is over the raw bytes)
  const idx = await fetchPage(origin + '/.well-known/agent-skills/index.json');
  if (couldNotLook(idx)) cnl('agent-skills-index', '/.well-known/agent-skills/index.json', couldNotLook(idx));
  else {
    const { findings, entries } = parseSkillsIndex(idx);
    const artifacts = [];
    for (const e of entries.slice(0, 10)) {
      let u = null; try { u = new URL(e.url, idx.finalUrl); } catch { /* unparseable */ }
      if (!u || !/^https?:$/.test(u.protocol)) { artifacts.push({ ...e, status: 0 }); continue; }
      if (!sameSite(u.host, host)) { artifacts.push({ ...e, offSite: true }); continue; }
      const a = await fetchPage(u.href);
      artifacts.push({ ...e, url: u.href, status: a.error ? 0 : a.status, headers: a.headers || {}, bytes: a.bytes || Buffer.alloc(0) });
    }
    out.push(...findings, ...gradeSkillArtifacts(artifacts, findings));
  }

  // the Agentic Resource Discovery catalog, under both of its names
  const ard = await fetchPage(origin + '/.well-known/ard.json');
  const catalog = await fetchPage(origin + '/.well-known/ai-catalog.json');
  const ardWhy = couldNotLook(ard) || couldNotLook(catalog);
  if (ardWhy) cnl('agent-ard', '/.well-known/ard.json + ai-catalog.json', ardWhy);
  else out.push(...analyzeArd(ard, catalog, host.replace(/:\d+$/, '')));   // an identifier names a domain, never a port

  // the trust pages an agent checks before recommending the site (a redirect to a localized page is fine)
  const trust = [];
  let trustWhy = '';
  for (const p of ['/about', '/contact', '/privacy']) {
    const r = await fetchPage(origin + p);
    if (couldNotLook(r)) { trustWhy = `${p} ${couldNotLook(r)}`; break; }
    let offSite = true; try { offSite = !sameSite(new URL(r.finalUrl).host, host); } catch { /* stays off-site */ }
    trust.push({ path: p, status: r.status, finalUrl: r.finalUrl, html: r.body, offSite });
  }
  if (trustWhy) cnl('agent-trust-pages', 'the trust pages', trustWhy);
  else out.push(...analyzeTrustPages(trust));

  return out;
}

function sevRank(s) { return { critical: 0, warn: 1, info: 2, ok: 3 }[s] ?? 9; }
function pageIcon(findings) {
  if (findings.some((x) => x.sev === SEV.CRIT)) return ICON.critical;
  if (findings.some((x) => x.sev === SEV.WARN)) return ICON.warn;
  return ICON.ok;
}
