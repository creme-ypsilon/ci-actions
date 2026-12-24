// Offline self-test for the seo-aeo check engine. No network — feeds fixture HTML /
// robots.txt / llms.txt to the pure analyzers and asserts the findings; then runs the real
// check.mjs against a LOCAL node:http server (127.0.0.1 only) to assert what reaches the job
// log. Run locally or in CI (`node scripts/selftest.mjs`); exits non-zero on any regression.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createServer } from 'node:http';
import { createServer as createTlsServer } from 'node:https';
import { createServer as createTcpServer } from 'node:net';
import { spawn, execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  SEV, T0_CHECKS, T1_CHECKS, analyzePage, analyzeRobots, analyzeLlms, analyzeSitemap, analyzeRedirects,
  collectLdNodes, typesOf, safe, escapeData, escapeProperty, annotation, annotations, fitReport,
  spreadSample, parseTemplateMap, templateOf, samplePerTemplate, analyzeSitemapLastmod, analyzeAiUaProbe,
} from './checks.mjs';
import { followFetch, retryOnce, readToken } from './net.mjs';
import { expandSitemap } from './sitemap.mjs';
import {
  parseLinkHeader, analyzeAgentHome, analyzeWebmcp, analyzeMarkdownNegotiation, analyzeMarkdown404, analyzeContentSignal,
  analyzeLlmsGuidance, parseSkillsIndex, gradeSkillArtifacts, sha256hex, analyzeArd, analyzeTrustPages,
} from './agent.mjs';

let failed = 0;
const ids = (fs) => fs.map((x) => x.id);
const sevOf = (fs, id) => fs.filter((x) => x.id === id).map((x) => x.sev);
function check(name, cond, detail = '') { if (cond) { console.log(`  ✅ ${name}`); } else { console.log(`  ❌ ${name} ${detail}`); failed++; } }

const HEAD = (extra = '') => `<!doctype html><html lang="en"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Clean Page — Brand</title>
<meta name="description" content="A perfectly reasonable meta description that sits comfortably within the fifty to one hundred sixty character window for snippets.">
<link rel="canonical" href="https://example.com/page/">
<meta property="og:title" content="Clean Page"><meta property="og:type" content="website">
<meta property="og:url" content="https://example.com/page/"><meta property="og:image" content="https://example.com/i.png">
<meta name="twitter:card" content="summary_large_image">
${extra}
</head><body><main><h1>Clean visible heading</h1><h2>Sub</h2><img src="a.png" alt="a"></main></body></html>`;

const P = (html, opts = {}) => analyzePage({ requestUrl: opts.url || 'https://example.com/page/', finalUrl: opts.finalUrl || opts.url || 'https://example.com/page/', status: opts.status ?? 200, headers: opts.headers || {}, html });

console.log('\n# page analyzer');

// 1. clean homepage is pristine (low false-positive rate is the whole point)
{
  const fs = P(HEAD(`<script type="application/ld+json">{"@context":"https://schema.org","@graph":[{"@type":"Organization","name":"Brand","url":"https://example.com/","logo":"https://example.com/l.png","description":"What Brand does, in one sentence.","address":{"@type":"PostalAddress","addressCountry":"GR"},"contactPoint":{"@type":"ContactPoint","contactType":"customer service","email":"hi@example.com"},"sameAs":["https://www.linkedin.com/company/brand"]},{"@type":"WebSite","name":"Brand","url":"https://example.com/"},{"@type":"ItemList","itemListElement":[{"@type":"ListItem","position":1,"name":"One"}]}]}</script>`), { url: 'https://example.com/', finalUrl: 'https://example.com/' }).findings;
  const noisy = fs.filter((x) => x.sev !== SEV.OK);
  check('clean page → zero crit/warn/info', noisy.length === 0, `got: ${JSON.stringify(noisy.map((x) => x.id + ':' + x.sev))}`);
}

// 2. FALSE-POSITIVE fixes — title buried in a comment / real missing title → CRITICAL
{
  const fs = P('<!doctype html><html lang="en"><head><!-- <title>Old</title> --></head><body><h1>Hi</h1></body></html>').findings;
  check('commented-out title → http? title-present CRITICAL', sevOf(fs, 'title-present').includes(SEV.CRIT), JSON.stringify(ids(fs)));
}
// 3. title in <body> (not head) → CRITICAL
{
  const fs = P('<!doctype html><html lang="en"><head></head><body><title>Body Title</title><h1>Hi</h1></body></html>').findings;
  check('title only in <body> → title-present CRITICAL', sevOf(fs, 'title-present').includes(SEV.CRIT));
}
// 4. FALSE-NEGATIVE fixes — multiline <title> and <h1 \n attrs> must NOT report missing
{
  const fs = P(`<!doctype html><html lang="en"><head>\n<title>\n  Wrapped Title\n</title>\n<meta name="description" content="${'x'.repeat(80)}"><link rel=canonical href="https://example.com/page/"><meta property="og:title" content="a"><meta property="og:type" content="b"><meta property="og:url" content="c"><meta property="og:image" content="https://e/i.png"><meta name=viewport content="width=device-width"></head><body><h1\n  class="hero">\n  Multiline H1\n</h1></body></html>`).findings;
  check('multiline title → present (no false negative)', !sevOf(fs, 'title-present').includes(SEV.CRIT));
  check('multiline h1 → present (no false negative)', !sevOf(fs, 'h1-present').includes(SEV.CRIT));
}
// 5. empty/textless h1 → CRITICAL; h1 only inside <template> ignored
{
  const fs = P('<!doctype html><html lang="en"><head><title>T</title></head><body><template><h1>tmpl</h1></template><h1>   </h1></body></html>').findings;
  check('empty h1 + template h1 → h1-present CRITICAL', sevOf(fs, 'h1-present').includes(SEV.CRIT));
}
// 6. noindex via meta robots → WARN noindex (NOT critical by default)
{
  const fs = P(HEAD('<meta name="robots" content="noindex,follow">')).findings;
  check('meta noindex → WARN noindex', sevOf(fs, 'noindex').includes(SEV.WARN));
  check('noindex is NOT critical by default', !sevOf(fs, 'noindex').includes(SEV.CRIT));
}
// 7. noindex via X-Robots-Tag HEADER → WARN noindex (invisible to a body parser)
{
  const fs = P(HEAD(), { headers: { 'x-robots-tag': 'noindex' } }).findings;
  check('X-Robots-Tag header noindex → WARN noindex', sevOf(fs, 'noindex').includes(SEV.WARN));
}
// 8. non-200 status → CRITICAL http-200 and short-circuits (no double-grading the 404 body)
{
  const fs = P('<html><head><title>404</title></head><body><h1>Not found</h1></body></html>', { status: 404 }).findings;
  check('HTTP 404 → http-200 CRITICAL', sevOf(fs, 'http-200').includes(SEV.CRIT));
  check('404 short-circuits (no title/h1 findings)', !ids(fs).includes('title-present') && !ids(fs).includes('h1-present'));
}
// 9. invalid JSON-LD → WARN jsonld-valid (parsed, not grepped)
{
  const fs = P(HEAD('<script type="application/ld+json">{ broken, }</script>')).findings;
  check('invalid ld+json → WARN jsonld-valid', sevOf(fs, 'jsonld-valid').includes(SEV.WARN));
}
// 10. canonical: relative href → WARN canonical-valid; cross-host → WARN
{
  const fs = P('<!doctype html><html lang=en><head><title>T</title><link rel=canonical href="/"></head><body><h1>h</h1></body></html>').findings;
  check('relative canonical → WARN canonical-valid', sevOf(fs, 'canonical-valid').includes(SEV.WARN));
}
// 11. @graph Organization on homepage → no jsonld-type warn
{
  const fs = P(HEAD('<script type="application/ld+json">{"@graph":[{"@type":"Organization","name":"x"}]}</script>'), { url: 'https://example.com/', finalUrl: 'https://example.com/' }).findings;
  check('homepage @graph Organization → no jsonld-type warn', !ids(fs).includes('jsonld-type'), JSON.stringify(ids(fs)));
}
// 12. FAQPage present → INFO (retired rich result), never WARN
{
  const fs = P(HEAD('<script type="application/ld+json">{"@type":"FAQPage","mainEntity":[{"@type":"Question","name":"q","acceptedAnswer":{"@type":"Answer","text":"a"}}]}</script>')).findings;
  check('FAQPage → INFO jsonld-retired', sevOf(fs, 'jsonld-retired').includes(SEV.INFO));
}

console.log('\n# robots.txt analyzer');
// 13. blanket Disallow + AI bots
{
  const r = analyzeRobots({ status: 200, body: 'User-agent: *\nDisallow: /\n' });
  check('blanket Disallow:/ → WARN robots-txt', sevOf(r.findings, 'robots-txt').includes(SEV.WARN));
}
{
  const r = analyzeRobots({ status: 200, body: 'Sitemap: https://e/sitemap.xml\nUser-agent: *\nAllow: /\nUser-agent: PerplexityBot\nDisallow: /\nUser-agent: GPTBot\nDisallow: /\n' });
  check('answer bot (PerplexityBot) blocked → WARN ai-crawler-allowlist', sevOf(r.findings, 'ai-crawler-allowlist').includes(SEV.WARN));
  check('training bot (GPTBot) blocked → INFO ai-crawler-allowlist', sevOf(r.findings, 'ai-crawler-allowlist').includes(SEV.INFO));
  check('robots with Sitemap: directive → no robots-sitemap-directive warn', !ids(r.findings).includes('robots-sitemap-directive'));
}
{
  const r = analyzeRobots({ status: 200, body: 'User-agent: *\nAllow: /\n' });
  check('robots 200 WITHOUT Sitemap: directive → WARN robots-sitemap-directive (T1 promotable)', sevOf(r.findings, 'robots-sitemap-directive').includes(SEV.WARN));
}
{
  const r = analyzeRobots({ status: 404, body: '' });
  check('robots 404 → INFO robots-txt (valid per RFC, not the promotable WARN)', sevOf(r.findings, 'robots-txt').includes(SEV.INFO) && !sevOf(r.findings, 'robots-txt').includes(SEV.WARN));
}

{
  // Groups and precedence (RFC 9309 §2.2.1-§2.2.3). `blocked`: which classic engines the file shuts out.
  const blocked = (body) => (analyzeRobots({ status: 200, body }).findings.find((x) => x.id === 'search-engine-blocked')?.msg.match(/root: (.*?) —/) || [])[1] || '';
  const CASES = [
    ['consecutive User-agent lines are one group', 'User-agent: Googlebot\nUser-agent: Bingbot\nDisallow: /', 'Googlebot, Bingbot'],
    ['…a comment, a blank line or a Sitemap between them does not split it', 'User-agent: Googlebot\n# both\n\nSitemap: https://e.test/s.xml\nUser-agent: Bingbot\nDisallow: /', 'Googlebot, Bingbot'],
    ['…a rule does', 'User-agent: Googlebot\nDisallow: /shop/\nUser-agent: Bingbot\nDisallow: /', 'Bingbot'],
    ['…and a group named twice is added up', 'User-agent: Googlebot\nAllow: /a\nUser-agent: Bingbot\nDisallow:\nUser-agent: Googlebot\nDisallow: /', 'Googlebot'],
    ['Disallow: /* is a root block', 'User-agent: Googlebot\nDisallow: /*', 'Googlebot'],
    ['Disallow: * too', 'User-agent: Googlebot\nDisallow: *', 'Googlebot'],
    ['Allow wins a tie, whatever the order', 'User-agent: Googlebot\nAllow: /\nDisallow: /\nUser-agent: Bingbot\nDisallow: /\nAllow: /', ''],
    ['the longest match wins: Disallow: /* over Allow: /', 'User-agent: Googlebot\nAllow: /\nDisallow: /*', 'Googlebot'],
    ['…Allow: /* over Disallow: /', 'User-agent: Googlebot\nDisallow: /\nAllow: /*', ''],
    ['Allow: /$ opens the homepage only', 'User-agent: Googlebot\nDisallow: /\nAllow: /$', 'Googlebot'],
    ['a rule for some paths is not a root block', 'User-agent: Googlebot\nDisallow: /$\nDisallow: /*?\nDisallow: /*.php$\nDisallow: /wp-admin/', ''],
    ['a wildcard or a prefix that some pages match is not one either', 'User-agent: Googlebot\nDisallow: /*page\nUser-agent: Bingbot\nDisallow: /*-\nDisallow: /s', ''],
    ['an empty Disallow allows all', 'User-agent: *\nDisallow: /\nUser-agent: Googlebot\nDisallow:', 'Bingbot'],
  ];
  for (const [name, body, want] of CASES) check(`robots: ${name}`, blocked(body) === want, `blocked: ${blocked(body)}`);
  check('robots: Disallow: /* for every agent is the blanket WARN', sevOf(analyzeRobots({ status: 200, body: 'User-agent: *\nDisallow: /*' }).findings, 'robots-txt').includes(SEV.WARN));
  check('robots: a group named like an object member is a group, not a crash', (() => { try { return analyzeRobots({ status: 200, body: 'User-agent: constructor\nDisallow: /' }).robots.rootBlocked('constructor'); } catch { return false; } })());
}

console.log('\n# llms.txt analyzer');
check('llms.txt HTML soft-404 → WARN', sevOf(analyzeLlms({ status: 200, body: '<!doctype html><html>...' }), 'llms-txt').includes(SEV.WARN));
check('llms.txt missing → WARN', sevOf(analyzeLlms({ status: 404, body: '' }), 'llms-txt').includes(SEV.WARN));
{
  const good = analyzeLlms({ status: 200, body: '# Project\n\n> A short summary.\n\n## Docs\n- [Guide](https://e/g)\n' });
  check('well-formed llms.txt → OK, no structure warn', sevOf(good, 'llms-txt').includes(SEV.OK) && !good.some((x) => x.id === 'llms-structure' && x.sev === SEV.WARN));
}

console.log('\n# sitemap + redirect analyzers');
check('non-xml sitemap → WARN', analyzeSitemap({ status: 200, body: '<html>nope' }).sev === SEV.WARN);
check('xml sitemap → OK', analyzeSitemap({ status: 200, body: '<urlset><url><loc>https://e/</loc></url></urlset>' }).sev === SEV.OK);
{
  const loop = analyzeRedirects([{ label: 'host', host: 'e', variant: 'https://e/', chain: [{ url: 'https://e/', status: 301, location: 'https://e/x' }, { url: 'https://e/x', status: 301, location: 'https://e/' }, { url: 'https://e/', status: 301 }] }]);
  check('redirect loop → WARN redirect-consistency', sevOf(loop, 'redirect-consistency').includes(SEV.WARN));
  const httpNoUpgrade = analyzeRedirects([{ label: 'http', host: 'e', variant: 'http://e/', chain: [{ url: 'http://e/', status: 200 }] }]);
  check('http serves 200 (no https upgrade) → WARN', sevOf(httpNoUpgrade, 'redirect-consistency').includes(SEV.WARN));
}

console.log('\n# review-fix guards (regressions from the adversarial review)');
const Pin = (h, o) => P(h, o).findings; // inline-fixture page findings
// viewport: only zoom <2× is a smell — maximum-scale=10 must NOT fire
check('viewport maximum-scale=10 → NOT flagged', !ids(Pin('<html lang=en><head><title>T</title><meta name=viewport content="width=device-width, maximum-scale=10"></head><body><h1>h</h1></body></html>')).includes('viewport'));
check('viewport maximum-scale=1 → flagged', sevOf(Pin('<html lang=en><head><title>T</title><meta name=viewport content="width=device-width, maximum-scale=1"></head><body><h1>h</h1></body></html>'), 'viewport').includes(SEV.WARN));
// robots: exact product-token match — no substring collisions
{
  const r = analyzeRobots({ status: 200, body: 'User-agent: Bing\nDisallow: /\nUser-agent: Googlebot-News\nDisallow: /\nUser-agent: *\nAllow: /\n' });
  check('robots: "Bing" group does NOT block Bingbot', !r.findings.some((x) => /Bingbot/.test(x.msg)));
  check('robots: "Googlebot-News" group does NOT block Googlebot', !r.findings.some((x) => x.id === 'search-engine-blocked'));
}
check('classic search engine blocked → search-engine-blocked WARN (not ai-crawler)', sevOf(analyzeRobots({ status: 200, body: 'User-agent: Googlebot\nDisallow: /\n' }).findings, 'search-engine-blocked').includes(SEV.WARN));
// og-core no longer requires og:type
check('og-core without og:type → not flagged', !ids(Pin('<html lang=en><head><title>T</title><meta name=viewport content="width=device-width"><meta property="og:title" content=a><meta property="og:url" content=b><meta property="og:image" content="https://e/i.png"></head><body><h1>h</h1></body></html>')).includes('og-core'));
// placeholder/length: bare "Home"/"Contact" are valid; only true placeholders fire
check('title "Home" → not placeholder-flagged', !ids(Pin('<html lang=en><head><title>Home</title></head><body><h1>h</h1></body></html>')).includes('title-length'));
check('title "Contact" (7 chars) → not flagged (no <15 floor)', !ids(Pin('<html lang=en><head><title>Contact</title></head><body><h1>h</h1></body></html>')).includes('title-length'));
check('title "Untitled" → still placeholder-flagged', sevOf(Pin('<html lang=en><head><title>Untitled</title></head><body><h1>h</h1></body></html>'), 'title-length').includes(SEV.WARN));
// collectLdNodes retains a typed parent that itself carries @graph
{
  const types = new Set(collectLdNodes({ '@type': 'WebPage', '@graph': [{ '@type': 'Organization' }] }).flatMap(typesOf));
  check('collectLdNodes keeps parent WebPage + nested Organization', types.has('WebPage') && types.has('Organization'));
}
// meta-description: empty first tag must not mask a valid second
check('meta-description: empty first ignored, valid second wins', !ids(Pin('<html lang=en><head><title>T</title><meta name=description content=""><meta name=description content="A valid description long enough to be reasonable for a snippet here today."></head><body><h1>h</h1></body></html>')).includes('meta-description'));
// entity sameAs (AEO) — homepage-scoped
check('homepage Organization without sameAs → entity-sameas WARN', sevOf(Pin('<html lang=en><head><title>T</title><script type="application/ld+json">{"@type":"Organization","name":"x"}</script></head><body><h1>h</h1></body></html>', { url: 'https://e/', finalUrl: 'https://e/' }), 'entity-sameas').includes(SEV.WARN));
check('homepage Organization WITH sameAs → no entity-sameas', !ids(Pin('<html lang=en><head><title>T</title><script type="application/ld+json">{"@type":"Organization","name":"x","sameAs":["https://x.com/p"]}</script></head><body><h1>h</h1></body></html>', { url: 'https://e/', finalUrl: 'https://e/' })).includes('entity-sameas'));

console.log('\n# exhaustiveness gaps closed');
// charset
check('missing <meta charset> → WARN charset', sevOf(Pin('<html lang=en><head><title>T</title></head><body><h1>h</h1></body></html>'), 'charset').includes(SEV.WARN));
check('<meta charset> present → no charset warn', !ids(Pin('<html lang=en><head><meta charset="utf-8"><title>T</title></head><body><h1>h</h1></body></html>')).includes('charset'));
// mixed content
check('http img on https page → WARN mixed-content', sevOf(P('<html lang=en><head><title>T</title></head><body><h1>h</h1><img src="http://x/p.gif"></body></html>', { url: 'https://e/p', finalUrl: 'https://e/p' }).findings, 'mixed-content').includes(SEV.WARN));
check('http img on an HTTP page → no mixed-content (only flagged on https)', !ids(P('<html lang=en><head><title>T</title></head><body><h1>h</h1><img src="http://x/p.gif"></body></html>', { url: 'http://e/p', finalUrl: 'http://e/p' }).findings).includes('mixed-content'));
// microdata/RDFa awareness
check('no JSON-LD but Microdata → INFO not WARN', sevOf(Pin('<html lang=en><head><title>T</title></head><body itemscope itemtype="https://schema.org/WebPage"><h1>h</h1></body></html>'), 'jsonld-present').includes(SEV.INFO));
check('no structured data at all → WARN jsonld-present', sevOf(Pin('<html lang=en><head><title>T</title></head><body><h1>h</h1></body></html>'), 'jsonld-present').includes(SEV.WARN));
// search-engine verification (INFO, homepage-scoped, never warns on absence)
check('google-site-verification on home → INFO search-verification', sevOf(P('<html lang=en><head><title>T</title><meta name="google-site-verification" content="abc"></head><body><h1>h</h1></body></html>', { url: 'https://e/', finalUrl: 'https://e/' }).findings, 'search-verification').includes(SEV.INFO));
check('no verification meta → no warn (DNS/file verification is equally valid)', !ids(P('<html lang=en><head><title>T</title></head><body><h1>h</h1></body></html>', { url: 'https://e/', finalUrl: 'https://e/' }).findings).includes('search-verification'));

console.log('\n# external-webfont (T1) — HEADLESS-ASTRO §7d: webfonts are self-hosted, never fonts.googleapis.com & co');
{
  const GF = 'https://fonts.googleapis.com/css2?family=Inter:wght@400;600&family=Playfair+Display&display=swap';
  const fw = (extra) => P(HEAD(extra)).findings.filter((x) => x.id === 'external-webfont');
  const one = (label, extra, re) => {
    const x = fw(extra);
    check(`${label} → one WARN external-webfont`, x.length === 1 && x[0].sev === SEV.WARN, JSON.stringify(x));
    if (re) check(`${label} → message names the host, the count, the self-host rule and the IP leak`, x.length === 1 && re.test(x[0].msg) && /self-host/.test(x[0].msg) && /woff2/.test(x[0].msg) && /§7d/.test(x[0].msg) && /visitor IPs/.test(x[0].msg), JSON.stringify(x));
  };
  // positives
  one('Google Fonts stylesheet <link>', `<link rel="stylesheet" href="${GF}">`, /1 reference\(s\) to fonts\.googleapis\.com/);
  one('preconnect only (no CSS link)', '<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>', /1 reference\(s\) to fonts\.gstatic\.com/);
  one('dns-prefetch with a protocol-relative href', '<link rel="dns-prefetch" href="//fonts.googleapis.com">', /fonts\.googleapis\.com/);
  one('async media=print loader', `<link rel="stylesheet" href="${GF}" media="print" onload="this.media='all'">`, /fonts\.googleapis\.com/);
  one('preload as=style + onload loader', `<link rel="preload" as="style" href="${GF}" onload="this.rel='stylesheet'">`, /fonts\.googleapis\.com/);
  one('inline <style> @import url()', `<style>@import url('${GF}'); body{font-family:Inter}</style>`, /fonts\.googleapis\.com/);
  one('inline <style> @import "…" (string form)', `<style>@import "${GF}";</style>`, /fonts\.googleapis\.com/);
  one('inline <style> @font-face src: url(gstatic)', '<style>@font-face{font-family:Inter;src:url(https://fonts.gstatic.com/s/inter/v13/x.woff2) format("woff2")}</style>', /fonts\.gstatic\.com/);
  one('Typekit stylesheet', '<link rel="stylesheet" href="https://use.typekit.net/abc1def.css">', /use\.typekit\.net/);
  one('Typekit p.typekit.net preconnect, upper-cased host', '<link rel="preconnect" href="https://P.TYPEKIT.NET">', /p\.typekit\.net/);
  one('<noscript> fallback link (a JS-disabled visitor loads it)', `<noscript><link rel="stylesheet" href="${GF}"></noscript>`, /fonts\.googleapis\.com/);
  // the agency-site shape: preconnect x2 + css link + noscript copy + @import → ONE finding, counted, URLs capped at 3 distinct
  {
    const x = fw(`<link rel="stylesheet" href="${GF}"><link rel="stylesheet" href="${GF}"><link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link rel="stylesheet" href="https://fonts.googleapis.com/cssA"><link rel="stylesheet" href="https://fonts.googleapis.com/cssB"><style>@import url(https://fonts.googleapis.com/cssC);</style><noscript><link rel="stylesheet" href="${GF}"></noscript>`);
    check('many references (one URL three times, incl. <noscript>) → still ONE finding, count = 8 (references, not distinct URLs), both hosts named', x.length === 1 && /8 reference\(s\) to fonts\.googleapis\.com, fonts\.gstatic\.com/.test(x[0].msg), JSON.stringify(x));
    const urls = x.length ? (x[0].msg.split('e.g. ')[1] || '').split(' , ') : [];
    check('…lists at most 3 distinct URLs', urls.length === 3 && urls.every((u, i) => urls.every((v, j) => i === j || !(u.startsWith(v) || v.startsWith(u)))), JSON.stringify(urls));
    check('…and the message fits the report\'s 300-char cap (the rule text is never cut)', x.length === 1 && x[0].msg.length <= 300, String(x[0] && x[0].msg.length));
    const y = fw(`<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin><link rel="stylesheet" href="${GF}">`);
    const yu = y.length ? (y[0].msg.split('e.g. ')[1] || '').split(' , ') : [];
    check('…the stylesheet URL (with its family=) is listed before the bare preconnect hosts, though it comes last in the page', yu.length === 3 && /^fonts\.googleapis\.com\/css2\?family=Inter/.test(yu[0]) && yu[1] === 'fonts.googleapis.com' && yu[2] === 'fonts.gstatic.com', JSON.stringify(yu));
  }
  // URLs are sanitised like every page-controlled string: no line break, no markdown/bracket characters
  {
    const x = fw('<link rel="stylesheet" href="https://fonts.googleapis.com/css?family=A&#10;::error::pwned|`[x]<b>">');
    check('hostile href → sanitised (no CR/LF, no ` | [ ] < >)', x.length === 1 && !/[\r\n`|[\]<>]/.test(x[0].msg), JSON.stringify(x));
  }
  // negatives
  check('self-hosted font preload + @font-face → no external-webfont', fw('<link rel="preload" as="font" type="font/woff2" href="/fonts/inter-latin.woff2" crossorigin><style>@font-face{font-family:Inter;src:url(/fonts/inter-latin.woff2) format("woff2");font-display:swap}</style>').length === 0);
  check('absolute same-origin /fonts/ URLs → no external-webfont', fw('<link rel="preload" as="font" href="https://example.com/fonts/inter.woff2" crossorigin><style>@font-face{font-family:I;src:url("https://example.com/fonts/inter.woff2")}</style>').length === 0);
  check('page with no fonts at all → no external-webfont (the clean page, again)', fw('').length === 0);
  // near-miss mutants: each is the real defect with ONE property changed, and must stay silent
  check('mutant: host only as a path segment (example.com/fonts.googleapis.com/x.css) → silent', fw('<link rel="stylesheet" href="https://example.com/fonts.googleapis.com/x.css">').length === 0);
  check('mutant: lookalike host (fonts.googleapis.com.example.org) → silent', fw('<link rel="stylesheet" href="https://fonts.googleapis.com.example.org/css">').length === 0);
  check('mutant: lookalike host (notfonts.gstatic.com) → silent', fw('<link rel="preconnect" href="https://notfonts.gstatic.com">').length === 0);
  check('mutant: an <a href> to the host is a hyperlink, not a font request → silent', P('<html lang=en><head><title>T</title></head><body><h1>h</h1><a href="https://fonts.googleapis.com/css2?family=Inter">fonts</a></body></html>').findings.every((x) => x.id !== 'external-webfont'));
  check('mutant: <link rel="canonical"> / rel="icon" at the host is not a webfont → silent', fw('<link rel="icon" href="https://fonts.gstatic.com/favicon.ico">').length === 0);
  check('mutant: @import commented out of the inline <style> → silent', fw(`<style>/* @import url('${GF}'); */ body{margin:0}</style>`).length === 0);
  check('mutant: the host named in plain text of a <style> comment/selector value → silent', fw('<style>.x::after{content:"fonts.googleapis.com"}</style>').length === 0);
  check('mutant: the link lives in a <template> (inert) → silent', fw(`<template><link rel="stylesheet" href="${GF}"></template>`).length === 0);
  check('mutant: a link in an HTML comment → silent', fw(`<!-- <link rel="stylesheet" href="${GF}"> -->`).length === 0);
  check('only a 2xx page is graded (a 404 short-circuits before this check)', !ids(P(`<html><head><link rel="stylesheet" href="${GF}"></head><body></body></html>`, { status: 404 }).findings).includes('external-webfont'));
}

console.log('\n# agent readiness (agent.mjs + the homepage entity) — absent → INFO, present but broken → WARN, adopted → OK');
const only = (fs, id) => [...new Set(sevOf(fs, id))].sort().join(',');   // the severities one id produced
{
  const links = parseLinkHeader('</sitemap-index.xml>; rel="sitemap", </llms.txt>; rel="describedby", </index.md>; rel="alternate"; type="text/markdown"');
  check('parseLinkHeader: three links, rel and type read', links.length === 3 && links[0].rel === 'sitemap' && links[2].type === 'text/markdown', JSON.stringify(links));
  const HOME = '<html><head><link rel="alternate" type="text/markdown" href="/index.md"><link rel="modulepreload" href="/_astro/entry.js"><script src="https://cdn.other.test/x.js"></script></head><body><script src="/_astro/a.js"></script><form toolname="search_products" tooldescription="Search the catalog"></form></body></html>';
  check('no Link header → INFO agent-link-headers', only(analyzeAgentHome({ finalUrl: 'https://e.test/', headers: {}, html: '<html></html>' }).findings, 'agent-link-headers') === SEV.INFO);
  const h = analyzeAgentHome({ finalUrl: 'https://e.test/', headers: { link: '</llms.txt>; rel="describedby"' }, html: HOME });
  check('a Link header → OK agent-link-headers', only(h.findings, 'agent-link-headers') === SEV.OK);
  const wpLink = analyzeAgentHome({ finalUrl: 'https://e.test/', headers: { link: '<https://e.test/wp-json/>; rel="https://api.w.org/", <https://e.test/?p=1>; rel=shortlink' }, html: HOME });
  check("WordPress's REST-discovery and shortlink Link headers alone → INFO, never adopted", only(wpLink.findings, 'agent-link-headers') === SEV.INFO && wpLink.findings.some((x) => x.id === 'agent-link-headers' && /carries only https:\/\/api\.w\.org\/, shortlink — none an agent follows/.test(x.msg)), JSON.stringify(wpLink.findings.filter((x) => x.id === 'agent-link-headers')));
  check('a language alternate alone → INFO', only(analyzeAgentHome({ finalUrl: 'https://e.test/', headers: { link: '</en/>; rel="alternate"; hreflang="en"' }, html: HOME }).findings, 'agent-link-headers') === SEV.INFO);
  const mdLink = analyzeAgentHome({ finalUrl: 'https://e.test/', headers: { link: '<https://e.test/wp-json/>; rel="https://api.w.org/", </index.md>; rel="alternate"; type="text/markdown", </x>; rel="preload describedby"' }, html: HOME });
  check('the Markdown alternate and a space-separated rel list count; the REST link beside them is not listed', only(mdLink.findings, 'agent-link-headers') === SEV.OK && mdLink.findings.some((x) => x.id === 'agent-link-headers' && x.msg === 'Link: header advertises alternate (text/markdown), describedby'), JSON.stringify(mdLink.findings.filter((x) => x.id === 'agent-link-headers')));
  check('the Markdown alternate is read from <link rel=alternate type=text/markdown>', h.mdAlternate === '/index.md', h.mdAlternate);
  check('bundles: same-origin <script src> + modulepreload, never another origin', JSON.stringify(h.scripts) === JSON.stringify(['https://e.test/_astro/a.js', 'https://e.test/_astro/entry.js']), JSON.stringify(h.scripts));
  check('no tools → INFO agent-webmcp', only(analyzeWebmcp({ bundles: [{ url: 'u', body: 'console.log(1)' }] }), 'agent-webmcp') === SEV.INFO);
  check('a toolname form → OK agent-webmcp', h.toolForms === 1 && only(analyzeWebmcp({ toolForms: h.toolForms }), 'agent-webmcp') === SEV.OK);
  check('registerTool in a same-origin bundle → OK agent-webmcp', only(analyzeWebmcp({ bundles: [{ url: 'u', body: 'document.modelContext.registerTool({name:"search_products"})' }] }), 'agent-webmcp') === SEV.OK);
  check('mutant: modelContext feature-tested but no tool registered → still INFO', only(analyzeWebmcp({ bundles: [{ url: 'u', body: 'if (navigator.modelContext) {}' }] }), 'agent-webmcp') === SEV.INFO);
}
{
  const MD = '# Fixture shop\n\nA lighting shop. Products, categories and shipping, in Markdown for agents.\n';
  const neg = (status, headers, body) => analyzeMarkdownNegotiation({ status, headers, body });
  check('HTML answer to Accept: text/markdown → INFO agent-markdown', only(neg(200, { 'content-type': 'text/html; charset=utf-8' }, '<!doctype html><html>'), 'agent-markdown') === SEV.INFO);
  check('a non-2xx answer → INFO agent-markdown, even one labelled text/markdown', only(neg(406, {}, ''), 'agent-markdown') === SEV.INFO && only(neg(404, { 'content-type': 'text/markdown', vary: 'Accept' }, MD), 'agent-markdown') === SEV.INFO);
  check('text/markdown + Vary: Accept + a Markdown body → OK', only(neg(200, { 'content-type': 'text/markdown; charset=utf-8', vary: 'Accept-Encoding, Accept' }, MD), 'agent-markdown') === SEV.OK);
  check('negotiated without Vary: Accept → WARN (a shared cache serves the Markdown to browsers)', only(neg(200, { 'content-type': 'text/markdown' }, MD), 'agent-markdown') === SEV.WARN);
  check('mutant: Vary: Accept-Encoding alone is not Vary: Accept → WARN', only(neg(200, { 'content-type': 'text/markdown', vary: 'Accept-Encoding' }, MD), 'agent-markdown') === SEV.WARN);
  // the HTML body is longer than the nearly-empty floor, so only the HTML test can turn it WARN
  check('text/markdown over an HTML body → WARN', only(neg(200, { 'content-type': 'text/markdown', vary: 'Accept' }, `<!doctype html><html><body><p>${'A real page body. '.repeat(5)}</p></body></html>`), 'agent-markdown') === SEV.WARN);
  check('text/markdown, nearly empty → WARN', only(neg(200, { 'content-type': 'text/markdown', vary: 'Accept' }, '# x'), 'agent-markdown') === SEV.WARN);
  const p404 = (status, headers, body, adopted) => analyzeMarkdown404({ status, headers, body }, { adopted });
  check('a nonexistent path answering 200 → WARN soft-404, adopted or not', only(p404(200, {}, '<html>', false), 'agent-markdown-404') === SEV.WARN && only(p404(200, {}, '<html>', true), 'agent-markdown-404') === SEV.WARN);
  check('not adopted + a real 404 → nothing graded', p404(404, { 'content-type': 'text/html' }, '<html>', false).length === 0);
  check('adopted + an HTML 404 → INFO', only(p404(404, { 'content-type': 'text/html' }, '<!doctype html><html>', true), 'agent-markdown-404') === SEV.INFO);
  check('adopted + a Markdown 404 → OK', only(p404(404, { 'content-type': 'text/markdown' }, '# Not found\n\nThe site map is at /llms.txt.', true), 'agent-markdown-404') === SEV.OK);
}
{
  check('no Content-Signal → INFO', only(analyzeContentSignal('User-agent: *\nAllow: /\n'), 'agent-content-signal') === SEV.INFO);
  check('Content-Signal: search=yes, ai-input=yes, ai-train=no → OK', only(analyzeContentSignal('User-agent: *\nContent-Signal: search=yes, ai-input=yes, ai-train=no\nAllow: /\n'), 'agent-content-signal') === SEV.OK);
  check('a value outside yes/no → WARN', only(analyzeContentSignal('Content-Signal: ai-train=maybe'), 'agent-content-signal') === SEV.WARN);
  check('an unknown key → WARN', only(analyzeContentSignal('Content-Signal: ai-foo=yes'), 'agent-content-signal') === SEV.WARN);
  check('mutant: a commented-out Content-Signal declares nothing → INFO', only(analyzeContentSignal('# Content-Signal: search=yes\nUser-agent: *\n'), 'agent-content-signal') === SEV.INFO);
  check('a trailing comment is not part of the signal → OK', only(analyzeContentSignal('Content-Signal: search=yes, ai-train=no # the owner\'s call\n'), 'agent-content-signal') === SEV.OK);
  check('llms.txt "## When to use (for AI agents)" → OK', only(analyzeLlmsGuidance({ status: 200, body: '# S\n\n> s\n\n## When to use (for AI agents)\n- buying lamps\n' }), 'agent-llms-guidance') === SEV.OK);
  check('llms.txt without it → INFO', only(analyzeLlmsGuidance({ status: 200, body: '# S\n\n## Docs\n- [a](https://e/a)\n' }), 'agent-llms-guidance') === SEV.INFO);
  check('mutant: the phrase in prose, not a ## heading → INFO', only(analyzeLlmsGuidance({ status: 200, body: '# S\n\nWhen to use this site: always.\n' }), 'agent-llms-guidance') === SEV.INFO);
  check('no llms.txt → nothing here (llms-txt already reports it)', analyzeLlmsGuidance({ status: 404, body: '' }).length === 0);
}
{
  const SKILL = Buffer.from('---\nname: product-finder\ndescription: Find a lamp by room, socket and price.\n---\n# Product finder\n');
  const entry = { name: 'product-finder', type: 'skill-md', description: 'Find a lamp.', url: '/.well-known/agent-skills/product-finder/SKILL.md', digest: `sha256:${sha256hex(SKILL)}` };
  const index = (skills) => ({ status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ $schema: 'https://schemas.agentskills.io/discovery/0.2.0/schema.json', skills }) });
  const grade = (idx, art) => { const p = parseSkillsIndex(idx); return [...p.findings, ...gradeSkillArtifacts(p.entries.map((e) => ({ ...e, ...art })), p.findings)]; };
  const served = { status: 200, headers: { 'content-type': 'text/markdown; charset=utf-8' }, bytes: SKILL };
  check('no index (404) → INFO agent-skills-index', only(parseSkillsIndex({ status: 404 }).findings, 'agent-skills-index') === SEV.INFO);
  check('an index + a SKILL.md whose bytes match its digest → OK', only(grade(index([entry]), served), 'agent-skills-index') === SEV.OK);
  check('a digest that does not match the bytes served → WARN', only(grade(index([entry]), { ...served, bytes: Buffer.concat([SKILL, Buffer.from('\n')]) }), 'agent-skills-index') === SEV.WARN);
  check('index soft-404 (HTML with a 200) → WARN naming the soft-404', parseSkillsIndex({ status: 200, headers: { 'content-type': 'text/html' }, body: '<!doctype html><html>' }).findings.some((x) => x.sev === SEV.WARN && /soft-404/.test(x.msg)));
  check('an index that is not JSON → WARN', only(parseSkillsIndex({ status: 200, headers: { 'content-type': 'application/json' }, body: '{nope' }).findings, 'agent-skills-index') === SEV.WARN);
  check('an index served as text/plain → WARN', sevOf(grade({ ...index([entry]), headers: { 'content-type': 'text/plain' } }, served), 'agent-skills-index').includes(SEV.WARN));
  check('a skill name that is not lowercase-kebab → WARN', sevOf(grade(index([{ ...entry, name: 'Product_Finder' }]), served), 'agent-skills-index').includes(SEV.WARN));
  check('a SKILL.md served as text/html → WARN', sevOf(grade(index([entry]), { ...served, headers: { 'content-type': 'text/html' } }), 'agent-skills-index').includes(SEV.WARN));
  check('a listed SKILL.md that 404s → WARN', sevOf(grade(index([entry]), { ...served, status: 404 }), 'agent-skills-index').includes(SEV.WARN));
  check('a skill on another host → INFO only (never fetched, so never claimed verified)', only(grade(index([entry]), { offSite: true }), 'agent-skills-index') === SEV.INFO);
  check('an index that lists no skills → WARN', only(parseSkillsIndex(index([])).findings, 'agent-skills-index') === SEV.WARN);
}
{
  const CAT = (entries) => ({ status: 200, headers: { 'content-type': 'application/json' }, body: JSON.stringify({ specVersion: '0.91', host: 'e.test', entries }) });
  const e = { identifier: 'urn:air:e.test:skill:product-finder', displayName: 'Product finder', type: 'application/ai-skill+md', url: 'https://e.test/.well-known/agent-skills/product-finder/SKILL.md' };
  const gone = { status: 404, headers: {}, body: '' };
  check('no catalog under either name → INFO agent-ard', only(analyzeArd(gone, gone, 'e.test'), 'agent-ard') === SEV.INFO);
  check('a catalog under both names → OK', only(analyzeArd(CAT([e]), CAT([e]), 'e.test'), 'agent-ard') === SEV.OK);
  check('ard.json only → OK + INFO for the missing alias', only(analyzeArd(CAT([e]), gone, 'e.test'), 'agent-ard') === 'info,ok');
  check('a www host against an apex identifier → the same site, OK', only(analyzeArd(CAT([e]), CAT([e]), 'www.e.test'), 'agent-ard') === SEV.OK);
  check('an identifier on another domain → WARN', sevOf(analyzeArd(CAT([{ ...e, identifier: 'urn:air:other.test:skill:x' }]), CAT([e]), 'e.test'), 'agent-ard').includes(SEV.WARN));
  check('an entry with both url and data → WARN', sevOf(analyzeArd(CAT([{ ...e, data: {} }]), CAT([e]), 'e.test'), 'agent-ard').includes(SEV.WARN));
  check('catalog soft-404 (HTML with a 200) → WARN', only(analyzeArd({ status: 200, headers: {}, body: '<!doctype html><html>' }, gone, 'e.test'), 'agent-ard') === SEV.WARN);
}
{
  const real = `<html><body><main><h1>About</h1><p>${'Real content about the business. '.repeat(20)}</p></main></body></html>`;
  const pages = (over = {}) => ['/about', '/contact', '/privacy'].map((p) => ({ path: p, status: 200, finalUrl: `https://e.test${p}`, html: real, offSite: false, ...(over[p] || {}) }));
  check('three real trust pages → OK', only(analyzeTrustPages(pages()), 'agent-trust-pages') === SEV.OK);
  check('one 404 → INFO naming it', only(analyzeTrustPages(pages({ '/privacy': { status: 404 } })), 'agent-trust-pages') === SEV.INFO && analyzeTrustPages(pages({ '/privacy': { status: 404 } }))[0].msg.includes('/privacy'));
  check('mutant: a page whose length is all nav/footer chrome is thin → INFO', only(analyzeTrustPages(pages({ '/about': { html: `<html><body><nav>${'menu '.repeat(200)}</nav><p>short</p><footer>${'footer '.repeat(200)}</footer></body></html>` } })), 'agent-trust-pages') === SEV.INFO);
  check('a redirect to another host does not count → INFO', only(analyzeTrustPages(pages({ '/contact': { offSite: true } })), 'agent-trust-pages') === SEV.INFO);
  check('a sitemap without lastmod → WARN sitemap-lastmod', only(analyzeSitemapLastmod('<urlset><url><loc>https://e/</loc></url></urlset>'), 'sitemap-lastmod') === SEV.WARN);
  check('a sitemap with lastmod → OK', only(analyzeSitemapLastmod('<urlset><url><loc>https://e/</loc><lastmod>2026-10-08</lastmod></url></urlset>'), 'sitemap-lastmod') === SEV.OK);
  check('a sitemap index (no <url>) → nothing graded here', analyzeSitemapLastmod('<sitemapindex><sitemap><loc>x</loc></sitemap></sitemapindex>').length === 0);
}
{
  const home = (graph) => P(HEAD(`<script type="application/ld+json">${JSON.stringify({ '@context': 'https://schema.org', '@graph': graph })}</script>`), { url: 'https://example.com/', finalUrl: 'https://example.com/' }).findings;
  const org = { '@type': 'Organization', name: 'B', sameAs: ['https://x.test/b'] };
  check('a homepage Organization without description → WARN entity-fields', sevOf(home([org]), 'entity-fields').includes(SEV.WARN));
  check('…without address and contactPoint → one INFO entity-fields naming both', home([org]).filter((x) => x.id === 'entity-fields' && x.sev === SEV.INFO && /address/.test(x.msg) && /contactPoint/.test(x.msg)).length === 1);
  check('a telephone counts as contact', !ids(home([{ ...org, description: 'd', telephone: '+30 210 000 0000', address: { '@type': 'PostalAddress' } }, { '@type': 'ItemList' }])).includes('entity-fields'));
  check('a Person site is never asked for an address or a contactPoint', !ids(home([{ '@type': 'Person', name: 'P', description: 'd', sameAs: ['https://x.test/p'] }])).includes('entity-fields'));
  check('a split graph: the address and phone on a LocalBusiness next to the Organization count', !ids(home([{ ...org, description: 'd' }, { '@type': 'LocalBusiness', name: 'B shop', telephone: '+30 210 000 0000', address: { '@type': 'PostalAddress' } }, { '@type': 'ItemList' }])).includes('entity-fields'));
  check('…but an Organization next to an author Person is still asked for them', home([{ ...org, description: 'd' }, { '@type': 'Person', name: 'A' }, { '@type': 'ItemList' }]).some((x) => x.id === 'entity-fields' && x.sev === SEV.INFO));
  check('entity + WebSite only → INFO homepage-type-breadth', only(home([{ ...org, description: 'd' }, { '@type': 'WebSite' }]), 'homepage-type-breadth') === SEV.INFO);
  check('…an ItemList on the homepage clears it', !ids(home([{ ...org, description: 'd' }, { '@type': 'WebSite' }, { '@type': 'ItemList' }])).includes('homepage-type-breadth'));
  check('inner pages are not graded for entity fields', !ids(P(HEAD('<script type="application/ld+json">{"@type":"Organization","name":"B"}</script>')).findings).includes('entity-fields'));
}

console.log('\n# #16 — AEO promotion, bot lists, sitemap depth, UA probe, template sampling, JSON-LD fields');
{
  for (const id of ['search-engine-blocked', 'ai-crawler-allowlist', 'llms-txt', 'jsonld-type', 'entity-sameas', 'ai-ua-blocked', 'sitemap-lastmod', 'sitemap-url-status', 'duplicate-title', 'duplicate-meta', 'hreflang-reciprocity', 'canonical-resolve']) check(`${id} is promotable`, T1_CHECKS.has(id));
  const robots = (bot) => analyzeRobots({ status: 200, body: `User-agent: ${bot}\nDisallow: /\n\nUser-agent: *\nAllow: /\nSitemap: https://x.test/s.xml\n` }).findings;
  for (const bot of ['ChatGPT-User', 'Claude-User', 'Perplexity-User', 'MistralAI-User', 'DuckAssistBot', 'Applebot']) {
    check(`${bot} blocked is a WARN: it hides the site from an answer`, sevOf(robots(bot), 'ai-crawler-allowlist').join() === 'warn', JSON.stringify(robots(bot)));
  }
  for (const bot of ['GPTBot', 'ClaudeBot', 'Applebot-Extended']) check(`${bot} blocked stays an INFO: a policy choice`, sevOf(robots(bot), 'ai-crawler-allowlist').join() === 'info');

  check('spreadSample: first and last in, evenly', spreadSample([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 3).join() === '0,5,10');
  check('…a short list whole, 0 nothing, 1 the first', spreadSample([1, 2], 5).join() === '1,2' && spreadSample([1, 2], 0).length === 0 && spreadSample([1, 2, 3], 1).join() === '1');
  const set = (n, stamp) => `<urlset>${Array.from({ length: n }, (_, i) => `<url><loc>https://x.test/${i}</loc>${stamp(i)}</url>`).join('')}</urlset>`;
  check('sitemap-lastmod: none is a WARN', sevOf(analyzeSitemapLastmod(set(5, () => '')), 'sitemap-lastmod').join() === 'warn');
  check('…at the threshold, OK; one under, a WARN', sevOf(analyzeSitemapLastmod(set(5, (i) => (i < 4 ? '<lastmod>2026-10-01</lastmod>' : ''))), 'sitemap-lastmod').join() === 'ok'
    && sevOf(analyzeSitemapLastmod(set(5, (i) => (i < 3 ? '<lastmod>2026-10-01</lastmod>' : ''))), 'sitemap-lastmod').join() === 'warn');
  check('…an invalid date does not count; a full W3C datetime does', sevOf(analyzeSitemapLastmod(set(2, () => '<lastmod>yesterday</lastmod>')), 'sitemap-lastmod').join() === 'warn'
    && sevOf(analyzeSitemapLastmod(set(2, () => '<lastmod>2026/10/01</lastmod>')), 'sitemap-lastmod').join() === 'warn'
    && sevOf(analyzeSitemapLastmod(set(2, () => '<lastmod>2026-10-01T10:00:00+03:00</lastmod>')), 'sitemap-lastmod').join() === 'ok');
  check('…several urlsets count as one; no entry is no finding', sevOf(analyzeSitemapLastmod([set(4, () => '<lastmod>2026-10-01</lastmod>'), set(1, () => '')]), 'sitemap-lastmod').join() === 'ok' && analyzeSitemapLastmod('').length === 0);

  check('ai-ua-probe: a bot refused where the default is served is a WARN naming it', analyzeAiUaProbe({ status: 200 }, [{ bot: 'GPTBot', status: 403 }, { bot: 'ClaudeBot', status: 200 }]).map((x) => `${x.sev}:${/GPTBot/.test(x.msg)}`).join() === 'warn:true');
  check('…a redirect is not a refusal; no mismatch is OK', analyzeAiUaProbe({ status: 200 }, [{ bot: 'GPTBot', status: 301 }])[0].sev === SEV.OK);
  check('…a refused baseline proves nothing, an INFO', analyzeAiUaProbe({ status: 403 }, [{ bot: 'GPTBot', status: 403 }])[0].sev === SEV.INFO);

  const us = ['/product/a', '/product/b', '/product/c', '/blog/x', '/', '/jobs/1'].map((p) => `https://x.test${p}`);
  check('samplePerTemplate: one per first segment, every group in', samplePerTemplate(us, 1).groups === 4 && samplePerTemplate(us, 1).urls.length === 4);
  check('…K per group, round-robin so a cut keeps every template', samplePerTemplate(us, 2).urls.slice(0, 4).map((u) => templateOf(u)).join() === 'product,blog,/,jobs');
  const map = parseTemplateMap('^/(product|shop)/ -> catalog\n([bad -> x\nno arrow');
  check('parseTemplateMap: a rule, and what it could not use handed back', map.rules.length === 1 && map.bad.length === 2 && templateOf('https://x.test/shop/1', map.rules) === 'catalog' && templateOf('https://x.test/blog/1', map.rules) === 'blog');

  const ld = (o) => `<script type="application/ld+json">${JSON.stringify({ '@context': 'https://schema.org', ...o })}</script>`;
  const fields = (o) => analyzePage({ requestUrl: 'https://example.com/page/', finalUrl: 'https://example.com/page/', status: 200, headers: {}, html: `<!doctype html><html lang="en"><head><title>A page with a title</title>${ld(o)}</head><body><h1>x</h1></body></html>` }).findings.filter((x) => x.id === 'jsonld-fields').map((x) => x.msg).join(' | ');
  check('JobPosting: each required field, location either way', /title, description, datePosted, hiringOrganization, validThrough, jobLocation\/jobLocationType/.test(fields({ '@type': 'JobPosting' }))
    && fields({ '@type': 'JobPosting', title: 't', description: 'd', datePosted: 'x', hiringOrganization: {}, validThrough: 'y', jobLocationType: 'TELECOMMUTE' }) === '');
  check('LocalBusiness and Store', /LocalBusiness JSON-LD missing address, telephone/.test(fields({ '@type': 'LocalBusiness', name: 'n' })) && /Store JSON-LD missing name, address, telephone/.test(fields({ '@type': 'Store' })));
  check('Organization, WebSite, ItemList', /Organization JSON-LD missing logo/.test(fields({ '@type': 'Organization', name: 'n', url: 'u' })) && /WebSite JSON-LD missing url/.test(fields({ '@type': 'WebSite', name: 'n' })) && /ItemList JSON-LD missing itemListElement/.test(fields({ '@type': 'ItemList' })));
  check('a standalone Offer', /Offer missing price/.test(fields({ '@type': 'Offer' })) && /Offer missing priceCurrency/.test(fields({ '@type': 'Offer', price: 1 })) && fields({ '@type': 'Offer', price: 1, priceCurrency: 'EUR' }) === '');
}

console.log('\n# Greek paths and pages, max-image-preview:none, null in valid JSON');
{
  const TYPED = '<script type="application/ld+json">{"@type":"WebPage"}</script>';   // a page type is inferred only beside JSON-LD
  const page = (p, extra = TYPED, html) => P(html || HEAD(extra), { url: `https://example.com${encodeURI(p)}` });
  for (const [p, want] of [['/προϊόν/λάμπα/', 'product'], ['/κατηγορία/φωτισμός/', 'listing'], ['/el/νέα/άρθρο/', 'article'], ['/ΕΠΙΚΟΙΝΩΝΊΑ/', 'contact'], ['/επικοινωνια', 'contact'], ['/νέαση/χ/', 'generic'], ['/product/lamp/', 'product']]) check(`page type of ${p} → ${want}`, page(p).pageType === want, page(p).pageType);
  check('a path with a broken escape is read as it stands', P(HEAD(TYPED), { url: 'https://example.com/contact/%E0%A4%A' }).pageType === 'contact');
  const { rules } = parseTemplateMap('^/προϊόν/ -> product\n^/%CE%BD -> raw');
  check('template-map: a Greek pattern matches the encoded path, an encoded one still does', templateOf(`https://e.test${encodeURI('/προϊόν/x/')}`, rules) === 'product' && templateOf(`https://e.test${encodeURI('/νέα/')}`, rules) === 'raw');
  const soft = (t) => ids(page('/x/', '', HEAD().replace(/<title>.*?<\/title>/, `<title>${t}</title>`)).findings).includes('soft-404');
  check('soft-404: the Greek text, any case and accents; not a longer word or number', soft('Η σελίδα δεν βρέθηκε — Brand') && soft('Η ΣΕΛΙΔΑ ΔΕΝ ΒΡΕΘΗΚΕ') && soft('404') && !soft('Λάμπα 4040') && !soft('ρ404ρ'));
  const robotsOf = (content, headers = {}) => P(HEAD(`<meta name="robots" content="${content}">`), { headers }).noindex;
  check('max-image-preview:none is not noindex', !robotsOf('index, follow, max-image-preview:none, max-snippet:-1') && !robotsOf('', { 'x-robots-tag': 'max-image-preview: none' }));
  check('…noindex and none beside it still are', robotsOf('max-image-preview:none, noindex') && robotsOf('none, max-image-preview:large') && robotsOf('', { 'x-robots-tag': 'none' }));

  const survives = (fn) => { try { fn(); return true; } catch (e) { return e.message; } };
  const ld = (o) => survives(() => page('/x/', `<script type="application/ld+json">${JSON.stringify(o)}</script>`));
  for (const [name, o] of [['offers:[null]', { '@type': 'Product', offers: [null] }], ['itemListElement:[null]', { '@type': 'BreadcrumbList', itemListElement: [null, null] }], ['mainEntity:[null]', { '@type': 'FAQPage', mainEntity: [null] }], ['@type:"constructor"', { '@type': 'constructor' }], ['null', null]]) check(`JSON-LD ${name} is graded, not a crash`, ld(o) === true, ld(o));
  const NULL = { status: 200, headers: { 'content-type': 'application/json' }, body: 'null' };
  check('an ARD catalog or a skills index holding `null` is a WARN, not a crash', survives(() => {
    if (!sevOf(analyzeArd(NULL, NULL, 'e.test'), 'agent-ard').includes(SEV.WARN) || !sevOf(parseSkillsIndex(NULL).findings, 'agent-skills-index').includes(SEV.WARN)) throw new Error('no WARN');
  }) === true);
  const refused = [403, 429, 503].map((status) => analyzeRedirects([{ label: 'http', host: 'e', variant: 'http://e/', chain: [{ url: 'http://e/', status }] }]));
  check('a refused http probe is an INFO, never redirect-consistency', refused.every((r) => r.length === 1 && r[0].id === 'redirect-probe' && r[0].sev === SEV.INFO) && !T1_CHECKS.has('redirect-probe'), JSON.stringify(refused[0]));
}

console.log('\n# net.mjs — a redirect chain as a browser walks it');
{
  const seen = [];
  const GREEK = '/\u03c3\u03b5\u03bb\u03af\u03b4\u03b1/';
  const site = createServer((req, res) => {
    const cookie = req.headers.cookie || '';
    seen.push({ host: req.headers.host.split(':')[0], at: decodeURI(req.url), cookie });
    const go = (location, ...set) => { res.writeHead(302, { location, ...(set.length ? { 'set-cookie': set } : {}) }); res.end(); };
    if (req.url === '/challenge') return /pass=1/.test(cookie) ? res.end('the page') : go('/challenge', 'pass=1; Path=/; HttpOnly', 'old=1; Max-Age=0');
    if (req.url === '/never') return go('/never', `turn=${seen.length}; Path=/`);
    if (req.url === '/loop') return go('/loop');
    if (req.url === '/hop') return go(`http://localhost:${site.address().port}/over`, 'mine=1');
    if (req.url === '/over') return go('/end', 'theirs=1', 'gone=1');
    if (req.url === '/end') return go('/last', 'gone=; Expires=Thu, 01 Jan 1970 00:00:00 GMT');
    // The path's UTF-8 bytes as they are, which is how a site that does not escape them answers.
    if (req.url === '/to-greek') return go(Buffer.from(GREEK, 'utf8').toString('latin1'));
    return res.end(decodeURI(req.url));
  });
  await new Promise((r) => site.listen(0, r));
  const at = `http://127.0.0.1:${site.address().port}`;
  const walk = async (from, headers = {}) => { seen.length = 0; return retryOnce(() => followFetch(at + from, () => headers)); };
  try {
    const passed = await walk('/challenge', { cookie: 'own=1' });
    check('a challenge that redirects to itself until its cookie returns ends on the page', passed.status === 200 && passed.body === 'the page' && seen.length === 2, JSON.stringify([passed, seen]));
    check('...the caller\'s own cookie kept beside it, an expired one not sent', seen[1]?.cookie === 'own=1; pass=1', JSON.stringify(seen));
    const never = await walk('/never');
    check('one that sets a new cookie at every turn is an error, asked for once: nobody saw the page', /sets a new cookie at every turn/.test(never.error || '') && seen.length === 6, JSON.stringify([never, seen.length]));
    const loop = await walk('/loop');
    check('a loop with no cookie is the site\'s answer: its 302', !loop.error && loop.status === 302 && loop.redirectFault === 'a redirect loop', JSON.stringify(loop));
    await walk('/hop');
    check('a cookie goes back to the host that set it and to no other, and not once it is withdrawn', JSON.stringify(seen.map((s) => `${s.host}${s.at} ${s.cookie}`)) === JSON.stringify(['127.0.0.1/hop ', 'localhost/over ', 'localhost/end theirs=1; gone=1', 'localhost/last theirs=1']), JSON.stringify(seen));
    const greek = await walk('/to-greek');
    check('a Location in raw UTF-8 leads where a browser goes', greek.status === 200 && seen[1]?.at === GREEK, JSON.stringify(seen));
  } finally { site.closeAllConnections(); site.close(); }

  const bad = [];
  check('a token with a line break is named without its value, and is not sent', readToken('verify-token', 'sek\nret', bad) === '' && bad.length === 1 && bad[0].name === 'verify-token' && !/sek|ret/.test(JSON.stringify(bad)), JSON.stringify(bad));
  check('...one with spaces around it is trimmed, in silence', readToken('verify-token', ' t0k \n', bad) === 't0k' && bad.length === 1);
}

console.log('\n# sitemap.mjs — a sitemap nobody could read, and one that lists nothing');
{
  const doc = (tag, ...locs) => ({ status: 200, body: `<${tag}>${locs.map((l) => `<loc>${l}</loc>`).join('')}</${tag}>` });
  const index = doc('sitemapindex', '/a.xml', '/b.xml');
  const CASES = [
    ...[401, 403, 408, 425, 429, 500, 503].map((status) => [`HTTP ${status}`, { '/': { status, body: '' } }, true]),
    ['a failed fetch', { '/': { error: 'timed out' } }, true],
    ...[404, 410, 302].map((status) => [`HTTP ${status}`, { '/': { status, body: '' } }, false]),
    ['a page that is no sitemap', { '/': { status: 200, body: '<html></html>' } }, false],
    ['an empty urlset', { '/': doc('urlset') }, false],
    ['an index with no children', { '/': doc('sitemapindex') }, false],
    ['an index none of whose children could be read', { '/': index, '/a.xml': { status: 503, body: '' }, '/b.xml': { error: 'timed out' } }, true],
    ['...one of them read, and empty', { '/': index, '/a.xml': { status: 503, body: '' }, '/b.xml': doc('urlset') }, false],
    ['...one of them missing', { '/': index, '/a.xml': { status: 503, body: '' }, '/b.xml': { status: 404, body: '' } }, false],
  ];
  const got = await Promise.all(CASES.map(([, routes]) => expandSitemap('/', async (u) => routes[u])));
  CASES.forEach(([name, , unread], i) => check(`${name}: no page, ${unread ? 'and nobody read it' : 'and that is its content'}`, !!got[i].dead && got[i].unread === unread && got[i].urls.length === 0, JSON.stringify(got[i])));
}

console.log('\n# net.mjs and sitemap.mjs are one file each, restated');
for (const [file, other] of [['net.mjs', 'contract-check'], ['net.mjs', 'form-protection'], ['sitemap.mjs', 'form-protection']]) {
  const read = (p) => { try { return fs.readFileSync(fileURLToPath(new URL(p, import.meta.url)), 'utf8'); } catch { return null; } };
  const theirs = read(`../../${other}/scripts/${file}`);
  check(`${file} is byte for byte ${other}'s`, theirs !== null && theirs === read(`./${file}`));
}

console.log('\n# severity-tier contract');
check('T0 core is exactly {http-200,title-present,h1-present}', [...T0_CHECKS].sort().join(',') === 'h1-present,http-200,title-present');
check('promotable T1 set excludes T0 ids', ![...T0_CHECKS].some((c) => T1_CHECKS.has(c)));
check('noindex is promotable (T1), title-length is not', T1_CHECKS.has('noindex') && !T1_CHECKS.has('title-length'));
check('external-webfont is promotable T1 and never a T0 (default WARN)', T1_CHECKS.has('external-webfont') && !T0_CHECKS.has('external-webfont'));
check('the four agent WARNs are promotable T1', ['agent-markdown', 'agent-skills-index', 'agent-ard', 'agent-content-signal'].every((c) => T1_CHECKS.has(c) && !T0_CHECKS.has(c)));
check('the other agent ids stay advisory (never promotable)', ['agent-link-headers', 'agent-webmcp', 'agent-llms-guidance', 'agent-trust-pages', 'agent-markdown-404', 'entity-fields', 'homepage-type-breadth'].every((c) => !T1_CHECKS.has(c)));
{
  // the promise behind promoting them: a site that adopted NONE of the four yields only INFO under their ids
  const absent = [
    ...analyzeMarkdownNegotiation({ status: 200, headers: { 'content-type': 'text/html' }, body: '<!doctype html><html>' }),
    ...analyzeContentSignal('User-agent: *\nAllow: /\n'),
    ...parseSkillsIndex({ status: 404 }).findings,
    ...analyzeArd({ status: 404 }, { status: 404 }, 'e.test'),
  ];
  check('a site that adopted none of the four: four INFOs, so promoting them blocks nothing', absent.length === 4 && absent.every((x) => x.sev === SEV.INFO), JSON.stringify(absent.map((x) => `${x.id}:${x.sev}`)));
}

console.log('\n# report + annotation encoding (pure)');
{
  check('safe() strips CR/LF and markdown-structural chars, caps length', safe('a\r\n`|<b>[c]', 5) === 'a bc' && safe('x'.repeat(300)).length === 220, JSON.stringify(safe('a\r\n`|<b>[c]', 5)));
  check('escapeData encodes % CR LF', escapeData('a%b\r\nc') === 'a%25b%0D%0Ac');
  check('escapeProperty also encodes : and ,', escapeProperty('a:b,c%') === 'a%3Ab%2Cc%25');
  const x = { id: 'h1-present', sev: SEV.CRIT, msg: 'no <h1> on the page', where: 'https://example.com/a/' };
  check('annotation = title + `<check> at <url>`, no file=/line= (a URL is not a repo file)', annotation(x) === '::error title=seo-aeo h1-present::h1-present at https://example.com/a/', annotation(x));
  check('annotation never carries msg (page text stays in the report)', !annotation(x).includes('no <h1>'));
  check("annotation level is the caller's", annotation(x, 'warning').startsWith('::warning title=seo-aeo h1-present::'));
  check('no location → just the check id', annotation({ id: 'no-urls-resolved', sev: SEV.CRIT, where: '' }) === '::error title=seo-aeo no-urls-resolved::no-urls-resolved');
  // A hostile location stays ONE command: a line break would start a second one (stop-commands),
  // a raw % would be unescaped by the runner, and [ ] would let the legacy `##[cmd]` form in.
  const evil = annotation({ ...x, where: 'https://e.test/p%0A\n::stop-commands::tok\r##[error]x' });
  check('a hostile location stays ONE line', !/[\r\n]/.test(evil), JSON.stringify(evil));
  check('a hostile location cannot add a property (title is the only one)', /^::error title=seo-aeo h1-present::/.test(evil) && evil.split('::').length === 5, JSON.stringify(evil));
  check('…its % is escaped and its brackets are gone', evil.includes('p%250A') && !evil.includes('##['), JSON.stringify(evil));
  const many = Array.from({ length: 12 }, (_, i) => ({ ...x, where: `https://example.com/${i}/` }));
  const warnOnly = { id: 'noindex', sev: SEV.WARN, msg: 'm', where: 'https://example.com/w/' };
  const out = annotations([...many, warnOnly]);
  check("annotations: 10 CRITICALs (GitHub's per-step cap) + one overflow line", out.length === 11 && out.slice(0, 10).every((l) => l.startsWith('::error ')) && /^seo-aeo: 2 more critical/.test(out[10]), `got ${out.length}`);
  check('annotations: a WARN finding is never annotated', !out.some((l) => l.includes('noindex')) && annotations([warnOnly]).length === 0);
}

console.log("\n# the step summary's cut (pure)");
{
  // A report in check.mjs's grammar, each line labelled by hand: F fixed, P a parent, [rank, parent] a row.
  // The cut at a cap is then built here the long way — the largest k for which the fixed lines, the first
  // k rows (❌ first, report order within a rank) with their parents, a blank line and the longest note
  // (every row left out) fit — and fitReport must give exactly that, at every cap.
  const A = 'https://shop.example/a/', G = 'https://shop.example/γωνία/';
  const SPEC = [
    ['## 🔎 seo-aeo — SEO + AEO/GEO gate (JS-disabled crawler view)', 'F'], ['', 'F'],
    ['- mode: report-only (never blocks)', 'F'], ['- pages checked: 3', 'F'],
    ['- ⚠️ ignored `critical-checks` (not promotable T1 checks): `nope`', 'F'], ['', 'F'],
    ['### Pages', 'F'],
    [`- ❌ [${A}](${A})  \`HTTP 200\``, 'P'],
    ['  - ❌ `h1-present` — no h1 on the page', [0, 7]],
    ['  - ⚠️ `meta-description` — no meta description — Google will auto-generate the snippet', [1, 7]],
    ['  - ℹ️ `jsonld-present` — structured data uses Microdata/RDFa, not JSON-LD', [2, 7]],
    ['- ⚠️ https://shop.example/b/ — fetch failed (ECONNRESET) — infra issue, not a content defect', [1, -1]],
    [`- ✅ [${G}](${G})  \`HTTP 200\` · ↪ ${G}`, 'P'],
    ['  - ✅ title (24) · 1 h1 · canonical · indexable', [3, 12]],
    ['', 'F'], ['### Site files & hygiene', 'F'],
    ['**https://shop.example**', 'P'],
    ['  - ⚠️ `llms-txt` — no /llms.txt (AEO artifact: a markdown index that helps LLMs navigate the site)', [1, 16]],
    ['  - ❌ `robots-txt` — robots.txt not served as plain text (status 500)', [0, 16]],
    ['', 'F'], ['### Agent readiness', 'F'],
    ['_absent = ℹ️ (a roadmap item, never a defect) · present but broken = ⚠️_', 'F'],
    ['**https://shop.example**', 'P'],
    ['  - ℹ️ `agent-markdown` — homepage with Accept: text/markdown returned HTTP 404', [2, 22]],
    ['  - ✅ in place: `agent-link-headers`', [3, 22]],
    ['', 'F'], ['### Cross-page & canonical resolution', 'F'],
    ['  - ⚠️ `duplicate-title` — 2 pages share the same title: "Σπίτι"', [1, -1]],
    ['', 'F'], ['**critical: 2 · warnings: 3 · info: 2**', 'F'],
    ['report-only — 2 critical check(s) would BLOCK under `fail-on-critical: true`.', 'F'],
  ];
  const RUN = 'https://github.com/acme/site/actions/runs/33911783576';
  const lines = SPEC.map(([l]) => l);
  const whole = `${lines.join('\n')}\n`;
  const order = SPEC.map((_, i) => i).filter((i) => Array.isArray(SPEC[i][1])).sort((a, b) => SPEC[a][1][0] - SPEC[b][1][0] || a - b);
  const built = (k, n) => {
    const keep = new Set(SPEC.map((_, i) => i).filter((i) => SPEC[i][1] === 'F'));
    for (const i of order.slice(0, k)) { keep.add(i); if (SPEC[i][1][1] >= 0) keep.add(SPEC[i][1][1]); }
    return `${[...lines.filter((_, i) => keep.has(i)), '', `(truncated — ${n} more rows; the full report is in the run log: ${RUN})`].join('\n')}\n`;
  };
  const expect = (cap) => {
    if (Buffer.byteLength(whole) <= cap) return whole;
    let k = 0;
    while (k < order.length && Buffer.byteLength(built(k + 1, order.length)) <= cap) k++;
    return built(k, order.length - k);
  };
  const lo = Buffer.byteLength(built(0, order.length));
  const bad = [];
  for (let cap = lo - 3; cap <= Buffer.byteLength(whole) + 1; cap++) if (fitReport(lines, RUN, cap) !== expect(cap)) bad.push(cap);
  check(`fitReport at every cap from ${lo - 3} to ${Buffer.byteLength(whole) + 1} bytes is the cut built by hand`, bad.length === 0, `wrong at ${bad.slice(0, 5).join(', ')}`);
  const mid = fitReport(lines, RUN, Buffer.byteLength(built(4, order.length)));
  check('…a mid cut: the two ❌ rows with their page and origin, the first two ⚠️, the note counting the other 6',
    mid === built(4, order.length - 4) && mid.includes('`robots-txt`') && mid.includes('/b/ — fetch failed') && !mid.includes('`llms-txt`') && mid.endsWith(`(truncated — 6 more rows; the full report is in the run log: ${RUN})\n`), JSON.stringify(mid.slice(-300)));
  // A crash mid-report: no totals, the crash note last — kept where no row fits, so never a row.
  const crashed = [...lines.slice(0, 14), '- ❌ seo-aeo crashed: TypeError: x is not a function'];
  const one = `${[...lines.slice(0, 7), crashed[14], '', `(truncated — 5 more rows; the full report is in the run log: ${RUN})`].join('\n')}\n`;
  check('…a report cut short by a crash: the crash note is kept where no row fits', fitReport(crashed, RUN, Buffer.byteLength(one)) === one, JSON.stringify(fitReport(crashed, RUN, Buffer.byteLength(one))));
  const noRows = [lines[0], '', '- ❌ **no URLs resolved** — nothing to check', '', '**critical: 1 · warnings: 0**', 'x'.repeat(200)];
  check('…no row to cut: an over-cap report goes whole, with no note', fitReport(noRows, RUN, 100) === `${noRows.join('\n')}\n`);
}

console.log('\n# check.mjs end to end — the job log carries the report; CRITICALs annotate');
{
  // check.mjs runs a top-level IIFE, so it is exercised as a PROCESS against a local server. The
  // hostile page plants workflow commands where only check.mjs's safe() stands between them and the
  // start of a log line: html-lang and canonical-valid messages carry the raw attribute value.
  const HOSTILE = '<!doctype html><html lang="en&#10;::error title=forged::pwned-lang"><head><meta charset="utf-8">'
    + '<title>Hostile fixture page</title><link rel="canonical" href="rel&#10;::warning::pwned-canon"></head>'
    + '<body><main><p>no heading here</p></main></body></html>';
  const OK = (self) => '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
    + `<title>A clean fixture page</title><link rel="canonical" href="${self}">`
    + '<meta name="description" content="A perfectly reasonable meta description, long enough for a snippet and short enough to fit.">'
    + '</head><body><main><h1>Clean heading</h1></main></body></html>';
  const server = createServer((req, res) => {
    const base = `http://${req.headers.host}`;
    if (req.url === '/ok/') { res.writeHead(200, { 'content-type': 'text/html' }); res.end(OK(`${base}/ok/`)); return; }
    if (req.url === '/gfont/') { res.writeHead(200, { 'content-type': 'text/html' }); res.end(OK(`${base}/gfont/`).replace('</head>', '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter&display=swap"></head>')); return; }
    if (req.url === '/dup-a/' || req.url === '/dup-b/') { res.writeHead(200, { 'content-type': 'text/html' }); res.end(OK(`${base}${req.url}`)); return; }
    if (req.url === '/sm.xml') { res.writeHead(200, { 'content-type': 'application/xml' }); res.end(`<urlset>${['ok', 'dup-a', 'dup-b', 'blog/1', 'blog/2', 'gone-at-the-end'].map((p) => `<url><loc>${base}/${p}/</loc></url>`).join('')}</urlset>`); return; }
    if (req.url === '/robots.txt' && process.env.SEO_E2E_BLOCK) { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('User-agent: Googlebot\nDisallow: /\n'); return; }
    if (req.url === '/' && /GPTBot/.test(req.headers['user-agent'] || '')) { res.writeHead(403); res.end('no'); return; }
    if (req.url === '/hostile/') { res.writeHead(200, { 'content-type': 'text/html' }); res.end(HOSTILE); return; }
    if (req.url === '/empty-sitemap.xml') { res.writeHead(200, { 'content-type': 'application/xml' }); res.end('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>'); return; }
    // Pages the origin refuses: a WAF/auth challenge, a rate limit, a 5xx.
    const refused = { '/refused-403/': 403, '/refused-403-again/': 403, '/refused-429/': 429, '/refused-503/': 503 }[req.url];
    if (refused) { res.writeHead(refused, { 'content-type': 'text/html' }); res.end('<html><body>refused</body></html>'); return; }
    res.writeHead(404, { 'content-type': 'text/html' }); res.end('<html><head><title>404</title></head><body><h1>Not found</h1></body></html>');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const BASE = `http://127.0.0.1:${server.address().port}`;
  // A port nothing listens on: the fetch fails (connection refused), retried once as any network error is.
  const gone = createServer();
  await new Promise((r) => gone.listen(0, '127.0.0.1', r));
  const DEAD = `http://127.0.0.1:${gone.address().port}`;
  await new Promise((r) => gone.close(r));
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'seo-e2e-'));
  const summaryPath = path.join(tmp, 'summary.md');
  // MUST be async (spawn, not spawnSync): the fixture server lives in THIS process. The env is built
  // from scratch so a CI runner's own GITHUB_ACTIONS / GITHUB_STEP_SUMMARY never leak into a case.
  // `script`: a copy with a fault injected (H).
  const run = (extra, script = fileURLToPath(new URL('./check.mjs', import.meta.url))) => new Promise((resolve) => {
    try { fs.rmSync(summaryPath, { force: true }); } catch { /* fresh file per run */ }
    const child = spawn(process.execPath, [script], {
      env: { PATH: process.env.PATH, HOME: tmp, TMPDIR: tmp, ...extra }, stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '', stderr = '';
    child.stdout.on('data', (d) => { stdout += d; });
    child.stderr.on('data', (d) => { stderr += d; });
    const killer = setTimeout(() => child.kill('SIGKILL'), 120000);
    child.on('close', (status) => {
      clearTimeout(killer);
      const summary = fs.existsSync(summaryPath) && fs.statSync(summaryPath).isFile() ? fs.readFileSync(summaryPath, 'utf8') : '';
      resolve({ status, stdout, stderr, summary });
    });
  });
  // A line the runner would read as a command: `::` after leading whitespace, or `##[` anywhere.
  const commands = (text) => text.split('\n').filter((l) => /^\s*::/.test(l) || l.includes('##['));
  const why = (r) => `exit ${r.status}, ${r.stdout.length} B stdout, stderr ${JSON.stringify(r.stderr.split('\n').find((l) => l.trim()) || '')}`;
  // #16 end to end: a seeded defect warns by default, and a caller who promotes the id blocks on it.
  const d = await run({ URLS: `${BASE}/dup-a/ ${BASE}/dup-b/`, FAIL_ON_CRITICAL: 'true' });
  check('cross-page: duplicate-title is a finding, a WARN by default', d.status === 0 && d.stdout.includes('⚠️ `duplicate-title` — 2 pages share'), why(d));
  const dp = await run({ URLS: `${BASE}/dup-a/ ${BASE}/dup-b/`, FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: 'duplicate-title' });
  check('…promoted, it blocks', dp.status === 1 && dp.stdout.includes('❌ `duplicate-title`') && dp.stdout.includes('BLOCKED — 1 critical'), why(dp));
  const sm = await run({ SITEMAP_URL: `${BASE}/sm.xml`, URLS: `${BASE}/ok/`, MAX_URLS: '1', FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: 'llms-txt' });
  check('a promoted llms-txt blocks a site with none', sm.status === 1 && sm.stdout.includes('❌ `llms-txt`'), why(sm));
  check('urls beside a sitemap-url come first: max-urls: 1 leaves the page the caller named', sm.stdout.includes('pages checked: 1 ') && sm.stdout.includes(`[${BASE}/ok/]`), why(sm));
  const first = await run({ SITEMAP_URL: `${BASE}/sm.xml`, URLS: `${BASE}/hostile/`, MAX_URLS: '1' });
  check('…a page the sitemap does not list, too', first.stdout.includes(`[${BASE}/hostile/]`) && !first.stdout.includes(`[${BASE}/ok/]`), why(first));
  const noted = await run({ URLS: `# the pages we sell from ${BASE}/gone/\r\n${BASE}/ok/   # the front one\n\t# ${BASE}/hostile/`, MAX_URLS: '2' });
  check('a `# note` in urls is no page, wherever its line starts', noted.stdout.includes('pages checked: 1\n') && noted.stdout.includes(`[${BASE}/ok/]`) && !/Invalid URL|\/gone\/|\/hostile\//.test(noted.stdout), why(noted));
  const uaOff = await run({ URLS: `${BASE}/ok/` });
  check('ai-ua-probe is opt-in', !uaOff.stdout.includes('ai-ua-blocked'), why(uaOff));
  const ua = await run({ URLS: `${BASE}/ok/`, AI_UA_PROBE: 'true', FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: 'ai-ua-blocked' });
  check('ai-ua-probe: GPTBot refused on / is named; promoted, it blocks', ua.status === 1 && ua.stdout.includes('GPTBot gets HTTP 403'), why(ua));
  const tpl = await run({ SITEMAP_URL: `${BASE}/sm.xml`, SAMPLE_PER_TEMPLATE: '1' });
  check('sample-per-template: the report says so, and reaches a page past the front of the sitemap', tpl.stdout.includes('per template across 5 template(s)') && tpl.stdout.includes('pages checked: 5') && tpl.stdout.includes('/gone-at-the-end/'), why(tpl));
  const HEADER = '## 🔎 seo-aeo';
  const once = (r) => r.stdout.split(HEADER).length === 2 && !r.stdout.includes('crashed');
  const URLS = `${BASE}/gone/ ${BASE}/hostile/ ${BASE}/ok/`;
  const expected = (level, promoted) => [
    `::${level} title=seo-aeo http-200::http-200 at ${BASE}/gone/`,
    `::${level} title=seo-aeo h1-present::h1-present at ${BASE}/hostile/`,
    ...(promoted ? [`::${level} title=seo-aeo html-lang::html-lang at ${BASE}/hostile/`] : []),
  ];
  try {
    // (A) On Actions, enforcing, one T1 promoted: summary + job log + one ::error per CRITICAL.
    const a = await run({ URLS, GITHUB_STEP_SUMMARY: summaryPath, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: 'html-lang' });
    check('Actions run: two T0 + one promoted T1 BLOCK (exit 1)', a.status === 1, why(a));
    check('the step summary is the report, verdict included', a.summary.startsWith(HEADER) && a.summary.includes('\nBLOCKED — 3 critical check(s) failed.'), JSON.stringify(a.summary.slice(-120)));
    check('the job log carries the WHOLE report, byte for byte', a.summary.length > 0 && a.stdout.includes(a.summary));
    check('the report reaches the log once, not twice', once(a), why(a));
    check('the fixtures reached the report (the hostile page, both planted values, defused)',
      a.stdout.includes(`${BASE}/hostile/`) && a.stdout.includes('pwned-lang') && a.stdout.includes('pwned-canon'));
    check('one ::error per CRITICAL (the promoted T1 included), none for a WARN, nothing else command-shaped',
      JSON.stringify(commands(a.stdout)) === JSON.stringify(expected('error', true)), JSON.stringify(commands(a.stdout)));
    check('annotations stay out of the step summary', commands(a.summary).length === 0);

    // (A2) A second site, whose sitemap index loses pages. `hits` counts each GET, by path and Accept.
    const hits = new Map();
    const smap = (tag, locs) => `<?xml version="1.0"?><${tag}>${locs.map((l) => `<url><loc>${l}</loc></url>`).join('')}</${tag}>`;
    const site = createServer((req, res) => {
      const base = `http://${req.headers.host}`, key = `${req.url} ${req.headers.accept || ''}`;
      if (!/GPTBot|OAI|Claude|Perplexity/.test(req.headers['user-agent'])) hits.set(key, (hits.get(key) || 0) + 1);
      const send = (body, type = 'text/html', status = 200) => { res.writeHead(status, { 'content-type': type }); res.end(body); };
      if (req.url === '/loop/') { res.writeHead(302, { location: '/loop/' }); return res.end(); }
      if (req.url === '/moved') { res.writeHead(301, { location: '/b/' }); return res.end(); }
      if (['/', '/a/', '/b/'].includes(req.url)) return send(OK(`${base}${req.url}`));
      if (req.url === '/q/?a=1&b=2') return send(OK(`${base}/q/`));
      if (req.url === '/robots.txt') return send(`User-agent: *\nAllow: /\nSitemap: ${base}/index.xml\n`, 'text/plain');
      if (req.url === '/index.xml') return send(smap('sitemapindex', ['ok', 'broken', 'page', 'nested', 'empty', 'sixth'].map((n) => `${base}/sm-${n}.xml`)), 'application/xml');
      if (req.url === '/sm-ok.xml') return send(smap('urlset', [`${base}/`, `${base}/a/`, `${base}/q/?a=1&amp;b=2`]), 'application/xml');
      if (req.url === '/sm-broken.xml') return send('no', 'text/plain', 503);
      if (req.url === '/sm-page.xml') return send('<html></html>');
      if (req.url === '/sm-nested.xml') return send(smap('sitemapindex', [`${base}/sm-ok.xml`]), 'application/xml');
      if (req.url === '/sm-empty.xml') return send(smap('urlset', []), 'application/xml');
      if (req.url === '/.well-known/ard.json') return send('null', 'application/json');
      return send('gone', 'text/plain', 404);
    });
    await new Promise((r) => site.listen(0, '127.0.0.1', r));
    const LOSSY = `http://127.0.0.1:${site.address().port}`;
    // A third, whose homepage and sitemap answer and whose other pages are all refused.
    const shutSite = createServer((req, res) => {
      const base = `http://${req.headers.host}`;
      const body = { '/': OK(`${base}/`), '/robots.txt': `User-agent: *\nAllow: /\nSitemap: ${base}/sm.xml\n`, '/sm.xml': smap('urlset', [`${base}/x/`, `${base}/y/`]) }[req.url];
      res.writeHead(body ? 200 : 403, { 'content-type': req.url === '/' ? 'text/html' : 'text/plain' });
      res.end(body || 'no');
    });
    await new Promise((r) => shutSite.listen(0, '127.0.0.1', r));
    const SHUT = `http://127.0.0.1:${shutSite.address().port}`;
    try {
      const idx = await run({ SITEMAP_URL: `${LOSSY}/index.xml`, URLS: `${LOSSY}/moved ${LOSSY}/b/`, FAIL_ON_CRITICAL: 'true' });
      check('catalog `null` on a live site: no crash, exit 0', idx.status === 0 && once(idx) && idx.stdout.includes('/.well-known/ard.json has no entries'), why(idx));
      check('an XML entity in <loc> is decoded: ?a=1&amp;b=2 answers 200', idx.stdout.includes(`[${LOSSY}/q/?a=1&b=2]`) && idx.stdout.includes('pages checked: 5\n'), why(idx));
      const rows = [['broken', 'HTTP 503'], ['page', 'not a sitemap'], ['nested', 'an index inside an index, not followed'], ['sixth', 'not read: past the first 5 children of the index']].map(([n, w]) => `- ⚠️ ${LOSSY}/sm-${n}.xml — ${w}; its pages were not checked`);
      check('each failed or skipped child sitemap is a ⚠️ naming it and why, an empty one is not', idx.stdout.includes(`\n### Sitemap\n${rows.join('\n')}\n\n### Pages\n`), idx.stdout.slice(0, 900));
      const repeats = [...hits].filter(([k, n]) => n > (k.startsWith('/sm-broken.xml') ? 2 : 1));
      check('each URL is fetched once a run, a failed sitemap twice', hits.size > 15 && repeats.length === 0, JSON.stringify(repeats));

      const loop = await run({ URLS: `${LOSSY}/a/ ${LOSSY}/loop/`, FAIL_ON_CRITICAL: 'true' });
      check('a looping page beside a healthy one BLOCKS on http-200, naming why', loop.status === 1 && loop.stdout.includes('`http-200` — returned HTTP 302, a redirect loop (expected 2xx)'), why(loop));
      const deep = await run({ URLS: `${LOSSY}/a/` });
      check('with no sitemap-url, a child the site check could not read is one sitemap-child ⚠️', deep.stdout.includes('⚠️ `sitemap-child` — child sitemap') && deep.stdout.includes('/sm-broken.xml was not read: HTTP 503'), why(deep));
      const dead = await run({ SITEMAP_URL: `${LOSSY}/no-such.xml`, URLS: `${LOSSY}/a/`, FAIL_ON_CRITICAL: 'true', GITHUB_ACTIONS: 'true' });
      check('a dead sitemap-url beside urls is CRITICAL no-urls-resolved, and the urls are still checked', dead.status === 1 && dead.stdout.includes(`yielded no page (HTTP 404); only \`urls\` was checked`) && dead.stdout.includes(`[${LOSSY}/a/]`)
        && dead.stdout.includes(`::error title=seo-aeo no-urls-resolved::no-urls-resolved at ${LOSSY}/no-such.xml`), why(dead));
      const unread = await run({ SITEMAP_URL: `${LOSSY}/sm-broken.xml`, URLS: `${LOSSY}/a/`, FAIL_ON_CRITICAL: 'true', GITHUB_ACTIONS: 'true' });
      check('one that answers 503 is a WARN beside them: nobody read it', unread.status === 0 && unread.stdout.includes(`- ⚠️ **sitemap not read** — \`sitemap-url\` ${LOSSY}/sm-broken.xml yielded no page (HTTP 503); only \`urls\` was checked`)
        && unread.stdout.includes(`[${LOSSY}/a/]`) && !unread.stdout.includes('::error'), why(unread));
      const shut = await run({ URLS: `${SHUT}/`, FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: 'sitemap-url-status' });
      check('sampled sitemap URLs that all answer 403: an INFO that says so, promoted or not', shut.status === 0 && shut.stdout.includes('ℹ️ `sitemap-url-status` — none of the 2 sitemap URLs sampled across 2 could be read'), why(shut));
      const secret = await run({ URLS: `${LOSSY}/a/`, VERIFY_TOKEN: 'sek-1\nret-2', FAIL_ON_CRITICAL: 'true' });
      check('verify-token with a line break in it: named, never printed, and the pages are checked without it', secret.status === 0 && secret.stdout.includes('- ⚠️ input `verify-token` is "(not shown)"') && secret.stdout.includes(`[${LOSSY}/a/]`) && !/sek-1|ret-2/.test(secret.stdout + secret.stderr), why(secret));
      const deadReport = await run({ SITEMAP_URL: `${LOSSY}/no-such.xml`, URLS: `${LOSSY}/a/`, FAIL_ON_CRITICAL: 'false' });
      check('…and report mode still exits 0', deadReport.status === 0 && deadReport.stdout.includes('**critical: 1 ·'), why(deadReport));

      for (const v of ['True', 'TRUE']) { const r = await run({ URLS: `${LOSSY}/none/`, FAIL_ON_CRITICAL: v }); check(`fail-on-critical: ${v} enforces, silently`, r.status === 1 && !r.stdout.includes('⚠️ input'), why(r)); }
      const bad = await run({ URLS: `${LOSSY}/a/ ${LOSSY}/none/`, FAIL_ON_CRITICAL: 'yes', MAX_URLS: '-1', SITEMAP_SAMPLE: 'all', AI_UA_PROBE: 'on' });
      check('fail-on-critical: yes, max-urls: -1, sitemap-sample: all, ai-ua-probe: on are named and take their defaults', bad.status === 0 && ['fail-on-critical` is "yes"', 'max-urls` is "-1"', 'sitemap-sample` is "all"', 'ai-ua-probe` is "on"'].every((s) => bad.stdout.includes(`- ⚠️ input \`${s}`))
        && bad.stdout.includes('pages checked: 2\n') && bad.stdout.includes('report-only'), why(bad));
      const none = await run({ URLS: `${LOSSY}/a/`, SITEMAP_SAMPLE: '0' });
      check('sitemap-sample: 0 is still off, silently', !none.stdout.includes('⚠️ input') && !none.stdout.includes('sitemap-url-status'), why(none));
    } finally { site.close(); shutSite.close(); }

    // (A3) One port that speaks TLS and plaintext, as 443 and 80 do for one host (the certificate is made
    // here, never committed). Port 80 refuses a request with no token, as a WAF does.
    const key = path.join(tmp, 'k.pem'), cert = path.join(tmp, 'c.pem'), wire = [];
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '2', '-subj', '/CN=localhost'], { stdio: 'ignore' });
    const answer = (scheme) => (req, res) => {
      wire.push(`${scheme} ${req.headers['x-verify-source'] || '-'}`);
      if (scheme === 'http') { res.writeHead(req.headers['x-verify-source'] ? 200 : 403); return res.end(); }
      res.writeHead(req.url === '/' ? 200 : 404, { 'content-type': 'text/html' }); return res.end(OK(`https://${req.headers.host}/`));
    };
    const tls = createTlsServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) }, answer('https')), clear = createServer(answer('http'));
    const front = createTcpServer((sock) => sock.once('data', (x) => { sock.pause(); (x[0] === 22 ? tls : clear).emit('connection', sock); sock.unshift(x); process.nextTick(() => sock.resume()); }).on('error', () => {}));
    await new Promise((r) => front.listen(0, 'localhost', r));
    try {
      const w = await run({ URLS: `https://localhost:${front.address().port}/`, VERIFY_TOKEN: 'e2e-token', NODE_TLS_REJECT_UNAUTHORIZED: '0', FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: 'redirect-consistency' });
      check('https wired: the token rides https, never the http redirect probe', wire.includes('https e2e-token') && wire.includes('http -') && !wire.includes('http e2e-token'), JSON.stringify([...new Set(wire)]));
      check('…whose 403 is an INFO, not a promoted redirect-consistency', w.status === 0 && w.stdout.includes('ℹ️ `redirect-probe`') && !w.stdout.includes('❌ `redirect-consistency`'), why(w));
    } finally { front.close(); }

    // (B) Off Actions: stdout is the only output — the report prints once, with no commands. spawn
    // hands the child a SOCKET as stdout: the case that crashes an `appendFileSync('/dev/stdout')`
    // fallback on Linux (ENXIO) with nothing printed and an exit code that still looks like a verdict.
    for (const [label, extra] of [['local run', {}], ['GITHUB_STEP_SUMMARY=/dev/stdout (the local idiom)', { GITHUB_STEP_SUMMARY: '/dev/stdout' }]]) {
      const b = await run({ URLS, FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: 'html-lang', ...extra });
      check(`${label}: the report prints exactly once, verdict included, no crash`, b.status === 1 && once(b) && b.stdout.includes('\nBLOCKED — 3 critical check(s) failed.'), why(b));
      check(`${label}: no workflow commands`, b.stdout.length > 0 && commands(b.stdout).length === 0, why(b));
    }

    // (C) report-only: the T0s annotate as ::warning, the (unpromoted) WARN not at all, exit 0.
    const c = await run({ URLS, GITHUB_STEP_SUMMARY: summaryPath, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'false' });
    check('report-only: exit 0', c.status === 0, why(c));
    check('report-only: the criticals annotate as ::warning, a WARN never', JSON.stringify(commands(c.stdout)) === JSON.stringify(expected('warning', false)), JSON.stringify(commands(c.stdout)));
    check('report-only: the log still carries the whole report', c.summary.length > 0 && c.stdout.includes(c.summary) && c.summary.includes('report-only — 2 critical check(s) would BLOCK'));

    // (D) The summary sink itself fails: the report is already in the log (it is echoed first), the
    // fault is named there, and the exit is the caller's setting — our fault never blocks report-only.
    const sinkDir = path.join(tmp, 'summary-is-a-dir');
    fs.mkdirSync(sinkDir);
    const d = await run({ URLS, GITHUB_STEP_SUMMARY: sinkDir, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'false' });
    check('unwritable summary: the report still reaches the job log', d.stdout.includes(HEADER) && d.stdout.includes('report-only — 2 critical check(s) would BLOCK'), why(d));
    check('unwritable summary: the fault is named in the log', /seo-aeo crashed: .*EISDIR/.test(d.stdout), why(d));
    check('unwritable summary: the crash note is ONE line (no stack frame starts a log line)', !/^\s+at /m.test(d.stdout), why(d));
    check('unwritable summary: the crash re-flush echoes only the new line, not the report again', d.stdout.split(HEADER).length === 2);
    check('unwritable summary under report-only: exit 0, not an unhandled throw', d.status === 0, why(d));

    // (E) The early exits — two of them run before check.mjs's first await, i.e. while the module is
    // still evaluating, so anything they touch must already be initialized (no TDZ crash).
    const e = await run({});
    check('no input: skipped, exit 0, printed once, no crash', e.status === 0 && once(e) && e.stdout.includes('- ⚠️ no `urls`/`sitemap-url` configured — nothing to check (skipped)'), why(e));
    const eg = await run({ GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'true' });
    check('…on Actions, a ::warning says so, after the report', eg.status === 0 && eg.stdout.endsWith('::warning title=seo-aeo::neither urls nor sitemap-url is set, so nothing was checked\n') && once(eg), why(eg));
    const f = await run({ URLS: ' ', GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'true' });
    check('input resolving to no URL: BLOCKED (exit 1), printed once, no crash', f.status === 1 && once(f) && f.stdout.includes('BLOCKED — gate checked nothing.'), why(f));
    check('…annotated as the one CRITICAL it counts', JSON.stringify(commands(f.stdout)) === JSON.stringify(['::error title=seo-aeo no-urls-resolved::no-urls-resolved']), JSON.stringify(commands(f.stdout)));
    const g = await run({ SITEMAP_URL: `${BASE}/empty-sitemap.xml`, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'false' });
    check('an empty sitemap: report-only exit 0, annotated at the sitemap as ::warning', g.status === 0
      && JSON.stringify(commands(g.stdout)) === JSON.stringify([`::warning title=seo-aeo no-urls-resolved::no-urls-resolved at ${BASE}/empty-sitemap.xml`]), JSON.stringify(commands(g.stdout)));

    // (E2) Pages that did not load (v1.32.5). Every one refused or unreachable: no page check ran, and no
    // site check either (they run per origin of a page that loaded), yet until v1.32.5 the run printed
    // PASS and exited 0 under fail-on-critical. Now the CRITICAL no-pages-tested, naming each status.
    // Some: a WARN each, the rest tested. A missing page is not skipped here: it is tested, as http-200.
    const ALL = `${BASE}/refused-403/ ${BASE}/refused-429/ ${BASE}/refused-403-again/ ${BASE}/refused-503/ ${DEAD}/x/`;
    const all = await run({ URLS: ALL, GITHUB_STEP_SUMMARY: summaryPath, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'true' });
    check('every page refused or unreachable, enforcing: BLOCKED (exit 1), not PASS', all.status === 1 && all.summary.includes('\nBLOCKED — 1 critical check(s) failed.') && !all.summary.includes('PASS — no critical issues'), why(all));
    check('…the CRITICAL names every status seen, counted, in the order met',
      all.summary.includes('- ❌ **no pages tested** — not one page loaded (HTTP 403 ×2, HTTP 429 ×1, HTTP 503 ×1, fetch failed ×1), so no page or site check ran'), why(all));
    check('…each page keeps its own ⚠️ line, and no site check ran: 5 warnings, 1 critical', all.summary.includes('**critical: 1 · warnings: 5 · info: 0**') && !all.summary.includes('robots.txt'), why(all));
    check('…annotated as the one CRITICAL it counts', JSON.stringify(commands(all.stdout)) === JSON.stringify(['::error title=seo-aeo no-pages-tested::no-pages-tested']), JSON.stringify(commands(all.stdout)));
    const allReport = await run({ URLS: ALL, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'false' });
    check('…report-only: exit 0, would BLOCK, annotated as ::warning', allReport.status === 0 && allReport.stdout.includes('report-only — 1 critical check(s) would BLOCK')
      && JSON.stringify(commands(allReport.stdout)) === JSON.stringify(['::warning title=seo-aeo no-pages-tested::no-pages-tested']), why(allReport));
    const some = await run({ URLS: `${BASE}/refused-403/ ${BASE}/ok/ ${DEAD}/x/`, FAIL_ON_CRITICAL: 'true' });
    check('some pages refused or unreachable, enforcing: PASS (exit 0), a ⚠️ each, the loaded page tested', some.status === 0 && some.stdout.includes('PASS — no critical issues')
      && some.stdout.includes(`⚠️ ${BASE}/refused-403/ — origin returned HTTP 403`) && some.stdout.includes(`⚠️ ${DEAD}/x/ — fetch failed`)
      && some.stdout.includes(`[${BASE}/ok/]`) && !some.stdout.includes('no pages tested'), why(some));
    const missing = await run({ URLS: `${BASE}/refused-403/ ${BASE}/gone/`, FAIL_ON_CRITICAL: 'true' });
    check('a refused page and a missing one: the missing page is tested (http-200 CRITICAL), so not no-pages-tested', missing.status === 1 && missing.stdout.includes('`http-200`') && !missing.stdout.includes('no pages tested'), why(missing));
    const none = await run({ URLS: `${BASE}/ok/`, FAIL_ON_CRITICAL: 'true' });
    check('no page refused: PASS (exit 0), no page skipped, no no-pages-tested', none.status === 0 && none.stdout.includes('PASS — no critical issues')
      && !none.stdout.includes('origin returned HTTP') && !none.stdout.includes('fetch failed') && !none.stdout.includes('no pages tested'), why(none));

    // (F) external-webfont through the real action path: a clean page with one Google Fonts link is a
    // WARN by default (exit 0, no annotation) and BLOCKS only when this caller promotes the check.
    const hf = await run({ URLS: `${BASE}/gfont/`, GITHUB_STEP_SUMMARY: summaryPath, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'true' });
    check('external-webfont: default WARN does not block (exit 0), reported, never annotated', hf.status === 0 && hf.stdout.includes('`external-webfont`') && commands(hf.stdout).length === 0, why(hf));
    const hp = await run({ URLS: `${BASE}/gfont/`, GITHUB_STEP_SUMMARY: summaryPath, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: 'external-webfont' });
    check('external-webfont: promoted via critical-checks BLOCKS with one ::error', hp.status === 1 && JSON.stringify(commands(hp.stdout)) === JSON.stringify([`::error title=seo-aeo external-webfont::external-webfont at ${BASE}/gfont/`]), why(hp) + JSON.stringify(commands(hp.stdout)));

    // (G) agent readiness through the real check.mjs. An adopting site is all ✅ even with the four agent
    // checks promoted; a broken one blocks on exactly the promoted ids (a 503 is could-not-look, which
    // blocks a promoted id too); a site that adopted nothing never blocks on them; and the verify token
    // never leaves the checked host (an off-site skill is never fetched, an off-site redirect hop gets none).
    const SKILL = Buffer.from('---\nname: product-finder\ndescription: Find a product by room and price.\n---\n# Product finder\n');
    const extHits = [], ownTokens = [];
    const external = createServer((req, res) => { extHits.push({ url: req.url, token: req.headers['x-verify-source'] || '' }); res.writeHead(200, { 'content-type': 'text/html' }); res.end(`<html><body><main>${'x'.repeat(600)}</main></body></html>`); });
    await new Promise((r) => external.listen(0, 'localhost', r));
    const EXT = `http://localhost:${external.address().port}`;   // another HOST than 127.0.0.1, so headersFor withholds the token
    const agentSite = (good) => createServer((req, res) => {
      ownTokens.push(req.headers['x-verify-source'] || '');
      const base = `http://${req.headers.host}`, url = req.url.split('?')[0], md = /text\/markdown/.test(String(req.headers.accept || ''));
      const send = (status, type, body, extra = {}) => { res.writeHead(status, { 'content-type': type, ...extra }); res.end(body); };
      if (url === '/' && md) return send(200, 'text/markdown; charset=utf-8', '# Fixture shop\n\nA fixture site that negotiates Markdown for agents.\n', good ? { vary: 'Accept' } : {});
      if (url === '/') return send(200, 'text/html', `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Fixture shop</title><link rel="alternate" type="text/markdown" href="${base}/index.md"></head><body><main><h1>Fixture shop</h1><form toolname="search_products" tooldescription="Search the catalog" action="/search"><input name="q"></form></main></body></html>`, { link: `<${base}/llms.txt>; rel="describedby"` });
      if (url === '/robots.txt') return send(200, 'text/plain', `User-agent: *\nContent-Signal: search=yes, ai-input=yes, ai-train=${good ? 'yes' : 'maybe'}\nAllow: /\nSitemap: ${base}/sitemap.xml\n`);
      if (url === '/sitemap.xml') return send(200, 'application/xml', `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>${base}/</loc><lastmod>2026-10-08</lastmod></url></urlset>`);
      if (url === '/llms.txt') return send(200, 'text/plain', '# Fixture shop\n\n> A fixture.\n\n## When to use (for AI agents)\n- finding a product\n');
      if (url === '/.well-known/agent-skills/index.json') {
        const skill = (name, href) => ({ name, type: 'skill-md', description: 'Find a product.', url: href, digest: `sha256:${sha256hex(SKILL)}` });
        return send(200, 'application/json', JSON.stringify({ $schema: 'https://schemas.agentskills.io/discovery/0.2.0/schema.json', skills: [skill('product-finder', '/.well-known/agent-skills/product-finder/SKILL.md'), ...(good ? [] : [skill('elsewhere', `${EXT}/SKILL.md`)])] }));
      }
      if (url === '/.well-known/agent-skills/product-finder/SKILL.md') return send(200, 'text/markdown', good ? SKILL : Buffer.concat([SKILL, Buffer.from('edited after the index was built\n')]));
      if (url === '/.well-known/ard.json' || url === '/.well-known/ai-catalog.json') {
        if (!good) return send(503, 'text/plain', 'busy');
        return send(200, 'application/json', JSON.stringify({ specVersion: '0.91', host: '127.0.0.1', entries: [{ identifier: 'urn:air:127.0.0.1:skill:product-finder', displayName: 'Product finder', type: 'application/ai-skill+md', url: `${base}/.well-known/agent-skills/product-finder/SKILL.md` }] }));
      }
      if (!good && url === '/privacy') { res.writeHead(301, { location: `${EXT}/privacy` }); return res.end(); }
      if (['/about', '/contact', '/privacy'].includes(url)) return send(200, 'text/html', `<!doctype html><html><body><main><h1>${url}</h1><p>${'Real content about the business. '.repeat(20)}</p></main></body></html>`);
      if (md) return send(404, 'text/markdown', '# Not found\n\nThe site map is at /llms.txt.\n');
      return send(404, 'text/html', '<html><head><title>404</title></head><body><h1>Not found</h1></body></html>');
    });
    const goodSite = agentSite(true), brokenSite = agentSite(false);
    await Promise.all([goodSite, brokenSite].map((sv) => new Promise((r) => sv.listen(0, '127.0.0.1', r))));
    const GOOD = `http://127.0.0.1:${goodSite.address().port}`, BROKEN = `http://127.0.0.1:${brokenSite.address().port}`;
    const PROMOTE = 'agent-markdown,agent-skills-index,agent-ard,agent-content-signal';
    const agentSection = (r) => (r.stdout.split('### Agent readiness')[1] || '').split('\n**critical:')[0];
    try {
      const ga = await run({ URLS: `${GOOD}/`, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: PROMOTE });
      const inPlace = (agentSection(ga).match(/✅ in place: (.*)/) || [])[1] || '';
      const all = ['agent-link-headers', 'agent-webmcp', 'agent-markdown', 'agent-markdown-404', 'agent-content-signal', 'agent-llms-guidance', 'agent-skills-index', 'agent-ard', 'agent-trust-pages'];
      check('agent e2e, adopting site: exit 0 with all four promoted, nothing annotated', ga.status === 0 && commands(ga.stdout).length === 0, why(ga) + JSON.stringify(commands(ga.stdout)));
      check('…all nine agent checks in place, no ℹ️/⚠️ in the agent section', all.every((id) => inPlace.includes(`\`${id}\``)) && !/^\s+- (ℹ️|⚠️)/m.test(agentSection(ga)), JSON.stringify(agentSection(ga)));

      ownTokens.length = 0;
      const gb = await run({ URLS: `${BROKEN}/`, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: PROMOTE, VERIFY_TOKEN: 'e2e-agent-token' });
      check('agent e2e, broken site: BLOCKED (exit 1) with one ::error per promoted defect, at the origin', gb.status === 1 && JSON.stringify(commands(gb.stdout)) === JSON.stringify(['agent-markdown', 'agent-content-signal', 'agent-skills-index', 'agent-ard'].map((id) => `::error title=seo-aeo ${id}::${id} at ${BROKEN}`)), why(gb) + JSON.stringify(commands(gb.stdout)));
      check('…the 503 catalog is reported as could-not-look, never as a verdict', /`agent-ard` — could not look at .*HTTP 503/.test(gb.stdout), JSON.stringify(agentSection(gb)));
      check('…/privacy redirecting to another host is a missing trust page', /ℹ️ `agent-trust-pages` — .*\/privacy/.test(agentSection(gb)), JSON.stringify(agentSection(gb)));
      check('…the token reached the checked host (the test is not vacuous)', ownTokens.includes('e2e-agent-token'));
      check('…an off-site skill is never fetched, and the off-site redirect hop got no token', !extHits.some((h) => h.url === '/SKILL.md') && extHits.some((h) => h.url === '/privacy') && extHits.every((h) => h.token === ''), JSON.stringify(extHits));
      const gr = await run({ URLS: `${BROKEN}/`, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'false', CRITICAL_CHECKS: PROMOTE });
      check('agent e2e, broken site report-only: exit 0, the same four annotate as ::warning', gr.status === 0 && commands(gr.stdout).length === 4 && commands(gr.stdout).every((l) => l.startsWith('::warning ')), why(gr));
      const gn = await run({ URLS: `${BASE}/ok/`, GITHUB_ACTIONS: 'true', FAIL_ON_CRITICAL: 'true', CRITICAL_CHECKS: PROMOTE });
      check('agent e2e, a site that adopted nothing: the four promoted ids never block (exit 0)', gn.status === 0 && commands(gn.stdout).length === 0 && /ℹ️ `agent-markdown`/.test(gn.stdout), why(gn));
    } finally {
      for (const sv of [external, goodSite, brokenSite]) sv.close();
    }

    // (H) The step summary stays under GitHub's limit (v1.29.6). GitHub drops a step summary over 1 MiB (the
    // upload fails with an error annotation, so the run shows none), so a report over 900,000 bytes is cut for
    // the summary alone (fitReport, pinned cap by cap above): the fixed lines, as many whole rows as fit, worst
    // first, each with its page or origin line, then a note counting the rows left out. The log keeps every
    // line. No GITHUB_ACTIONS here, so a run's log is its report whole.
    const CAP = 900000;
    const RUN_URL = 'https://github.com/acme/site/actions/runs/33911783576';
    const BIG = { GITHUB_STEP_SUMMARY: summaryPath, GITHUB_REPOSITORY: 'acme/site', GITHUB_RUN_ID: '33911783576' };
    // Pages of four kinds, five in turn: ❌ and ⚠️ rows (no title, no h1, 30 broken JSON-LD blocks, a ⚠️ row
    // each); ⚠️ rows only; one ℹ️ row (Microdata); a clean page, ✅, twice.
    const LD = '<script type="application/ld+json">{ broken</script>'.repeat(30);
    const big = createServer((req, res) => {
      const base = `http://${req.headers.host}`, n = Number((req.url.match(/^\/sitemap-(\d+)\.xml$/) || [])[1]);
      const m = req.url.match(/^\/p\/(\d{5})\/$/);
      if (n) { res.writeHead(200, { 'content-type': 'application/xml' }); return res.end(`<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${Array.from({ length: n }, (_, i) => `<url><loc>${base}/p/${String(i).padStart(5, '0')}/</loc></url>`).join('')}</urlset>`); }
      if (!m) { res.writeHead(404, { 'content-type': 'text/html' }); return res.end('<html><head><title>404</title></head><body><h1>Not found</h1></body></html>'); }
      const self = `${base}${req.url}`, i = Number(m[1]);
      const meta = `<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="description" content="A perfectly reasonable meta description, long enough for a snippet and short enough to fit."><link rel="canonical" href="${self}"><meta property="og:title" content="Page"><meta property="og:url" content="${self}"><meta property="og:image" content="${base}/i.png">`;
      const ld = JSON.stringify({ '@context': 'https://schema.org', '@graph': [{ '@type': 'WebPage', name: 'Page' }, { '@type': 'BreadcrumbList', itemListElement: [{ '@type': 'ListItem', position: 1, name: 'Home', item: `${base}/` }, { '@type': 'ListItem', position: 2, name: 'Page', item: self }] }] });
      res.writeHead(200, { 'content-type': 'text/html' });
      return res.end([
        `<!doctype html><html><head>${LD}</head><body><div><p>page ${i}</p></div></body></html>`,
        `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Page ${i}</title>${LD}</head><body><main><h1>Page ${i}</h1></main></body></html>`,
        `<!doctype html><html lang="en"><head>${meta}<title>Page ${i}</title></head><body><main itemscope itemtype="https://schema.org/Thing"><h1>Page ${i}</h1></main></body></html>`,
        `<!doctype html><html lang="en"><head>${meta}<title>Page ${i}</title><script type="application/ld+json">${ld}</script></head><body><main><h1>Page ${i}</h1></main></body></html>`,
      ][Math.min(i % 5, 3)]);
    });
    await new Promise((r) => big.listen(0, '127.0.0.1', r));
    const SITE = `http://127.0.0.1:${big.address().port}`;
    const pages = (n, extra = {}) => ({ ...BIG, SITEMAP_URL: `${SITE}/sitemap-${n}.xml`, MAX_URLS: String(n), ...extra });
    // What a cut summary owes against its report (`log`), each property on its own. A row is an indented line
    // (this site prints no other); its parent is the margin line above it, unless a heading comes between.
    const ICONS = ['❌', '⚠️', 'ℹ️', '✅'];
    const rankOf = (l) => { const k = ICONS.findIndex((c) => l.trimStart().slice(2).startsWith(c)); return k < 0 ? 3 : k; };
    const cutOf = (summary, log, cap = CAP) => {
      const m = summary.match(/^([\s\S]*)\n\n\(truncated — (\d+) more rows; the full report is in the run log: (\S+)\)\n$/);
      const rep = log.slice(0, -1).split('\n');
      let j = 0;
      const at = (m ? m[1].split('\n') : []).map((l) => { while (j < rep.length && rep[j] !== l) j++; return j++; });
      const kept = new Set(at);
      const first = rep.findIndex((l) => l.startsWith('### ')), tail = rep.findLastIndex((l) => l.startsWith('**critical: '));
      const body = (i) => i > first && i < tail && rep[i] !== '' && !/^(### |_)/.test(rep[i]);
      const parentOf = [];
      let p = -1;
      rep.forEach((l, i) => { if (l.startsWith(' ')) parentOf[i] = p; else p = body(i) ? i : -1; });
      const rows = rep.map((_, i) => i).filter((i) => body(i) && rep[i].startsWith(' '));
      const order = [...rows].sort((a, b) => rankOf(rep[a]) - rankOf(rep[b]) || a - b);
      const k = order.findIndex((i) => !kept.has(i));
      const keptRows = rows.filter((i) => kept.has(i));
      const under = new Set(keptRows.map((i) => parentOf[i]));
      const size = Buffer.byteLength(summary);
      const cost = (i) => Buffer.byteLength(rep[i]) + 1 + (parentOf[i] >= 0 && !kept.has(parentOf[i]) ? Buffer.byteLength(rep[parentOf[i]]) + 1 : 0);
      return { size, rep, rows, keptRows,
        under: size <= cap,
        shape: !!m && m[3] === RUN_URL,
        inOrder: at.length > 0 && at.every((x) => x < rep.length),
        fixed: rep.every((_, i) => body(i) || kept.has(i)),
        prefix: k > 0 && order.slice(k).every((i) => !kept.has(i)),
        parents: keptRows.every((i) => parentOf[i] < 0 || kept.has(parentOf[i])) && at.every((i) => !body(i) || rep[i].startsWith(' ') || under.has(i)),
        count: !!m && Number(m[2]) === rows.length - keptRows.length,
        // The first row left out would not fit, the note budgeted at its longest (every row left out).
        fill: k > 0 && cap - size - (String(rows.length).length - String(rows.length - k).length) < cost(order[k]) };
    };
    const owed = (c) => c.under && c.shape && c.inOrder && c.fixed && c.prefix && c.parents && c.count && c.fill;
    try {
      const huge = await run(pages(650));
      const h = cutOf(huge.summary, huge.stdout);
      check('summary, 650 pages: exit 0, the report in the log once, past 1 MiB', huge.status === 0 && once(huge) && Buffer.byteLength(huge.stdout) > 1048576, `${why(huge)} ${Buffer.byteLength(huge.stdout)} B`);
      check('…the summary is at most 900,000 bytes', h.under, `${h.size} B`);
      check('…the report cut, then the note with the run URL', h.shape, JSON.stringify(huge.summary.slice(-200)));
      check("…every line is the log's, in the log's order", h.inOrder);
      check('…the head, every heading, the totals and the verdict kept', h.fixed);
      const by = [0, 1, 2, 3].map((n) => [h.rows, h.keptRows].map((set) => set.filter((i) => rankOf(h.rep[i]) === n).length));
      check(`…every ❌ row kept, the cut inside ⚠️ (kept ${by.map(([all, kept]) => `${kept}/${all}`).join(', ')})`,
        by[0][0] > 0 && by[0][1] === by[0][0] && by[1][1] > 0 && by[1][1] < by[1][0] && by[2][1] === 0 && by[3][1] === 0);
      check('…the rows kept are the first in rank order, report order within a rank', h.prefix);
      check('…each with its page or origin line, and no such line without one', h.parents);
      check(`…the note counts the ${h.rows.length - h.keptRows.length} rows left out`, h.count);
      check('…and fills the room: the first row left out would not fit', h.fill, `${h.size} B`);

      // The boundary, both sides: pages to a little under 900,000 bytes, then an ignored `critical-checks`
      // token, printed once in the head, lengthened to exactly 900,000 — the summary must be the report, byte
      // for byte — then one byte more.
      const n = Math.floor((650 * (CAP - 15000)) / Buffer.byteLength(huge.stdout));
      const short = await run(pages(n, { CRITICAL_CHECKS: 'x' }));
      const pad = CAP - Buffer.byteLength(short.stdout);
      const atCap = await run(pages(n, { CRITICAL_CHECKS: 'x'.repeat(1 + pad) }));
      check(`summary, ${n} pages built to a report of exactly 900,000 bytes: the summary is the report, byte for byte`,
        pad >= 0 && Buffer.byteLength(atCap.stdout) === CAP && atCap.summary === atCap.stdout, `${Buffer.byteLength(atCap.stdout)} B`);
      const pastCap = await run(pages(n, { CRITICAL_CHECKS: 'x'.repeat(2 + pad) }));
      check('…one byte more: cut to at most 900,000, whole rows worst first, the rest counted',
        Buffer.byteLength(pastCap.stdout) === CAP + 1 && owed(cutOf(pastCap.summary, pastCap.stdout)), `${Buffer.byteLength(pastCap.summary)} B`);

      // A fault in the cut costs the run its summary, never its exit code: the log keeps the report whole and
      // names the fault in one plain line. A copy of the scripts whose fitReport throws.
      const HERE = path.dirname(fileURLToPath(import.meta.url));
      const faulty = path.join(tmp, 'faulty');
      fs.mkdirSync(faulty);
      const source = fs.readFileSync(path.join(HERE, 'checks.mjs'), 'utf8');
      const CUT = 'export function fitReport(lines, runUrl, cap = SUMMARY_CAP) {';
      check('fault-injection anchor still present in checks.mjs', source.includes(CUT));
      fs.writeFileSync(path.join(faulty, 'checks.mjs'), source.replace(CUT, `${CUT} throw new Error('injected cut fault');`));
      for (const f of fs.readdirSync(HERE).filter((n) => !['checks.mjs', 'selftest.mjs'].includes(n))) fs.copyFileSync(path.join(HERE, f), path.join(faulty, f));
      fs.symlinkSync(path.join(HERE, '..', 'node_modules'), path.join(faulty, 'node_modules'));
      const FAULT = "seo-aeo: the report is over the step summary's limit and could not be cut, so the summary does not carry it; the job log above holds every row (injected cut fault)";
      const sunk = await run(pages(650), path.join(faulty, 'check.mjs'));
      check('a fault in the cut: the log is the report whole, then one plain line naming it; no summary; exit 0',
        sunk.stdout === `${huge.stdout}${FAULT}\n` && sunk.summary === '' && sunk.status === 0, `${why(sunk)} ${JSON.stringify(sunk.stdout.slice(-200))}`);
      const sunkEnforcing = await run(pages(650, { FAIL_ON_CRITICAL: 'true' }), path.join(faulty, 'check.mjs'));
      check('…under fail-on-critical: the criticals still BLOCK (exit 1), the fault a line, not a crash',
        sunkEnforcing.status === 1 && /\nBLOCKED — \d+ critical check\(s\) failed\. Fix the ❌ items above\.\n$/.test(sunkEnforcing.stdout.slice(0, -FAULT.length - 1))
          && sunkEnforcing.stdout.endsWith(`\n${FAULT}\n`) && !sunkEnforcing.stdout.includes('crashed') && sunkEnforcing.summary === '', why(sunkEnforcing));
    } finally {
      big.close();
    }
  } finally {
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

console.log(`\n${failed === 0 ? '✅ all self-tests passed' : `❌ ${failed} self-test(s) FAILED`}`);
process.exit(failed === 0 ? 0 : 1);
