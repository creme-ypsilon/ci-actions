// verify-homepage render-check — the STRUCTURE + CROSS-VIEWPORT RENDER gate.
//
// For each target URL, in a real headless Chromium, across a viewport matrix
// (desktop / laptop / mobile widths), assert:
//   (render) no horizontal overflow, no collapsed (0-height) key landmark, no
//            overlap between in-flow landmarks  — the broken-layout smoke.
//   (nav)    the primary-nav items present, in the declared order, matching a
//            tiny per-repo inventory (verify-nav.json) — catches a silently
//            wrong / missing / reordered menu.
//   (affordance, opt-in via `checks`) does a control look and behave like what it
//            is: checkbox/radio labelled + label-in-name + a click on the label text
//            toggles it + computed `cursor: pointer` on clickable controls. Its own
//            report-mode-first switch (FAIL_ON_AFFORDANCE, default false) — see
//            ./affordance.mjs. Never changes a render/nav verdict or their exit code.
//   (focus | forms | target | motion | consent, opt-in via `checks`, v1.27.0) the UX
//            families — keyboard focus, form usability, target size (axe wcag22aa),
//            reduced-motion + CLS, first-visit consent banner. Each in its own module
//            (./focus.mjs …), each with its own report-mode-first switch
//            (FAIL_ON_FOCUS …, default false), none able to move the render/nav
//            verdict or another family's. All but `motion` share the render page load.
//
// Mechanical structure/render = BLOCK (when FAIL_ON_STRUCTURE=true). Visual
// taste stays advisory (the design-critic subagent), never gated here.
//
// Why a browser (not curl/cheerio like seo-aeo): overflow / collapse / overlap
// are RENDERED-layout facts — they only exist after CSS + the responsive
// breakpoints apply at a given width. This is the a11y-audit tier (headless
// Chromium), run on the WEEKLY schedule + at cutover, never per-push (cost).
//
// Spec: ~/.claude/skills/verify-homepage/SKILL.md §8 + ~/.claude/DISCIPLINES.md
// (UI/UX — structure + cross-viewport render).
import fs from 'node:fs';
import { chromium } from 'playwright';
import { runAffordance, AFFORDANCE_ORDER } from './affordance.mjs';
import { groupFindings, formatGroup, annotationLines, SUMMARY_CAP, fitReport } from './ux-report.mjs';
import { FOCUS } from './focus.mjs';
import { FORMS } from './forms.mjs';
import { TARGET } from './target.mjs';
import { MOTION } from './motion.mjs';
import { CONSENT } from './consent.mjs';
import { requestScope, attachToken } from './request-scope.mjs';
import { watchNetwork, waitQuiet } from './settle.mjs';

// ---- crash guard — MUST stay the first top-level statement after the imports ----
// A fault in this tool (Chromium failing to launch, a malformed verify-nav.json, a
// driver timeout escaping an await) is a fault in the GATE, not a finding about the
// caller's page. It is reported as such and exits under the caller's OWN enforcement
// setting, so our bug can never newly-BLOCK a report-mode caller. That is the
// report-mode-first rule the six sibling JS entrypoints get for free from their
// `(async () => {…})().catch(…)` shape; this module has no such shape — it is a
// top-level-await module whose every terminal path is a bare `process.exit()` — so
// the guard has to be an explicit registration, and it has to be armed before any
// statement that can throw.
//
// ORDER-IMMUNE BY CONSTRUCTION, and that is not incidental. The handler reads
// FAIL_ON_STRUCTURE and GITHUB_STEP_SUMMARY straight from `process.env` instead of
// from the module's `FAIL` / `summaryFile` consts, because the most likely crash
// site is const initialisation itself (a bad VIEWPORTS token, an unreadable
// NAV_FILE) — and at that moment those consts are in the temporal dead zone, where
// a read throws ReferenceError. That would fault the crash handler INSIDE the crash
// handler and lose the diagnostic and the exit code together, which is the exact
// failure this guard exists to prevent. `typeof` is no escape: it throws in the TDZ
// too. `process.env` is readable at every point of module evaluation, so this
// handler is correct even if it fires on the first line.
//
// BOTH events are registered because they catch different classes: a throw —
// synchronous, or after an await — surfaces as `uncaughtException` (verified on
// node 22.22), while a stray un-awaited rejection (a `page.goto` whose promise
// escapes) surfaces as `unhandledRejection`. Registering only the first would leave
// that second class exiting 1 regardless of `fail-on-structure`.
//
// The two readers below are function declarations for the same reason: hoisted, so the guard may call them at
// any point, and the guard and the run cannot read one input two ways.
function checkNames() {
  return (process.env.CHECKS || 'render,nav').split(/[\s,]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
}
// `fail-on-<name>`, true/false in any case. Anything else is the default, and the run says so (configNotes).
function failOn(name) {
  const raw = (process.env[`FAIL_ON_${name.toUpperCase()}`] || '').trim().toLowerCase();
  return raw === 'true' || (raw !== 'false' && name === 'structure');
}
const onCrash = (kind) => (err) => {
  // Mirrors the per-gate consts' rule, read order-immunely: render/nav default to BLOCK, every opt-in
  // family to report-only. A run governed by opt-in gates ALONE is governed by their switches, so a tool
  // fault can never newly-block a report-mode caller of a check that is report-only.
  const checks = checkNames();
  const gates = [];
  if (checks.includes('render') || checks.includes('nav')) gates.push(['fail-on-structure', failOn('structure')]);
  for (const n of ['affordance', 'focus', 'forms', 'target', 'motion', 'consent']) {
    if (checks.includes(n)) gates.push([`fail-on-${n}`, failOn(n)]);
  }
  if (!gates.length) gates.push(['fail-on-structure', failOn('structure')]); // no known check: a config error, structure's
  const failing = gates.some((g) => g[1]);
  const setting = (failing ? gates.filter((g) => g[1]) : gates).map((g) => g[0]).join(' / ') || 'fail-on-structure';
  // Inline sanitisation: the module's `safe()` is a const defined below and is in
  // the TDZ for exactly the crashes most worth reporting. Strips the markdown
  // structural chars (backtick included, so the fence below cannot be escaped).
  const detail = String((err && err.stack) || err || 'unknown')
    .replace(/[\r\n]+/g, ' ')
    .replace(/[`|<>[\]*_~#]/g, '')
    .slice(0, 400);
  const msg = [
    '',
    '---',
    '',
    `❌ **verify-homepage crashed** (${kind}) — the GATE faulted. This is not a verdict on the page.`,
    '',
    '```',
    detail,
    '```',
    '',
    failing
      ? `\`${setting}: true\` → exiting **1** (conservative for an enforcing caller).`
      : `\`${setting}: false\` → exiting **0** — a tool fault must not newly-block a report-mode caller.`,
    '',
  ].join('\n');
  // The `summaryFile` rule below, restated from `process.env` for the TDZ reason
  // above: no summary, or `/dev/stdout`, means the fd-2 mirror is the only copy.
  // Appending to /dev/stdout as well printed the note twice on a terminal.
  const sink = process.env.GITHUB_STEP_SUMMARY;
  if (sink && sink !== '/dev/stdout') {
    try {
      fs.appendFileSync(sink, `${msg}\n`);
    } catch { /* summary sink unwritable — the job-log mirror below still lands */ }
  }
  try { fs.writeSync(2, `${msg}\n`); } catch { console.error(msg); }
  process.exit(failing ? 1 : 0);
};
process.on('uncaughtException', onCrash('uncaughtException'));
process.on('unhandledRejection', onCrash('unhandledRejection'));

const env = process.env;
// To YAML a `# note` inside a `urls: |` block is text: it is dropped, to the end of its line.
const URLS = (env.URLS || '').replace(/(^|\s)#.*/gm, '$1').split(/\s+/).filter(Boolean);
// What the caller configured that cannot be done as asked. An ERROR would leave a check silently not run, so it
// fails the run (exit 1 unless fail-on-structure is false); a NOTE fell back to a default, and says which.
const configErrors = [];
const configNotes = [];
const KNOWN_CHECKS = ['render', 'nav', 'affordance', 'focus', 'forms', 'target', 'motion', 'consent'];
const CHECKS = new Set(checkNames());
for (const name of CHECKS) {
  if (KNOWN_CHECKS.includes(name)) continue;
  CHECKS.delete(name);
  configErrors.push(`checks: "${name}" is not a check; the known ones are ${KNOWN_CHECKS.join(', ')}`);
}
if (!CHECKS.size && !configErrors.length) configErrors.push(`checks: names no check; the known ones are ${KNOWN_CHECKS.join(', ')}`);
for (const name of ['structure', ...KNOWN_CHECKS.slice(2)]) {
  const raw = (env[`FAIL_ON_${name.toUpperCase()}`] || '').trim();
  if (raw && !/^(true|false)$/i.test(raw)) configNotes.push(`fail-on-${name}: "${raw}" is neither true nor false, so it is read as ${failOn(name) ? 'true (blocking)' : 'false (report-only)'}`);
}
// A number input: 0 is a value, empty is the default, and what is no number is the default out loud.
const num = (name, input, dflt, parse = (v) => parseInt(v, 10)) => {
  const raw = (env[name] || '').trim();
  if (!raw) return dflt;
  const v = parse(raw);
  if (Number.isFinite(v)) return Math.max(0, v);
  configNotes.push(`${input}: "${raw}" is not a number, so the default ${dflt} is used`);
  return dflt;
};
const FAIL = failOn('structure'); // default true → BLOCK
const FAIL_AFF = failOn('affordance'); // default false → report-only (the opposite default, on purpose)
const STRUCTURE = CHECKS.has('render') || CHECKS.has('nav');
// The v1.27.0 families: each opt-in via `checks`, each judged by its OWN switch (default false → report-only).
const FAMILIES = [FOCUS, FORMS, TARGET, MOTION, CONSENT]
  .filter((f) => CHECKS.has(f.name))
  .map((f) => ({ ...f, fail: failOn(f.name), byUrl: [], faults: [], stats: {} }));
// Page-sharing families run in this order on the render page load, read-only ones first, the Tab-walk
// after them; `affordance` (it clicks, then restores) is last of all. `motion` has its own contexts.
const PAGE_ORDER = ['consent', 'forms', 'target', 'focus'];
const PAGE_FAMILIES = PAGE_ORDER.map((n) => FAMILIES.find((f) => f.name === n)).filter(Boolean);
const OWN_FAMILIES = FAMILIES.filter((f) => f.own);
const CLS_BUDGET = num('CLS_BUDGET', 'cls-budget', 0.1, parseFloat);
const CONSENT_SELECTOR = (env.CONSENT_SELECTOR || '').trim();
const CONSENT_ALLOW = (env.CONSENT_ALLOW || '').trim();
const MAX_URLS = num('MAX_URLS', 'max-urls', 12) || 12; // 0 URLs is no run
const VERIFY_TOKEN = env.VERIFY_TOKEN || '';
const WAIT_MS = num('WAIT_MS', 'wait-ms', 1200);
const OVERFLOW_TOL = num('OVERFLOW_TOL', 'overflow-tolerance', 2);
const OVERLAP_TOL = num('OVERLAP_TOL', 'overlap-tolerance', 4);
const NAV_FILE = env.NAV_FILE || '';
const VIEWPORTS_RAW = env.VIEWPORTS || 'desktop:1920x1080,laptop:1440x900,iphone:393x852,android:384x854';

const DESKTOP_UA =
  'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';
const MOBILE_UA =
  'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1';

// The report goes to the job LOG always (say(), below) and to the step summary
// when there is one. `/dev/stdout` as the summary (the old fallback, and a local
// idiom) means none: it is the log again, so appending there printed the report
// twice — on a terminal, a pipe, a file, and under macOS child_process, where
// opening /dev/stdout dups fd 1. Only a Linux socket stdout printed it once, as
// that open fails (ENXIO) and the catch swallowed it. Same rule as v1.16.0/v1.18.0.
const summaryFile = env.GITHUB_STEP_SUMMARY && env.GITHUB_STEP_SUMMARY !== '/dev/stdout' ? env.GITHUB_STEP_SUMMARY : '';
// What a cut step summary points to for every row.
const runUrl = `${env.GITHUB_SERVER_URL || 'https://github.com'}/${env.GITHUB_REPOSITORY || ''}/actions/runs/${env.GITHUB_RUN_ID || ''}`;
const out = [];
const note = (s = '') => out.push(s);
// Job-log output goes through fs.writeSync, never console.log/console.error:
// process.stdout/stderr writes are ASYNC on macOS pipes (synchronous on
// Linux/Windows), and every terminal path here is a bare process.exit(), which
// does not drain a pending async write. CI runs on Linux so it would be safe
// there, but neither the report nor the no-URLs diagnostic may be the thing
// that silently goes missing on a local mac run. (Same fix, same reason as
// test-suite/scripts/run.mjs v1.7.0.)
// …and through writeAll, never ONE fs.writeSync: playwright's import creates
// process.stdout, and libuv opens a pipe or socket stdout non-blocking
// (uv_pipe_open, every Unix), so from then on a write takes only what the fd has
// room for and returns the short count. A report past 64 KiB reached the log as
// its first 65,536 bytes (measured on macOS, v1.29.6) — and that log is what a cut
// step summary points to. So: loop until every byte is out, waiting out EAGAIN.
const PAUSE = new Int32Array(new SharedArrayBuffer(4));
const writeAll = (fd, s) => {
  const b = Buffer.from(s);
  for (let o = 0; o < b.length;) {
    try { o += fs.writeSync(fd, b, o); } catch (e) { if (e.code !== 'EAGAIN') throw e; Atomics.wait(PAUSE, 0, 0, 5); }
  }
};
// lint-allow-raw-output: the fallback arm of writeAll's fs.writeSync loop, run only when that threw
const say = (s) => { try { writeAll(1, `${s}\n`); } catch { console.log(s); } };
// lint-allow-raw-output: the fallback arm of writeAll's fs.writeSync loop, run only when that threw
const sayErr = (s) => { try { writeAll(2, `${s}\n`); } catch { console.error(s); } };
// Neutralize page-controlled strings before they reach the markdown summary —
// a hostile nav label / class can't forge verdict lines, autolink, or inject a
// beacon. (The authoritative verdict + exit code derive from rows[].fail, never
// from parsing this text — this is defence in depth for the human-readable table.)
const safe = (s, max = 80) =>
  String(s == null ? '' : s).replace(/[\r\n]+/g, ' ').replace(/[`|<>[\]*_~#]/g, '').slice(0, max);

// ---- viewports ----
// `[name:]W` or `[name:]WxH`. An entry that is neither is a config error, never a guessed 1280px viewport.
function parseViewports(raw) {
  const vps = [];
  for (const tok of raw.split(/[\s,]+/).filter(Boolean)) {
    const m = /^(?:([^:]*):)?([1-9]\d*)(?:x([1-9]\d*))?$/i.exec(tok);
    if (!m) { configErrors.push(`viewports: "${tok}" is neither W nor WxH (a "name:" in front is optional)`); continue; }
    const width = Number(m[2]);
    const mobile = width <= 600;
    vps.push({ name: m[1] || `${width}w`, width, height: Number(m[3]) || (mobile ? 800 : 1080), mobile });
  }
  if (!vps.length) configErrors.push('viewports: no usable entry, so no page can be rendered');
  return vps;
}
const VIEWPORTS = parseViewports(VIEWPORTS_RAW);

// ---- token scoping: the target hosts + their www/apex variants, judged per redirect hop (./request-scope.mjs) ----
const SCOPE = requestScope(URLS);
let tokenRefused = false;

// ---- nav inventory ----
let navSpec = null;
let navSkipReason = '';
let navFault = ''; // the file is there and cannot be used: a failing nav row, where a missing file is a skip
// Read the nav file whenever it exists — NOT only when `nav` is in `checks`.
// It carries two independent things: the nav inventory (used by the nav check)
// and `landmarks` (used by the render check). Gating the read on the nav check
// meant `checks: render` silently fell back to the DEFAULT `header/main/footer`
// selectors, measuring different elements than the caller's verify-nav.json
// declares — the same failure mode as an ambiguous selector, one level up. No
// fleet caller sets `checks:` today (all take the `render,nav` default), so this
// disarms a trap rather than changing any live verdict.
if (NAV_FILE && fs.existsSync(NAV_FILE)) {
  try {
    const spec = JSON.parse(fs.readFileSync(NAV_FILE, 'utf8'));
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) throw new Error('not a JSON object');
    navSpec = spec;
    // Landmarks alone are a file with no inventory in it: nav is skipped, as with no file. Half an inventory is a fault.
    if (!('nav_selector' in spec) && !('items' in spec)) navSkipReason = 'the nav-file declares no nav selector and no items';
    else if (typeof spec.nav_selector !== 'string' || !spec.nav_selector.trim()) navFault = 'the nav-file declares no nav selector';
    if (CHECKS.has('render') && 'landmarks' in spec && !(Array.isArray(spec.landmarks) && spec.landmarks.length)) {
      configNotes.push('nav-file: landmarks is not a list of selectors, so render measures the default header, main and footer');
    }
  } catch (e) {
    navFault = `nav-file unparseable (${e.message})`;
    if (CHECKS.has('render')) configNotes.push(`${navFault}: its landmarks are not read either, so render measures the default header, main and footer`);
  }
} else {
  navSkipReason = NAV_FILE ? `nav-file not found at ${NAV_FILE}` : 'no nav-file configured';
}
const LANDMARKS =
  (navSpec && Array.isArray(navSpec.landmarks) && navSpec.landmarks.length && navSpec.landmarks) ||
  ['header', 'main', 'footer'];

// href compare: tolerate trailing slash, absolute-vs-relative, query/hash.
function pathOf(href, base) {
  // Normalize percent-octet case so an already-encoded href (e.g. WP's
  // lowercase `/%cf%87…/`) compares equal whether the DOM or the inventory
  // emits it upper- or lower-case — the WHATWG URL API preserves existing
  // encoding case, only uppercasing when it encodes raw UTF-8 itself.
  const norm = (p) => p.replace(/%[0-9a-fA-F]{2}/g, (m) => m.toUpperCase());
  try {
    const u = new URL(href, base || 'https://x.invalid');
    let p = u.pathname.replace(/\/+$/, '');
    return norm(p || '/');
  } catch {
    return norm(String(href || '').split(/[?#]/)[0].replace(/\/+$/, '') || '/');
  }
}
const labelEq = (a, b) => a.replace(/\s+/g, ' ').trim() === b.replace(/\s+/g, ' ').trim();

let overallFail = false;
const rows = [];
// affordance: per URL, the findings of each viewport; faults (the gate could not look) kept apart —
// a fault is never a finding about the caller's page.
const affByUrl = [];
const affFaults = [];
const affStats = { controls: 0, clicked: 0, cursors: 0 };

let browser; // launched below, once there is something to render

async function newContext(vp, extra = {}) {
  const ctx = await browser.newContext({
    viewport: { width: vp.width, height: vp.height },
    isMobile: vp.mobile,
    hasTouch: vp.mobile,
    deviceScaleFactor: vp.mobile ? 3 : 1,
    userAgent: vp.mobile ? MOBILE_UA : DESKTOP_UA,
    ...extra,
  });
  // LiteSpeed Guest Mode reloads a page whose visitor lacks this cookie, mid-run (a11y-audit's audit.sh sets
  // it for the same reason). It is about the server, not the token, so it is set on every run.
  if (SCOPE.origins.length) {
    await ctx.addCookies(SCOPE.origins.map((url) => ({ name: '_lscache_vary', value: '1', url })));
  }
  return ctx;
}

// The only way a page is opened, here and in motion.mjs: the token is in place before the first navigation.
async function newPage(ctx) {
  const page = await ctx.newPage();
  watchNetwork(page);
  if (VERIFY_TOKEN) {
    await attachToken(ctx, page, {
      token: VERIFY_TOKEN,
      scope: SCOPE,
      onRefused: () => { tokenRefused = true; },
    });
  }
  return page;
}

async function gotoSettle(page, url) {
  const settle = async () => {
    await waitQuiet(page, 8000);
    if (WAIT_MS) await page.waitForTimeout(WAIT_MS);
  };
  const res = await page.goto(url, { waitUntil: 'load', timeout: 35000 });
  await settle();
  if (!res || res.status() < 400) return;
  // An error page wears the site's own header and footer, so it passes every layout check: the status decides.
  // The status of the document now on screen, that is: a bot challenge answers 403, sets its cookie and loads
  // the page again. The read fails while that load is under way, hence the second one.
  const shown = () => page.evaluate(() => performance.getEntriesByType('navigation')[0].responseStatus);
  const status = await shown().catch(async () => { await settle(); return shown().catch(() => 0); }) || res.status();
  if (status >= 400) throw new Error(`HTTP ${status} — an error page, not the page to check`);
  await settle();
}

// In-page measurement: overflow + landmark geometry. Pure DOM, returns plain data.
const MEASURE = (args) => {
  const { tol, landmarks } = args;
  const docEl = document.documentElement;
  const vw = docEl.clientWidth; // excludes scrollbar — the canonical width
  const scrollW = Math.max(docEl.scrollWidth, document.body ? document.body.scrollWidth : 0);
  const res = { vw, scrollW, overflow: scrollW - vw > tol, offenders: [], landmarks: [] };
  if (res.overflow) {
    const all = document.body ? document.body.querySelectorAll('*') : [];
    for (const el of all) {
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      // Off-canvas drawers (fixed/absolute, slid off via transform) are not
      // user-visible overflow — skip them as offenders + as inert subtrees.
      if (el.closest('[inert],[aria-hidden="true"]')) continue;
      if (st.position === 'fixed' || st.position === 'absolute') continue;
      const r = el.getBoundingClientRect();
      if (r.width === 0 || r.height === 0) continue;
      if (r.right > vw + tol && r.left < vw) {
        res.offenders.push({
          tag: el.tagName.toLowerCase(),
          cls: (el.className && el.className.toString ? el.className.toString() : '').slice(0, 36),
          right: Math.round(r.right),
        });
        if (res.offenders.length >= 8) break;
      }
    }
  }
  // A landmark selector resolves the way `document.querySelector` does — FIRST
  // MATCH IN DOCUMENT ORDER — so an unscoped selector can silently measure
  // something that is not the landmark at all: a drawer's chrome `<footer>`, a
  // `<blockquote><footer>` citation, an `<article><header>`. Record WHICH element
  // was resolved, how many others matched, and the two containers that explain
  // a wrong resolution, so the report can name the element instead of only the
  // selector. All report-only — none of these fields reaches a verdict.
  //
  // Identifiers are rendered `‹tag id="x" class="y"›`, NOT `<tag …>`: the
  // reporter's safe() strips `<`, `>` and `#` (page-controlled text must not be
  // able to inject HTML into the markdown step summary), and HTML-entity
  // escaping would leave `&lt;footer&gt;` litter in the job-log mirror — which is
  // the sink you actually read this in. Do not "restore" angle brackets.
  const ident = (n) => {
    if (!n || !n.tagName) return '';
    const tag = n.tagName.toLowerCase();
    const id = n.id ? ` id="${String(n.id).slice(0, 40)}"` : '';
    const raw = (n.getAttribute && n.getAttribute('class')) || '';
    const cls = raw.replace(/\s+/g, ' ').trim().slice(0, 40);
    return `‹${tag}${id}${cls ? ` class="${cls}"` : ''}›`;
  };
  // The nearest display:none ancestor. THE single most useful fact about a
  // 0-height landmark: an element inside a display:none subtree keeps its OWN
  // computed display (`block`) while its rect collapses to 0×0, so it trips the
  // collapse test with nothing in the message pointing at the real cause.
  // (shop-site 2026-07-01→07-30: a `lg:hidden` drawer wrapper at ≥1024px, one
  // month of "collapsed landmark footer" that was never the site footer.)
  const hiddenAncestor = (n) => {
    for (let p = n.parentElement; p; p = p.parentElement) {
      if (getComputedStyle(p).display === 'none') return p;
    }
    return null;
  };
  // Does anything of a 0-height landmark show? A fixed navbar or a row of floats takes no space in its parent, so
  // the landmark's own box is 0px high on a page that looks right. What shows: a box over 1px each way (sr-only
  // text is 1px), not hidden, transparent or off-canvas, and not cut away by a clipping ancestor of 1px or less.
  const showsContent = (land) => {
    const clips = (n, st) => {
      const r = n.getBoundingClientRect();
      return (st.overflowX !== 'visible' && r.width <= 1) || (st.overflowY !== 'visible' && r.height <= 1);
    };
    const shows = (n) => {
      const r = n.getBoundingClientRect();
      if (r.width <= 1 || r.height <= 1 || r.right <= 0 || r.left >= vw || r.bottom + scrollY <= 0) return false;
      if (!n.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
      const cs = getComputedStyle(n);
      if (/inset\(\s*50%/.test(cs.clipPath) || /rect\(\s*0(px)?[\s,]+0/.test(cs.clip)) return false;
      if (cs.position === 'fixed' && (r.top >= innerHeight || r.bottom <= 0)) return false;
      for (let p = n, st = cs; p !== land && st.position !== 'fixed';) {
        p = p.assignedSlot || p.parentElement || p.getRootNode().host;
        if (!p) break;
        st = getComputedStyle(p);
        if (clips(p, st)) return false; // the landmark itself included
      }
      return true;
    };
    const any = (n) => [...n.children, ...(n.shadowRoot ? n.shadowRoot.children : [])].some((c) => shows(c) || any(c));
    return any(land);
  };
  // Containers whose descendants are chrome or content, never page structure —
  // if the "landmark" sits inside one of these, the selector resolved wrong.
  const WRAP_SEL =
    'aside,dialog,[role="dialog"],[aria-modal="true"],[inert],[aria-hidden="true"],blockquote,figure,article,section';
  for (const sel of landmarks) {
    let els = [];
    try {
      // querySelectorAll()[0] === querySelector(): same element, same document
      // order — the resolution is unchanged, only now we can see the runners-up.
      els = Array.from(document.querySelectorAll(sel));
    } catch {
      /* bad selector */
    }
    const el = els[0] || null;
    if (!el) {
      res.landmarks.push({ sel, present: false, matchCount: 0 });
      continue;
    }
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    const hid = hiddenAncestor(el);
    // Start at parentElement so a landmark that IS an `<aside>`/`<section>`
    // doesn't report itself as its own wrapper.
    const wrapEl = el.parentElement ? el.parentElement.closest(WRAP_SEL) : null;
    // The runner-up that is probably the element the author meant: the first
    // other match that actually renders. Turns "the selector is ambiguous" into
    // "here is the one you wanted".
    let alt = null;
    for (let k = 1; k < els.length && k < 12; k++) {
      const rk = els[k].getBoundingClientRect();
      if (rk.height > 0 && rk.width > 0) {
        alt = { n: k + 1, ident: ident(els[k]), h: Math.round(rk.height) };
        break;
      }
    }
    res.landmarks.push({
      sel,
      present: true,
      matchCount: els.length,
      ident: ident(el),
      hiddenAnc: hid ? ident(hid) : '',
      // Suppress the wrapper when it IS the display:none ancestor — one clause
      // naming that element is the useful message, two is noise.
      wrap: wrapEl && wrapEl !== hid ? ident(wrapEl) : '',
      alt,
      h: Math.round(r.height),
      shows: r.height < 0.5 && showsContent(el),
      w: Math.round(r.width),
      top: Math.round(r.top),
      left: Math.round(r.left),
      right: Math.round(r.right),
      bottom: Math.round(r.bottom),
      pos: st.position,
      display: st.display,
    });
  }
  return res;
};

// ---- landmark identification (report-only) ----
// A landmark verdict that names only the SELECTOR is unactionable when the
// selector is ambiguous: `collapsed landmark footer (0-height)` cost a month on
// shop-site because nothing in it said the flagged element was a mobile drawer's
// chrome `<footer>` (first in document order), not the site footer. These three
// clauses turn the same finding into a two-minute fix. Composition order is
// fixed: WHAT resolved → WHY it measured that way → WHAT ELSE matched.

// Does this landmark's resolution need explaining? True when the selector is
// ambiguous, or when the resolved element sits inside a container that means it
// is not the landmark (a drawer, a blockquote, a display:none subtree).
const needsIdent = (l) => !!(l && l.present && (l.matchCount > 1 || l.wrap || l.hiddenAnc));

// `resolved to ‹footer class="border-t px-5"›, whose ancestor ‹aside
//  id="mobile-menu"› is display:none — that ancestor is the cause, not this element`
function resolvedClause(l) {
  if (!l || !l.ident) return '';
  let s = `resolved to ${safe(l.ident, 72)}`;
  if (l.hiddenAnc) s += `, whose ancestor ${safe(l.hiddenAnc, 56)} is display:none — that ancestor is the cause, not this element`;
  else if (l.wrap) s += ` inside ${safe(l.wrap, 56)}`;
  return s;
}

// `3 elements match "footer" (first match in document order wins) — match 3 of 3
//  ‹footer class="site-footer"› renders 412px tall`
//
// Ordinals are spelled "match 3 of 3", never "#3": the composed problem string
// is passed through safe() again at the note() call, which strips `#` along with
// every other markdown-hostile character — so a `#` here silently becomes a bare
// digit. Same reason the identifiers use ‹…› instead of <…>.
function ambiguityClause(l) {
  if (!l || !(l.matchCount > 1)) return '';
  let s = `${l.matchCount} elements match "${safe(l.sel, 28)}" (first match in document order wins)`;
  if (l.alt) s += ` — match ${l.alt.n} of ${l.matchCount} ${safe(l.alt.ident, 56)} renders ${l.alt.h}px tall`;
  return s;
}

// The full "which element, and why" tail for one landmark.
function identTail(l) {
  return [resolvedClause(l), ambiguityClause(l)].filter(Boolean).join('; ');
}

function overlapFailures(landmarks) {
  // Only consider in-flow (static/relative), present, sized landmarks. Fixed /
  // sticky / absolute landmarks legitimately overlay content (e.g. a fixed
  // header above the main padding-top) — never an overlap bug.
  const flow = landmarks.filter(
    (l) => l.present && l.h > 0 && l.w > 0 && (l.pos === 'static' || l.pos === 'relative')
  );
  const fails = [];
  for (let i = 0; i < flow.length; i++) {
    for (let j = i + 1; j < flow.length; j++) {
      const a = flow[i];
      const b = flow[j];
      const dx = Math.min(a.right, b.right) - Math.max(a.left, b.left);
      const dy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
      if (dx > OVERLAP_TOL && dy > OVERLAP_TOL) {
        // Overlap needs identification MORE than collapse does, because an
        // ambiguous selector here produces a false FAIL rather than a
        // mis-attributed one: `main#main ∩ footer` reads as broken layout when
        // the truth is that `footer` resolved to a `<blockquote><footer>`
        // citation nested inside main, so of course the boxes intersect.
        // (author.example is one populated `author` field away from exactly
        // this — landmarks ["header","main#main","footer"], gate ENFORCING.)
        // Annotate only the ambiguous side(s): two clean selectors that really
        // do overlap keep the terse original message.
        const why = [a, b]
          .filter(needsIdent)
          .map((l) => `${safe(l.sel, 28)} ${identTail(l)}`)
          .join(' · ');
        fails.push(`${safe(a.sel, 28)} ∩ ${safe(b.sel, 28)} (${dx}×${dy}px)${why ? ` — ${why}` : ''}`);
      }
    }
  }
  return fails;
}

// Ambiguous / mis-resolved landmark selectors seen anywhere in the run, deduped.
// Reported once at the end even when every check PASSED: a selector quietly
// measuring the wrong element is a latent false verdict in both directions, and
// a green run is exactly when nobody goes looking. Pass/fail is untouched.
const ambiguous = new Map();
function noteAmbiguity(url, vp, l) {
  if (!needsIdent(l)) return;
  const key = `${l.sel}|${l.ident}|${l.matchCount}|${l.hiddenAnc}|${l.wrap}`;
  if (!ambiguous.has(key)) ambiguous.set(key, { l, url, vp });
}

// A report over SUMMARY_CAP is cut for the step summary alone (fitReport, ./ux-report.mjs): GitHub drops
// a summary over 1 MiB. A fault in that cut costs the run its summary, never its exit code, and is one
// plain log line after the report, not an annotation (GitHub keeps 10 per level, the findings').
function publish(annotations = []) {
  let summary = out.join('\n') + '\n';
  let cutFault = '';
  if (summaryFile && Buffer.byteLength(summary) > SUMMARY_CAP) {
    try { summary = fitReport(out, runUrl); } catch (e) {
      cutFault = `verify-homepage: the report is over the step summary's limit and could not be cut, so the summary does not carry it; the job log above holds every row (${safe(String((e && e.message) || e), 160)})`;
    }
  }
  if (summaryFile && !cutFault) {
    try {
      fs.appendFileSync(summaryFile, summary);
    } catch {
      // Summary sink unwritable — nothing to do here: the job-log mirror below is
      // unconditional, so the report still reaches stdout, once.
    }
  }
  say(out.join('\n'));
  if (cutFault) say(cutFault);
  for (const l of annotations) say(l);
}

// ---- run ----
const targets = URLS.slice(0, MAX_URLS);
if (URLS.length > targets.length) configNotes.push(`max-urls: ${targets.length} of ${URLS.length} URLs are checked, the first ones listed`);
if (!targets.length) {
  sayErr('verify-homepage render-check: no URLs provided');
  process.exit(2);
}

note('## verify-homepage · structure + cross-viewport render');
note('');
note(`Viewports: ${VIEWPORTS.map((v) => `${v.name} ${v.width}×${v.height}`).join(' · ')}`);
if (CHECKS.has('nav')) note(navFault ? `Nav inventory: _unusable — ${safe(navFault, 120)}_` : navSkipReason ? `Nav inventory: _skipped — ${safe(navSkipReason, 120)}_` : `Nav inventory: \`${safe(NAV_FILE, 120)}\``);
note('');
for (const n of configNotes) note(`⚠️ ${safe(n, 240)}`);
if (configNotes.length) note('');

const noteConfigErrors = () => {
  for (const e of configErrors) note(`${FAIL ? '❌ **config error**' : '⚠️ **config error (report-only)**'} — ${safe(e, 240)}`);
};
if (!VIEWPORTS.length || !CHECKS.size) {
  noteConfigErrors();
  publish();
  process.exit(FAIL ? 1 : 0);
}
browser = await chromium.launch({ args: ['--no-sandbox'] });

for (const url of targets) {
  note(`### ${safe(url, 120)}`);
  note('');

  // ---- NAV inventory (once per URL, at the first/desktop viewport; the menu
  //      source is in the DOM regardless of which breakpoint hides it) ----
  if (CHECKS.has('nav') && navFault) {
    rows.push({ url, viewport: 'nav', kind: 'nav', fail: true, detail: navFault });
    overallFail = true;
    note(`- **nav inventory** ❌ — ${safe(navFault, 160)}`);
  } else if (CHECKS.has('nav') && !navSkipReason) {
    const vp = VIEWPORTS[0];
    const ctx = await newContext(vp);
    const page = await newPage(ctx);
    let navFail = false;
    const lines = [];
    try {
      await gotoSettle(page, url);
      const actual = await page.evaluate((sel) => {
        let els = [];
        try {
          els = Array.from(document.querySelectorAll(sel));
        } catch {
          return null;
        }
        return els.map((a) => ({
          label: (a.textContent || '').replace(/\s+/g, ' ').trim(),
          href: a.getAttribute('href') || '',
        }));
      }, navSpec.nav_selector);

      const expected = Array.isArray(navSpec.items) ? navSpec.items : [];
      if (actual === null) {
        navFail = true;
        lines.push(`invalid nav_selector \`${safe(navSpec.nav_selector, 60)}\``);
      } else if (actual.length !== expected.length) {
        navFail = true;
        lines.push(
          `count ${actual.length} ≠ expected ${expected.length} — got [${actual.map((a) => safe(a.label, 24)).join(', ')}]`
        );
      } else {
        for (let i = 0; i < expected.length; i++) {
          const e = expected[i];
          const a = actual[i];
          const okLabel = labelEq(e.label, a.label);
          const okHref = pathOf(e.href, url) === pathOf(a.href, url);
          if (!okLabel || !okHref) {
            navFail = true;
            lines.push(
              `#${i + 1} expected "${safe(e.label, 24)}"→${safe(pathOf(e.href, url), 40)} got "${safe(a.label, 24)}"→${safe(pathOf(a.href, url), 40)}`
            );
          }
        }
      }
    } catch (e) {
      navFail = true;
      lines.push(`error: ${safe(e.message, 80)}`);
    } finally {
      await ctx.close();
    }
    rows.push({ url, viewport: 'nav', kind: 'nav', fail: navFail, detail: lines.join('; ') });
    if (navFail) overallFail = true;
    note(`- **nav inventory** ${navFail ? '❌' : '✅'}${navFail ? ' — ' + lines.map((l) => safe(l, 160)).join(' · ') : ` (${(navSpec.items || []).length} items in order)`}`);
  }

  // ---- RENDER matrix (per viewport) + the page-sharing families + AFFORDANCE (same page load, after the
  //      measurement), then the families that need their own browser contexts ----
  const affViewports = [];
  const affNotes = new Set(); // what the click leg did on this page (e.g. rejected the cookie banner)
  const famViewports = Object.fromEntries(FAMILIES.map((f) => [f.name, []]));
  const famNotes = Object.fromEntries(FAMILIES.map((f) => [f.name, new Set()]));
  const addFam = (f, vp, r) => {
    if (r.fault) { f.faults.push(`${vp.name}: ${r.fault}`); return; }
    famViewports[f.name].push({ viewport: vp.name, findings: r.findings });
    for (const n of r.notes || []) famNotes[f.name].add(n);
    for (const [k, v] of Object.entries(r.stats || {})) {
      if (typeof v === 'number') f.stats[k] = Math.max(f.stats[k] || 0, v);
      else if (v) f.stats[k] = v;
    }
  };
  if (CHECKS.has('render') || CHECKS.has('affordance') || PAGE_FAMILIES.length || OWN_FAMILIES.length) {
    for (const vp of VIEWPORTS) {
      const problems = [];
      if (CHECKS.has('render') || CHECKS.has('affordance') || PAGE_FAMILIES.length) {
        const ctx = await newContext(vp);
        const page = await newPage(ctx);
        try {
          await gotoSettle(page, url);
          if (CHECKS.has('render')) {
          const m = await page.evaluate(MEASURE, { tol: OVERFLOW_TOL, landmarks: LANDMARKS });
          if (m.overflow) {
            const who = m.offenders.length
              ? ' — ' + m.offenders.map((o) => `${o.tag}.${safe(o.cls, 24)}@${o.right}`).join(', ')
              : '';
            problems.push(`horizontal overflow: scrollW ${m.scrollW} > ${m.vw}${who}`);
          }
          for (const l of m.landmarks) {
            noteAmbiguity(url, vp.name, l);
            if (!l.present) {
              problems.push(`missing landmark ${safe(l.sel, 28)}`);
            } else if (l.display !== 'none' && l.display !== 'contents' && l.h <= 0 && !l.shows) {
              // display:contents generates no box (height 0) but its children
              // render — not a collapse. (overlapFailures already skips it: its
              // 0×0 rect fails the h>0/w>0 in-flow filter.)
              const tail = identTail(l);
              problems.push(`collapsed landmark ${safe(l.sel, 28)} (0-height)${tail ? ` — ${tail}` : ''}`);
            }
          }
          for (const f of overlapFailures(m.landmarks)) problems.push(`overlap ${f}`);
          }
          // The page-sharing families: read-only first (consent, forms, target), the Tab-walk after them.
          for (const f of PAGE_FAMILIES) {
            addFam(f, vp, await f.run({ page, url, vp, opts: { selector: CONSENT_SELECTOR, allow: CONSENT_ALLOW } }));
          }
          // AFFORDANCE runs LAST on the page: its label-click leg interacts with the document (and
          // restores it), which nothing above may see.
          if (CHECKS.has('affordance')) {
            const a = await runAffordance(page);
            for (const n of a.notes || []) affNotes.add(n);
            if (a.fault) affFaults.push(`${vp.name}: ${a.fault}`);
            else {
              affViewports.push({ viewport: vp.name, findings: a.findings });
              affStats.controls = Math.max(affStats.controls, a.stats.controls);
              affStats.clicked = Math.max(affStats.clicked, a.stats.clicked);
              affStats.cursors = Math.max(affStats.cursors, a.stats.cursors);
            }
          }
        } catch (e) {
          if (CHECKS.has('render')) problems.push(`load error: ${safe(e.message, 80)}`);
          if (CHECKS.has('affordance')) affFaults.push(`${vp.name}: page did not load — ${safe(e.message, 80)}`);
          for (const f of PAGE_FAMILIES) f.faults.push(`${vp.name}: page did not load — ${safe(e.message, 80)}`);
        } finally {
          await ctx.close();
        }
      }
      // The families with their own browser contexts (reduced motion, layout shift).
      for (const f of OWN_FAMILIES) {
        try {
          addFam(f, vp, await f.run({ newContext, newPage, gotoSettle, url, vp, opts: { clsBudget: CLS_BUDGET } }));
        } catch (e) {
          f.faults.push(`${vp.name}: ${safe(e.message, 80)}`);
        }
      }
      if (!CHECKS.has('render')) continue;
      const fail = problems.length > 0;
      if (fail) overallFail = true;
      rows.push({ url, viewport: vp.name, kind: 'render', fail, detail: problems.join('; ') });
      note(
        // 320, not the original 200: a landmark finding now carries the resolved
        // element + its wrapper + the runner-up match, and truncating that tail
        // would cut off exactly the part that makes the finding actionable.
        // Still a bounded length — safe() caps every page-derived fragment too.
        `- **${vp.name}** (${vp.width}×${vp.height}) ${fail ? '❌' : '✅'}${fail ? ' — ' + problems.map((p) => safe(p, 320)).join(' · ') : ''}`
      );
    }
  }

  // ---- AFFORDANCE report for this URL ----
  if (CHECKS.has('affordance')) {
    const groups = groupFindings(affViewports, AFFORDANCE_ORDER);
    affByUrl.push({ url, groups });
    note(`- **affordance** ${groups.length ? (FAIL_AFF ? '❌' : '⚠️') : '✅'}${groups.length ? ` — ${groups.length} finding group(s)` : ` (no finding across ${affViewports.length} viewport(s))`}`);
    for (const g of groups.slice(0, 30)) note(`  - **${g.rule}** ${formatGroup(g, safe, VIEWPORTS.length)}`);
    if (groups.length > 30) note(`  - …and ${groups.length - 30} more`);
    for (const n of [...affNotes].slice(0, 5)) note(`  - ℹ️ ${safe(n, 200)}`);
  }
  // ---- the v1.27.0 families' reports for this URL, in the brief's order ----
  for (const f of FAMILIES) {
    const vps = famViewports[f.name];
    const groups = groupFindings(vps, f.order);
    f.byUrl.push({ url, groups });
    note(`- **${f.name}** ${groups.length ? (f.fail ? '❌' : '⚠️') : '✅'}${groups.length ? ` — ${groups.length} finding group(s)` : ` (no finding across ${vps.length} viewport(s))`}`);
    for (const g of groups.slice(0, 30)) note(`  - **${g.rule}** ${formatGroup(g, safe, VIEWPORTS.length)}`);
    if (groups.length > 30) note(`  - …and ${groups.length - 30} more`);
    for (const n of [...famNotes[f.name]].slice(0, 5)) note(`  - ℹ️ ${safe(n, 200)}`);
  }
  note('');
}

await browser.close();

if (tokenRefused) {
  note('⚠️ Chromium refused the verify token as a header value, so some requests went without it (a line break in the secret?).');
  note('');
}

// ---- landmark-resolution advisory (report-only, printed on PASS too) ----
if (ambiguous.size) {
  const seen = [...ambiguous.values()];
  note('---');
  note('');
  note('#### ⚠️ landmark selectors that did not resolve cleanly (advisory — no verdict effect)');
  note('');
  note(
    'Landmarks resolve with `document.querySelector` — **first match in document order wins**. ' +
      'Each row below measured an element that is either one of several matches, or nested in a ' +
      'container that means it is not the landmark. That makes the geometry asserts (collapse, ' +
      'overlap) fire on — or silently pass over — the wrong box.'
  );
  note('');
  for (const { l, url, vp } of seen.slice(0, 8)) {
    const bits = [`${l.matchCount} match${l.matchCount === 1 ? '' : 'es'}`, `resolved ${safe(l.ident, 72)}`];
    if (l.hiddenAnc) bits.push(`ancestor ${safe(l.hiddenAnc, 56)} is display:none`);
    else if (l.wrap) bits.push(`inside ${safe(l.wrap, 56)}`);
    if (l.alt) bits.push(`match ${l.alt.n} of ${l.matchCount} ${safe(l.alt.ident, 56)} is ${l.alt.h}px tall`);
    note(`- \`${safe(l.sel, 40)}\` — ${bits.join(' · ')}  _(first seen: ${safe(url, 60)} @ ${safe(vp, 16)})_`);
  }
  if (seen.length > 8) note(`- …and ${seen.length - 8} more`);
  note('');
  note(
    'Fix at the source: scope the selector in `verify-nav.json` (`body > footer`, `main#main`), ' +
      'or stop using landmark elements for non-landmark chrome (drawer headers/footers, citation ' +
      '`<footer>`s). A scoped selector is precise but only asserts what it names — see ' +
      '`verify-homepage/README.md` → "Selector precision vs. catching markup regressions".'
  );
  note('');
}

// ---- verdict ----
const failed = rows.filter((r) => r.fail);
note('---');
note('');
if (STRUCTURE) {
  if (!rows.length) {
    // Only `nav` can get here, its nav-file missing. That skip is documented beside other checks; alone, the
    // run looked at nothing, and that is not a PASS.
    const alone = CHECKS.size === 1;
    if (alone) configErrors.push(`nothing was graded: nav is the only check and it was skipped (${navSkipReason})`);
    else note(`⚠️ **structure not graded** — nav was skipped (${safe(navSkipReason, 160)}).`);
  } else if (failed.length === 0) {
    note(configErrors.length ? `${rows.length} checks held across ${targets.length} page(s), ${VIEWPORTS.length} viewport(s), but not all that was asked for ran:` : `✅ **PASS** — ${rows.length} checks across ${targets.length} page(s), ${VIEWPORTS.length} viewport(s).`);
  } else {
    note(`${FAIL ? '❌ **FAIL**' : '⚠️ **WARN (report-only)**'} — ${failed.length}/${rows.length} checks broke.`);
  }
}
noteConfigErrors();

// ---- affordance verdict + annotations ----
// Its own verdict line and its own exit switch: it never moves the render/nav result above. A fault
// (the check could not look) is reported as one and exits like a finding would — `fail-on-affordance ?
// 1 : 0` — never as a PASS, and never as a finding about the page.
let affNFindings = 0;
let affBlocks = false;
if (CHECKS.has('affordance')) {
  affNFindings = affByUrl.reduce((n, u) => n + u.groups.length, 0);
  const faulted = affFaults.length > 0;
  affBlocks = FAIL_AFF && (affNFindings > 0 || faulted);
  const tally = `${affStats.controls} checkbox/radio, ${affStats.clicked} label-click(s), ${affStats.cursors} cursor probe(s)`;
  if (faulted) {
    note(`${FAIL_AFF ? '❌' : '⚠️'} **affordance could not look** (a fault in the gate, not a verdict on the page) — ${safe(affFaults.slice(0, 3).join(' · '), 300)}`);
    note('');
  }
  if (affNFindings === 0 && !faulted) note(`✅ **affordance PASS** — ${targets.length} page(s), ${VIEWPORTS.length} viewport(s); ${tally}.`);
  else if (affNFindings > 0) note(`${FAIL_AFF ? '❌ **affordance FAIL**' : '⚠️ **affordance WARN (report-only)**'} — ${affNFindings} finding group(s) over ${targets.length} page(s); ${tally}.`);
}

// ---- the v1.27.0 families' verdicts: one line each, one switch each, none moving another's result ----
// A fault (the check could not look) is reported as one and exits like a finding would —
// `fail-on-<family> ? 1 : 0` — never as a PASS, and never as a finding about the page.
let famBlocks = false;
for (const f of FAMILIES) {
  const n = f.byUrl.reduce((k, u) => k + u.groups.length, 0);
  const faulted = f.faults.length > 0;
  f.nFindings = n;
  if (f.fail && (n > 0 || faulted)) famBlocks = true;
  const tally = f.tally(new Proxy(f.stats, { get: (t, k) => t[k] ?? 0 }));
  if (faulted) {
    note(`${f.fail ? '❌' : '⚠️'} **${f.name} could not look** (a fault in the gate, not a verdict on the page) — ${safe(f.faults.slice(0, 3).join(' · '), 300)}`);
    note('');
  }
  if (n === 0 && !faulted) note(`✅ **${f.name} PASS** — ${targets.length} page(s), ${VIEWPORTS.length} viewport(s); ${tally}.`);
  else if (n > 0) note(`${f.fail ? `❌ **${f.name} FAIL**` : `⚠️ **${f.name} WARN (report-only)**`} — ${n} finding group(s) over ${targets.length} page(s); ${tally}.`);
}
// One workflow command per group — `::error` when that family blocks, `::warning` when it only reports —
// capped at what GitHub keeps per step per level. Printed AFTER the report (below), so the log reads
// report → annotations like the sibling gates.
const annotationItems = [];
if (CHECKS.has('affordance')) {
  for (const u of affByUrl) for (const g of u.groups) annotationItems.push({ family: 'affordance', level: FAIL_AFF ? 'error' : 'warning', url: u.url, g });
}
for (const f of FAMILIES) {
  for (const u of f.byUrl) for (const g of u.groups) annotationItems.push({ family: f.name, level: f.fail ? 'error' : 'warning', url: u.url, g });
}
const annotations = annotationLines(annotationItems);

publish(annotations);

if ((FAIL && (failed.length || configErrors.length)) || affBlocks || famBlocks) process.exit(1);
process.exit(0);
