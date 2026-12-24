// form-protection check engine — PURE functions, no network, no process exit.
// Parses the raw (JS-disabled) served HTML with a real DOM parser (cheerio),
// finds bot-widget-carrying forms, classifies their sitekeys, and resolves the
// submit endpoint for the live probe. The CLI (check.mjs) does the fetching +
// POST probes + I/O and calls these; selftest.mjs unit-tests them offline.
//
// Two CRITICAL checks (see README):
//   sitekey-real    — the widget ships a real sitekey, not a test/placeholder key
//   server-rejects  — the submit endpoint hard-rejects a tokenless / junk-token POST
// Everything else is WARN/INFO advisory.
import { load } from 'cheerio';

export const SEV = { CRIT: 'critical', WARN: 'warn', INFO: 'info', OK: 'ok' };

const f = (id, sev, msg) => ({ id, sev, msg });

// ---------- sitekey classification ----------

// Cloudflare Turnstile: real sitekeys are issued under 0x4…; the documented
// force-pass/force-block/force-challenge test keys all start 1x/2x/3x, and
// 0x followed by all zeros is the classic unset-env placeholder (exactly what
// agency-astro falls back to when PUBLIC_TURNSTILE_SITE_KEY is missing at build).
const TURNSTILE_TEST_PREFIX = /^[123]x/i;
const TURNSTILE_ZERO_PLACEHOLDER = /^0x0+$/i;
// Google reCAPTCHA: the documented universal test pair starts 6LeIxAcT (site)
// / same-shape secret — real keys have a random middle, so the prefix is safe.
const RECAPTCHA_TEST_PREFIX = /^6L[ec]IxAcT/i;
// hCaptcha: documented publisher/pro/enterprise test sitekeys.
const HCAPTCHA_TEST_KEYS = new Set([
  '10000000-ffff-ffff-ffff-000000000001',
  '20000000-ffff-ffff-ffff-000000000002',
  '30000000-ffff-ffff-ffff-000000000003',
]);

// → 'missing' | 'test' | 'real'. extra entries are exact values, or prefixes
// when they end with '*' (the test-sitekeys input).
export function classifySitekey(raw, extra = []) {
  const key = String(raw ?? '').trim();
  if (!key) return 'missing';
  if (TURNSTILE_TEST_PREFIX.test(key)) return 'test';
  if (TURNSTILE_ZERO_PLACEHOLDER.test(key)) return 'test';
  if (RECAPTCHA_TEST_PREFIX.test(key)) return 'test';
  if (HCAPTCHA_TEST_KEYS.has(key.toLowerCase())) return 'test';
  for (const e of extra) {
    if (!e) continue;
    if (e.endsWith('*') ? key.startsWith(e.slice(0, -1)) : key === e) return 'test';
  }
  return 'real';
}

// ---------- form-endpoints map ----------

// One entry per line: `<css-selector> => <endpoint> [mode=json] [token=<field>] [expect=<substring>]`
//   selector — matches the form element itself OR any element inside it (so a
//              widget container id like #turnstile-checkout works too). Every
//              entry that matches a form is probed: a form fronting two gated
//              endpoints carries two lines.
//   endpoint — absolute URL or path (resolved against the page URL)
//   mode     — form (default, urlencoded) | json
//   token    — token field name for the junk-token probe (default: per widget
//              type in form mode, turnstileToken in json mode)
//   expect   — substring the reject body MUST contain (the bot-gate's reject
//              signature, e.g. turnstile_failed). This is what distinguishes
//              "the bot gate rejected" from "field validation rejected while
//              the bot gate silently skip-verified" — set it wherever you know
//              the signature.
//   fields   — extra static control fields for the probe body, k:v pairs
//              comma-separated (fields=formType:contact) — for routing fields
//              a handler checks BEFORE the bot gate. Form-mode probes also
//              auto-include the form's hidden inputs for the same reason.
// An entry's `faults` are its own mistakes, [{ id, sev, msg }]: an unknown option, or a selector that
// does not parse (`unusable`), would switch a probe or its `expect` off in silence.
const ENTRY_OPTIONS = ['mode', 'token', 'expect', 'fields'];
export function parseEndpointMap(raw) {
  const entries = [];
  for (const line of String(raw || '').split(/\n+/)) {
    const t = line.trim();
    if (!t) continue;
    const i = t.indexOf('=>');
    // '#'-lines are comments ONLY when they carry no '=>' — an id selector
    // (#checkout-form => …) also starts with '#'.
    if (i < 0 && t.startsWith('#')) continue;
    const selector = i > 0 ? t.slice(0, i).trim() : '';
    const parts = i > 0 ? t.slice(i + 2).trim().split(/\s+/) : [];
    const endpoint = parts.shift() || '';
    if (!selector || !endpoint) { entries.push({ error: t }); continue; }
    const opts = {}, faults = [];
    const fault = (sev, msg) => faults.push(f('config-error', sev, msg));
    for (const p of parts) {
      const j = p.indexOf('='), key = p.slice(0, j);
      if (j < 1) fault(SEV.WARN, `"${p}" is not an option=value pair, ignored (a value cannot hold a space)`);
      else if (!ENTRY_OPTIONS.includes(key)) fault(SEV.CRIT, `unknown option "${key}" (known: ${ENTRY_OPTIONS.join(', ')})`);
      else opts[key] = p.slice(j + 1);
    }
    if (opts.mode && !['json', 'form'].includes(opts.mode)) fault(SEV.WARN, `mode "${opts.mode}" is not json or form, so the probe posts a urlencoded form`);
    let unusable = false;
    try { load('<form></form>')('form').is(selector); } catch (e) { unusable = true; fault(SEV.CRIT, `not a CSS selector (${e.message}), so nothing is probed`); }
    const fields = {};
    for (const pair of (opts.fields || '').split(',')) {
      const k = pair.indexOf(':');
      if (k > 0) fields[pair.slice(0, k).trim()] = pair.slice(k + 1).trim();
    }
    entries.push({
      selector, endpoint,
      mode: opts.mode === 'json' ? 'json' : 'form',
      token: opts.token || '',
      expect: opts.expect || '',
      fields, faults, unusable,
    });
  }
  return entries;
}

// ---------- page analysis ----------

const WIDGET_TYPES = [
  ['.cf-turnstile', 'turnstile'],
  ['.g-recaptcha', 'recaptcha'],
  ['.h-captcha', 'hcaptcha'],
  ['[data-sitekey]', 'sitekey'],
];
const WIDGET_UNION = WIDGET_TYPES.map(([s]) => s).join(', ');

export const TOKEN_FIELD = {
  turnstile: 'cf-turnstile-response',
  recaptcha: 'g-recaptcha-response',
  hcaptcha: 'h-captcha-response',
};

// Client-rendered widgets (shop-site checkout) carry no data-sitekey in the
// static HTML — the key lives in an inline script (`turnstileSiteKey = "…"`,
// `sitekey: "…"`). Scrape every quoted value assigned to a *sitekey-ish name.
export function sitekeysFromScripts($) {
  const keys = [];
  $('script').each((_, el) => {
    const text = $(el).text() || '';
    for (const m of text.matchAll(/sitekey["']?\s*[:=]\s*["']([^"']*)["']/gi)) keys.push(m[1]);
  });
  return keys;
}

function describeForm($, el) {
  const $el = $(el);
  const id = $el.attr('id');
  if (id) return `form#${id}`;
  // A site's own routing attribute (`data-form`, `data-<site>-form`) names the form best; then `name`.
  const dataAttr = Object.keys(el.attribs || {}).find((a) => /^data-(?:[a-z0-9-]+-)?form$/.test(a) && $el.attr(a));
  const attr = dataAttr || ($el.attr('name') ? 'name' : '');
  if (attr) return `form[${attr}="${$el.attr(attr)}"]`;
  const cls = ($el.attr('class') || '').trim().split(/\s+/)[0];
  return cls ? `form.${cls}` : 'form';
}

function resolveUrl(endpoint, base) {
  try { return new URL(endpoint, base).href; } catch { return null; }
}

// Analyze one fetched page. Returns { findings, surfaces, gatedForms, usedEntries } where
// each surface is a probe target: { form, page, base, endpoint, mode, tokenField,
// expect, widgetType, mapped }, and gatedForms counts the forms (and formless
// mapped surfaces) they came from — a form mapped to two endpoints is one form
// with two surfaces. Endpoints are NOT deduped here — the CLI dedupes across
// pages before probing. `finalUrl` is where the redirects landed: a browser resolves
// an action, and sends its Origin, from there; the report names the URL as wired.
export function analyzeForms({ requestUrl, finalUrl = requestUrl, html, endpointMap = [], extraTestKeys = [] }) {
  const $ = load(html);
  const findings = [];
  const surfaces = [];
  let gatedForms = 0;
  const scriptKeys = sitekeysFromScripts($);
  const usedEntries = new Set();

  const gradeKey = (key, where) => {
    const cls = classifySitekey(key, extraTestKeys);
    if (cls === 'missing') findings.push(f('sitekey-real', SEV.CRIT, `${where} — sitekey is missing/empty (widget can never issue a token; on an enforcing server every real user is rejected, on a skip-verifying server the gate is a no-op)`));
    else if (cls === 'test') findings.push(f('sitekey-real', SEV.CRIT, `${where} — sitekey "${key}" is a KNOWN TEST/PLACEHOLDER key (test keys pass every client, so the widget is decorative)`));
    return cls;
  };

  // Grade sitekeys scraped from inline scripts. A page can match more than one
  // assignment (unrelated config blobs); empty matches only count when NOTHING
  // non-empty was found — an all-empty scrape is the unset-env-at-build signal.
  const gradeScriptKeys = (where) => {
    const nonEmpty = scriptKeys.filter((k) => String(k).trim() !== '');
    (nonEmpty.length ? nonEmpty : scriptKeys).forEach((k) => gradeKey(k, where));
  };

  // Every entry that matches the form, in map order. One form can front several
  // gated endpoints (shop-site's checkout places the order and sends the
  // abandoned-cart ping, each behind its own widget): each gets a probe that
  // carries this form's hidden inputs and widget token field, while the form's
  // sitekey is graded once. A later entry left to pass 2 would get neither.
  const mapEntriesFor = (formEl) => endpointMap.filter((e) => {
    if (e.error) return false;
    try { return $(formEl).is(e.selector) || $(formEl).find(e.selector).length > 0; } catch { return false; }
  });

  // 1. widget-carrying <form>s (the agency-astro shape: static data-sitekey + action attr)
  $('form').each((_, formEl) => {
    const $form = $(formEl);
    const widget = $form.find(WIDGET_UNION).first();
    const entries = mapEntriesFor(formEl);
    entries.forEach((e) => usedEntries.add(e));
    if (!widget.length && !entries.length) return; // plain form — not this gate's business

    const where = `${describeForm($, formEl)} on ${requestUrl}`;
    let widgetType = null;
    if (widget.length) {
      widgetType = (WIDGET_TYPES.find(([sel]) => widget.is(sel)) || [])[1] || 'sitekey';
      const attrKey = widget.attr('data-sitekey');
      if (attrKey !== undefined) gradeKey(attrKey, where);
      else if (scriptKeys.length) gradeScriptKeys(`${where} (sitekey from inline script)`);
      else findings.push(f('sitekey-real', SEV.CRIT, `${where} — bot widget has no data-sitekey and no sitekey found in inline scripts (missing key)`));
    } else {
      // mapped form with no static widget (the shop-site shape: client-rendered)
      if (scriptKeys.length) gradeScriptKeys(`${where} (client-rendered widget; sitekey from inline script)`);
      else findings.push(f('widget-not-static', SEV.INFO, `${where} — mapped for probing but no bot widget (or sitekey) in the static HTML; widget is client-rendered, static sitekey-real check skipped`));
    }

    // Static control fields (routing discriminators like formType) that a
    // handler may check BEFORE its bot gate — without them a minimal probe
    // bounces off the router and never reaches the verification layer. Hidden
    // inputs carry no user data, so read-safety is unchanged.
    const hiddenFields = {};
    const tokenNames = new Set(Object.values(TOKEN_FIELD));
    $form.find('input[type=hidden][name]').each((_, inp) => {
      const n = $(inp).attr('name');
      if (n && !tokenNames.has(n)) hiddenFields[n] = $(inp).attr('value') ?? '';
    });
    // One probe target per matching entry; with none, the form's own action
    // (the null). No/empty action ≠ "posts to the page": on a static host that
    // masks the probe entirely, so treat it as unmapped and ask for a
    // form-endpoints entry.
    const action = ($form.attr('action') || '').trim();
    let probed = false;
    for (const entry of entries.length ? entries : [null]) {
      const endpoint = entry ? resolveUrl(entry.endpoint, finalUrl)
        : (action ? resolveUrl(action, finalUrl) : null);
      if (!endpoint) {
        findings.push(f('endpoint-unknown', SEV.WARN, entry
          ? `${where} — form-endpoints entry "${entry.selector} => ${entry.endpoint}" does not resolve to a URL; its server-rejects probe skipped`
          : `${where} — no <form action> and no form-endpoints entry matches; server-rejects probe skipped (add a form-endpoints mapping)`));
        continue;
      }
      surfaces.push({
        form: describeForm($, formEl), page: requestUrl, base: finalUrl, endpoint,
        mode: entry?.mode || 'form',
        tokenField: entry?.token || (entry?.mode === 'json' ? 'turnstileToken' : TOKEN_FIELD[widgetType]) || '',
        // json mode with no token=: a hand-rolled API names its own field, but one fed
        // Object.fromEntries(new FormData(form)) reads the static widget's. The junk token goes in both.
        alsoField: entry && !entry.token && entry.mode === 'json' ? TOKEN_FIELD[widgetType] || '' : '',
        expect: entry?.expect || '',
        fields: { ...hiddenFields, ...(entry?.fields || {}) },
        widgetType: widgetType || 'client-rendered',
        mapped: !!entry,
      });
      probed = true;
    }
    if (probed) gatedForms++;
  });

  // 2. map entries that match the page OUTSIDE any <form> (JS-driven surfaces
  // with no form element at all)
  for (const entry of endpointMap) {
    if (entry.error || usedEntries.has(entry)) continue;
    let hits; try { hits = $(entry.selector); } catch { continue; }
    if (!hits.length) continue;
    usedEntries.add(entry);
    const endpoint = resolveUrl(entry.endpoint, finalUrl);
    const where = `${entry.selector} on ${requestUrl}`;
    if (!endpoint) {
      findings.push(f('endpoint-unknown', SEV.WARN, `${where} — form-endpoints entry "${entry.selector} => ${entry.endpoint}" does not resolve to a URL; its server-rejects probe skipped`));
      continue;
    }
    if (scriptKeys.length) gradeScriptKeys(`${where} (sitekey from inline script)`);
    else findings.push(f('widget-not-static', SEV.INFO, `${where} — mapped surface with no static widget markup; sitekey check skipped (client-rendered)`));
    surfaces.push({
      form: entry.selector, page: requestUrl, base: finalUrl, endpoint,
      mode: entry.mode, tokenField: entry.token || (entry.mode === 'json' ? 'turnstileToken' : ''),
      expect: entry.expect, fields: entry.fields || {},
      widgetType: 'client-rendered', mapped: true,
    });
    gatedForms++;
  }

  // 3. nothing gated at all on a page the caller explicitly listed → drift signal
  if (!surfaces.length && !findings.length) {
    findings.push(f('no-gated-form', SEV.WARN, `${requestUrl} — no bot-widget form and no form-endpoints match on this page (widget removed, selector drifted, or the wrong URL is wired)`));
  }

  return { findings, surfaces, gatedForms, usedEntries };
}

// ---------- probe verdicts ----------

export const JUNK_TOKEN = 'ci-form-protection-probe.invalid.00000000000000000000000000000000';

// Default token field when we couldn't infer one (json mode default matches
// the common hand-rolled JSON API shape).
export function defaultTokenField(surface) {
  if (surface.tokenField) return surface.tokenField;
  return surface.mode === 'json' ? 'turnstileToken' : TOKEN_FIELD.turnstile;
}

// Build the POST body for a probe. Tokenless = minimal body with NO token
// field; junk-token = same + a syntactically-invalid token. Static control
// fields (the form's hidden inputs + the map's fields=) ARE included — a
// router that checks them before the bot gate would otherwise bounce the
// probe. We never fill in real-looking USER fields: a correctly-gated
// endpoint rejects before validation, and on a broken endpoint the empty
// user-field payload still fails the handler's own validation, so the probe
// can't create a record — that keeps it read-safe against the failure it hunts.
export function buildProbeBody(surface, kind) {
  const tokenField = defaultTokenField(surface);
  const fields = surface.fields || {};
  if (surface.mode === 'json') {
    const junk = Object.fromEntries([tokenField, surface.alsoField].filter(Boolean).map((k) => [k, JUNK_TOKEN]));
    const body = kind === 'junk-token' ? { ...fields, ...junk } : { ...fields };
    return { body: JSON.stringify(body), contentType: 'application/json' };
  }
  const params = new URLSearchParams(Object.entries(fields));
  if (kind === 'junk-token') {
    if (surface.tokenField || surface.widgetType in TOKEN_FIELD) params.set(tokenField, JUNK_TOKEN);
    else Object.values(TOKEN_FIELD).forEach((tf) => params.set(tf, JUNK_TOKEN)); // widget type unknown — cover all three
  }
  return { body: params.toString(), contentType: 'application/x-www-form-urlencoded' };
}

// A `status` word is a refusal only where the entry sets `expect`, which then says WHICH layer refused:
// Contact Form 7 answers 200 with `spam` from its bot gate and `validation_failed` from its fields.
const REFUSED = /^(?:spam|validation_failed|acceptance_missing|aborted|error|fail(?:ed)?|rejected|refused|denied|invalid)$/i;
const refusalIn = (body, expect) => {
  let j; try { j = JSON.parse(body); } catch { return ''; }
  if (!j || typeof j !== 'object') return '';
  if (j.ok === false || j.success === false || (typeof j.error === 'string' && j.error !== '')) return 'ok:false';
  return expect && typeof j.status === 'string' && REFUSED.test(j.status) ? `status:${j.status}` : '';
};

// Judge one probe response (pure). kind: 'tokenless' | 'junk-token'.
// Returns a finding ({id, sev, msg}) — sev OK when the endpoint behaved.
export function judgeProbe({ kind, status, body, expect, endpoint }) {
  const label = `${endpoint} (${kind} POST)`;
  const text = String(body || '');

  if (status >= 200 && status < 300) {
    const refusal = refusalIn(text, expect);
    if (refusal) {
      if (expect && !text.includes(expect)) {
        return f('server-rejects', SEV.CRIT, `${label} — soft-rejected (HTTP ${status}) but WITHOUT the bot-gate signature "${expect}": the reject came from a later layer (field validation / upstream), so the bot gate never fired — server skip-verifies`);
      }
      return f('server-rejects', SEV.OK, `${label} — soft reject (HTTP ${status}, ${refusal} body)`);
    }
    return f('server-rejects', SEV.CRIT, `${label} — endpoint ACCEPTED the POST (HTTP ${status}) — the server never verifies the token (skip-verify): bot protection is a client-side decoration`);
  }
  if (status >= 300 && status < 400) {
    return f('probe-inconclusive', SEV.WARN, `${label} — redirected (HTTP ${status}); can't distinguish a PRG success from a reject. Make the endpoint reject with 403/JSON, or set expect= on its form-endpoints entry`);
  }
  if (status >= 500) {
    return f('probe-inconclusive', SEV.WARN, `${label} — endpoint errored (HTTP ${status}); not a clean reject, verification unconfirmed`);
  }
  // 4xx — rejected. With an expect signature we can assert WHICH layer rejected.
  if (expect && !text.includes(expect)) {
    return f('server-rejects', SEV.CRIT, `${label} — rejected (HTTP ${status}) but WITHOUT the bot-gate signature "${expect}": the reject came from a different layer (field validation / WAF), so the bot gate did not fire — on a well-formed submission the server would skip-verify`);
  }
  return f('server-rejects', SEV.OK, `${label} — hard reject (HTTP ${status}${expect ? `, signature "${expect}" present` : ''})`);
}

// ---------- presentation (pure; the CLI renders with these, selftest.mjs covers them) ----------

// Neutralize page-controlled strings before they reach the report (report-spoofing guard — same
// contract as seo-aeo): strip CR/LF + markdown-structural chars + cap length, so a hostile sitekey,
// form attribute or response body can't forge a verdict line in the job summary, and can't reach
// the start of a job-log line, where the runner would read it as a workflow command. Stripping
// `[`/`]` also rules out the legacy `##[command]` form anywhere in a line.
export const safe = (s, max = 300) => String(s == null ? '' : s).replace(/[\r\n]+/g, ' ').replace(/[`|<>[\]]/g, '').slice(0, max);

// Workflow-command encoding — @actions/core's escaping, restated (as in security-baseline's
// tiers.mjs) so the action keeps cheerio as its only dependency. Data may not carry a line break
// (a new line is a new command); a property value may not carry `:` or `,` either.
export const escapeData = (s) => String(s == null ? '' : s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
export const escapeProperty = (s) => escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

// One annotation per CRITICAL, so the check-run API and `gh run view` name the check and where it
// failed without the step summary (which the API does not serve). This gate grades live pages and
// endpoints, not files of the repo, so there is no `file=`/`line=`: the location is in the message,
// `sitekey-real at <page url>` or `server-rejects <probe> at <endpoint url>`. Never the finding's
// msg: that quotes page text (a sitekey value, a response body), and the job log already has it.
export function annotation(x, level = 'error') {
  const what = `${x.id} ${x.rule || ''}`.trim();
  const where = x.where ? ` at ${x.where}` : '';
  return `::${level} title=${escapeProperty(`form-protection ${x.id}`)}::${escapeData(safe(`${what}${where}`, 300))}`;
}

// The annotation lines for a run: CRITICALs only — exactly what the verdict's `critical:` count
// counts. `level` is 'error' when the run blocks, 'warning' when it only reports. GitHub keeps 10
// annotations per level per step, so past `cap` one line says how many were left out; the report
// lists every finding either way.
export function annotations(graded, level = 'error', cap = 10) {
  const crits = graded.filter((x) => x.sev === SEV.CRIT);
  const out = crits.slice(0, cap).map((x) => annotation(x, level));
  if (crits.length > cap) out.push(`form-protection: ${crits.length - cap} more critical finding(s) not annotated (GitHub keeps ${cap} per step) — the report above lists them all.`);
  return out;
}

// ---------- the step summary's cut (pure; check.mjs flush() calls it, selftest.mjs covers it) ----------

// GitHub drops a step summary over 1 MiB: the upload fails with an error annotation and the run shows
// none, so until v1.29.6 the report went missing on the biggest sites (`max-urls` raised to a thousand
// pages or so). A report over SUMMARY_CAP BYTES keeps its fixed lines — the head, each section's
// heading, the totals and the verdict — and as many WHOLE rows as fit, the worst first (❌, ⚠️, ℹ️, ✅;
// report order within each), each with the page, origin or endpoint line it sits under. The lines keep
// the report's order, and a note after the verdict counts the rows left out and gives the run URL; the
// job log carries every line. Bytes are never fewer than characters, so the cap holds however GitHub
// counts. Under the cap the report is `${lines.join('\n')}\n`, byte for byte, and so is one with no row
// to cut. Restated byte for byte in seo-aeo's and form-protection's checks.mjs: one report grammar.
export const SUMMARY_CAP = 900000;
const RANKS = [['❌', 0], ['⚠️', 1], ['ℹ️', 2], ['✅', 3]];
const rankOf = (line) => { const s = line.replace(/^\s*(- )?/, ''); return (RANKS.find(([icon]) => s.startsWith(icon)) || [null, 3])[1]; };
// Each line to the cut: fixed (always kept), a row (its icon's rank; the line it sits under, if any) or
// a parent (kept with its first kept row). Fixed: everything before the first `### ` heading and from
// the last `**critical: ` totals line on; in between, blank lines, headings, the italic legend and a
// crash note. A line at the margin is a parent when indented rows follow it, a row otherwise; an
// indented row sits under the margin line above it unless a fixed line comes between (seo-aeo's
// cross-page rows sit right under their heading).
function classifyReport(lines) {
  let tail = lines.length;
  for (let i = lines.length - 1; i >= 0; i--) if (lines[i].startsWith('**critical: ')) { tail = i; break; }
  let body = false, parent = -1;
  return lines.map((line, i) => {
    body = body || line.startsWith('### ');
    if (!body || i >= tail || !line.trim() || /^(### |_)/.test(line) || /^- ❌ [a-z-]+ crashed: /.test(line)) { parent = -1; return { fixed: true }; }
    if (line.startsWith(' ')) return { rank: rankOf(line), parents: parent < 0 ? [] : [parent] };
    if ((lines[i + 1] || '').startsWith(' ')) { parent = i; return { parent: true }; }
    parent = -1;
    return { rank: rankOf(line), parents: [] };
  });
}
export function fitReport(lines, runUrl, cap = SUMMARY_CAP) {
  const whole = `${lines.join('\n')}\n`;
  const cls = classifyReport(lines);
  const rows = lines.map((_, i) => i).filter((i) => cls[i].rank !== undefined).sort((a, b) => cls[a].rank - cls[b].rank || a - b);
  if (!rows.length || Buffer.byteLength(whole) <= cap) return whole;
  const keep = cls.map((c) => !!c.fixed);
  const size = (i) => Buffer.byteLength(lines[i]) + 1;
  const note = (n) => `(truncated — ${n} more rows; the full report is in the run log: ${runUrl})`;
  // What the rows may take once the fixed lines, the blank line and the longest note (every row left out) are paid for.
  let room = cap - keep.reduce((s, k, i) => s + (k ? size(i) : 0), 0) - 1 - Buffer.byteLength(note(rows.length)) - 1;
  for (const i of rows) {
    const add = [...cls[i].parents.filter((p) => !keep[p]), i];
    const cost = add.reduce((s, j) => s + size(j), 0);
    if (cost > room) break;
    room -= cost;
    for (const j of add) keep[j] = true;
  }
  return `${[...lines.filter((_, i) => keep[i]), '', note(rows.filter((i) => !keep[i]).length)].join('\n')}\n`;
}
