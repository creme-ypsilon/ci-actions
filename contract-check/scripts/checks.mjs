// contract-check engine — PURE functions, no network, no process exit.
// Validates a fetched WP/WC REST JSON payload against a committed contract entry
// (required fields + type expectations + money/encoding invariants). The CLI
// (check.mjs) does the fetching + I/O and calls these; selftest.mjs unit-tests them
// offline against saved fixtures.
//
// Severity tiers (see README): T0 = always CRITICAL — a declared required field is
// MISSING or its TYPE changed, or a money/encoding invariant is violated. These are
// the silent-breakage / mis-pricing class a backend change inflicts on a deployed
// Astro/RN consumer. T1 = WARN, opt-in promotable to CRITICAL per-caller via
// `critical-checks`. T2 = advisory WARN/INFO drift.

export const SEV = { CRIT: 'critical', WARN: 'warn', INFO: 'info', OK: 'ok' };

// T0 — the only checks born CRITICAL. Each is binary, config-free, and always a real
// break of the consumer contract: a missing/retyped required field, or a money/encoding
// invariant. These are what a backend change must never silently do to a live consumer.
export const T0_CHECKS = new Set([
  'required-present',   // a declared required field is missing/null, OR a requiredNullable field's KEY is absent
  'required-type',      // a declared required field changed JS type
  'invariant-price',    // a price field is present but <= 0 (free items must be declared, not zero-by-accident)
  'invariant-vat',      // inc-VAT < ex-VAT when BOTH present (over-discounted / mis-ordered totals)
  'invariant-currency', // currency code missing/empty when a price is present
  'invariant-slug',     // a slug/permalink field is present but empty
  'invariant-encoding', // a string field carries a double-encoded entity (&amp;amp; / &amp;#039;)
]);

// T1 — clean today, real drift, but not safe to assert fleet-wide without per-site
// eyeballing. A caller may ELEVATE any of these to CRITICAL via `critical-checks`.
export const T1_CHECKS = new Set([
  'invariant-declared',  // a declared invariant referenced a field that isn't in the payload
  'optional-null',       // a declared optional field came back null (consumer should handle, but flag drift)
  'unexpected-field',    // a top-level field appeared that the contract didn't declare (backend added a field)
  'array-empty',         // an endpoint declared to return a non-empty collection came back []
]);
// Everything else is T2 (advisory; ignored if a caller tries to promote it).

const f = (id, sev, msg) => ({ id, sev, msg });

// ---------- small helpers ----------

// JS-runtime type label that's stable for contract comparison. We distinguish
// null / array / object / number / string / boolean — the JSON type set a consumer
// actually destructures on. A WP/WC field flipping string->number (e.g. price "12.00"
// -> 12) or object->array (an empty WC meta_data {} that becomes []) is the classic
// silent break, so the labels must be precise.
export function jsonType(v) {
  if (v === null) return 'null';
  if (Array.isArray(v)) return 'array';
  return typeof v; // 'object' | 'number' | 'string' | 'boolean' | 'undefined'
}

// Resolve a dotted/bracketed path against a payload. Supports `a.b`, `a.0.b`,
// `a[0].b`. Returns { found, value } so a present-but-null/undefined field is
// distinguishable from an absent one.
export function getPath(obj, path) {
  const parts = String(path).replace(/\[(\d+)\]/g, '.$1').split('.').filter((s) => s !== '');
  let cur = obj;
  for (const p of parts) {
    if (cur === null || cur === undefined) return { found: false, value: undefined };
    if (typeof cur !== 'object') return { found: false, value: undefined };
    if (Array.isArray(cur)) {
      const idx = Number(p);
      if (!Number.isInteger(idx) || idx < 0 || idx >= cur.length) return { found: false, value: undefined };
      cur = cur[idx];
    } else {
      if (!Object.prototype.hasOwnProperty.call(cur, p)) return { found: false, value: undefined };
      cur = cur[p];
    }
  }
  return { found: true, value: cur };
}

// Coerce a money-ish value to a finite number, or null if it isn't one. WP/WC commonly
// serialise prices as strings ("14.00"), so accept a numeric string; reject ''/null/NaN.
export function toMoney(v) {
  if (typeof v === 'number') return Number.isFinite(v) ? v : null;
  if (typeof v === 'string') {
    const s = v.trim();
    if (s === '') return null;
    // strip a single leading currency symbol / trailing code is NOT done here — a contract
    // money field is expected to be the raw numeric amount (WC `price`, `regular_price`…).
    const n = Number(s);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

// Double-encoded HTML entity: an `&amp;` that itself encodes another entity
// (`&amp;amp;`, `&amp;#039;`, `&amp;quot;`, `&amp;lt;`…). This is the WP REST
// double-encode bug that ships "Q&amp;amp;A" / "It&amp;#039;s" to a headless renderer
// that then prints the literal `&amp;`. A single `&amp;` is normal/correct, so the
// pattern requires `&amp;` immediately followed by `#`/`x`/a known entity name + `;`
// or another `amp;`.
const DOUBLE_ENCODED = /&amp;(?:amp;|#\d+;|#x[0-9a-f]+;|[a-z]+;)/i;
export function isDoubleEncoded(s) {
  return typeof s === 'string' && DOUBLE_ENCODED.test(s);
}

// A "price-shaped" field name a WC payload exposes — used to apply the price>0 invariant
// to any declared money field generically, and (when a contract doesn't enumerate them)
// to auto-detect the common WC trio for the inc/ex-VAT ordering check.
const PRICE_FIELD_RE = /(^|[._-])(price|regular_price|sale_price|total|subtotal|amount|gross|net)([._-]|$)/i;

// The `invariants` spellings the analyzer acts on. Any other is a manifest mistake (checkManifest below).
export const INVARIANT_FORMS = {
  price: /^(?:price\s*>\s*0|price-?positive)$/i,
  vat: /^inc.?vat\s*>?=?\s*ex.?vat(?:\s*:.*)?$/i,
  currency: /^currency\b/i,
  slug: /^slug\b/i,
};

// ---------- the manifest, before any fetch ----------

const LIST_KEYS = ['required', 'requiredNullable', 'invariants', 'optional', 'money', 'slug', 'expectFields'];
const FLAG_KEYS = ['nonEmpty', 'allowExtra'];
const ENTRY_KEYS = ['name', 'url', 'types', ...LIST_KEYS, ...FLAG_KEYS];
const TYPE_NAMES = ['string', 'number', 'boolean', 'object', 'array'];
const isNote = (k) => k.startsWith('_') || k === '$schema';   // `_comment`, `_why`: the author's own
const isObject = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const quote = (v) => (JSON.stringify(v) ?? String(v)).slice(0, 60);
const urlProblem = (url) => { try { return /^https?:$/.test(new URL(url).protocol) && typeof url === 'string' ? '' : `\`url\` ${quote(url)} is not http(s)`; } catch { return `\`url\` ${quote(url)} is not a URL`; } };

// A mistake the analyzer would skip over in silence (`require`, `uri`, a string where a list belongs)
// leaves that check off and the gate green, so each is named. Returns { items: [{ name, url, contract }],
// problems: [{ sev, where, msg }] }; CRITICAL stops the run, WARN is a key that can turn no check off.
export function checkManifest(doc) {
  const items = [], problems = [];
  const eps = Array.isArray(doc) ? doc : isObject(doc) ? doc.endpoints : undefined;
  if (!Array.isArray(doc) && !isObject(doc)) return { items, problems: [{ sev: SEV.CRIT, where: '', msg: `the manifest is ${quote(doc)}, not {"endpoints":[…]}` }] };
  const extra = Array.isArray(doc) ? [] : Object.keys(doc).filter((k) => k !== 'endpoints' && !isNote(k));
  if (eps !== undefined && !Array.isArray(eps)) problems.push({ sev: SEV.CRIT, where: '', msg: '`endpoints` is not a list' });
  for (const k of extra) problems.push({ sev: eps === undefined ? SEV.CRIT : SEV.WARN, where: '', msg: `unknown top-level key \`${k}\`${eps === undefined ? ', and no `endpoints`' : ''}` });
  (Array.isArray(eps) ? eps : []).forEach((e, i) => {
    const where = `endpoint #${i + 1}${e && typeof e.name === 'string' && e.name ? ` "${e.name}"` : ''}`;
    const bad = (msg) => problems.push({ sev: SEV.CRIT, where, msg });
    if (!isObject(e)) return bad(`is ${quote(e)}, not an object`);
    for (const k of Object.keys(e)) if (!ENTRY_KEYS.includes(k) && !isNote(k)) bad(`unknown key \`${k}\` (known: ${ENTRY_KEYS.join(', ')})`);
    if (e.url === undefined) bad('has no `url`'); else if (urlProblem(e.url)) bad(urlProblem(e.url));
    if (e.name !== undefined && typeof e.name !== 'string') bad(`\`name\` is ${quote(e.name)}, not a string`);
    for (const k of LIST_KEYS) if (e[k] !== undefined && !(Array.isArray(e[k]) && e[k].every((x) => typeof x === 'string' && x.trim()))) bad(`\`${k}\` is ${quote(e[k])}, not a list of ${k === 'invariants' ? 'invariants' : 'field names'}`);
    for (const k of FLAG_KEYS) if (e[k] !== undefined && typeof e[k] !== 'boolean') bad(`\`${k}\` is ${quote(e[k])}, not true or false`);
    if (e.types !== undefined && !isObject(e.types)) bad(`\`types\` is ${quote(e.types)}, not a path-to-type map`);
    else for (const [p, t] of Object.entries(e.types || {})) if (!isNote(p) && !TYPE_NAMES.includes(t)) bad(`type ${quote(t)} of \`${p}\` is not one of ${TYPE_NAMES.join(', ')}`);
    for (const inv of Array.isArray(e.invariants) ? e.invariants : []) if (typeof inv === 'string' && inv.trim() && !Object.values(INVARIANT_FORMS).some((re) => re.test(inv.trim()))) bad(`unrecognised invariant ${quote(inv)} (known: price>0, currency, currency:<field>, incVat>=exVat:<inc>,<ex>, slug)`);
    const { url, name, ...rest } = e;
    items.push({ name: name || url, url, contract: Object.fromEntries(Object.entries(rest).filter(([k]) => !isNote(k))) });
  });
  return { items, problems };
}
// The `endpoints` input: a name-to-URL map, checked against the transport and encoding floors only.
export function checkEndpointMap(map) {
  if (!isObject(map)) return { items: [], problems: [{ sev: SEV.CRIT, where: '', msg: `the endpoints input is ${quote(map)}, not a {"name":"url"} map` }] };
  const all = Object.entries(map);
  return {
    items: all.map(([name, url]) => ({ name, url, contract: {} })),
    problems: all.filter(([, url]) => urlProblem(url)).map(([name, url]) => ({ sev: SEV.CRIT, where: `"${name}"`, msg: urlProblem(url) })),
  };
}

// The top-level keys `price>0` floors when no `money` is declared: the selling and regular price, and
// their tax-suffixed twins. `sale_price`, `total_sales`, a discount or a fee may be 0; `price_html` is text.
const TAX_IN = '(?:inc|incl|including|gross)(?:_(?:tax|vat))?', TAX_EX = '(?:ex|exc|excl|excluding|net)(?:_(?:tax|vat))?';
const PRICE_FLOOR_RE = new RegExp(`^(?:regular_)?price(?:_(?:${TAX_IN}|${TAX_EX}))?$`, 'i');
// The inc/ex-VAT twins found by name: one money stem under both suffixes (`price_including_tax` and
// `price_excluding_tax`, `total_inc` and `total_ex`). A bare `net` in a key says nothing: `net_content`.
export function vatPairs(keys) {
  const split = (re) => new Map(keys.map((k) => [k, k.match(re)]).filter(([, m]) => m).map(([k, m]) => [m[1].toLowerCase(), k]));
  const inc = split(new RegExp(`^(.*(?:price|total|amount))_${TAX_IN}$`, 'i')), ex = split(new RegExp(`^(.*(?:price|total|amount))_${TAX_EX}$`, 'i'));
  return [...inc].filter(([stem]) => ex.has(stem)).map(([stem, k]) => [k, ex.get(stem)]);
}

// ---------- the per-payload analyzer ----------

// input: { name, url, status, contentType, json (parsed) OR parseError, contract }
//   contract = { required?: string[], requiredNullable?: string[], types?: {path:type},
//                invariants?: string[], optional?: string[], nonEmpty?: boolean,
//                allowExtra?: boolean, expectFields?: string[], money?: string[], slug?: string[] }
// Returns { name, url, status, findings }.
export function analyzePayload(input) {
  const { name, url, status, contract = {} } = input;
  const findings = [];
  const add = (...x) => findings.push(...x);
  const out = { name, url, status, findings };

  // T0.0 — transport. A non-2xx or a body that didn't parse as JSON is a hard break of
  // a JSON consumer contract (the consumer's `await res.json()` throws / it gets HTML).
  if (input.parseError) {
    add(f('json-parse', SEV.CRIT, `response is not valid JSON (${String(input.parseError).slice(0, 80)})`));
    return out;
  }
  if (status !== undefined && !(status >= 200 && status < 300)) {
    add(f('http-2xx', SEV.CRIT, `endpoint returned HTTP ${status}${input.redirectFault ? `, ${input.redirectFault}` : ''} (expected 2xx) — consumer gets no payload`));
    return out;
  }
  add(f('http-2xx', SEV.OK, `HTTP ${status ?? '200'} · JSON parsed`));

  const root = input.json;
  // WP/WC list endpoints return a top-level array; the contract describes ONE item, so
  // validate the first element (and record array-shape for the nonEmpty check). A single
  // resource endpoint returns an object — validate it directly.
  const isArray = Array.isArray(root);
  const subject = isArray ? root[0] : root;

  if (contract.nonEmpty) {
    if (isArray && root.length === 0) { add(f('array-empty', SEV.WARN, 'endpoint declared nonEmpty but returned an empty array []')); return out; }
    if (!isArray && (root === null || (typeof root === 'object' && Object.keys(root).length === 0))) {
      add(f('array-empty', SEV.WARN, 'endpoint declared nonEmpty but returned an empty/null object')); return out;
    }
  }
  if (subject === undefined) { add(f('array-empty', SEV.WARN, 'no item to validate (empty collection)')); return out; }

  // ---- resolve money / slug / invariant config up front (the type comparison below needs
  //      to know which fields are money to grant the number<->string serialization exemption) ----
  const declaredMoney = Array.isArray(contract.money) ? contract.money : [];
  const declaredSlug = Array.isArray(contract.slug) ? contract.slug : [];
  const invariants = (Array.isArray(contract.invariants) ? contract.invariants : []).map((s) => String(s).trim()).filter(Boolean);
  // money paths: declared explicitly, else auto-detect price-shaped top-level keys.
  const moneyPaths = new Set(declaredMoney);
  if (declaredMoney.length === 0 && subject && typeof subject === 'object' && !Array.isArray(subject)) {
    for (const k of Object.keys(subject)) if (PRICE_FIELD_RE.test(k)) moneyPaths.add(k);
  }
  const isMoneyField = (path) => moneyPaths.has(path) || PRICE_FIELD_RE.test(String(path));

  // Shared type comparison. A number<->string flip is a real retype EXCEPT on a money field
  // (WC ships prices as numeric strings: `"14.00"` vs `14` is a serialization convention, not a
  // break). Scoping the exemption to money fields means an `id` declared `number` that arrives
  // as the string "412" is STILL caught — that genuinely breaks a consumer that does arithmetic
  // on it. Every other cross-kind flip (string<->object, object<->array, *->boolean) is a break.
  const typeBreak = (path, expected, value) => {
    const actual = jsonType(value);
    if (actual === expected) return null;
    const numStrFlip = (expected === 'number' && actual === 'string' && toMoney(value) !== null)
      || (expected === 'string' && actual === 'number');
    if (numStrFlip && isMoneyField(path)) return null;
    return actual;
  };

  // ---- required fields: presence (T0) + type (T0) ----
  const required = Array.isArray(contract.required) ? contract.required : [];
  const types = (contract.types && typeof contract.types === 'object') ? contract.types : {};
  for (const path of required) {
    const { found, value } = getPath(subject, path);
    if (!found || value === undefined || value === null) {
      add(f('required-present', SEV.CRIT, `required field \`${path}\` is ${found ? 'null' : 'MISSING'} — a consumer reading it breaks`));
      continue;
    }
    const expected = types[path];
    if (expected) {
      const got = typeBreak(path, expected, value);
      if (got) add(f('required-type', SEV.CRIT, `required field \`${path}\` changed type: expected ${expected}, got ${got}`));
    }
  }
  // ---- requiredNullable: the KEY must be present, but null is a legitimate VALUE (T0 on absence) ----
  // The third presence tier. `required` = present AND non-null; `optional` = tolerated absent (and a
  // present null is drift worth a WARN). Neither can say "the producer ALWAYS sends this key, and
  // null is a normal value for it" — the shape a consumer declares as `z.number().nullable()`, where
  // an outright key OMISSION fails the parse but null is expected and handled.
  //
  // Both existing tiers mis-model it. `optional` fires optional-null on every healthy run (shop-site's
  // `sale_cents` is null on 1712/1712 live products), and a gate that cries wolf weekly gets ignored.
  // `types`-only — the previous workaround — type-checks a non-null value but catches NEITHER the
  // null NOR the omission, so the field is effectively unchecked for presence.
  //
  // Absence reports under the SAME id as `required` because the consumer breaks identically: one T0
  // id per defect class, so the documented CRITICAL core neither grows nor changes meaning.
  const requiredNullable = Array.isArray(contract.requiredNullable) ? contract.requiredNullable : [];
  for (const path of requiredNullable) {
    if (required.includes(path)) continue; // `required` is strictly stronger and already graded this path
    const { found, value } = getPath(subject, path);
    if (!found || value === undefined) {
      add(f('required-present', SEV.CRIT, `required-nullable field \`${path}\` is MISSING — null is an accepted value for it, an absent key is not`));
    }
    // A non-null value is type-checked by the `types` loop below (which skips nulls) — so a retype
    // is still caught, while a null passes silently. That skip IS the tier.
  }

  // type expectations on NON-required fields: a declared type that's wrong is still a break,
  // but a missing optional-typed field is fine (only flagged via optional-null below). This is
  // also what grades a requiredNullable field's non-null values.
  for (const [path, expected] of Object.entries(types)) {
    if (required.includes(path)) continue;
    const { found, value } = getPath(subject, path);
    if (!found || value === null || value === undefined) continue;
    const got = typeBreak(path, expected, value);
    if (got) add(f('required-type', SEV.CRIT, `field \`${path}\` changed type: expected ${expected}, got ${got}`));
  }

  // ---- money / encoding invariants (T0) ----
  // The floor covers the declared money fields, else, when `price>0` asks for it, the price keys the
  // payload itself carries. An auto-detected sale_price=0 is legitimately "no sale", so it is not one.
  const priceInv = invariants.find((i) => INVARIANT_FORMS.price.test(i));
  if (declaredMoney.length || priceInv) {
    const floor = declaredMoney.length ? declaredMoney : [...moneyPaths].filter((k) => PRICE_FLOOR_RE.test(k));
    if (!floor.length) add(f('invariant-declared', SEV.WARN, `invariant "${priceInv}" found no price key in the payload — name the field(s) in \`money\``));
    for (const path of new Set(floor)) {
      const { found, value } = getPath(subject, path);
      if (!found || value === null || value === undefined || value === '') continue;
      const m = toMoney(value);
      if (m === null) { add(f('invariant-price', SEV.CRIT, `money field \`${path}\` is not a number: ${JSON.stringify(value).slice(0, 40)}`)); continue; }
      if (m <= 0) add(f('invariant-price', SEV.CRIT, `money field \`${path}\` is ${m} (expected > 0)`));
    }
  }

  // inc-VAT >= ex-VAT when both present. The contract can pin the pair via an invariant
  // `incVat>=exVat:price_inc,price_ex`; otherwise every pair vatPairs() finds by name.
  const vatInv = invariants.find((i) => INVARIANT_FORMS.vat.test(i));
  let incPath, exPath;
  if (vatInv) {
    const m = vatInv.split(':')[1];
    if (m) { const [a, b] = m.split(',').map((s) => s.trim()); incPath = a; exPath = b; }
  }
  const keys = (subject && typeof subject === 'object' && !Array.isArray(subject)) ? Object.keys(subject) : [];
  for (const [incKey, exKey] of incPath && exPath ? [[incPath, exPath]] : vatPairs(keys)) {
    const inc = toMoney(getPath(subject, incKey).value);
    const ex = toMoney(getPath(subject, exKey).value);
    // A refund's amounts are both negative, and its gross is the one further from zero.
    const inverted = inc < 0 && ex < 0 ? inc > ex : inc < ex;
    if (inc !== null && ex !== null && inverted) {
      add(f('invariant-vat', SEV.CRIT, `inc-VAT \`${incKey}\`=${inc} < ex-VAT \`${exKey}\`=${ex} — tax math inverted (consumer would show a price below net)`));
    }
  }

  // currency present when a price is present (a WC payload that drops `currency`/`priceCurrency`
  // leaves a headless cart unable to format/charge correctly).
  const hasAnyPrice = [...moneyPaths].some((p) => { const r = getPath(subject, p); return r.found && r.value !== null && r.value !== '' && toMoney(r.value) !== null; });
  const wantsCurrency = invariants.some((i) => /currency/i.test(i)) || declaredMoney.length > 0;
  if (hasAnyPrice && wantsCurrency) {
    const curKeys = ['currency', 'priceCurrency', 'currency_code', 'price_currency'];
    const curFromContract = invariants.find((i) => /currency:/i.test(i))?.split(':')[1]?.trim();
    const candidates = curFromContract ? [curFromContract, ...curKeys] : curKeys;
    const present = candidates.some((k) => { const r = getPath(subject, k); return r.found && typeof r.value === 'string' && r.value.trim() !== ''; });
    if (!present) add(f('invariant-currency', SEV.CRIT, `a price is present but no currency field (${candidates.slice(0, 4).join('/')}) is set — consumer can't format/charge`));
  }

  // slug/permalink non-empty (a headless route key going empty 404s the consumer's page).
  const slugPaths = new Set(declaredSlug);
  if (declaredSlug.length === 0 && subject && typeof subject === 'object' && !Array.isArray(subject)) {
    for (const k of Object.keys(subject)) if (/^slug$|(^|[._-])slug([._-]|$)|permalink/i.test(k)) slugPaths.add(k);
  }
  const wantsSlug = invariants.some((i) => /slug/i.test(i)) || declaredSlug.length > 0 || slugPaths.size > 0;
  if (wantsSlug) {
    for (const path of slugPaths) {
      const { found, value } = getPath(subject, path);
      if (!found) continue;
      if (typeof value !== 'string' || value.trim() === '') add(f('invariant-slug', SEV.CRIT, `slug/permalink field \`${path}\` is empty — breaks the consumer's route/permalink`));
    }
  }

  // encoding: NO double-encoded HTML entity in any string field (recursively). The WP REST
  // double-encode bug ships `&amp;amp;`/`&amp;#039;` that a headless renderer prints literally.
  const enc = [];
  walkStrings(subject, (s, path) => { if (isDoubleEncoded(s)) enc.push({ s, path }); });
  for (const e of enc.slice(0, 6)) {
    add(f('invariant-encoding', SEV.CRIT, `double-encoded entity in \`${e.path}\`: "${e.s.slice(0, 50)}" — consumer renders a literal &amp;`));
  }

  // declared invariant referenced a field absent from the payload (T1 — the contract drifted
  // from the API, or the API dropped the field; either way the invariant couldn't be evaluated).
  for (const inv of invariants) {
    const refs = (inv.match(/[A-Za-z_][\w.]*/g) || []).filter((w) => !/^(price|currency|slug|inc|ex|vat|positive)$/i.test(w) && !/^incVat|exVat$/.test(w));
    for (const r of refs) {
      // only check refs that look like a field path AND were named after a ':' (explicit field args)
      if (!inv.includes(':')) continue;
      const argPart = inv.split(':').slice(1).join(':');
      if (!argPart.includes(r)) continue;
      if (!getPath(subject, r).found) add(f('invariant-declared', SEV.WARN, `invariant "${inv}" references field \`${r}\` not present in the payload`));
    }
  }

  // ---- T1/T2 drift ----
  // optional fields that came back null (consumer should tolerate, but flag the drift)
  const nullableSet = new Set(requiredNullable);
  for (const path of (Array.isArray(contract.optional) ? contract.optional : [])) {
    // A path ALSO declared requiredNullable has null as its normal state, not drift — suppress,
    // so a manifest that names it in both tiers still gets the quiet gate the tier exists for.
    if (nullableSet.has(path)) continue;
    const { found, value } = getPath(subject, path);
    if (found && value === null) add(f('optional-null', SEV.WARN, `optional field \`${path}\` is null`));
  }
  // unexpected new top-level fields (only when the contract enumerates an expected-field set
  // and didn't opt into allowExtra) — a backend that ADDS a field isn't a break, but it's drift
  // a consumer's strict schema might reject, so WARN.
  const expectFields = Array.isArray(contract.expectFields) ? contract.expectFields : null;
  if (expectFields && contract.allowExtra !== true && subject && typeof subject === 'object' && !Array.isArray(subject)) {
    const known = new Set([...expectFields, ...required, ...requiredNullable, ...Object.keys(types), ...(contract.optional || []), ...declaredMoney, ...declaredSlug]);
    const extra = Object.keys(subject).filter((k) => !known.has(k));
    if (extra.length) add(f('unexpected-field', SEV.WARN, `payload has ${extra.length} field(s) not in the contract: ${extra.slice(0, 8).join(', ')}`));
  }

  return out;
}

// Recurse into a parsed JSON value, invoking cb(stringValue, dottedPath) on every string.
// Bounded depth + node budget so a pathological payload can't blow the stack / hang CI.
export function walkStrings(value, cb, path = '', depth = 0, budget = { n: 20000 }) {
  if (depth > 12 || budget.n <= 0) return;
  budget.n--;
  if (typeof value === 'string') { cb(value, path || '(root)'); return; }
  if (Array.isArray(value)) { for (let i = 0; i < value.length && budget.n > 0; i++) walkStrings(value[i], cb, `${path}[${i}]`, depth + 1, budget); return; }
  if (value && typeof value === 'object') { for (const k of Object.keys(value)) { if (budget.n <= 0) break; walkStrings(value[k], cb, path ? `${path}.${k}` : k, depth + 1, budget); } }
}

// ---------- presentation (pure; the CLI renders with these, selftest.mjs covers them) ----------

// Neutralize page/payload-controlled strings before they reach the report: strip CR/LF +
// markdown-structural chars + cap length so a hostile field value (a product name, a slug, an
// error string) can't forge verdict lines or inject an image beacon into the job summary
// (report-spoofing guard — same posture as seo-aeo's safe()), and can't reach the start of a
// job-log line, where the runner would read it as a workflow command. Stripping `[`/`]` also
// rules out the legacy `##[command]` form anywhere in a line.
export const safe = (s, max = 220) => String(s == null ? '' : s).replace(/[\r\n]+/g, ' ').replace(/[`|<>[\]]/g, '').slice(0, max);

// Workflow-command encoding — @actions/core's escaping, restated (as in security-baseline's
// tiers.mjs) so the action keeps zero dependencies. Data may not carry a line break (a new line is
// a new command); a property value may not carry `:` or `,` either.
export const escapeData = (s) => String(s == null ? '' : s).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
export const escapeProperty = (s) => escapeData(s).replace(/:/g, '%3A').replace(/,/g, '%2C');

// One annotation per CRITICAL, so the check-run API and `gh run view` name the check and the
// endpoint without the step summary (which the API does not serve). This gate grades live
// endpoints, not files of the repo, so there is no `file=`/`line=`: the location — the endpoint's
// name and URL — is in the message, `<check> at <name> (<url>)`. Never the finding's msg: that
// carries payload values, and the report in the job log already has it.
export function annotation(x, level = 'error') {
  const where = x.where ? ` at ${x.where}` : '';
  return `::${level} title=${escapeProperty(`contract-check ${x.id}`)}::${escapeData(safe(`${x.id}${where}`, 300))}`;
}

// The annotation lines for a run: CRITICALs only (T0, or a T1 this caller promoted — exactly what
// the verdict's `critical:` count counts). `level` is 'error' when the run blocks, 'warning' when
// it only reports. GitHub keeps 10 annotations per level per step, so past `cap` one line says how
// many were left out; the report lists every finding either way.
export function annotations(graded, level = 'error', cap = 10) {
  const crits = graded.filter((x) => x.sev === SEV.CRIT);
  const out = crits.slice(0, cap).map((x) => annotation(x, level));
  if (crits.length > cap) out.push(`contract-check: ${crits.length - cap} more critical finding(s) not annotated (GitHub keeps ${cap} per step) — the report above lists them all.`);
  return out;
}
