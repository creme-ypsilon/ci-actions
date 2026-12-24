# contract-check

Validate that the **WP/WC REST JSON payloads a deployed consumer reads** still satisfy a
**committed contract** — so a backend change that silently drops a field, flips a type, zeroes a
price, inverts the VAT math, or double-encodes a name can't ship a broken/mis-priced page to a live
**Astro** or **React Native** frontend without CI catching it.

It fetches each endpoint as **raw JSON** (the consumer's-eye view — no JS, no browser) and checks
the payload against a manifest of required fields, type expectations, and money/encoding invariants.
**Air-gapped:** it only fetches the configured endpoints — no SaaS, no telemetry. **Zero runtime
dependencies** (Node 22 built-in `fetch` + `JSON.parse`; nothing to `npm ci`).

This is the **api-contract seam** guard for the headless splits in the fleet:
`cms.store` → shop-site/store-astro, `cms.agency.example` → agency-astro, `author-wp` →
author-astro, portal WP → the RN app. Wire it in the **consumer** repo so the contract describes what
*that* frontend depends on.

## Severity model — tiny CRITICAL core, promotable WARN drift

Like the other gates behind `@v1`, CRITICAL is kept small, config-free, and always-a-real-break, so
a caller can run it enforcing without false blocks. Everything softer reports without blocking, and a
clean caller can ratchet individual checks up.

| Tier | Behaviour | Checks |
|---|---|---|
| **T0 — CRITICAL** | blocks when `fail-on-critical: true` | `http-2xx` (endpoint resolves to 2xx — a WAF 403/429/5xx/timeout is downgraded to infra-WARN, not a block; a redirect loop, more than 5 redirects or a redirect to no http(s) URL is a non-2xx, not a network fault), `no-endpoints-tested` (v1.32.5: not one endpoint answered — each 401/403/408/425/429 or a 5xx, or its fetch failed — so no contract was checked; the line names each status, counted, and the verdict says the gate tested nothing. Until v1.32.5 that run printed "PASS — every consumed payload still satisfies its contract". Only **some** endpoints refused stays an infra-WARN each, and the PASS line then counts the ones that did not answer), `json-parse` (body is valid JSON), `required-present` (a declared `required` field is missing/null, **or** a `requiredNullable` field's key is absent), `required-type` (a declared required field changed JS type), `invariant-price` (a declared money field, or a price key under `price>0`, present but ≤ 0 / non-numeric), `invariant-vat` (inc-VAT < ex-VAT when both present), `invariant-currency` (a price present but no currency field), `invariant-slug` (a slug/permalink field present but empty), `invariant-encoding` (a string field carries a double-encoded entity, e.g. `&amp;amp;` / `&amp;#039;`) |
| **T1 — promotable WARN** | reports; a caller may elevate to CRITICAL via `critical-checks` | `invariant-declared` (an invariant referenced a field absent from the payload, or `price>0` found no price key), `optional-null` (a declared optional field came back null), `unexpected-field` (a top-level field appeared that the contract didn't declare), `array-empty` (an endpoint declared `nonEmpty` returned `[]`) |

The number↔string flip is treated as a **serialization convention, not a break — only on money
fields** (WC ships prices as numeric strings: `"14.00"` vs `14`). An `id` declared `number` that
arrives as `"412"` is still a CRITICAL retype.

**Scope — this is a detector, not a generator.** It *flags* a contract break; it never *authors* the
fix — remediation lives in the backend (the WP/WC theme/plugin/filter) or the consumer's schema.
Deliberately **out of scope:** full JSON-Schema validation (this is a focused breakage/mis-pricing
floor, not Ajv), auth-flow correctness (→ the JWT debug skills), broken links (→ `linkcheck`), and
HTML SEO (→ `seo-aeo`).

## Use it

Wire it in the **consumer** repo (the Astro/RN frontend), pointing at the WP/WC backend it reads.

```yaml
# .github/workflows/contract-check.yml
name: contract-check
on:
  workflow_dispatch: {}
  pull_request: {}                       # catch a contract drift before the consumer ships
  schedule: [{ cron: '30 3 * * 1' }]     # …and on a cadence to catch a backend-side change
permissions: { contents: read }
jobs:
  contract:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7        # brings your committed contract manifest
      - uses: creme-ypsilon/ci-actions/contract-check@v1
        with:
          manifest: contract/wp-rest.json
          fail-on-critical: 'false'      # report first; enforce once clean
          # verify-token: ${{ secrets.VERIFY_HOMEPAGE_TOKEN }}   # WAF/CF-fronted origins
          # critical-checks: 'unexpected-field'                  # opt-in stricter, per caller
```

Or, for a quick transport+encoding floor without a manifest, pass an inline `endpoints` map:

```yaml
      - uses: creme-ypsilon/ci-actions/contract-check@v1
        with:
          endpoints: |
            {"products":"https://cms.example.gr/wp-json/wc/store/products?per_page=1",
             "posts":"https://cms.example.gr/wp-json/wp/v2/posts?per_page=1"}
```

## Inputs

| Input | Default | Notes |
|---|---|---|
| `endpoints` / `manifest` | `''` | JSON name→URL map (transport+encoding floors only) **and/or** a path to a committed contract file (full validation). Neither set: nothing is checked, and a `::warning` says so. |
| `fail-on-critical` | `false` | `true` = BLOCK on any CRITICAL (missing/retyped required field, money/encoding invariant, or a promoted check). `true`/`false` in any case; any other value (`yes`, `1`) stays report-only and is named in the report as a ⚠️. |
| `max-endpoints` | `25` | Cap on distinct URLs, taken from the front of the list. Every distinct contract on a URL runs (an `endpoints` entry never replaces the manifest's), on one fetch of it. |
| `verify-token` | `''` | Sent as `X-Verify-Source` (+ a benign `_lscache_vary` cookie) **only to the configured endpoint hosts** — clears a Cloudflare/LiteSpeed bot-challenge. Re-scoped per redirect hop so it never rides a cross-host redirect, nor a cleartext `http:` hop unless your own URL for that host is `http:`. |
| `critical-checks` | `''` | Comma/space list of **T1** check IDs to elevate to CRITICAL for **this** caller. Unknown/advisory IDs are reported and ignored. Empty = never newly-blocked. |

## The manifest

The contract lives in the **consumer** repo (so it tracks what *that* frontend relies on). One file,
an array of endpoint contracts:

```json
{
  "endpoints": [
    {
      "name": "wc-product",
      "url": "https://cms.example.gr/wp-json/wc/store/products/412",
      "required": ["id", "name", "slug", "price", "currency", "stock_status"],
      "requiredNullable": ["sale_price_cents", "stock_qty"],
      "types": { "id": "number", "name": "string", "slug": "string", "price": "string", "images": "array", "sale_price_cents": "number", "stock_qty": "number" },
      "money": ["price", "regular_price"],
      "slug": ["slug"],
      "invariants": ["price>0", "incVat>=exVat:price_including_tax,price_excluding_tax", "currency"],
      "optional": ["sale_price"],
      "nonEmpty": true,
      "expectFields": ["id", "name", "slug", "permalink", "price", "regular_price", "sale_price", "currency", "stock_status", "images"],
      "allowExtra": false
    }
  ]
}
```

| Key | Meaning |
|---|---|
| `url` | The endpoint to fetch (required). A list endpoint returning a top-level array is validated against its **first** item. |
| `name` | Friendly label in the report (defaults to the URL). |
| `required` | Fields that MUST be present and non-null — missing/null ⇒ `required-present` CRITICAL. Dotted/bracketed paths supported (`a.b`, `images[0].src`). |
| `requiredNullable` | Fields whose KEY must always be present, but for which `null` is a legitimate value — an absent key ⇒ `required-present` CRITICAL, a null is silent. Non-null values are still type-checked via `types`. See [Which presence tier?](#which-presence-tier) below. |
| `types` | `path → JS type` (`string`/`number`/`boolean`/`object`/`array`). A wrong type ⇒ `required-type` CRITICAL (money fields exempt the number↔string flip). |
| `money` | Fields that must be a number `> 0` (and trigger the currency-present check). Omit it and `price>0` still floors the obvious price keys (see `invariants`). |
| `slug` | Slug/permalink fields that must be a non-empty string. Auto-detected from `*slug*`/`permalink` keys if omitted. |
| `invariants` | Declarative checks: `price>0`, `currency` (or `currency:<field>`), `incVat>=exVat:<incField>,<exField>`, `slug`. Without `money`, `price>0` floors the payload's own `price` and `regular_price` (and their `_including_tax`-style twins); `sale_price`, `total_sales` and the like may be 0, and a payload with no such key is an `invariant-declared` WARN. An unpinned inc/ex pair is found by name: one stem under both suffixes (`price_including_tax`/`price_excluding_tax`, `total_inc`/`total_ex`, `price_gross`/`price_net`). |
| `optional` | Fields tolerated absent; a present-but-null value ⇒ `optional-null` WARN. |
| `nonEmpty` | The endpoint must return a non-empty collection; `[]`/`{}` ⇒ `array-empty` WARN. |
| `expectFields` + `allowExtra` | When `expectFields` is set and `allowExtra` is not `true`, a top-level field outside the union of declared keys ⇒ `unexpected-field` WARN (backend added a field). |

A runnable example lives at [`example-manifest.json`](example-manifest.json).

**A mistake in the manifest is a CRITICAL `config-error`, not a check that quietly never runs.** The run
stops before any fetch and names each one, with the entry it sits in: a key the table above does not list
(`require`, `mony`), an entry with no `url` (`uri`), a `url` that is not http(s), a string where a list
belongs, a type name outside the five, an invariant outside the spellings above, a flag that is not
`true`/`false`. The `endpoints` input's URLs are held to the same rule. Keys that start with `_`, and
`$schema`, are yours. An unknown key beside `endpoints` at the top level turns no check off, so it is a ⚠️.

### Which presence tier?

Three tiers, and picking the wrong one is what turns a gate into noise. Choose by asking what the
**consumer** does when the field is absent versus null — not by what the payload happens to look
like today.

| The producer… | The consumer… | Tier | Absent | Null |
|---|---|---|---|---|
| always sends it, never null | needs a value | `required` | CRITICAL | CRITICAL |
| **always sends it, null is normal** | **needs the key; handles null** | **`requiredNullable`** | **CRITICAL** | **silent** |
| may omit it entirely | tolerates absence | `optional` | silent | WARN (`optional-null`) |
| — | doesn't read it | omit it, or `types` only | silent | silent |

`requiredNullable` exists for the shape a consumer schema writes as `z.number().nullable()` —
**nullable but not optional**, so an outright key omission fails its parse while `null` is expected
and handled. Real examples: a `sale_price` that is null when nothing is on sale, a `stock_qty` that
is null when stock isn't managed, an `image` that is null when there is none.

Before this tier existed, both alternatives were wrong:

- **`optional`** fires `optional-null` on every healthy run. On `shop-astro`, `sale_cents` is
  null on **1712 / 1712** live products — a weekly WARN that can never be actioned, which trains
  the gate to be ignored.
- **`types` only** type-checks a non-null value but catches neither the null nor the omission, so
  the field is effectively **unchecked for presence** — and an undeclared field is an unchecked
  field.

A field named in both `required` and `requiredNullable` is a contradictory manifest; `required`
wins (it is strictly stronger) and the field is reported once, not twice.

**Don't over-tier.** If the consumer defaults or tolerates an absent field, leave it in `types`
only — a T0 block for something that doesn't break the consumer is exactly the false block the
CRITICAL core is designed to avoid.

## Promoting checks per-caller (without forking)

`critical-checks` lets a caller that has proven a clean run ratchet up its own gate while the shared
default stays conservative — and lets a report-mode caller **rehearse** a strict posture (set
`critical-checks` with `fail-on-critical: false` to see what *would* block, at zero risk):

```yaml
with:
  fail-on-critical: 'true'
  critical-checks: 'unexpected-field,array-empty'
```

Only the T1 IDs above are promotable. The CRITICAL core (transport + required-present/type + the
money/encoding invariants) is always on and cannot be disabled.

## Where to read the result — job log, annotations, step summary

Since **v1.18.0** the report is in three places, so "why did it block?" never needs a browser:

- **Job log** — the whole report, the same lines as the step summary, byte for byte:
  `gh run view <run-id> --log-failed` (or `--log`). Before v1.18.0 the log said only
  `Process completed with exit code 1`.
- **Annotations** — one per CRITICAL (a T0, or a T1 you promoted), at the end of the log:
  `::error title=contract-check <check>::<check> at <name> (<url>)` — the endpoint as your manifest
  names it (just `<url>` when it has no `name`). There is no `file=`: this gate grades live endpoints,
  not files of your repo, so the location is in the message. `gh run view <run-id>` lists them under
  ANNOTATIONS; the API has them at `gh api repos/<owner>/<repo>/check-runs/<job-id>/annotations`. A
  report-only run (`fail-on-critical: false`) annotates at `::warning` instead. GitHub keeps 10 per
  step; past that, one log line counts the rest (the report lists every finding either way). A WARN
  or INFO finding is never annotated. The three CRITICALs that are not about one endpoint annotate as
  `config-error` (at the manifest or the endpoints input, and the entry, that failed to load or validate),
  `no-endpoints-resolved` and `no-endpoints-tested` (since v1.32.5).
- **Step summary** — unchanged: the same report, rendered.

Payload text never reaches the start of a log line, where the runner would read it as a workflow
command: every payload-controlled string (a field value, a key, a JSON parse error quoting the body)
goes through `safe()`, which strips CR/LF and the markdown and bracket characters (so neither `::…`
nor the legacy `##[…]` form can be spelled), and every report line starts with the gate's own text.
An annotation carries the check id and the endpoint, never a payload value, and its values are
escaped (`%`, CR, LF, and `:`/`,` in properties). Off Actions (a local run) the report prints once
to stdout, with no annotations.

## Self-test

`node scripts/selftest.mjs` runs the engine against **offline JSON fixtures** (no network) and
asserts each defect class — a good WC payload passes clean, and payloads with a missing required
field / wrong type / negative price / inverted VAT / missing currency / empty slug / double-encoded
name each trip the right CRITICAL. The `requiredNullable` block additionally pins that a null is
**silent**, an absent key is **CRITICAL**, a wrong non-null type is still **CRITICAL**, and that a
manifest which doesn't use the key is graded **identically** to before it existed. It's the
regression guard, and it runs in CI (`.github/workflows/contract-check-selftest.yml`).

Its **end-to-end** leg runs the real `check.mjs` as a process against a local `node:http` server
(127.0.0.1 only) and a manifest: one endpoint breaks the contract while planting workflow commands
in a double-encoded value and a field name, one answers HTML whose JSON parse error quotes the body.
It asserts the job log carries the whole report byte for byte, one annotation per CRITICAL (the
promoted T1 included, none for a WARN or the clean endpoint), no planted command at the start of a
line, a local run printing once with no commands (stdout a socket, as node's child_process gives
it — the case that crashes an `appendFileSync('/dev/stdout')` fallback on Linux), report-only
annotating as `::warning`, an unwritable summary still reaching the log under the caller's exit
setting, and the config-error / empty-map / no-input exits. 24 targeted mutants each turn it red.

**Endpoints that did not answer (v1.32.5).** End to end: five endpoints that each fail to answer (two
403s, a 429, a 503, a port nothing listens on) BLOCK under `fail-on-critical` with the one CRITICAL
`no-endpoints-tested`, its line counting each status in the order met, the verdict `BLOCKED — gate
tested nothing` (never "a consumed payload changed"), and one `::error` (`::warning` in report mode);
a 403 and a dead host beside a good endpoint PASS with a ⚠️ each and a PASS line counting the two
that did not answer; a 403 beside a missing route blocks on the route's `http-2xx`, not on
`no-endpoints-tested`; a run where every endpoint answers keeps the full PASS line. On the v1.32.4
`check.mjs` six of them go red (it printed the full PASS line, exit 0); mutants that fire on a partial
failure, always fire, or keep the old PASS line each turn it red.

**Transport and inputs.** A redirect loop beside a healthy endpoint blocks on `http-2xx`; an endless
body is cut off at the cap; `True`/`TRUE` enforce and `yes` is named; one port answering TLS and
plaintext shows the token on the https hop and never on the http one it redirects to.

**The manifest.** Each mistake above beside a healthy endpoint is a config error (every one passed
before); every documented key, `_comment`-style keys and `example-manifest.json` validate; three
contracts on one URL all run on one fetch.

## Implementation

`scripts/checks.mjs` — pure, network-free validation engine, plus the report's `safe()` and the
annotation encoding (all unit-tested by `selftest.mjs`).
`scripts/net.mjs` — input parsing, the token's scope, redirect following and the 50 MiB body cap; the
same file, byte for byte, in `form-protection` and `seo-aeo`.
`scripts/check.mjs` — CLI: builds the endpoint list (inline map + manifest file), fetches each as
raw JSON with one transient-retry + manual redirect re-scoping of the token, runs the engine, renders
a per-endpoint report to `GITHUB_STEP_SUMMARY` and the job log, annotates each CRITICAL, and exits
non-zero only on a CRITICAL under `fail-on-critical`. No runtime dependencies.
