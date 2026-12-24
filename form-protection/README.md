# form-protection

Bot-gate-enforced-end-to-end CI gate. Fetches the listed form pages from the
live site (JS-disabled, the way a bot sees them), finds every form carrying a
bot widget (`.cf-turnstile`, `.g-recaptcha`, `.h-captcha`, `[data-sitekey]`),
and asserts the protection is REAL on both ends:

| id | sev | what it catches |
|---|---|---|
| `sitekey-real` | **CRITICAL** | `data-sitekey` missing/empty or a known **test/placeholder key** (Turnstile `1x`/`2x`/`3x` force-keys + the `0x000…0` placeholder, reCAPTCHA `6LeIxAcT…` universal test pair, hCaptcha `10000000-ffff-…` test keys; extend via `test-sitekeys`). A test key passes every client — the widget is decorative. |
| `server-rejects` | **CRITICAL** | the resolved submit endpoint **accepts** (2xx) a tokenless POST or a junk-token POST — the server never calls siteverify (skip-verify). With `expect=` set, a reject **without** the bot-gate's signature is also CRITICAL: the reject came from field validation, so the gate never fired. A 2xx JSON body refuses when it says `ok:false`, `success:false` or `error`; where `expect=` is set, a refusing `status` does too (Contact Form 7 answers 200 with `spam` or `validation_failed`). The answer's first 1 MiB is read. |
| `no-pages-tested` | **CRITICAL** | not one wired page loaded — each answered 401/403/408/425/429, a 5xx or another non-2xx, or its fetch failed — so no sitekey was graded and no endpoint probed. The line names each status, counted (`HTTP 403 ×2, fetch failed ×1`). Until v1.32.5 this run printed PASS and exited 0, even under `fail-on-critical`. When only **some** pages fail to load, each stays a WARN (below) and the rest are tested. |
| `no-urls-resolved` | **CRITICAL** | `sitemap-url`/`urls` resolved to nothing, or `sitemap-url` yielded no page beside explicit `urls` (those are still checked). The line says why (`HTTP 404`, `not a sitemap`). A sitemap that could not be read (401/403/408/425/429, a 5xx, no answer) beside `urls` is a ⚠️ `sitemap not read` instead. |
| `config-error` | **CRITICAL** | a `form-endpoints` entry with an option the action does not know (`expext=`) or a selector that does not parse: either one switched a probe, or its `expect`, off in silence. A stray word or a `mode` other than `json`/`form` is a ⚠️. The rest of the run still happens. |
| child sitemap | WARN | under `### Sitemap`, each child of a sitemap index whose pages are missing from the run, with its reason: an error status, not a sitemap, an index inside an index, or past the first 5 children. |
| `endpoint-unmatched` | WARN | a `form-endpoints` entry that matched no form on any page checked, so its endpoint was not probed. |
| page not loaded | WARN | one page answered 401/403/408/425/429 or a 5xx (a WAF challenge or a transient origin error: set `verify-token` if the site is WAF-fronted), another non-2xx (a moved or missing page, a redirect loop, more than 5 redirects: fix the wired URL), or its fetch failed. That page is skipped. |
| `endpoint-unknown` | WARN | widget form with no `<form action>` and no `form-endpoints` match — probe skipped, add a mapping. Also a matching entry whose endpoint is not a URL (the finding names it). |
| `no-gated-form` | WARN | a wired page has no widget form and no map match — widget removed / selector drift / wrong URL. |
| `probe-inconclusive` | WARN | endpoint answered 3xx (PRG ambiguity) or 5xx — verification unconfirmed. |
| `widget-not-static` | INFO | mapped surface whose widget is client-rendered; static sitekey check skipped (an inline-script `sitekey`/`turnstileSiteKey = "…"` literal is still classified when present). |

This is the conversation-independent form of the §Security "bot-protection
enforced END-TO-END" check in `~/.claude/DISCIPLINES.md` — built because the
incident class it hunts actually shipped (agency-site 2026-06: test sitekey AND a
skip-verifying server, both invisible in a client-side click-test).

## Why the probe is read-safe

The POST probes send a **minimal body** — no realistic form fields, only the
(absent or junk) token field. A correctly-gated endpoint rejects before any
side-effect. A *broken* endpoint falls through to its own field validation and
rejects the empty payload — so the probe still cannot create a record, send
mail, or place an order. That fall-through is also why `expect=` matters: it
distinguishes the bot-gate's reject signature from a later layer's, catching
skip-verify servers that hide behind a field-validation 400.

Each probe POST carries `Origin: <origin of the page the form is on>` (the
endpoint's own origin when no page URL parses), as a browser's does, so an
endpoint that refuses cross-site POSTs before its bot gate (a same-origin check
on `Origin` / `Sec-Fetch-Site`) still lets the probe reach the gate (v1.32.2).
When a wired URL redirects, the page is where the redirects land, as in a browser:
a relative `action`, a mapped path and the `Origin` all resolve from there.

## Inputs

Mirrors `seo-aeo`: `urls` / `sitemap-url` (neither set: nothing is checked, and a `::warning`
says so; a `# note` in `urls` is skipped to the end of its line), `fail-on-critical` (default
`false` — report-first), `max-urls` (your `urls` first, then the sitemap's), `verify-token` (host-scoped
`X-Verify-Source`, sent over cleartext `http:` only to a host your own `urls`/`sitemap-url`
spell `http:`). `true`/`false` inputs take any case; any other value, and a `max-urls` that is
not a whole number of 1 or more, takes the default and is named in the report as a ⚠️. Plus:

- **`submit-probe`** (default `true`) — set `false` only where a live POST has
  no safe rejection path at all; you lose the entire server-side half.
- **`form-endpoints`** — for JS-driven forms whose submit URL isn't in the
  `<form action>`. One entry per line:

  ```
  <css-selector> => <endpoint> [mode=json] [token=<field>] [expect=<substring>] [fields=k:v,k2:v2]
  ```

  The selector matches the form element **or anything inside it** (a widget
  container id works). **Every entry that matches a form is probed**, in map
  order, so a form that posts to two gated endpoints carries two lines (since
  v1.23.0). Each probe gets the form's hidden inputs and its widget's token
  field, and the form's sitekey is graded once. `mode=json` posts a JSON body
  (default: urlencoded).
  `token` names the token field for the junk-token probe (defaults:
  `cf-turnstile-response`/`g-recaptcha-response`/`h-captcha-response` by widget
  type in form mode; in json mode `turnstileToken` and, where the form has a static widget, that
  widget's own field too). `expect` is the bot-gate's
  reject-body signature. `fields` adds static routing fields for handlers that
  check a discriminator (e.g. `formType`) BEFORE the bot gate — form-mode
  probes also auto-include the form's **hidden inputs** for the same reason
  (hidden inputs carry no user data, so read-safety is unchanged: the empty
  user fields still fail the handler's own validation on a broken server).
  Lines starting with `#` that carry no `=>` are comments.
- **`test-sitekeys`** — extra values to treat as test keys; trailing `*` = prefix.

## Wired callers

- **agency-astro** — `/contact/` + `/employers/` (static `data-sitekey`, forms POST
  `/api/contact`, reject = `403 {"ok":false,"error":"turnstile_failed"}`).
- **shop-astro** — `/checkout/` (client-rendered widget, JSON endpoint
  `/api/checkout/create-order`, `token=turnstileToken expect=turnstile_failed`).
  From shop-site 1.0.83 the same `#checkout-form` also fronts the abandoned-cart
  ping `/api/cart/track` (its own invisible widget, same token field and
  signature): a second entry on the one form.

## Where to read the result — job log, annotations, step summary

Since **v1.18.0** the report is in three places, so "why did it block?" never needs a browser:

- **Job log** — the whole report, the same lines as the step summary, byte for byte (past the
  summary's cap, below, every row it leaves out too):
  `gh run view <run-id> --log-failed` (or `--log`). Before v1.18.0 the log said only
  `Process completed with exit code 1`.
- **Annotations** — one per CRITICAL, at the end of the log: `::error
  title=form-protection sitekey-real::sitekey-real at <page url>`, or `::error
  title=form-protection server-rejects::server-rejects <tokenless|junk-token> at <endpoint url>`.
  There is no `file=`: this gate grades live pages and endpoints, not files of your repo, so the
  location is in the message. `gh run view <run-id>` lists them under ANNOTATIONS; the API has them
  at `gh api repos/<owner>/<repo>/check-runs/<job-id>/annotations`. A report-only run
  (`fail-on-critical: false`) annotates at `::warning` instead. GitHub keeps 10 per step; past that,
  one log line counts the rest (the report lists every finding either way). A WARN or INFO finding
  is never annotated. A sitemap/URL list that resolves to nothing annotates as `no-urls-resolved`,
  and a run where not one page loaded as `no-pages-tested` (since v1.32.5).
- **Step summary** — the same report, rendered. GitHub drops a summary over 1 MiB, so since
  v1.29.6 one over 900,000 bytes keeps the head, every heading, the totals and the verdict, and as
  many whole rows as fit, worst first (❌, ⚠️, ℹ️, ✅; a row with no icon ranks with ✅), each with
  its page or endpoint line, then `(truncated — N more rows; the full report is in the run log: <run URL>)`.

Page text never reaches the start of a log line, where the runner would read it as a workflow
command: every page-controlled string (a sitekey, a form attribute, a response body) goes through
`safe()`, which strips CR/LF and the markdown and bracket characters (so neither `::…` nor the
legacy `##[…]` form can be spelled), and every report line starts with the gate's own text. An
annotation carries the check id, the probe kind and the URL (a form's `action` may supply it), never
a finding's message, and its values go through `safe()` and are escaped (`%`, CR, LF, and `:`/`,`
in properties). Off Actions (a local run) the report prints once
to stdout, with no annotations.

## Honest limits

Distinguishes *present-vs-absent* enforcement, not a weak secret from a strong
one. A client-rendered widget's sitekey is only checked when an inline-script
literal exposes it. Without `expect=`, a non-2xx from ANY layer reads as a
reject — set the signature wherever you know it. Endpoints that only accept
authenticated/stateful POSTs may need `submit-probe: false` + a manual note.
Each probed endpoint takes two POSTs at least 0.7 s apart, all from one runner
IP: a per-IP rate rule spanning several of them (shop-site's 5 per 10 s over its
checkout and cart routes) must allow two per endpoint, or its 429 reads as a
reject without the signature.

## Self-test

`scripts/net.mjs` (inputs, token scope, redirects, body cap) and `scripts/sitemap.mjs` are byte for byte the
files in `seo-aeo`; the self-test holds the copies together.

`node scripts/selftest.mjs` — engine fixtures (sitekey classification, map
parsing, agency-site/shop-site-shaped pages, one form carrying several entries, verdict
table) plus a local `node:http`
server e2e that runs the real CLI subprocess against fixture pages and
reject/accept/wrong-layer/same-origin-checked endpoints, asserting summaries AND exit codes
(and that each probe POST carries the page's `Origin`).
No external network. CI: `.github/workflows/form-protection-selftest.yml`
(+ a live report-mode smoke against agency.example).

The e2e also asserts the **job log**: a page whose test sitekey carries a planted workflow command
stays on its line; the log carries the whole report byte for byte; one annotation per CRITICAL (the
page for `sitekey-real`, the probe kind + endpoint for `server-rejects`) and nothing else
command-shaped; a local run prints once with no commands (stdout a socket, as node's child_process
gives it — the case that crashes an `appendFileSync('/dev/stdout')` fallback on Linux); report-only
annotates as `::warning`; an unwritable summary still reaches the log under the caller's exit
setting; and the early exits that run before the first `await` do not crash. 24 targeted mutants
each turn it red.

**Redirects, the token, inputs.** `/moved` redirects to `/moved/`, whose relative `action` accepts
everything: it BLOCKS, and the POST and its `Origin` go to the host the page landed on. One port that
answers TLS and plaintext shows the token on the https hop only. `True`/`TRUE` enforce, `yes` and
`max-urls: -3` are named.

**Pages that did not load (v1.32.5).** End to end: six pages that each fail to load a different way
(two 403s, a 429, a 503, a 404, a port nothing listens on) BLOCK under `fail-on-critical` with the one
CRITICAL `no-pages-tested`, its line counting each status in the order met, every page still its own
⚠️, and one `::error` (`::warning` in report mode); a 403 and a dead host beside a page that loads
PASS with a ⚠️ each, the loaded page's endpoint still probed; a run where every page loads has no
warning. On the v1.32.4 `check.mjs` the five all-refused assertions go red (it printed PASS, exit 0);
a mutant that fires on a partial failure turns the some-refused case red, and one that always fires
turns 18 red.

**Sitemaps and map mistakes.** An index of seven children: the page behind an escaped `&amp;` is
graded, five children are named with their reason, an empty one is not; a dead `sitemap-url` beside
`urls` is CRITICAL and the urls are still probed. Each `form-endpoints` mistake above has its own case.

The several-entries fixtures (v1.23.0) include an e2e whose second entry reaches its bot gate only
with the form's hidden routing field. The v1.22.0 engine turns 13 of their assertions red, and so
does each of 12 targeted mutants (first entry only, later entries probed twice, a sitekey graded per
entry, map order, a lost hidden field or token default, the counts).

**Step-summary legs (v1.29.6).** `fitReport` is checked against the cut built by hand at every cap
across two hand-labelled reports (one whose probe section is the icon-less `no probe-able endpoints`
line): a mid cut, a row with no icon ranking with ✅, a crash note kept where no row fits, a report
with no row going whole. End to end, 350 pages of gated forms, all posting to one endpoint so the
probe runs once: the report runs past 1 MiB, and the summary is at most 900,000 bytes — the head
(its unparseable `form-endpoints` warnings too), every heading, the totals and the verdict, whole
rows of the log's own in its order (every ❌, the cut inside ⚠️), each with its page or endpoint
line, and the note counting the rows left out with the run URL — and the first row left out would
not have fit. Pages built to a report of exactly 900,000 bytes reach the summary whole, byte for
byte, and one byte more is cut. A fault injected into the cut costs only the summary: the log
carries the report, then one plain line naming the fault; exit 0 in report mode, still 1 under
`fail-on-critical`. Each of the 21 checks but that leg's anchor turns red under at least one of 31
targeted mutants; 28 turn the self-test red, and the other three are equivalent (the size check
ahead of `fitReport`, which checks again; the italic legend no longer fixed, where form-protection
writes none; a fixed line not closing the page or endpoint above it, where every indented row
follows its own). With the cut switched off, as before v1.29.6, 11 of the 21 go red.
