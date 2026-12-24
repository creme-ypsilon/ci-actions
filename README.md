# ci-actions

Shared GitHub Actions for the fleet's site ecosystem — whose callers span
**more than one GitHub owner** since the 2026-08 split (see v1.10.0), so no
line here names an owner as if it were the only one. One canonical copy of
cross-cutting CI tooling, referenced by each repo with a thin caller
workflow — so the logic lives **here**, not duplicated per repo.

> Public on purpose: these actions carry **no secrets** (env-var *names*
> only; sitemap URLs, hosts, and tokens come from each caller). GitHub
> Actions `uses:` needs a runner-reachable repo, and the local-tooling
> canonical (`~/.claude`, private — infra playbooks) can't serve that role.

> **Home:** `creme-ypsilon/ci-actions` since 2026-12-03, moved from `mvalasis/ci-actions`.
> GitHub redirects the old name, a workflow `uses:` included: a re-run on a commit still on
> `mvalasis/ci-actions/<action>@v1` downloaded the current `v1` (2026-12-03), though every caller
> moved its refs that day. Never create a new `ci-actions`
> repo under `mvalasis`: it would end that redirect, and a caller still on the old name would
> run that repo's code. A caller whose Actions settings allow only specified actions must list
> `creme-ypsilon/ci-actions/*@*`; the old owner passed there implicitly, as the caller's own.

## Versioning & releasing (all actions)

Callers pin the **floating major tag** `@v1` — the standard GitHub-Actions
convention (`actions/checkout@v4` works the same way). **Never pin `@main`:**
`main` is bleeding-edge, and `security-baseline` is a *blocking* PR/push gate
across the whole fleet — a bad commit on `@main` would lock merges everywhere.
`@v1` gives every caller a vetted release plus instant rollback.

- **`v1`** — floating; moved forward on every backward-compatible release. This
  is the only ref callers reference.
- **`v1.x.y`** — immutable point tags; cut one per release (not per push) as a
  changelog marker and rollback anchor. Every `v1` move needs one at its target:
  the release gate (a local pre-tag hook) refuses to move `v1` onto a commit
  without one.
- **`v2`** — only ever for a **breaking** change (removed/renamed input, or a
  default that breaks existing callers). Callers opt in by editing `@v1`→`@v2`;
  that's the *only* time caller repos get touched after the initial wiring.

**Release ritual** (after merging compatible work to `main`):

```bash
git tag -a v1.2.0 -m "v1.2.0 — <what changed>"   # immutable anchor (required)
git push origin v1.2.0
git tag -f --no-sign v1 HEAD && git push -f origin v1   # move the floating major
```

**In an auto-mode agent session the `v1` move needs the operator's word for that version.** The agent
cuts and pushes the anchor, checks nobody moved `v1` meanwhile, and asks "Release v1.x.y — move `v1`
onto <sha>?" as a question of its own. With a yes the agent's move went through (v1.21.0,
2026-09-28); without one the classifier refuses the agent's `git tag -f` on `v1` as destructive
(v1.20.0 and v1.20.1, 2026-09-26). When it refuses, the agent hands over the two commands with the
commit spelled out, one per line: `git -C ~/dev/ci-actions tag -f --no-sign v1 <sha>`, then `git -C
~/dev/ci-actions push -f origin v1`. Either way it verifies the move and writes the release commit
after. Landing commits that an open PR carries is a merge: for v1.22.0 the classifier refused the
agent's `git push origin HEAD:main` as a merge without review until the operator answered "Land PR
#14?", asked the same way. A word given before CI finished did not carry over: for v1.25.1, "land it
and release once CI is green" let the agent's push to `main` through, then the classifier refused
the agent's next command as a merge without review, and the operator cut the anchor and moved `v1`
from the terminal with the commands handed over.

**A move ships every version staged below it.** `v1 HEAD` carries everything on
`main`, including entries below whose tag is not yet cut. Cut each one's anchor on
its own commit, mark its entry as shipped with this move, and tell whoever staged it
not to move `v1` onto that anchor later: it sits behind `v1`, so that move would
roll every caller back.

**Rollback:** `git tag -f --no-sign v1 v1.1.0 && git push -f origin v1` (point
callers back at the last-good release; they pick it up on their next run).

`--no-sign` keeps `v1` a lightweight pointer for an operator whose git signs tags
(`tag.gpgsign`). Without it, the move fails for lack of a message, or turns `v1`
into an annotated tag that `git tag --points-at v1` no longer lists its anchor beside.

**Moving `v1` onto an immutable anchor needs a peel — `HEAD` does not.** A `v1.x.y` tag is an
annotated tag OBJECT; `v1` has always been a lightweight ref straight to a commit. `git tag -f
--no-sign v1 v1.2.0` does **not** peel: it points `v1` at the annotated tag object itself (type
`tag`), not the commit it wraps. Point at the commit explicitly with `git tag -f --no-sign v1
"v1.2.0^{}"` — the quotes are required in zsh, where a bare `^{}` is glob/brace syntax and
silently expands to nothing (no error, nothing moves). Verify the ref's TYPE after moving it, not
just its sha: `git cat-file -t v1` must print `commit`.

**Alternate transport, when a plain `git push`/`git tag` can't reach GitHub:** the same release
can be cut through the REST API. Create the immutable annotated tag object with `POST
/repos/<owner>/<repo>/git/tags` (`tag`, `message`, `object` = the target commit sha, `type` =
`commit`), which returns the new tag object's own sha; then publish the ref with `POST
/repos/<owner>/<repo>/git/refs` (`ref` = `refs/tags/v1.x.y`, `sha` = the tag object's sha from the
previous call). An API-minted tag object gets a different sha than a local `git tag -a` of the
same content would — don't keep both; delete the local tag and re-fetch so there is exactly one
anchor. This transport mints the `v1.x.y` anchor only; moving the floating `v1` ref itself stays a
plain `git tag -f` / `git push -f`, never a tag-object creation.

A normal release = **one tag move**, not a commit in any caller repo. As of
2026-06-29 every caller (`a11y-audit`, `seo-aeo`, `security-baseline`,
`linkcheck`, `verify-homepage`) pins `@v1`. Where `v1` points is read live, never
from prose: `git tag --points-at v1` (the entries below are in release order,
newest first — an entry whose tag is not yet cut says so).

**v1.34.1** *(anchor `8c5d69e`; `v1` moved onto it 2026-12-24)* — `verify-homepage`: a page that carries Cloudflare Turnstile no longer costs 8 seconds every time it is opened. No new input, the same verdicts. Turnstile starts a worker from a `blob:` URL and stops it; Playwright announces that request and never its end, so `networkidle` never came and each open waited out its timeout. Up to v1.33.0 a run with a `verify-token` escaped this by accident, since the interception that added the header hid the `blob:` requests; v1.34.0 dropped it, and one caller's run went from 8.5 to 11 minutes. A run without a token always paid. The network is now counted without `blob:` requests (`scripts/settle.mjs`). On v1.34.1 that run is back at 8.6 minutes, and one without a token went from 13.7 to 9.

**v1.34.0** *(anchor `c54b94d`; `v1` moved onto it 2026-12-24)* — every action reviewed: for security, for a pass that had checked nothing, and for a wrong verdict. No input is removed or renamed; one is new (`verify-signature`'s optional `deployed-sha`). Each action's README has the detail (the four without one: their sections below). What an enforcing caller may newly fail on is listed last.

- **The verify token stays on the site.** `verify-homepage` set the header once per request and Chromium replayed it on every later redirect hop, so a first-party page, image, iframe or `fetch()` that redirected to another host handed it over; every hop is now judged by its own URL. `linkcheck` and the sitemap reader took an IPv6 address with a zone id (`[::ffff:203.0.113.9%25.shop.example]`) for a subdomain of the site, and curl connects to the address. No action sends the token over plain `http:` to a site its caller spells `https:`.
- **`security-baseline`** grades `.astro` (frontmatter and scripts), `.mts` and `.cts` files, which semgrep skips. Four new T1 WARN ids: request data followed through variables into a query's text (`wp-sql-from-request`), a command or code (`wp-code-exec`) or the host of a server-side call (`wp-ssrf`), and TLS verification switched off (`wp-tls-verify-off`). `wp-sql-unprepared` reads concatenated text and a call with a second argument, and leaves alone a table name, an integer and an escaped value: 123 findings on the callers' PHP became 24. `gha-unpinned-action` sees a quoted `uses:`; `turnstile-test-key` knows Cloudflare's published test keys; a line saying `trufflehog:ignore` is `secret-suppressed`; a `MAL-` advisory is `sca-critical`; `semgrep-severity: WARNING` keeps the ERROR rules. A scanner the run will not call is not installed. A check id with more than 12 findings lists 12 (13 until now).
- **`seo-aeo`, `form-protection`, `contract-check`** share one reading of inputs, redirects and sitemaps: a sitemap index's `&amp;`, CDATA and gzip are read, a child that fails is named, each URL is fetched once, a body stops at 50 MiB. `seo-aeo` reads robots.txt as RFC 9309 has it and matches Greek paths decoded and without accents. `form-protection` probes the endpoint where the page's redirects land. `contract-check` runs every contract on a URL, on one fetch.
- **`a11y-audit`** reads its sitemap with `linkcheck`'s reader (indexes, gzip, redirects), names a page that answered 400 or more instead of auditing the error page, and a page's markup can no longer issue workflow commands. Its lock overrides css-what, parse5 and globby past their open advisories; six domutils advisories with no usable fix are ignored until 2027-03-20 in `osv-scanner.toml`.
- **`verify-homepage`** fails a page that answers 400 or more, walks the Tab order through iframes and open shadow roots, and does not call a `position: fixed` or floated landmark collapsed.
- **`deps-currency`** reads the repository root's workflows under any `working-directory`, knows every way a workflow consumes a secret, finds its tracking issue behind more than 30 near-matches, and holds that issue when it could not read the workflows. osv-scanner runs without the GitHub token.
- **`test-suite`** calls a manifest that does not parse a fault, not "no tests", and an `isolate-files` command that runs PHPUnit twice one too.
- **`urls:` takes a `# note`**, to the end of its line, in every action that has the input, and the caller's own `urls` come before the sitemap's under `max-urls`.
- **`linkcheck`** reads a page's links as a browser does: any quoting, `&amp;` decoded, comments skipped, `<base href>` honoured. A sitemap that could not be read is asked for once more and then leaves the run without a verdict (exit 2, the issue untouched); its pages used to be dropped with a WARN, the rest found clean and the issue closed. An external host that gave no answer to three links in a row is not asked again: 140 links to one dead partner site filled a 30-minute job. A redirect loop ends where it closes and is a `[redirect-loop]` row: one such link took 9 minutes. `crawl-floor-fraction: '0'` starts the size history over. The report's artifact goes through `actions/upload-artifact@v7`.
- **`pull-tier`** compares a hash of the pull inputs with the one the cached content was made by. A push whose run died after changing an input, and a file moved out of `paths`, used to leave stale content in place.
- **`latin-urls`** lets an asset with an ASCII name such as `logo@2x.png` through, and no longer passes an empty `dist/` or a symlinked directory it had not graded.
- **`verify-signature`** takes the commit production serves (`deployed-sha`, optional) and refuses a tip that does not contain it: a force-push refused once used to deploy on the next run.

**Caller-visible.** A report-mode caller sees these as text. An enforcing one may newly fail:

- *any action*: a `fail-on-*` spelled `True` or `TRUE` enforces, where it read as false in silence; any other spelling is named in the report.
- *`security-baseline`*: nothing new blocks by default. A caller that promoted one of the ten ids whose rules read more now gets that as CRITICAL: `wp-sql-unprepared`, `wp-file-include`, `ts-dangerous-html`, `ts-eval`, `ts-child-process`, `ts-open-redirect`, `ts-secret-in-log`, `turnstile-test-key`, `gha-unpinned-action`, `gha-script-injection`.
- *`verify-homepage`*: a page of 400 or more; an unknown name in `checks`, a bad `viewports` entry, a `nav-file` that does not parse or has `items` without `nav_selector`, and `nav` alone with no `nav-file`; a tolerance of 0; focus findings after an iframe or in a shadow root.
- *`a11y-audit`*: a page of 400 or more, and a `sitemap-url` that gives no page.
- *`seo-aeo`, `form-protection`, `contract-check`*: a redirect loop; a sitemap that is missing, empty or no sitemap; a mistake in a contract manifest or a `form-endpoints` entry; `price>0` on a zero price without `money`; a form endpoint that accepts the probe after a redirect; a second contract on a URL.
- *`test-suite`*: the two faults above. *`deps-currency`*: a `MAL-` advisory under `severity-floor: CRITICAL` with `fail-on-vuln`; its issue may open for a workflow it did not read before.
- *`linkcheck`*: FATAL rows for dead links it never saw (single-quoted or unquoted, with a space, on an underscore or Greek host) and `[bad-url]` for one no client can open; exit 2 for a sitemap nobody could read, an unusable `workers` or an unreadable `allow-file`; `host: www.X` counts X as its own. *`latin-urls`*: an empty `dist/` (exit 2), a bad name behind a symlink (exit 1).
- *`pull-tier`* fails nobody: each cache pulls once more, its marker being older than the hash. *`verify-signature`*: nothing until `deployed-sha` is passed.

**v1.33.0** *(anchor `5f9027c`; `v1` moved onto it 2026-12-15)* — `linkcheck`: the report lists the FATAL rows and only counts the external WARN and REVIEW ones; a URL with no response is retried as another client before it is a `conn-fail`. No new input. A caller's weekly issue carried its 6 real FATAL rows among ~17 `conn-fail` WARN rows and ~13 REVIEW rows (airlines, CDNs, an EU portal answering 202 behind a WAF): bot-blocked from a datacenter IP, the same rows every week, and burying the six. **Report.** FATAL now prints first, in full. An external WARN or REVIEW is one line each — `WARN: 17 external URL(s) not OK after retries (15 conn-fail, 2 HTTP 500); not failing the run. …` and `REVIEW: 13 external URL(s) behind a WAF …` — and its rows go to the run log (stderr) and to `linkcheck-warn.txt` / `linkcheck-review.txt`, uploaded as the `linkcheck-review` artifact (which now carries both files). A REVIEW on the caller's OWN host is still listed by name: a WAF answering for our own page is a fault in the bypass, not an airline's bot filter. The `=== link check` header still carries all three counts. **Retry.** `status()` already tried HEAD, GET, then both again; a URL with still no answer now gets one last GET as another client (Firefox UA, HTTP/1.1, browser `Accept` headers) after 2 s, so a transient reset or a profile-specific drop stops being a WARN (or, on our own host, a false FATAL). A real answer is never retried: an external 404 or 410 is FATAL as before, and verdicts and exit codes are unchanged. Touches `linkcheck.py` (`_hop`/`_follow` take `alt`, `status()`, the report in `main()`), the upload step and the stale-file `rm` in `action.yml`, and `selftest.py` (`retry_checks`: real sockets, a server that drops the first profile and answers the second, one that never answers, one that 404s; `noise_checks`: a report shaped like the caller's issue; the cap tests' flood rows are now our-own-host REVIEW rows, since the external ones no longer reach the report; 3 targeted mutants each fail 4–7 checks). **Caller-visible:** the issue body and step summary no longer list external WARN/REVIEW rows (counts and a pointer instead); the `linkcheck-review` artifact also holds `linkcheck-warn.txt`; fewer WARNs from flaky externals.

**v1.32.8** *(anchor `63fc363`; `v1` moved onto it 2026-12-03)* — no client is named in this public repo any more: every caller name, client domain, host and person in the docs, comments, selftests and fixtures became a neutral placeholder (`shop-site`, `agency-site`, `store-site`, `author-site`, `portal-wp`, `*.example` hosts), and `.identifier-baseline` is empty, so the `identifiers` lint job blocks any identifier at all. The live self-tests (`agent-benchmark`, `contract-check`, `form-protection`, `seo-aeo`, `verify-homepage`, `linkcheck`) read their targets from repository secrets (`SELFTEST_SHOP_HOST`, `SELFTEST_FORM_HOST`, `SELFTEST_FORM_ENDPOINTS`, `SELFTEST_LINK_HOST`), masked in the public run logs, and fail on a step of their own while one is unset. `form-protection` names a form in its report by any `data-form` / `data-<prefix>-form` attribute, where it read one site's attribute by name. **Caller-visible:** a form carrying such an attribute is named by it in the report, as before for that one site.

**v1.32.7** *(anchor `9f245a9`; `v1` moved onto it 2026-12-03)* — `a11y-audit`: the lock installs `ws` 8.23.0, the fix for GHSA-37g9-w4hg-h9qr (HIGH, memory exhaustion through unbounded automatic pong replies; published 2026-12-01), which turned the self-test's `advisories` job red on `9c2eb57`. puppeteer-core asks for `ws ^8.22.0`, so no override: `npm update ws --package-lock-only --before=2026-11-25` moved that one entry and nothing else (8.23.0 is from 2026-11-12; 8.23.1 is under a week old). **Caller-visible:** none beyond the installed `ws`.

**v1.32.6** *(anchor `9c2eb57`; shipped by the `v1` move onto v1.32.7, 2026-12-03)* — the repo moved from `mvalasis/ci-actions` to `creme-ypsilon/ci-actions` (2026-12-03), and every caller's refs moved in its own repo the same day. The User-Agent of `seo-aeo`, `contract-check`, `form-protection` and `agent-benchmark` now links the new home, and every usage example names `creme-ypsilon/ci-actions/<action>@v1`. No owner literal had to change in code: first-party ownership is read at runtime from `github.action_repository` (v1.10.0), and a vendored semgrep rule id is read by its last segment, so the `_actions/<owner>/` path on the runner never mattered. **Caller-visible:** the User-Agent's URL only. A caller whose Actions settings allow only specified actions must list `creme-ypsilon/ci-actions/*@*`: the old owner passed implicitly, as the caller's own, and one such caller's runs all failed at startup until it was listed.

**v1.32.5** *(anchor `4aaf8d5`; `v1` moved onto it 2026-12-02)* — `form-protection`, `seo-aeo`, `contract-check`: a run that tested nothing no longer passes. Each skips a page (an endpoint, in `contract-check`) that answers 401, 403, 408, 425, 429 or a 5xx, or whose fetch fails, with a WARN (`form-protection` skips any other non-2xx too). When every one was skipped, no check ran, and the run still printed PASS and exited 0 under `fail-on-critical` (read in `form-protection`'s code on 2026-12-02, never seen to fire; the other two had the same branch). That run is now the CRITICAL `no-pages-tested` (`no-endpoints-tested` in `contract-check`), its line naming each status, counted (`HTTP 403 ×2, fetch failed ×1`), annotated like `no-urls-resolved`. Some pages refused stays a WARN each, and the rest are tested. `contract-check`'s verdict for it says the gate tested nothing, never that a payload changed, and its PASS line counts the endpoints that did not answer. Touches each action's `check.mjs` and `selftest.mjs` (every page refused, some, none, end to end; on the v1.32.4 code the all-refused assertions go red). **Caller-visible:** an enforcing caller whose every page or endpoint fails to load now blocks; a report-only one gets a `::warning`. A run with at least one page or endpoint tested is unchanged. Checked before the move: the 516 reports of the 18 enforcing caller workflows since 2026-09-01 had not one page or endpoint refused.

**v1.32.4** *(anchor `a70cd1b`; `v1` moved onto it 2026-12-01)* — `security-baseline`: `install-pinned.sh` retries a release download that fails in any way. curl's `--retry 3` repeats only timeouts and a fixed list of HTTP codes, so a single 618 from the release host failed a caller's install step (#34). The download now adds `--retry-all-errors` where curl has it (7.71.0 and later; an older curl would exit on the unknown option, so it keeps plain `--retry`), with `--retry-delay 2` and `--retry-max-time 300`: at most 4 attempts 2 s apart, none started more than 300 s after the first. The SHA-256 check is unchanged and a mismatch is never retried. Touches `install-pinned.sh` (`deps-currency` and `a11y-audit` install through it too) and `selftest-pins.sh` (offline legs that run the real curl against a local server). **Caller-visible:** a failed download is retried before it fails the step; one that keeps failing, a 404 included, fails about 6 s later when each attempt is answered at once. Nothing new blocks.

**v1.32.3** *(anchor `a6c48b9`; `v1` moved onto it 2026-11-21)* — `linkcheck`: the crawl-size baseline's cache steps run `actions/cache/restore` and `actions/cache/save` at `@v6`, the fleet's pin (HEADLESS-ASTRO §8a); they ran `@v4`. Inputs and key are unchanged, and a `@v6` restore reads a baseline that `@v4` saved (the self-test restored one from the `edddf67` run), so no caller starts cold. v5 onward runs on Node 24 (runner ≥ 2.327.1; GitHub-hosted runners qualify). The READMEs' wiring examples pin `actions/checkout` and `actions/setup-node` at `@v7`.

**v1.32.2** *(anchor `43291b4`; `v1` moved onto it 2026-11-19)* — `form-protection`: the submit probe's POST carries an `Origin` header, the origin of the page the form sits on (the endpoint's own when no page URL parses), as a browser's does. A site that refuses a cross-site POST with a same-origin check on `Origin` / `Sec-Fetch-Site` answers before its bot challenge runs, so a probe without the header met a 403 from the wrong layer: a false `server-rejects` CRITICAL wherever the entry sets `expect=`. Touches `check.mjs` (`originFor`, `postProbe`) and `selftest.mjs` (a fixture endpoint that refuses a POST whose Origin host is not its Host before its gate; 3 checks, red with the header removed). **Caller-visible:** a same-origin-checked endpoint now reaches its bot gate; nothing new blocks.

**v1.32.1** *(anchor `a66301f`; `v1` moved onto it 2026-11-18)* — `security-baseline`: gitleaks reads files the git attributes mark `binary`. A path marked `binary` (`*.pem binary`, in `.gitattributes`, `$GIT_DIR/info/attributes` or `core.attributesFile`) makes `git log -p` print `Binary files differ` and no patch text, so a private key committed there was never reported. Every gitleaks history pass now adds `--text` to its `--log-opts` (the range, the per-merge pass, and the full-history pass, which passes its defaults `--full-history --all` explicitly), and the log run first mirrors it. Measured: the scan's empty `--source` work tree already hides a tree's own `.gitattributes`, so the rule that blinded the scan sat in `info/attributes` or the global attributes file. Touches `scan.mjs`, `selftest.mjs` (stub and argv checks follow the new opts; one check pins `--text` on every pass) and `selftest-pr-shape.sh` (shape 13: a generated PEM key under `*.pem binary`, reported by the range and history passes, none in the control). **Caller-visible:** a key in a binary-attributed path is now `secret-pattern` (T0) in a range, `secrets-history` in the baseline.

**v1.32.0** *(anchor `29dd2cd`; `v1` moved onto it 2026-11-04)* — `security-baseline`: the scanned commit no longer configures its scanner; three new T1 WARN ids; a diff base that fell back is said; `gha-script-injection` widened. `verify-signature`: a force-push and a checkout mismatch refused. `linkcheck`: no backtick reaches the fenced report. **security-baseline.** Measured on gitleaks 8.30.1: without `--config` it loads a `.gitleaks.toml` found in its `--source`; it ALWAYS adds `<source>/.gitleaksignore` to the file `--gitleaks-ignore-path` names (the flag replaces nothing); and a `gitleaks:allow` comment on the line removes the finding — so the commit that added a key could add, in the same push, the file or the comment that silenced it, and the range read clean (2 findings to 0, exit 0, `[]`; 1 to 0 with the comment). Every gitleaks run now gets `--config rules/gitleaks.toml` (gitleaks' default rules vendored whole, held to `gitleaks-version` by `selftest-pins.sh`), `--gitleaks-ignore-path` a file of the run's holding the BASE commit's `.gitleaksignore`, and `--source` an empty directory of the run's with `GIT_DIR` naming the checkout, so nothing of the checkout's is beside it; the range's runs pass `--ignore-gitleaks-allow`, and a commented finding is `secret-suppressed` (T1 WARN naming the rule). Every semgrep leg runs with `--disable-nosem`, under which semgrep keeps a finding a `nosemgrep` comment covers but marks nothing in its JSON (1.178.0 writes no `extra.is_ignored`), so the files the results name that say `nosem` are scanned once more without the flag, and a finding that control run lacks is `sast-suppressed` (T1 WARN naming the rule it suppresses) instead of removed; a control run that could not look faults the leg, its findings standing under their own id; `selftest-nosem.sh` pins both halves on the runner's real semgrep. A `.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore` or `osv-scanner.toml` added or changed in the range is `scan-config-changed` (T1 WARN, one per file, CWE-693). A diff base that fell back to `HEAD~1` — a new branch's all-zero `event.before`, one the checkout lacks after a force-push, a local run — is named in the scanner notes with why, where it was taken silently. `GROUP_ROWS` 15 → 13: the worst-case step summary, 42 ids at `safe()`'s caps, renders at 829,130 bytes, under GitHub's 1 MiB. Touches `scan.mjs` (`gitleaksView`, `gitleaksRun`, `allowCommented`, `baseIgnore`, `pinnedToMerges`, `semgrepRun`, `markSuppressed`, `collectScanConfig`, `resolveBase`), `tiers.mjs`, `outcome.mjs` (`LEGS`), `rules/gitleaks.toml` (new), `rules/gha.yaml` + `rules/selftest/gha.yml`, `selftest.mjs` (37 new checks; the gitleaks stub reads both ignore files additively and honours the comment, as 8.30.1 does, the semgrep stub keeps the waived finding under the flag and drops it without, marking nothing, as 1.178.0 does), `selftest-pins.sh` (4 checks hold the toml to the pin), `selftest-nosem.sh` (new, runner), `selftest-pr-shape.sh` (shape 12 expects gitleaks' log from the empty `--source` with `GIT_DIR`/`GIT_WORK_TREE`) and `security-baseline-selftest.yml`. The rule `gha-script-injection` also flags `github.head_ref`, `github.event.inputs.*` and `github.event.client_payload.*` interpolated into `run:` (invisible until now; `selftest.mjs` applies the regex live to nine cases). **verify-signature.** A signature says who made a commit, not that it belongs on this branch now: a push that replaced history is refused whoever signed its tip (`EVENT_FORCED` from `github.event.forced`, exit 1), and a checkout on another commit than `github.sha` (a dispatch's `ref` input) is exit 2, naming both (§`verify-signature`; 4 new checks). **linkcheck.** A crawled URL carrying a backtick is printed with `%60`, in the row and its `on:` source, so a link planted on the site cannot close the report's ``` fence and render as markdown in the caller's issue (4 checks). **Caller-visible:** three new WARNs (`sast-suppressed`, `secret-suppressed`, `scan-config-changed`), promotable like any T1; a `.gitleaksignore`, `.gitleaks.toml` or `gitleaks:allow` committed in the scanned range no longer silences gitleaks — a waiver takes effect once it is in the base; a check id with more than 13 findings lists 13 rows, then how many more (15 until now); `verify-signature` fails a force-pushed tip and a checkout on another commit; nothing new blocks by default.

**v1.31.0** *(anchor `702169c`; `v1` moved onto it 2026-11-03)* — `verify-homepage` `consent`: a locked always-active category is no longer `consent-prechecked`, and a new input `consent-allow` (default empty). Complianz (WordPress) renders its strictly-necessary category as "Functional": a checked box that is not disabled, `id="cmplz-functional-optin"`, inside `.cmplz-always-active` with the text "Always active". Neither the necessary / essential / required / strictly word list nor the disabled rule saw it, so a Complianz caller could not set `fail-on-consent: 'true'` (a WordPress caller, 2026-11-03, report-only). A box is now exempt when its row (its widest wrapper in the banner holding no other box and no accept or reject control) or its label says "always active" / "always on", or carries a class containing `always-active`; text elsewhere in the banner says nothing about it. `consent-allow` is a comma list of CSS selectors of boxes exempt from `consent-prechecked`, for a CMP the heuristic misses; a selector that matches no checkbox in the banner, or is not CSS, is a note, and a comma inside `:is()`, brackets or quotes does not split one. Touches `consent.mjs` (the row, `splitSelectors()`), `render-check.mjs` and `action.yml` (`CONSENT_ALLOW`), and `selftest.mjs` with the fixtures `consent-complianz.html` and `consent-locked.html` (10 new checks: Complianz's Functional exempt and its pre-ticked Statistics still a finding; the text and the class each exempting on their own; the banner's intro not exempting the box beside it; `consent-allow` exempting only the box it names, its two notes, a Complianz caller passing enforcing with Statistics listed; the splitter; the action.yml wiring). **Caller-visible:** a pre-ticked box in a locked always-active row is no longer reported; nothing else changes until a caller sets `consent-allow`.

**v1.30.3** *(anchor `ed1b594`; shipped by the `v1` move onto v1.31.0, 2026-11-03)* — `linkcheck` fix, no new input. `sitemap-urls.py` read curl's status only to follow redirects, so a child of a sitemap index that answered 404 with the theme's error page went to the XML parser, and the job log said `WARN: failed to fetch/parse <url>: syntax error: line 1, column 0`, which reads as malformed XML (a caller's weekly run, 2026-11-02: an empty post type's sitemap, still listed in the index, answered by the 404 page). A final response that is not 2xx, or whose Content-Type is not XML, is now named and never parsed: `WARN: <url>: HTTP 404 text/html (listed in <index>)`, `HTTP 200 text/html, not XML`, `HTTP 301 after 8 redirects`. A `.gz` child that 404s is named the same way, where it read `Not a gzipped file`, and every WARN about a child names the index that listed it. `text/xml`, `application/xml`, the gzip and generic binary types a `.gz` sitemap is served as, and no Content-Type at all are fetched as before; every child sitemap of the six callers answers `200` with `application/xml` or `text/xml`, the one 404 above aside (measured 2026-11-03). One bad child still only WARNs, and the token scoping and the manual redirect handling are unchanged. Touches `fetch()` and `collect()` in `linkcheck/scripts/sitemap-urls.py`, and `selftest.py` (16 new checks: three types still fetched; the 404, the soft 404, the `.gz` 404 and a redirect loop named; the same end to end with the index named, a seed that 404s named alone; and the new fixture `fixtures/site/sitemap_index_dangling.xml`, served by `http.server` itself. v1.30.2's script fails 10 of them, and each of 9 targeted mutants is caught). **Caller-visible:** the WARN lines in the job log read as above, and a sitemap served `200` with a type that is not XML (`text/html`, `text/plain`) is skipped with a WARN where it was parsed. Verdicts and exit codes are otherwise unchanged.

**v1.30.2** *(anchor `42db0cf`; `v1` moved onto it 2026-11-03)* — `a11y-audit`'s lock overrides pa11y-ci's globby 7.1.1 with 11.1.0. The scheduled `advisories` job went red on 2026-11-02 on minimatch 3.1.5 (GHSA-g3hv-75wg-m249, published 2026-10-30), fixed only in minimatch 11.0.1, which glob 7 under globby 7 cannot take; pa11y-ci 5.0.0 is the latest release and still pins `globby ~7.1.1`. globby 11 globs through fast-glob, so 19 package versions leave the tree, glob 7 and minimatch among them, and 24 come in (96 packages to 101, no advisory on osv.dev). pa11y-ci calls globby once, on the paths given on its command line, and `audit.sh` gives none (`--config` only), so the call gets an empty list and returns one under either version. Nothing changes for a caller.

**v1.30.1** *(anchor `2ef31b7`; `v1` moved onto it 2026-10-30)* — `a11y-audit`'s lock moves to pa11y-ci 5.0.0, pa11y 10.0.0, puppeteer 25.16.0 and Chrome for Testing 156.0.8078.47. The `advisories` job was red on undici 6.28.1, ip-address 10.7.2 and zod 3.25.76, whose fix sits a major above chromium-bidi 14's range. The move takes undici to 7.30.1 and zod to 4.6.7, drops ip-address, basic-ftp (and its override) and extract-zip (and its two exceptions, so `osv-scanner.toml` goes), and shrinks the tree from 162 packages to 96. pa11y 10's first-request-only interception is unchanged, read in `lib/pa11y.js` and measured by the real-install self-test. **Node 22.13 or later is now required** (`ubuntu-latest` has Node 22; no caller in the fleet runs `setup-node` before this action).

**v1.30.0** *(anchor `62dc9cb`; `v1` moved onto it 2026-10-30)* — new action `verify-signature`; new inputs, all defaulting to today's behaviour: `a11y-audit` `grade-behind-dialog`, `seo-aeo` `sitemap-sample`, `sample-per-template`, `template-map`, `ai-ua-probe`. `security-baseline` quotes trufflehog's log tail on a could-not-look fault and retries a faulted walk once, and gains `wf-no-permissions`, `wf-cancel-deploy`, `wf-ssh-keyscan`, `wf-secret-in-run` and `vendor-pin`. `seo-aeo` makes 12 ids promotable, moves user-triggered AI fetchers from INFO to WARN, emits its cross-page notes as findings, grades `sitemap-lastmod` as a WARN and covers seven more JSON-LD types. Nothing new blocks a caller by default; a caller will see new WARNs. `a11y-audit` runs one more page load per URL.

**v1.29.10** *(anchor `59b7712`; `v1` moved onto it 2026-10-15)* — `a11y-audit` fix, no new input. The URL list was cut by `sort -u | head -n
"$MAX_URLS"`: head exits at its count while sort is still writing, and GitHub's runners run every job with SIGPIPE ignored,
so a list past the pipe's 64 KiB (about a thousand sitemap URLs) left `sort: write failed: 'standard output': Broken pipe`
and `sort: write error` in the caller's job log. Nothing read that status, so the list and the verdict were right; the log
was not. The cut is now `awk 'NR <= cap + 0'`, which reads to the end: for every count `head -n` could read the list is
byte-identical, 0 included (gawk, mawk, busybox awk and macOS awk measured). Not `sed -n "1,${MAX_URLS}p"`: it prints a line
at 0, and GNU sed ran the `e` of `1,1e1p` as a shell command. A `max-urls` that `head -n` could not read emptied the list,
which then reported `no URLs to audit — skipped` and exited 0 under `fail-on-violations: true`; `max-urls` is now checked
first, and anything but a whole number is reported as `a11y-audit crashed`, exiting `fail-on-violations ? 1 : 0` with no
page audited (the value `%q`-quoted, so a newline in it cannot start a workflow-command line). Touches the `max-urls`
check and the cut in `a11y-audit/scripts/audit.sh`, and `selftest.sh` (two legs, 24 checks: 6,000 sitemap URLs, 168 KB, with
SIGPIPE ignored, beside a control that the old `sort -u | head -n 50` prints Broken pipe there; five bad values, 0 and
`025`; v1.29.9's `audit.sh` fails 12 of them, and 12 targeted mutants are each caught, every new check under at least one, on
bash 3.2 with BSD tools and bash 5.2 with GNU). `pull-tier`'s `matches_any()` pipes `$PATHS` into a loop that returns at
its first match, the same shape: a miss there skips a needed pull, but it first appeared at about 4 KiB of `paths` (1 in
1,000 runs) and the fleet passes 104 to 115 bytes, so it is left as it is. **Caller-visible:** a big sitemap's log carries no
Broken pipe; a `max-urls` that is not a whole number is reported as a crash where it skipped silently; `0` still skips; the
list, verdicts and exit codes are otherwise unchanged. No fleet caller sets `sitemap-url` or `max-urls`.

**v1.29.9** *(anchor `2a8a5f4`; `v1` moved onto it 2026-10-14)* — `test-suite` fix and a `security-baseline` guard, no new input. `test-suite`'s step summary
went missing on the suites with the most test files that fail alone, as five other actions' did until v1.29.6: under
`isolate-files` the report gives each such file a row (about 150 bytes, 975 at `safe()`'s caps) with no limit, and GitHub drops a
step summary over 1 MiB. A report over 900,000 bytes now keeps every other line (the head, the counts table, the verdict) and as
many whole rows as fit, in the listing's order, then `(truncated — N more rows; the full report is in the run log: <run URL>)`.
A report under the cap is written byte-identical, the job log names every file either way, and a fault in the cut costs only the
summary: one plain line in the log, the exit code kept. `security-baseline`'s report is bounded by construction, 15 rows a check
id, but each id a new rule emits raises its worst case by about 21.4 KB, so that worst case is now held under 900,000 bytes by a
test: 793,621 bytes today, a fifth new id fails it. Touches `SUMMARY_CAP` and `fitReport()` in `test-suite/scripts/detect.mjs`,
`flush()` in `run.mjs`, and `selftest.mjs` with the new `selftest/php-isolation/phpunit-many-stub.sh` (15 new checks: the fitter
against a cut built by hand at every cap from 923 to 1,213 bytes; the real `run.mjs` past 1 MiB, at exactly 900,000 bytes
(byte-identical) and one over (cut), and with a fault injected into the cut; with the cut switched off 8 of them go red, and each
turns red under at least one of 14 targeted mutants); and `security-baseline/scripts/tiers.mjs`, whose new pure `reportBody()`
(with `ICON` and `GROUP_ROWS`) is the report body moved out of `scan.mjs` byte for byte, and `selftest.mjs` (2 new checks: the
worst case `reportBody()` renders, every emittable id with 16 findings at `safe()`'s caps in 3-byte characters, all 12 scanner
legs that could not look and 32 scanner notes, plus 10,000 bytes for the head and the verdict, at most 900,000; 20 rows a group,
five more ids or a 300-character message cap each turn it red, four more ids do not, and 6 mutants of its premise are each
caught). The old and the new `scan.mjs` give byte-identical output, summary, log and exit, over 10 scenarios that reach every
branch of the report. **Caller-visible:** an oversized `test-suite` report now gets a summary, cut as above, where it got none;
every other report reads as before; verdicts and exit codes are unchanged.

**v1.29.8** *(anchor `6aaa6b5`; `v1` moved onto it 2026-10-14)* — `latin-urls` fix, no new input. Each audit cut its matches to the first 20 before counting them,
so a site with 300 non-ASCII page paths read `dist/ has non-ASCII page paths … (20)`, the findings total counted 20, and nothing
said any were left out. The title and the total now count every match; the job log and the step summary still list the first 20
of each audit, then `…and N more`. Touches `report()` and its three call sites in `latin-urls/scripts/audit.sh`, and
`selftest.sh` (two new legs, 11 checks: 21, 22 and 23 bad paths, a different count per audit, and exactly 20 per audit, every
path listed and no `more` row; v1.29.7's `audit.sh` fails 5 of them, and 18 targeted mutants are each caught, every new check
under at least one). **Caller-visible:** an audit with more than 20 bad paths shows the true count in its title and the total,
and a `…and N more` row after the 20 it lists; one with 20 or fewer reads as before; verdicts and exit codes are unchanged.

**v1.29.7** *(anchor `5bb602f`; `v1` moved onto it 2026-10-13)* — `security-baseline` and `deps-currency` fix, no new input. osv-scanner v2 names each lockfile
by its absolute real path, and `security-baseline`'s SCA report row carried it as printed —
`/home/runner/work/<repo>/<repo>/apps/web/package-lock.json` — as did a promoted `sca-critical` or `sca-high` annotation, in its
`file=` and its message. Both now name the lockfile relative to the workspace, the repository root, as `deps-currency` has since
v1.29.5: `apps/web/package-lock.json`. The workspace is resolved through its symlinks first, as osv-scanner resolves the paths it
prints; a lockfile outside the workspace keeps osv-scanner's path in the row and the message, and its annotation has no `file=`.
`deps-currency` compared those real paths with a workspace it left unresolved, so under a symlinked workspace every row fell back
to osv-scanner's path, cut at 60, with no `file=`; it now resolves the workspace and the working directory. Touches
`repoRelative()` and `annotation()` in `security-baseline/scripts/tiers.mjs` (`repoRelative()` restated from
`deps-currency/scripts/engine.mjs`, so the action stays dependency-free), `collectOsv()` and the report in `scan.mjs` (each
lockfile is located once, for the row and the annotation), and `selftest.mjs` (10 new checks — five unit, one of them holding the
two `repoRelative()` copies to the same answers; five end to end, the workspace handed over through a symlink; v1.29.5's
`scan.mjs` fails 4 of the 5, and 9 targeted mutants each turn it red, every new check under at least one); and
`deps-currency/scripts/scan.mjs` and `selftest.mjs` (its end-to-end fixture now prints real paths, as osv-scanner does, and one
new leg of 2 checks hands the workspace over through a symlink; v1.29.6's `scan.mjs` fails both, and 3 targeted mutants are each
caught). `security-baseline-selftest.yml` now also runs on a change to `deps-currency/scripts/engine.mjs`, so the two copies
cannot drift apart unseen. **Caller-visible:** `security-baseline`'s report row and a promoted SCA annotation read
`apps/web/package-lock.json` where they read `/home/runner/work/<repo>/<repo>/apps/web/package-lock.json`; a lockfile outside the
workspace reads as before, less its `file=`; `deps-currency` changes only where the workspace path runs through a symlink;
verdicts are unchanged.

**v1.29.6** *(anchor `6da8c6b`; `v1` moved onto it 2026-10-13)* — `deps-currency`, `seo-aeo`, `form-protection` and `verify-homepage` fix, no new input. Their
step summaries went missing on the biggest runs, as `linkcheck`'s did until v1.29.3: GitHub drops a step summary over 1 MiB (the
upload fails with an error annotation and the run shows none), and each of these reports gives every page, finding or advisory a row
of its own. A summary over 900,000 bytes now keeps the report's fixed lines and as many whole rows as fit, worst first and in report
order within a rank, the kept lines in the report's order, then `(truncated — N more rows; the full report is in the run log: <run
URL>)`. `seo-aeo` and `form-protection` keep the head, every heading, the totals and the verdict, and rank ❌, ⚠️, ℹ️, ✅ (a row with
no icon with ✅), each row with the page, origin or endpoint line it sits under (one `fitReport()`, restated byte for byte in both
`checks.mjs`); `verify-homepage` keeps the head and everything from the first `---` (the advisory and the verdicts), and ranks ❌
lines, the lines under a ❌ family, ⚠️ families, the lines under them, then the rest, each row with its page's heading (`fitReport()`
in `ux-report.mjs`); `deps-currency` gives the summary v1.29.4's issue-body cut at 900,000 bytes (`capSummary()` in `engine.mjs`).
The cap counts bytes; a summary under it is written byte-identical to before, and the job log carries every line. A fault in the
cut costs only the summary: one plain line in the log, never an annotation (GitHub keeps 10 per level, the findings'), the exit
code kept. Also: `verify-homepage`'s job log stopped at 64 KiB, on Linux too. Playwright's import creates `process.stdout`, libuv
opens a pipe or socket stdout non-blocking, and `say`'s one `fs.writeSync` then wrote only what the fd had room for (65,536 bytes
to a pipe, measured on macOS and Linux) and dropped the rest unseen, the verdicts with it; `say`/`sayErr` now loop until every byte
is out. Touches `engine.mjs` and `scan.mjs` in `deps-currency`, `check.mjs` and `checks.mjs` in `seo-aeo` and `form-protection`,
`render-check.mjs` and `ux-report.mjs` in `verify-homepage`, and each one's `selftest.mjs`: the real entrypoint past 1 MiB (at most
900,000 bytes, the worst rows first, the first row left out too big for the room, the log whole), at exactly 900,000 bytes
(byte-identical) and one over (cut), and with a fault injected into the cut, and the fitter against the cut built by hand at every
cap. The four self-tests gain 18, 19, 21 and 19 checks (`deps-currency`, `seo-aeo`, `form-protection`, `verify-homepage`): with
the cut switched off, 11, 11, 11 and 12 of them go red, and each but a fault-injection anchor turns red under at least one of 20,
31, 31 and 35 targeted mutants (19, 29, 28 and 33 caught, the other eight proved equivalent). **Caller-visible:** an oversized
report now gets a summary, cut as above, where it got none; one under the cap reads as before; `verify-homepage`'s job log
carries a report past 64 KiB whole.

**v1.29.5** *(anchor `5e321ba`; `v1` moved onto it 2026-10-13)* — `deps-currency` fix, no new input. The report's Lockfile column named each lockfile by the
absolute runner path osv-scanner prints, cut at 60 characters like every cell, so a typical row ended
`| /home/runner/work/shop-astro/shop-astro/apps/web/pac |`: the lockfile's name cut off, in the job log, the step
summary and the tracking issue. It now names the lockfile relative to the workspace (the repository root), as the annotation's
`file=` has since v1.18.0 — `apps/web/package-lock.json` — and a lockfile outside the workspace keeps osv-scanner's path, cut
at 60 as before. A typical row is shorter by 60 characters less the relative path's length (43 bytes for a root
`package-lock.json`), so more rows fit under the issue body's 60,000 bytes (v1.29.4) before the cut: in the self-test's
900-advisory tree, 505 where 351 did. Touches `renderReport()` in `deps-currency/scripts/engine.mjs`, `main` in `scan.mjs`
(each at/above-floor advisory is located once, for the report and the annotations), and `selftest.mjs` (7 new checks — three
unit; three end to end, two of them with `working-directory` below the repository root; one on the issue-body legs' tree with
its lockfiles in the workspace; v1.29.4's `engine.mjs` and `scan.mjs` fail 5 of the 7, and 8 mutants are each caught).
**Caller-visible:** the advisory table reads `apps/web/package-lock.json` where it read
`/home/runner/work/<repo>/<repo>/apps/web/pac`; a lockfile outside the workspace reads as before.

**v1.29.4** *(anchor `dc9ed5f`; `v1` moved onto it 2026-10-12)* — `deps-currency` fix, no new input. The advisories issue went missing when the tree carried
the most: GitHub refuses an issue or comment body over 65,536 characters (and past 128 KiB Linux will not start `gh` with it),
a failed `gh` call is one note in the `ℹ️ issue lifecycle` block of a green run, and every advisory at or above the floor is
a row of its own — past ~400 rows at a typical 160 bytes, ~240 at the widest (an old JS lockfile, or `severity-floor: LOW`).
A body over 60,000 bytes now keeps the report's head, the table's header rows included, and as many whole rows as fit,
CRITICAL first, then HIGH, MODERATE, LOW (the order the report already lists them in), then the rest of the report, and ends
with `(truncated — N more rows; the full report is in the run log: <run URL>)`, as `linkcheck` has since v1.29.2. The cap
counts bytes, so a Greek path only makes it stricter; a body under it is posted byte-identical to before, as an issue or a
comment. Touches `capIssueBody()` in `deps-currency/scripts/engine.mjs`, `manageIssue` in `scan.mjs`, and `selftest.mjs`
(the issue-body legs: the real `scan.mjs` with `gh` stubbed to keep the exact body and refuse one over 65,536 bytes; v1.29.3's
`manageIssue` fails 11 of the 18 checks, and 25 mutants are each caught). **Caller-visible:** an oversized report now
reaches the issue, cut as above; one under the cap reads as before.

**v1.29.3** *(anchor `5370b22`; `v1` moved onto it 2026-10-12)* — `linkcheck` fix, no new input. The step summary went missing on the same runs as v1.29.2's
issue: GitHub refuses a step summary over 1 MiB (the upload fails with an error annotation and the run shows none), and since
v1.29.1 every dead sitemap page is a row of its own, so a site that went down mid-crawl lost its summary exactly when it had the
most to say. A summary over 900,000 bytes now gets the issue body's cut, from one shared `scripts/fit-report.py`: the summary
line, as many whole rows as fit, FATAL first, then REVIEW, then WARN, then the verdict line and anything after it (a collapsed
crawl's notice that the verdict is void), and `(truncated — N more rows; the full report is in the run log: <run URL>)`. A
summary under the cap is written byte-identical to before, and a fault in the cut costs only the summary: a `::warning::`, the
step's own exit code kept. Also: the floor step's summary line was `_crawl-floor: $d_`, and bash reads `$d_` as the unset
variable `d_`, so since v1.13.0 it never named the decision; it now reads `_crawl-floor: collapsed_` (or `ok`, …). Touches three
steps of `linkcheck/action.yml` (the crawl, the floor and the issue step, whose inline trimmer moved into the new
`linkcheck/scripts/fit-report.py`) and `selftest.py`: `step_summary_checks` runs the real crawl step under GitHub's bash flags, a
stub crawler printing reports from the real `linkcheck.main()`, with the env its own `env:` block declares, and
`crawl_floor_checks` now runs the real floor step. The v1.29.2 action fails 26 of these checks (17 summary, 5 floor, 4 issue
body), and 65 mutants are each caught. **Caller-visible:** an oversized report now gets a summary, cut as above, where it got
none; one under the cap reads as before. A cut issue body now also ends with the verdict line, `link check: FAIL`, and the
floor step's summary names its decision.

**v1.29.2** *(anchor `fa770f4`; `v1` moved onto it 2026-10-12)* — `linkcheck` fix, no new input. The broken-links issue went missing when a run found the
most: GitHub refuses an issue or comment body over 65,536 characters (and past 128 KiB Linux will not start `gh` with it), the
issue step is `continue-on-error`, and since v1.29.1 every dead sitemap page is a row of its own, so a site that went down
mid-crawl opened and commented nothing. A body over 60,000 bytes now keeps the summary line and as many whole rows as fit,
FATAL first, then REVIEW, then WARN (the report prints WARN first, and a flood of flaky externals must not crowd out the broken
links), and ends with `(truncated — N more rows; the full report is in the run log: <run URL>)`. The cap counts bytes, so a
Greek URL only makes it stricter; a body under it is posted byte-identical to before. Touches the `Open / update the
broken-links issue` step of `linkcheck/action.yml` and `selftest.py` (`issue_body_checks`: the real step body under GitHub's
bash flags with `gh` stubbed, on reports from the real `linkcheck.main()`; the v1.29.1 step fails 11 of its checks, and 8
mutants are each caught). **Caller-visible:** an oversized report now reaches the issue, cut as above; one under the cap
reads as before.

**v1.29.1** *(anchor `ff3ef80`; `v1` moved onto it 2026-10-12)* — `linkcheck` fix, no new input. A sitemap page's own response was never graded:
`fetch_html()` returned the body of any response, a 404 or 500 page included, and only the links extracted from it were
checked, so a dead page in the sitemap failed the run only if another crawled page linked to it (a theme's 404 template has
working nav). Each sitemap page now gets the verdict a link to it would get: internal 404/410/500/502/504/no response FATAL,
listed `on: sitemap`; 401/403/429/503 alive; a WAF fingerprint to REVIEW; one re-check on a transient 5xx; an excluded path not
graded; the allow-list honoured. A page that is also a link target is fetched and listed once (`on: sitemap, <page> (+N
more)`): one request where it used to take two. The summary line splits its count, `N checked (P sitemap pages + L
other links/images)`, and the issue body still starts at `=== link check`. Touches `linkcheck/scripts/linkcheck.py`,
`selftest.py` (`page_outcome_checks`: 19 checks red on the old crawler, 7 mutants each caught), the fixture sitemap
(`gone.html`, deliberately absent) and the `issue-lifecycle` broken pass, which now asserts `gone.html` is reported `on:
sitemap` (red on the old crawler, rehearsed locally); `crawl-floor.py` is unchanged, as it counts the sitemap step's page
list. **Caller-visible:** a caller whose sitemap lists a dead page goes red on its next run, naming that page `on:
sitemap`. The `v1` move can newly-block such a caller, which is the point of the fix.

**v1.29.0** *(anchor `0a561bc`; `v1` moved onto it 2026-10-08)* — `seo-aeo` gains an **agent-readiness** layer, and a new action, **`agent-benchmark`**.
After the site files, each origin gets a `### Agent readiness` block: does a browsing agent or an agent-readiness scanner
find what it looks for? Markdown negotiation (`Accept: text/markdown` on `/`, and on a random path that must 404), robots.txt
`Content-Signal:`, the Agent Skills index (`/.well-known/agent-skills/index.json`, each listed skill's `digest` checked
against the bytes served), the ARD catalog (`/.well-known/ard.json`, `ai-catalog.json`), `Link:` headers, WebMCP (`<form
toolname>`, `registerTool` inline or in ≤6 same-origin bundles), llms.txt agent guidance, the trust pages (`/about`,
`/contact`, `/privacy`), sitemap `<lastmod>`, and the homepage entity's fields and type breadth. Three states, one
contract: **absent → ℹ️ INFO**, never elevated (adopting a capability is a roadmap item, not a defect); **present but broken
→ ⚠️ WARN**; **adopted →** one `✅ in place:` line. A leg that could not look (a challenge, a 5xx, a network error) is a WARN
under its own id, worded as not a verdict about the site. Four ids are promotable T1 via `critical-checks`:
**`agent-markdown`, `agent-skills-index`, `agent-ard`, `agent-content-signal`**; the rest are T2. Default WARN, and absent
never blocks, so the `v1` move newly-blocks nobody and promoting an id locks in an adoption without blocking a site that
has not adopted it. Still air-gapped: about 25 extra same-origin GETs per origin at most; a skill listed on another host
is reported, never fetched, and the verify token never leaves the checked host. Touches `seo-aeo/scripts/agent.mjs` (new,
the pure analyzers), `check.mjs` (the per-origin fetches), `checks.mjs` (`T1_CHECKS`, the homepage entity fields),
`selftest.mjs` (absent / broken / adopted per analyzer, the tier contract, an end-to-end leg through the real `check.mjs`;
49 targeted mutants each turn it red), `seo-aeo/README.md` → "Agent readiness (v1.29.0)" and `action.yml`'s promotable
list. **Caller-visible:** a new block per origin, mostly INFO; a WARN only where an adopted capability is broken or a leg
could not look. **`agent-benchmark`** (new, report-only, always exits 0) asks ora.ai and isitagentready.com what they make
of the site, for the trend and the order of work — see [`agent-benchmark`](#agent-benchmark--what-public-agent-readiness-scanners-say)
below. **Wiring:** rehearse `critical-checks: agent-markdown,…` with `fail-on-critical: false` once a site adopts one.

**v1.28.3** *(anchor `02c5a01`; `v1` moved onto it 2026-10-07)* — `verify-homepage` fix, no new input. A fresh browser context always shows a site's first-visit cookie banner, so on agency-site `/apply/` (phone widths) the banner sat over the consent label and the `affordance` label-click reported "something sits over it" for a cover every visitor dismisses first. The click leg now presses the banner's **Reject** (Decline / "necessary only" — never Accept) once and retries, and prints `ℹ️ … rejected the cookie banner` so the interaction is visible. A cover that is not a cookie/consent banner (header, chat widget, promo) and a banner with no reject on its first layer are left alone and stay findings (three selftest fixtures). Live `/apply/` + `/contact/`, 4 viewports: 0 findings.

**v1.28.2** *(anchor `d65635c`; `v1` moved onto it 2026-10-07, superseding v1.28.1)* — `verify-homepage` fix to v1.28.1's own change, no new input. The `behavior: 'instant'`
scroll let the label click reach the page before the scrolled frame was committed (Chromium hit-tests input against the last committed frame), so about 1 live run
in 6 on agency-site `/contact/` read "clicking the label text did not toggle the control". The `affordance` click leg now waits two animation frames after the scroll
and retries a miss once from a fresh scroll; a control that swallows the click fails twice and is still reported (the selftest's `#stuck` fixture). 14 live
runs on `/contact/` (1920x1080, pre-scrolled to the bottom): 0 false findings, against 1 in 6 before. Do not roll `v1` back to v1.28.1.

**v1.28.1** *(anchor `6d17251`; `v1` moved onto it 2026-10-07)* — `verify-homepage` fix, no new input. The `affordance` label-click scrolled the label to the middle and
hit-tested in the same tick, so on a page with `scroll-behavior: smooth` (agency-site) it read whatever sat over the label's OLD position (fixed header, cookie
banner) and reported a cover no user sees once the page has settled: `/apply/` and `/contact/` on the laptop viewport, 2026-10-07. It now scrolls with
`behavior: 'instant'`. The `focus` Tab-walk had the same exposure (Tab's own scroll is smooth there) and now waits until the scroll position is unchanged
for two frames (capped at its settle time) before measuring. Selftest: `selftest/affordance-smooth.html` (page pre-scrolled under a fixed header,
smooth root) fails the old probe and passes the new. Findings can only go down: a cover that survives a settled scroll is still reported.

**v1.28.0** *(anchor `38139ce`; `v1` moved onto it 2026-10-06)* — `seo-aeo` gains **`external-webfont`** (T1, promotable WARN via `critical-checks`; default
WARN, so the `v1` move newly-blocks nobody). HEADLESS-ASTRO §7d says webfonts are self-hosted, woff2 under the site's own
origin. In the page-level matrix, on the JS-disabled
HTML, it flags any `<link>` (`rel` stylesheet / preload / preconnect / dns-prefetch, which includes the
`media="print" onload=…` async loader) whose host is `fonts.googleapis.com`, `fonts.gstatic.com`, `use.typekit.net` or
`p.typekit.net`, and inline `<style>` `@import` / `url(…)` of those hosts (a `<noscript>` copy counts). One finding per
page — the reference count, the host(s), and up to 3 distinct URLs, sanitised like the other checks — saying the rule is
self-hosting and that the request leaks visitor IPs to a third party. Self-hosted `@font-face`, same-origin `/fonts/`,
lookalike hosts, a hyperlink to the host, a commented-out `@import` and `<template>` content do not fire. Touches
`seo-aeo/scripts/checks.mjs` (`externalWebfonts`, `T1_CHECKS`), `selftest.mjs` (positives, negatives, near-miss mutants,
and an end-to-end default-WARN / promoted-BLOCK pair through the real `check.mjs`), `seo-aeo/README.md` and `action.yml`'s
promotable list. **Caller-visible:** a new WARN line on any page that loads an external font, and nothing else.
**Wiring:** callers may rehearse `critical-checks: external-webfont` with `fail-on-critical: false` first. **Released
2026-10-06:** the one `v1` move shipped this entry and v1.27.0 below it.

**v1.27.0** *(anchor `355d29a`; shipped by the same `v1` move 2026-10-06)* — `verify-homepage` gains five opt-in check families, **`checks: focus | forms | target |
motion | consent`**, each report-only until a caller sets its own new input `fail-on-focus | -forms | -target | -motion |
-consent: true`. On 2026-10-06 the UI/UX gap review of agency-site (`~/.claude/retros/UIUX-GAP-REVIEW-2026-10-06.md`) found
defects in rendered behaviour that no gate in the fleet reads. Same shape as `affordance` (v1.26.0): one module per
family under `verify-homepage/scripts/`, the render page load shared (read-only families first, the Tab-walk after
them, `affordance` last), its own switch that never moves the render/nav verdict or another family's, a fault in a
check reported as the gate's own and exiting `fail-on-<check> ? 1 : 0`, findings grouped per cause across viewports,
`::warning`/`::error` annotations with rule + selector + URL only (the ten GitHub keeps per level are now shared by all
families). **`focus`** — a real Tab-walk (≤60 stops): **`skip-link-hidden`** (the first stop is an in-page `#anchor`
and, focused, has no real size, is off-screen, transparent or hit-tests to something else — agency-site's skip link sits behind
the 144px fixed header), **`focus-obscured`** (WCAG 2.4.11: centre and all four inset corners covered by a foreign
element; partly covered is only counted — agency-site's footer links under the cookie banner), **`focus-no-indicator`**
(`outline: none` and no `box-shadow`; transitions awaited first); iframes and `.cf-turnstile` ignored. **`forms`** —
**`label-not-visible`** (placeholder, `aria-label` or an sr-only label alone), **`autocomplete-missing`** (identity
fields by name/id/aria-label/type; `off` counts; WCAG 1.3.5), **`input-font-size`** (<16px, viewports ≤600 only — iOS
focus zoom), **`required-unmarked`** (no `*`/required word and no convention sentence); honeypots and search boxes
skipped. **`target`** — WCAG 2.5.8 via **axe-core 4.11.4** (a second pinned dependency, the version `a11y-audit`'s pa11y
already runs, locked with its hash, `--ignore-scripts`), `wcag22aa` tag, `target-size` violations only; the under-44px
count is a statistic, never a finding. **`motion`** — its own browser contexts: under `reducedMotion: 'reduce'`
**`reduced-motion-animation`** (a CSS animation/transition still running that is infinite or >5s; `data-essential-motion`
opts out) and **`reduced-motion-smooth-scroll`**, and in a fresh context **`cls`** over the new `cls-budget` input
(default `0.1`, per viewport). **`consent`** — a first-visit banner (fixed/sticky or dialog holding an accept control,
or the new `consent-selector` input): **`consent-no-reject`**, **`consent-reject-smaller`** (<80% in width or height),
**`consent-prechecked`**; visual weight is an INFO note only, and no banner found is a stat, never a finding. Left out
on purpose, per family, in [`verify-homepage/README.md`](verify-homepage/README.md) → "UX families" (submit-time form
behaviour, JS-driven animation, what happens after a consent click). **A trap found while building it:** a mobile
(`isMobile`) Chromium context flags *every* layout-shift entry `hadRecentInput: true` (a shift 1.2s after load
included), so the textbook "exclude `hadRecentInput`" CLS reading is 0 on every phone viewport — agency-site's "mobile 0" in the
review was very likely that; `motion` counts all entries because it dispatches no input. New files: `focus.mjs`,
`forms.mjs`, `target.mjs`, `motion.mjs`, `consent.mjs`, `ux-page.mjs` (in-page helpers), `ux-report.mjs` (grouping +
annotations, now shared with `affordance`) and ten selftest fixtures; `render-check.mjs`'s crash guard now reads every
enabled gate's switch (exit 1 only if one that runs is `true`, and the note names which). `scripts/selftest.mjs` grows
a BAD page per family (every rule fires, every exclusion holds), a GOOD page (silent, enforcing, and the tally proves
it looked), both exit codes, independence from `fail-on-structure` both ways, annotation content, opt-in at the
browser, an unevaluable page and a missing `axe-core` as faults, and two pinned mutants (`focus` without its
transition wait flags GOOD's fading rings; `motion` must read the phone viewport). **Caller-visible:** nothing until
a caller adds a family to `checks` — the default stays `render,nav`, every new input defaults to report-only, so the
`v1` move newly-blocks nobody; `npm ci` now also installs `axe-core` (one more ~560 KB package, MPL-2.0, same version
as `a11y-audit`'s lock). **Wiring:** agency-astro's `verify-render.yml` is the pilot, report-only, ahead of the sibling
sites (DISCIPLINES §7).

**v1.26.0** *(anchor `62ae3ec`; `v1` moved onto it 2026-10-06)* — `verify-homepage` gains **`checks: affordance`**, an opt-in interaction-affordance
check, report-only until a caller sets the new input `fail-on-affordance: true`. On 2026-10-06 agency-astro's `/contact/`
and `/employers/` shipped a consent checkbox whose words sat outside any `<label>` (clicking them did nothing), whose
`aria-label` said something else than the words, and a submit button and checkbox with no `cursor: pointer`; pa11y/axe
flag a missing label but not a label-in-name mismatch, and no gate in the fleet read computed `cursor`. In the same
headless Chromium page load as `render`, per viewport: **`label-missing`** (a visible checkbox/radio with no `<label>`,
wrapping or `for=`, or no accessible name — the words beside an unlabelled box are quoted), **`label-in-name`** (WCAG
2.5.3: the visible label text must be contained in the accessible name; an `aria-label` that says something else is
caught, and with no `<label>` the nearby visible text stands in), **`label-click`** (a *real*, hit-tested mouse click on
the label's text must toggle the control, then the state is restored; an overlay or a swallowed click is named) and
**`cursor`** (computed `cursor` is `pointer` on button, submit/button/reset/image, `a[href]`, `summary`,
`[role=button]`, `select`, checkbox/radio/file and a checkbox/radio's label; `not-allowed`/`default` only when
disabled). A `:hover`/`:focus-visible` change was left out on purpose — not cheap, not quiet (reasons in
[`verify-homepage/README.md`](verify-homepage/README.md) → "Affordance check"). Findings are grouped per cause across
viewports, listed behavioural-first, and annotated one `::warning` (`::error` when enforcing) per group — rule, page
URL and selector only, never page text, at most 10 per step. Its exit code is `fail-on-affordance` alone and it never
moves the render/nav verdict; a fault in the check (or in an affordance-only run's whole entrypoint) is reported as the
gate's own and exits `fail-on-affordance ? 1 : 0`, never a PASS. New files: `verify-homepage/scripts/affordance.mjs`
and two fixtures; `scripts/selftest.mjs` gains the BAD page (every rule fires), the GOOD page (silent, enforcing, with
the shapes a naive check mis-reads), exit codes in both modes, independence from `fail-on-structure`, annotation
content and cap, state restoration, and two stubbed-`playwright` fault legs; each assertion was mutation-checked (24 mutants, 22 killed;
the two survivors are equivalent: a duplicated disabled-control guard, and a name taken from the `<label>` that
contains its own text by construction). **Measured 2026-10-06:** a copy of agency-astro's pre-fix `/contact/` and
`/employers/` markup and CSS fires `label-missing`, `label-in-name` and `cursor` on the consent checkbox and the
submit button; the live fixed pages are clean on both forms, and report real `cursor` debt elsewhere on the page —
the cookie banner's buttons and checkbox, and the mobile menu toggle `button#navToggle`, all `cursor: default`.
**Caller-visible:** nothing until a caller adds `affordance` to `checks` — the default stays `render,nav`, and the new
input defaults to `false`. The `v1` move newly-blocks nobody. **Wiring:** agency-astro's `verify-render.yml` is the pilot,
report-only (DISCIPLINES §7).

**v1.25.1** — `a11y-audit`'s lock moves basic-ftp from 5.3.1 to 6.2.1. The Monday run of
`a11y-audit-selftest.yml` (2026-10-05) went red on GHSA-c475-qrg2-pj4r (HIGH: quadratic-time CPU in
`Client.list()`'s Unix listing parser, fixed in 6.2.1), new on a package nothing here changed. It
sits under get-uri 6.0.5 ← pac-proxy-agent ← proxy-agent ← `@puppeteer/browsers`, and no get-uri
release takes basic-ftp 6 (the latest asks for `^5.3.1`), so `a11y-audit/package.json` gains
`"overrides": {"basic-ftp": "6.2.1"}` and the lock was regenerated the README's way
(`--before=2026-09-28`): basic-ftp is the one entry that moved; pa11y-ci 4.1.1, pa11y 9.1.1,
puppeteer 24.43.1 and the Chrome build (148.0.7778.97) did not, so the verify-token scope stands as
measured. basic-ftp 6.0.0's break is a safer default (no separate transfer host); the `Client` API
get-uri calls is unchanged, and nothing on the audit path loads it unless the runner sets a `pac+`
proxy URL. `selftest-pins.sh` now holds an override to the exact-version rule a dependency already
followed: it fails a range, an override the lock installs at another version, and one for a package
the lock does not install (4 mutants, each red). Before release: `selftest-pins.sh` (40 assertions,
every lock entry a registry tarball with its sha512), osv.dev over all 162 locked packages (only the
two reviewed extract-zip exceptions), the engine self-test, and `selftest-install.sh`'s token-scope
and verdict leg run verbatim on macOS against the new lock and the same build's mac-arm64 Chrome for
Testing (14 assertions); its Linux leg runs on CI. `a11y-audit`'s README gains the override rule
(§Notes, §Refreshing the lockfile). **Caller-visible:** none; no input or verdict changed, and the
`v1` move newly-blocks nobody. **Next:** basic-ftp published GHSA-5rfr-xx34-2xxv (medium, fixed in
6.2.2) on 2026-10-04; when osv.dev carries it the Monday run goes red again, and from 2026-10-11,
when 6.2.2 is a week old, the override moves to 6.2.2.

**v1.25.0** — `security-baseline` gains **`wp-rest-gate-case`** (T1, promotable WARN, CWE-178): a
WordPress REST gate that tests the route case-sensitively. Core matches a request to its route with
`/i`, so `/wp-json/My-Plugin/v1/x` and `?rest_route=/MY-PLUGIN/v1/x` reach the handler registered as
`my-plugin/v1/x`, while a `rest_pre_dispatch` (or `rest_request_before_callbacks`,
`rest_authentication_errors`) filter comparing the route with `===`, `str_starts_with`, `strpos` or
a regex without `/i` reads "not our namespace" and lets the request through, past its secret or
login check. The fleet shipped it twice, a CF7 proxy gate and then a second plugin's namespace gate,
and nothing would have caught the third. The matcher is `security-baseline/scripts/rest-gate-case.mjs`,
pure Node with no new tool: a small PHP tokenizer, the callbacks hooked to those three filters
(closures, methods, a loader's `->add_filter`), and one level of helper. It leaves alone a
lower-cased route, a case-insensitive comparator, a value with no letters and a test that fails
closed (a re-cased route refused, not let through), and `lint-allow-wp-rest-gate-case: <reason>`
waives one. A gate's registration, body and helper can sit in three files, so `scan.mjs` searches
the tracked PHP with `git grep` on every run that touches PHP and keeps a diff finding when any of
the three changed; a search that fails, or a file it found and could not grade, is could-not-look, a
FAULT once the check is promoted. Measured before release over every caller's tracked PHP: no false
positive. An adversarial review before release found a vulnerable shape read as fail-closed
(`$result = new WP_Error(…); return $result;`), quadratic time on unbalanced brackets and on a gate
registered thousands of times, and ungraded files reported only as notes; each is fixed and pinned.
`scripts/selftest.mjs` gains unit and end-to-end legs (three fixture files, a gate split over three
files, diff and full scope, promotion, a refused search, an ungraded file, the review's shapes, and
a Greek-named gate in v1.24.2's case, since the leg's own `git grep` is a path listing that must
read `-z`) and 26 targeted mutants each turn it red. **Caller-visible:** a ⚠️ `wp-rest-gate-case` group on a run that finds one
— WARN, so it blocks nobody until a caller lists it in `critical-checks`. No input and no existing
verdict changed. The `v1` move newly-blocks nobody.

**v1.24.2** — a changed file with a non-ASCII name, such as a Greek one on the fleet's Greek sites,
was dropped unseen by every diff-scoped leg of `security-baseline` and by `pull-tier`'s input match.
Both read `git diff --name-only` without `-z`, and git's default `core.quotePath` prints such a path
C-quoted, `"app/\317\203….php"`: no extension test or glob matches past the quotes, and no file
exists by that name. So on a diff run semgrep community SAST (T0), the WP/PHP and Astro/TS rule
packs, hadolint and argv-secret never graded the file and the run still passed; hadolint's own
full-tree `git ls-files` dropped a Dockerfile under a Greek directory the same way; and `pull-tier`
forced no pull for a changed pull input with a Greek name (its marker check still ran). Every git
path listing in both now reads `-z`, as osv-scanner's and argv-secret's `git ls-files -z` already
did. Each self-test commits Greek-named files, asserts first that git prints them quoted, then that
each leg is handed them (stubs that log their argv, argv-secret by its finding, `pull-tier` by its
reason); 3 targeted mutants in `scan.mjs` and 2 in `tier.sh` each turn it red. **Caller-visible:** a
diff touching a non-ASCII-named file is graded now, so a finding in one appears, and blocks if it is
T0 or promoted. Measured over the 12 callers' local checkouts (2026-10-05): only author-astro
tracks non-ASCII code paths, two `.astro` pages graded by the T1 Astro/TS pack, and it promotes
`argv-secret` alone, so the `v1` move newly-blocks nobody. No input changed.

**v1.24.1** — test-only: v1.24.0's own self-test went red on its first push. The
`isolate-files` leg for a file whose run is killed pinned `exit 1`, which is what `sh` gives where it
execs the command (macOS); on the Linux runner, dash relays the kill as `exit 137` (`Killed`). The
action counted the file as failing and blocked on both, as the leg intends: only the assertion was
platform-specific. It now accepts either, and was run against a non-exec `dash` wrapper locally to
reproduce the runner's shape. No input or behaviour changed. `v1` moves onto v1.24.1 and never onto
v1.24.0, whose anchor stays as the feature commit's marker: do not move `v1` onto it.

**v1.24.0** (shipped with v1.24.1; `v1` never pointed at it) — `test-suite` can run each PHPUnit test file alone: `isolate-files`,
with its own `fail-on-isolation`. PHPUnit loads every test file before it runs any, so a file that
needs a harness only another file requires passes in the full suite and under `--order-by=random`,
and fails alone. On 2026-09-28, six agency-billing files and two agency-jobs files in `mvalasis/agency-wp`
exited non-zero alone and 0 together, behind green enforcing jobs. After a green suite the action
lists the files with `--list-test-files` and runs each one alone, naming every file that fails with
its exit and its first defect line. A listing that names no file is a fault, not a pass, and so is
a `test-command` that already names a path: `php phpunit.phar tests` plus a file runs the whole
suite, so every file would pass "alone". An adversarial review found that false green before
release; the action now lists what one per-file run would load and refuses anything but that file.
**Caller-visible:** nothing unless a caller sets `isolate-files: 'true'`. Both inputs default off,
and with them unset or `false` the job log, step summary and exit are byte-identical to v1.23.0's,
measured over 36 cases: nine fixtures (node green, red and no-tests, a composer suite, no stack, a
missing directory, a PHP override green and red, an `exit 137` override), each under both
`fail-on-fail` values, with the inputs unset and set to `false`. Self-test and mutants:
`test-suite/README.md` §Offline self-test.

**v1.23.0** — `form-protection` probes every `form-endpoints` entry that matches a form, not only
the first. One form can front more than one gated endpoint: shop-site's `#checkout-form` places the
order through `/api/checkout/create-order` and, from shop-site 1.0.83, sends the abandoned-cart ping
through `/api/cart/track`, each behind its own Turnstile widget. Until now the first matching entry
was the form's, and a later one was probed only by the pass for surfaces outside any form: without
the form's hidden inputs or its widget's token field, with a false `widget-not-static` INFO on a
form whose widget is static, and with the page's inline-script sitekey graded a second time (a test
key counted as two criticals). A later form-mode entry whose handler reads a hidden routing field
before its bot gate bounced off the router, which under `expect=` read as a false CRITICAL. Now each
matching entry is a probe target of its form, in map order, and the form's sitekey is graded once.
The page line counts forms and adds `· N endpoints` when a form maps more than one. An entry whose
endpoint is not a URL gets an `endpoint-unknown` WARN that names it, and the form's other entries are
still probed. **Caller-visible:** nothing for a form that one entry maps, which is every form of
both callers today (agency-astro's two selectors never share a form; shop-site maps one), and the
v1.22.0 fixtures pass unchanged. The new fixtures, and what turns them red: `form-protection/README.md`
§Self-test. No input changed. Nothing newly blocks a current caller. Verified after the move:
agency-astro's and shop-astro's form-protection reruns (both enforcing) downloaded 9933d83 and
passed with their reports unchanged. A report-only dispatch on shop-site's `/checkout/` with both
entries read `1 gated form(s) · 2 endpoints`: create-order refused both probes with 403
`turnstile_failed`, and `/api/cart/track` answered 405, since the route ships with shop-site 1.0.83.
Its line lands in shop-site after that deploy.

**v1.22.0** — `a11y-audit` installs every
package from a vendored lockfile and runs a Chrome checked against a SHA-256. v1.21.0 pinned
`pa11y-ci@4.1.1` itself, but its dependencies (pa11y, puppeteer, cheerio, lodash and the rest)
still resolved within their ranges on every caller run, and puppeteer's postinstall downloaded
Chromium unchecked. Now `a11y-audit/scripts/install.sh` runs `npm ci --omit=dev --ignore-scripts`
on `a11y-audit/package-lock.json` (162 packages, each a registry tarball with its sha512 integrity,
resolved to what was published by 2026-09-21) in a private dir under `$RUNNER_TEMP`, and installs
Chrome for Testing 148.0.7778.97, the build puppeteer-core 24.43.1 launches, through
`install-pinned.sh` from a new line in `tool-pins.txt`. Google publishes no checksum for Chrome for
Testing, so that pin is the digest of a download, matched against the md5 the bucket records for
it and an object generation that shows it never changed since its upload; what that cannot prove
is in `a11y-audit/README.md` §Notes. The verify-token's scope is now measured, not only read: a
real-install self-test drives the real pa11y-ci and Chrome at two loopback origins and fails if the
token reaches anything but the sitemap fetch and the audited navigations (no subresource, no fetch,
no redirect target); a pa11y with its first-request guard removed fails it. `a11y-audit-selftest.yml`
runs it and the action end to end on every change and on Mondays, with `deps-currency` over the
lock failing on any advisory; `a11y-audit/osv-scanner.toml` carries the one reviewed exception
(extract-zip 2.0.1, reached only by the browser download a11y-audit never runs), expiring
2026-12-28. `selftest-pins.sh` gains offline legs for every npm lock in the repo, a11y-audit's
install shape, osv exceptions and the new pin (24 targeted mutants each turn them red), and
`lint.yml` runs them on every push and PR. Refresh procedure: `a11y-audit/README.md` §Refreshing
the lockfile. **Caller-visible:** the same pa11y-ci, pa11y and puppeteer versions and the same
Chrome build callers already resolved, now checked first; `pa11y-ci` is no longer left on the job's
`PATH` after the action (no caller uses it); the action needs a Linux x86_64 runner (every caller
is on `ubuntu-latest`). No input changed. Nothing newly blocks.

**v1.21.0** — every third-party tool the actions
install is checked against a SHA-256 before it is installed. Until now the release binaries were
pinned by release tag only (`curl | tar`, trufflehog's without `-f`), semgrep was whatever `pip
install semgrep` resolved on the day, and `a11y-audit` installed the floating `pa11y-ci@4`: a
replaced release asset or a compromised maintainer account ran on every caller's runner. Now
`security-baseline/scripts/install-pinned.sh` downloads gitleaks, trufflehog, osv-scanner and
hadolint to a private temp dir and installs each only when it hashes to its pin in
`security-baseline/tool-pins.txt`; semgrep 1.178.0 and every package it pulls come from the hashed
lock `security-baseline/semgrep-requirements.txt` (pip `--require-hashes --only-binary :all:`) into a
fresh virtualenv; `deps-currency` installs osv-scanner through the same script and pin; `a11y-audit`
installs `pa11y-ci@4.1.1`. Each pin was checked against GitHub's recorded asset digest, the vendor's
checksums file and a local download (trufflehog's cosign signature, osv-scanner's SLSA provenance and
semgrep's PyPI attestation verified too). A mismatch, a missing digest or a failed download fails the
install step before anything runs, in every mode. **New inputs:** `semgrep-sha256`,
`gitleaks-sha256`, `trufflehog-sha256`, `osv-sha256`, `hadolint-sha256` (and `deps-currency`'s
`osv-sha256`); a caller overriding a `*-version` must set the matching digest, or the step fails.
No caller overrides a version (checked across the fleet's workflows), so none has to change;
`semgrep-version` now defaults to `1.178.0`, what callers already resolved. `selftest-pins.sh` holds
the pins to every `action.yml` default and the installer to the real assets (20 targeted mutants
each turn it red), and `security-baseline-selftest.yml`'s `pinned-installs` job runs the action with
a wrong digest end to end. **Caller-visible:** the same tool versions, each checked first; semgrep's
dependencies no longer land in the runner's user site-packages. Nothing newly blocks. **Verified
after the move** by re-runs that downloaded `c88c915`: portal-mobile's security-baseline as a
push (main) and as a pull_request (a Renovate PR), each installing all five tools verified against
their pins, and each verdict identical to its v1.20.1 attempt (`critical: 0 · warnings: 7`, PASS);
its deps-currency sweep, whose osv-scanner came through `../security-baseline` on a remote caller
(PASS, no issue written); shop-astro's a11y-audit with `pa11y-ci@4.1.1` (162 packages, as with
`@4`; 2/2 URLs passed).

**v1.20.1** — `security-baseline` reads a range
git cannot read as could-not-look, never as clean. Both secret scanners read commits through a `git
log -p` of their own and exit 0 having read nothing when it dies. Measured on the pinned binaries:
gitleaks 8.30.1 logs `[git] fatal: …` and `0 commits scanned` and reports `[]` on a `--log-opts`
naming an object the repository lacks, on a range one of whose blobs or trees is gone, on a blob
that does not inflate, and in a partial clone whose promisor remote is gone; trufflehog 3.95.6 exits
0 with `chunks: 0`, `--fail-on-scan-errors` or not, when its log cannot read a tree or blob. v1.20.0
guarded only the merge pass's commits. Now the range's own gitleaks run and each trufflehog walk run
their scanner's log first, in the same repository and env, output discarded (any size): gitleaks'
`git -C . log -p -U0 <base>..HEAD` in the checkout, and trufflehog's `git log --patch --full-history
--date=iso-strict --pretty=fuller --notes` in the clone, started as trufflehog starts it (git looked
up on `PATH`, `GIT_DIR` its only variable), over `<tip> ^<since>` (`--diff-filter=AM <tip>` for a
walk to the root). A log git cannot finish is could-not-look, naming it; the scanner still runs.
Before, a checkout that lacked a range object had the gitleaks leg report that it looked, and under
`verified-secrets: off` the verdict was PASS (reproduced through v1.20.0's `scan.mjs`); with the
probe on, cloning the checkout already failed (since v1.19.7: `upload-pack` reads every object and
fetches none lazily), so the verdict was FAULT on trufflehog's leg alone; damage in the clone itself
read as a walk that found nothing. `git rev-list --objects | git cat-file --batch-check` was
measured and rejected as the cheaper check: it passes on a blob the range's first patch reads from
the base and on a blob whose header inflates but whose body does not, both of which blind both
scanners. The selftest gains 17 assertions, each red under at least one of 24 targeted mutants (22
killed, 2 proved equivalent) or, for the fixture's controls, under a mutant of the stub; v1.20.0's
`scan.mjs` fails 6 of them. `selftest-pr-shape.sh` gains three shapes on the real binaries: a clone,
then a checkout, that lacks a range object, each behind a control on the real scanner, and a pin of
each check's argv and env to its scanner's, logged by a `git` on `PATH`. v1.20.0's `scan.mjs` fails
all three, as do 6 targeted mutants; one, a walk's log without `--notes`, only the pin sees.
**Measured before release** with v1.20.0's `scan.mjs` (then `v1`) and this one, the real gitleaks
8.30.1 and trufflehog 3.95.6 offline, on the latest push of every branch the gate runs on for the 11
callers (portal-wp's `dev` too) and on the 7 open PRs: exit, report, walks and reads identical on
all 19, each PASS. Both checks also ran on the 838 push ranges the 11 callers' activity logs still
resolve, and failed on none. **Cost on portal-wp**, the largest caller: over its 79 resolvable
push ranges, gitleaks' check took a median of 9 ms (at most 14) and the walks' checks a median of 9
ms (at most 65, on a range of 6 walks), beside a median of 204 ms for gitleaks' own run; on a
125-commit range, 52 and 58 ms beside 265 ms (an idle laptop). **Caller-visible:** a range git
cannot read is a FAULT naming the log, on each secret leg it blinds. No input changed. On the
measured state the `v1` move newly-blocks nobody. Also measured: a partial clone checkout (`filter:
blob:none`) cannot be cloned for trufflehog at all, even with its promisor reachable, so its
trufflehog leg is could-not-look on every run (since v1.19.7; measured on git 2.54). No caller
checks one out.

**v1.20.0** — `security-baseline` reads what only a merge commit adds. Both secret legs read
commits as `git log -p` prints them, and
`git log -p` prints no patch for a merge, so a key typed into a conflict resolution, or added while
merging, passed gitleaks' range and every trufflehog walk; v1.19.7 documented the gap. **Measured**
on 2026-09-26 over every branch and pull-request head of the 11 callers: of the 76 merges made since
each one adopted the gate, `git show --remerge-diff` is non-empty for 30, and 17 add 673 lines found
in neither parent's copy of the file (5 callers; PHP, workflow, test and API-doc lines). Read by
both real scanners, the own changes of all 40 merges in the fleet's history that have any hold no
finding, so the gap had carried nothing. Now each merge of the range that the base does not hold
(asked by ancestry, as the gate grades findings) is merged again from its parents by `git merge-tree
--write-tree`, in the checkout's clone (an octopus one head at a time). A merge whose tree differs
is handed to both legs as one commit, its parent git's merge and its tree the merge's: its patch is
what `--remerge-diff` prints, and neither parent's commits are read again. gitleaks reads those
commits in a run of its own, and trufflehog walks each; a finding is named `in merge <sha>'s own
changes` and graded as the merge's. `--remerge-diff` itself was ruled out on the pinned gitleaks,
whose parser names every conflicted file `b/<path>` (path allowlists and `.gitleaksignore` match on
the name) and which gets no patch for an octopus. The commits live in the clone because trufflehog
reads no alternate object directory. Both tools exit 0 having read nothing when their `git log`
dies (gitleaks `0 commits scanned`; trufflehog with `--fail-on-scan-errors` too), so the same
`git log -p` runs first where each will run it: a pass commit either could not read is
could-not-look, never a PASS, and git runs for the clone with no inherited alternate object
directory. A `.gitleaksignore` entry pinned to a merge is handed to gitleaks pinned to its commit as
well (checked on the real binary). GitHub's test merge is never merged again. A range whose merges
add nothing runs as before; the scanner notes say which. `selftest.mjs` gains the (U) leg, 25
assertions (§Self-test), and each of 36 targeted mutants of `scan.mjs` turns it red; a 37th proved
equivalent and its line keeps the code it had. `selftest-pr-shape.sh` gains four shapes on the REAL
scanners (a push, a PR that merged its base in, an octopus, a merge the base holds past a clock
skew), each checked by the tokens and by an exact count of the keys gitleaks reports: v1.19.8's
`scan.mjs` fails 12 of their checks, and each of 9 targeted mutants fails at least one.
**Measured before release** with the real gitleaks 8.30.1 and trufflehog 3.95.6, v1.19.8's
`scan.mjs` (then `v1`) and this one on the same checkout each time (semgrep and hadolint stubbed
clean, SCA and the history legs off). (A) The last push of all 11 callers' `main` and of
portal-wp's `dev`, and the 4 open PRs, with trufflehog `--only-verified` as CI runs it and again
offline: every verdict PASS. (B) The 20 pushes since each caller adopted the gate whose range held a
merge with changes of its own, and (C) each of the 40 merges in the fleet's history that has any,
pushed alone, with trufflehog offline and every candidate counted. All 92 runs give v1.19.8's exit
code, verdict and findings (5 block offline, both versions alike, on lookalikes in ordinary
commits), none could not look, and none reports a key in a merge's own changes. The pass read what
60 of them added, 79 more trufflehog walks in all; on an idle machine a run took a median 3.5 s
against 2.5 s, at most 17.6 s against 13.2 s.
**Caller-visible:** what a merge adds is read, and a key there blocks; a range that holds a merge
clones the checkout, under `verified-secrets: off` too; merges that add lines cost one more gitleaks
run and a trufflehog walk each; a git older than 2.38 FAULTs a range that holds a merge (GitHub's
runners have 2.55). No input changed. On the measured state the `v1` move newly-blocks nobody.

**v1.19.8** —
`security-baseline`'s gitleaks pattern floor no longer blocks on a key the base already holds when
git lists base commits in its range. The range is `git log <base>..HEAD`, and git stops walking the
base's side once that side is dated older than everything left on the head's, so past a clock skew
it lists base commits as new. v1.19.7 documented the gap under §Honest limits and judged
trufflehog's findings by ancestry instead (`baseHolds`); gitleaks' still trusted the range.
**Measured** on git 2.54 and gitleaks 8.30.1: main's root (09:00), a fork (10:00) that adds a token,
seven main commits dated 08:07 down to 08:01, a PR commit (11:00) that adds a token and merges main
in (12:00). `git rev-list <base>..HEAD` lists the fork and the root although `git merge-base
--is-ancestor` says main holds both (six skewed commits do not trip it; a commit-graph changes
nothing), and gitleaks' range reports the fork's token beside the PR's: a pre-existing secret
blocked as `secret-pattern`, against the "never pre-existing state" contract of a blocking check.
Now each gitleaks finding on the diff goes through the same test, `git merge-base --is-ancestor
<commit> <base>`: a commit the base holds makes it `secrets-history` (WARN), and a scanner note says
why; a check git cannot answer blocks the key as new and the leg could not look; a finding with no
commit counts as new. The range gitleaks reads is unchanged, `scan-scope: full`, which has no base,
grades as before, and the gitleaks leg now claims `secrets-history`. Nothing else lists commits: the
changed-file list every other diff-scoped leg grades is `git diff <base>...HEAD`, trees at the merge
base, which git finds whatever the dates (on the fixture it lists the PR's file alone), and
`pull-tier`'s `git diff <base> <head>` compares two trees. The selftest gains a clock-skew leg
through a gitleaks stub that reads `git log -p` over the range as 8.30.1 does, on a push and a
pull_request, with controls that the range lists the fork and the stub reads its key: 13 new
assertions, 13 targeted mutants that each turn it red, every new assertion red under at least one.
Its end-to-end fixture's diff finding now names HEAD, since git cannot place a minted commit.
`selftest-pr-shape.sh` gains the shape on the REAL gitleaks, as a push and a pull_request, with
controls that fail when git or gitleaks stop reading the fork into the range; v1.19.7's `scan.mjs`
fails it, as do 3 targeted mutants and a fixture without the skew. **Measured before release** with
gitleaks 8.30.1 (trufflehog off: its code is v1.19.7's) and v1.19.6's, v1.19.7's and this
`scan.mjs`, on the latest update of all 12 callers' `main` and portal-wp's `dev`, and on the 4
open PRs (author-astro #37 and #38, portal-mobile #24 and #95): every verdict PASS, every
report the same lines in all three. Replayed over every range the callers recorded to 2026-09-26
(1,757 branch updates and 85 `pull_request` ranges, 1,490 still in history), git's list held no base
commit, so the cutoff has not yet reached a caller. **Caller-visible:** only past a clock skew, where
a key the base already holds warns instead of blocking and the report says why. No input changed. On
the measured state the `v1` move newly-blocks nobody.

**v1.19.7** — `security-baseline`'s verified
probe walks every commit of a range that holds a merge. trufflehog walks `git log` newest commit
date first and stops at `--since-commit`, and past a merge one walk takes the newer parent first, so
it stopped before the other side's older commits: those of a PR that merged its base in, dated
before the newest base commit it merged, and on a push a merged branch's dated before
`event.before`. v1.19.6 documented the gap. **Measured:** every push (GitHub's activity log, before
and after) and every `pull_request` run (its head, the base tip at run time) of the 11 callers, from
each one's first run of the gate to 2026-09-25, replayed through the walk: 19 of 1,193 runs skipped
commits, 19 of the 56 whose range held a merge, 85 skipped commits summed over them. Five commits
that landed were walked by no run (portal-mobile 1, agency-astro 2, shop-astro 2); 18 more
on portal-wp cannot be judged, since its 2026-09-02 history rewrite hides the earlier runs. Now
the range (`git rev-list --parents <base>..<head>`) is walked from every segment tip, the head and
each in-range parent of an in-range merge (an octopus's too), each back to `git merge-base <base>
<tip>`. A tip sharing no commit with the base (an unrelated history merged in) is walked to its
root. A linear range is still one walk; the 1,407 recorded pushes still in history need at most 6.
Every walk runs on ONE `--no-checkout` clone of the checkout, made with trufflehog's own refspec
and named with `--trust-local-git-config`, so cost does not scale with clones. It is named
`sb-trufflehog-*` because trufflehog deletes a repository it scanned under `$TMPDIR/trufflehog*`
(measured). Findings are deduplicated by commit, file, line and detector. Whether the base holds a
finding's commit is asked of git by ancestry, not read off the range list: past a clock skew `git
rev-list <base>..<head>` lists base commits too (git's date cutoff; measured on git 2.54). A key in
a commit the base holds, which a skewed date or a second merge base can walk through, is
`secrets-history` (WARN), never `secret-verified`. could-not-look now covers a range git cannot list,
a clone it cannot make, a `git merge-base` that fails, times out or is killed (only a clean "they
share no commit" walks a second tip to its root), an ancestry check git cannot answer (the key
blocks as new) and each walk that cannot look (the first named); a failed walk keeps its findings.
Without an index, the clone no longer reads staged changes on a local run; a CI checkout has none.
The selftest's trufflehog stub now clones with trufflehog's refspec. Its control "origin/main's tip
as a sha is not in the clone, exit 1" was false: the real binary resolves it and exits 0 having
walked nothing. It is rewritten. The (T) leg gains seven merged ranges with controls, 33 new
assertions and 1 rewritten. An independent test-critic's 14 mutants of the first draft left 10
surviving, and its fixtures broke two claims (a killed `merge-base` read as "no common commit", and
the range list as the test of "pre-existing"). Both are fixed, and each survivor has a test: 40 of
42 targeted mutants turn it red, the other two proved equivalent. `selftest-pr-shape.sh` gains three
merge shapes on the REAL trufflehog (base merged into a PR, a pushed merge, a pushed octopus) and
reports every failure. v1.19.6's `scan.mjs` fails it, as do 7 targeted mutants. **Measured before
release** with the real trufflehog 3.95.6 `--only-verified` and gitleaks 8.30.1, v1.19.6's and this
`scan.mjs`, on the push shape of all 11 callers' `main` and portal-wp's `dev`, and on the 4 open
PRs: every verdict matches (PASS). The walks match except author-astro #37 and #38, where v1.19.6
skips one PR commit each and this walks it (two walks). On the 19 recorded runs that skipped,
replayed offline on the real binary, v1.19.6 skips exactly the 85 predicted commits and this none,
walking nothing outside the range, with verdicts unchanged. Still not read by either scanner: what
only a merge commit adds (a conflict resolution), since `git log -p` shows no patch for a merge.
Also not fixed here: gitleaks' `<base>..HEAD` range has the same date cutoff, so past a heavy skew a
pre-existing pattern secret would block (security-baseline §Honest limits). **Caller-visible:** a
range holding a merge takes one trufflehog run per segment tip, and the report notes it. No input
changed. On the measured state the `v1` move newly-blocks nobody.

**v1.19.6** — `security-baseline`'s verified
probe looks on a `pull_request` run again, and walks the PR's own commits. Since the v1.19.1 move
every PR run FAULTed (`trufflehog verified-live secrets — trufflehog exit 1`) while every push
passed. v1.19.0 did not break the leg, it exposed it. trufflehog clones `file://.` and resolves
`--since-commit` in that clone, and actions/checkout leaves a PR detached on GitHub's test merge
with no local branch. A clone copies only local branches, so the PR base `origin/main` never
resolved (`unable to resolve ref: no base refs succeeded for base: "origin/main"`). Without
`--fail-on-scan-errors` that exits 0, so every PR run's verified probe scanned nothing from
v1.3.0 (2026-06-29) to the v1.19.1 move. A sha alone does not fix it: trufflehog walks `git log`
newest commit date first and stops at the base. Walked from the test merge back to main's tip, it
looks, exits 0 and never reaches a PR commit dated before that tip, so a PR behind its base would
pass unscanned. Now it gets `--branch <PR head> --since-commit <where the PR left its base>`. The
head is `github.event.pull_request.head.sha` (a new `PR_HEAD_SHA` in `action.yml`, used only when
the checkout holds it) and the stop is `git merge-base`. Both are ancestors of HEAD, so both are
in the clone. Off a pull_request the walk is HEAD back to the base, now with `--branch HEAD`. A
base it cannot walk to is could-not-look before trufflehog runs; unscoped it would widen to all
history under a T0 leg. Still not walked, and documented in security-baseline §What the verified
probe walks: the commits of a PR branch that merged its base in, dated before the newest base
commit it merged. gitleaks' range covers them. The self-test gains a pull_request leg: a stub
trufflehog that clones, resolves and walks as 3.95.6 does, controls that reproduce both defects,
12 new or changed assertions, and 9 targeted mutants that each turn it red. The selftest workflow
gains `selftest-pr-shape.sh`, the same shape through the REAL trufflehog with minted tokens. It
fails unless the walk reaches the PR's commit and none of main's; v1.19.5 fails it, and so do the
two near-misses (a walk from the test merge, and a walk without `--branch`). **Measured before
release** with the real trufflehog 3.95.6 `--only-verified`, v1.19.5's and this `scan.mjs`: on
the push shape of all 10 callers' `main`, both PASS; on the 4 open PRs (portal-mobile #24
and #95, author-astro #37 and #38), v1.19.5 FAULTs and this PASSes. **Caller-visible:** PR runs
get a verdict again. No input changed. On the measured state the `v1` move newly-blocks nobody.

**v1.19.5** — `deps-currency` and
`security-baseline` no longer read an osv-scanner exit 128 as "nothing to audit" when the tree has a
lockfile it could not read. Both took 128 ("No package sources found", nothing on stdout) as a scan
that looked and found nothing. Measured on the real v2.4.0 binary, 128 covers three trees: one with
no lockfile; one whose every lockfile it read and found empty (stderr: `Scanned <path> file and
found 0 packages`); and one whose lockfiles it could not read. That last covers a truncated or junk
`package-lock.json`, `bun.lock`, `composer.lock` or `pnpm-lock.yaml`, with `Error during
extraction: …` on stderr, and a `bun.lockb`, which it does not read at all and prints nothing about.
The third read `PASS`. deps-currency's report even named the unread lockfile under `lockfiles
scanned` above its PASS, so a lockfile left unreadable by a botched merge or a lockfile-format bump
would have kept an enforcing caller green, and would have closed its advisories issue. Found in
v1.19.4's pre-release rehearsal. Now, on 128, an `Error during extraction` line is could not look,
with osv's line as the reason and the scanned root cut off (`osv-scanner could not look — exit 128:
Error during extraction: extracting as javascript/packagelockjson web/package-lock.json: could not
extract: unexpected end of JSON input`). So is a lockfile listed with no `Scanned … found N
package(s)` line at all (`exit 128: it read none of the tree's lockfiles: bun.lockb`). Otherwise 128
still looked. The list is deps-currency's own lockfile walk (the report's `lockfiles scanned`), and
for security-baseline the tracked npm/composer lockfiles from `git ls-files`, less `node_modules`,
which osv-scanner skips too. What follows is each action's existing could-not-look path:
deps-currency is no verdict, holds the issue and FAULTs under `fail-on-vuln`; security-baseline
notes the osv leg and FAULTs only where a caller promotes an `sca-*` check, which none does. A
readable lockfile beside an unreadable one already exited 127 (could not look since v1.19.0 and
v1.19.4). Still unaudited without a word: a `bun.lockb` beside a readable lockfile (exit 0 or 1). A
lockfile osv-scanner skips, such as a tracked path `.gitignore` covers, reads as could not look when
it is the only one. The self-tests gain unit legs for each stderr and end-to-end legs in both
actions: 19 new or changed assertions in deps-currency and 11 in security-baseline, plus a fixture
guard. Each turns red under at least one of 34 targeted mutants, all of which turn their self-test
red; the one dropping deps-currency's `realpath` of the scanned root is red only where the temp
directory is a symlink, as on macOS. A 35th, dropping security-baseline's, proved equivalent
(`process.cwd()` is already real), so that call was removed. `real-osv-scanner` gains three trees that pin
osv-scanner's stderr wording on every `osv-version` bump: a truncated `package-lock.json` (no
verdict, the extraction error named), a valid one with no dependency (PASS), and a `bun.lockb`
alone (no verdict, named). Over 3,360 stub env combinations, v1.19.4's and this `scan.mjs` match
byte for byte in all 1,344 that looked and all 1,344 that already could not look, and differ in all
672 newly could-not-look. **Measured before release** with the real v2.4.0 binary, both actions'
old and new code on shallow clones of the 11 callers' `main` (every `deps-currency` and
`security-baseline` caller): output byte-identical on all 11. store.example and
author-wp exit 128 with no lockfile and stay PASS; the rest exit 0 or 1. On 22 edge trees
they differ in the 7 where osv-scanner could not read the lockfile. That covers truncated or junk npm,
bun, composer and pnpm lockfiles, a `bun.lockb` alone, a truncated lockfile beside an empty one,
and a tracked path `.gitignore` covers. Valid lockfiles with no dependency (npm v1 and v3,
shrinkwrap, bun, pnpm, yarn, composer) and lockfiles under `node_modules` stay PASS. No caller
promotes an `sca-*` check. **Caller-visible:** only for a tree whose lockfiles osv-scanner cannot
read. No input changed. On the measured state the `v1` move newly-blocks nobody.

**v1.19.4** — `deps-currency` no longer reads
an osv-scanner that could not look as one that found nothing. `runOsv()` never read osv-scanner's
exit status: it parsed an empty stdout as `{}` and noted an unparseable one as "treated as clean".
osv-scanner v2.4.0 prints its JSON report only on exit 0 (no vulnerabilities) and 1 (found some).
It exits 128 with nothing on stdout when the tree has no package source, 129 when the osv.dev API
fails, 130 on an invalid config and 127 on anything else, including an unreachable osv.dev. So an
osv.dev outage reported `PASS — no dependency advisories`, and because the sweep was then "clean",
it closed an open advisories issue with `Resolved — the scheduled deps-currency sweep is clean`.
The fault became a verdict, and the verdict was about the caller's dependencies, when linkcheck's
v1.12.0 rule says a fault opens and closes nothing. A missing osv-scanner did the same.
`osvOutcome()` in `engine.mjs` now classifies each run, as security-baseline's `outcome.mjs` does.
It looked on 0 or 1 with a JSON `results` array, and on 128, which stays a clean sweep. Anything
else could not look: another exit, no report, exit 1 with no results, a timeout, the 64 MB cap, a
kill, a spawn error, not installed, or a `working-directory` that is not there. A run that could
not look prints `osv-scanner could not look — exit 129: <osv's error line>` in the scanner notes,
`advisories in tree: **unknown**` and `⚠️ no verdict` instead of ✅, and never `PASS`. Its exit is a
tool fault's: 0 with `report-only — … no verdict`, or 1 with `FAULT — … not a finding about this
repository` under `fail-on-vuln: true`. One `::warning`/`::error title=deps-currency could not
look::` annotation comes first, within GitHub's 10. The tracking issue is held: never opened, never
closed. An open one gets a comment saying why it did not move and that it stays open until a sweep
that looked is clean. osv's error text goes through `safe()`, loses URL userinfo and has long
letters-and-digits runs cut to first4…last4. `run()` now reports a signal and a spawn error, so a
killed or timed-out osv-scanner no longer reads as `status 1`, its findings exit. A failed issue
lookup during a held sweep notes `… — nothing commented` (v1.19.2's lookup rule). Where osv-scanner
looked nothing changed: over 2,688 env combinations (stub osv exits 0, 1 and 128; both modes;
issue management on and off, with every gh state; annotations on and off; three floors), v1.19.2's
and this `scan.mjs` match byte for byte, stdout, summary, exit and gh verbs, in all 1,344 that
looked, and differ in all 1,344 that could not. The self-test
feeds `osvOutcome()` canned processes for every shape. End to end it runs `scan.mjs` against a stub
osv-scanner exiting 129 and 128 with nothing on stdout, in both modes, and asserts the note, the gh
verbs (`list comment`, never `close`), the comment, the annotation and the exit; 128 stays `PASS`
and closes the issue. Seven more could-not-look shapes and five held lifecycle rows are covered too.
The old `scan.mjs` reads the 129 run as clean and closes the issue. Each of the 79 new assertions
turns red under at least one of 52 targeted mutants: 50 turn the self-test red, one is equivalent,
and one changes only a reason's wording. A new job in the self-test workflow, `real-osv-scanner`,
asks the pinned binary the same three questions: it looks on this repository, passes an empty
directory, and faults with osv.dev unreachable. Before release the real v2.4.0 binary (darwin_arm64,
its sha256 checked against the release asset's) answered the same questions locally, and ran on
shallow clones of the eight callers' `main`: every caller looked (exit 0 or 1, each lockfile
parsed), and v1.19.2's and this `scan.mjs` printed byte-identical output on each. With osv.dev
unreachable it exits 127 after its retries with nothing on stdout: the old code says `PASS`, the new
one `FAULT`s. A lockfile it can read beside a truncated one exits 127 with a 124-byte empty report,
which is no verdict. **Known limit:** when every lockfile fails to parse (a truncated
`package-lock.json`; junk `bun.lock`, `composer.lock`, `pnpm-lock.yaml`), v2.4.0 exits 128 with
nothing on stdout, as for a tree with none. Only its stderr (`Error during extraction`) differs, so
that run still reads as a clean sweep, as it did before. **Measured before release:** eight
repositories wire `deps-currency`. portal-wp, portal-pm, agency-astro, shop-astro, author-astro
and portal-mobile are report mode. store-astro and verse-site enforce. Four have a tracking issue open: portal-pm#4,
agency-astro#9, shop-astro#56 and author-astro#35. Each one's last sweep, on 2026-09-21, reported
advisories (3, 16, 11 and 16 in the tree), which only a run that looked can report, so each still
closes when a sweep that looked comes back clean. Every caller's lockfile has produced osv-scanner
findings in some past sweep, so none is unreadable to it. Every auto-close in the fleet's history
had a dependency change behind it. **Caller-visible:** only on a sweep in which osv-scanner could not
look. The report says no verdict instead of PASS, and an open tracking issue gets a comment instead
of being closed. Report-mode callers still exit 0. The two enforcing callers exit 1, which both
workflow files already expect: verse-site says an OSV API outage "reddens main", and
store-astro documents that it did not. No input changed. On the measured state the `v1`
move newly-blocks nobody.

**v1.19.3** *(anchor `03d933b`, shipped with the v1.19.4 move; `v1` never pointed here)* — `test-suite` prints its job log
once on a local run, and no longer crashes there on Linux. `run.mjs` appended the step summary to
`$GITHUB_STEP_SUMMARY`, or to `/dev/stdout` when it was unset, unguarded. On Linux, opening
`/dev/stdout` re-opens fd 1 and fails with ENXIO when stdout is a socket, which is what node's
`child_process` hands a child: `finish()` threw after printing the verdict line, the crash handler
printed a second one (`status=error — test-suite crashed: ENXIO`), threw again, and node exited 1
with a bare stack whatever `fail-on-fail` said, report-only included. Wherever that open works
(macOS, where it dups fd 1; a Linux file, pipe or terminal), a local run printed the whole summary
after the job log, a FAIL's output tail and verdict a second time. `run.mjs` now follows the
v1.16.0/v1.18.0/v1.19.1 rule: `/dev/stdout` as the summary means none, and a local run prints
exactly what the Actions job log carries. An unwritable summary is a fault in the action like any
other: the verdict line is already in the log, the crash line names the fault, and the exit is
`fail-on-fail ? 1 : 0` instead of an unhandled throw. On Actions nothing changes. Over 480 env combinations of the
fixtures (working directory, stack, test-command, fail-on-fail) and 9 injected crashes, each with
a real summary file, the old and new `run.mjs` write byte-identical summaries, logs and stderr with
the same exit codes. `scripts/selftest.mjs` gains local-run legs, with no summary and with
`/dev/stdout`, each with stdout both a socket and an `O_APPEND` file, asserting one verdict line,
the verdict's exit code, no crash, and a log byte-identical to the Actions run's; and legs for an
unwritable summary. A count of verdict lines alone passes against the old code on a file stdout:
the duplicate is the summary's markdown, a different shape; the byte comparison catches it. Each
of 10 targeted mutants turns the self-test red, on macOS and under an emulation of Linux's ENXIO;
under the emulation, the mutant that keeps the fallback and swallows the failed append is caught
only by the file-stdout legs. The selftest byte counts are re-measured. `a11y-audit` and
`latin-urls` keep their `/dev/stdout` fallback: the append is guarded, so on a socket stdout a local
run loses only the markdown notes, while the results reach the log (pa11y-ci's per-URL output,
latin-urls' stderr mirror) and the exit code is unchanged; dropping the fallback without echoing
the notes to the log would lose them on every local run. **Caller-visible:** nothing on Actions.
A local run prints the job log once. No input or verdict changed; the one exit-code change is an
unwritable summary, which now exits under `fail-on-fail` like every other fault. The `v1` move
newly-blocks nobody.

**v1.19.2** — `deps-currency` tells a failed
issue lookup apart from "no issue open". `findOpenIssue` read the open tracking issue through a
helper that returned `null` on any gh failure (a non-zero exit, or output that was not JSON), which
is also what it returned when no issue was open. A clean sweep whose lookup failed therefore left
the open issue open and printed nothing, and a dirty one went on to `gh issue create`: a duplicate
whenever an issue was open and the create went through, with no note saying why. The lookup now
returns the issue, none, or why it failed, and a failed lookup prints `failed to look up the
tracking issue: <reason> — nothing opened or updated` after a dirty sweep, or `… — nothing closed`
after a clean one, in the `### ℹ️ issue lifecycle` block. The reason is gh's stderr through
`safe()`, as in every other note, or `gh printed no JSON list`. On both paths the run then touches
no issue. A dirty sweep could still create one and deliberately does not: with an issue already
open that is a duplicate, and a lookup that kept failing would open another on every dirty run,
none of which a clean run could find to close. A transient failure costs one run, whose report and
annotations still carry every advisory. `linkcheck` already stopped there, since its lookup runs
under `bash -eo pipefail`. The report is byte-identical: the old and new `scan.mjs`, run over 1,416
env combinations, match byte for byte in the 312 whose lookup succeeds or never runs, and in the
1,104 whose lookup fails differ only in the lifecycle block, which now holds the lookup note, and in
gh stopping at `list`; report and exit code match in all of them. `scripts/selftest.mjs`'s
issue-lifecycle table gains a lookup refused after a dirty and after a clean sweep and a lookup
answered with no JSON list, each with an issue open, and every row now pins the gh verbs the run
called. The new rows go red on the old `scan.mjs`, and each of 16 targeted mutants turns the
self-test red, two of them only through the verb column. Measured before release, the fleet's four
open tracking issues are one per repository, so no duplicate is waiting to be closed.
**Caller-visible:** only when the lookup fails: a note where a clean sweep said nothing, and no
issue where a dirty sweep could have opened a duplicate. No input, verdict or exit code changed; a
failed issue call still never fails the run. The `v1` move newly-blocks nobody.

**v1.19.1** — `verify-homepage` prints its
report once on a local run. `render-check.mjs` echoes the report to the job log through fd 1 on
every run, and with no `GITHUB_STEP_SUMMARY` it also appended it to its fallback sink,
`/dev/stdout`, which is the log again. Measured on macOS, a run from a terminal, into a pipe, into
a file (`>` or `>>`) and under node's `child_process` each printed the report twice, and so did
`GITHUB_STEP_SUMMARY=/dev/stdout`. Only Linux with a socket stdout printed it once: opening
`/dev/stdout` fails there with ENXIO, and a `catch` swallowed it. The comment beside that `catch`
said the report printed once, which was true only in that case. The crash handler had the same
fallback, so a local crash printed its note twice on a terminal, once through `/dev/stdout` and
once on stderr. Both now follow the v1.16.0/v1.18.0 rule: `/dev/stdout` as the summary means
none, and the fd-1 echo (fd 2 for a crash note) is the only copy. On Actions nothing changes.
Over 72 fixture env combinations with a real summary file, the old and new `render-check.mjs`
write byte-identical summaries and logs with the same exit codes; the crash note differs only in
its stack's line number. `scripts/selftest.mjs` gains legs that run the entrypoint with no summary
and with `/dev/stdout`, with stdout both a socket and an `O_APPEND` file, and assert that the
report, and a crash note, print exactly once with no crash. The file stdout is there because the
old code double-printed into it on Linux too; with only a socket stdout, the legs would pass on
the ubuntu runner against the bug. Each of 12 targeted mutants turns the self-test red, and under
the two that emulate Linux's ENXIO only the file-stdout legs do. The entrypoint lint's remedy
text, which suggested `appendFileSync(env.GITHUB_STEP_SUMMARY || '/dev/stdout', …)`, now shows
the same rule. Annotating FAIL rows like the v1.18.0 gates was considered and not adopted:
[`verify-homepage/README.md`](verify-homepage/README.md) → "No annotations" records why and when
to revisit. **Caller-visible:** nothing on Actions. A local run prints the report once. No input,
verdict or exit code changed. The `v1` move newly-blocks nobody.

**v1.19.0** *(anchor `a7b2b60`, shipped with the v1.19.1 move; `v1` never pointed here)* — `security-baseline` no longer
reads a scanner that could not look as one that found nothing. Every adapter did: semgrep's exit
status and `errors[]` went unread, a gitleaks run that died before writing its report parsed as
`[]`, a failed trufflehog or osv-scanner run read as empty output, and a crashed collector became a
scanner note. A registry outage for `p/security-audit`, a rule pack that did not load or a gitleaks
config it rejected all ended in `PASS — no critical findings`; only "not installed" reached the
report, as a note under that PASS. `scripts/outcome.mjs` now classifies every scanner run from its
exit status, its report's shape and, for semgrep, `errors[]` read in full, since semgrep's exit code
follows only the last error it recorded. Measured on the pinned binaries, three cases exit 0 having
scanned nothing, and each is now caught: gitleaks outside a git repository and on a `--log-opts`
range git cannot resolve (scan.mjs checks for history first, and an unresolvable base faults the
changed-file list), and trufflehog on a `--since-commit` it cannot resolve, which it now runs with
`--fail-on-scan-errors` for. A leg that could not look and could have produced a CRITICAL for this
caller (a T0 leg, or a T1 leg with a check it promoted) FAULTs the run under `fail-on-critical`:
exit 1, `FAULT — … No verdict: a tool fault in security-baseline, not a finding about this
repository.` and one `::error title=security-baseline could not look::` per leg. Under
`report-mode` or `fail-on-critical: false` it exits 0 and says it would FAULT. A leg whose checks
only warn is listed and PASS stands. The reason quotes the tool's own error line through
`scrub()`, and trufflehog's stderr never. A secret finding now names its commit (`… in commit
739c623`), since its `file:line` is that commit's line, under `scan-scope: full` often not the
tip's. The gitleaks report moved from a fixed name in the shared tmp, which could hand back an
earlier run's report, to a directory made per run. `scripts/selftest.mjs` gains unit legs over
canned scanner processes and end-to-end cases on a clean stub set that each break one scanner;
each of 52 targeted mutants turns it red. The selftest workflow now also runs the real scanners it
installed over this repo, in both scopes, and fails if any leg could not look. **Measured before
release** with semgrep 1.178.0, gitleaks 8.30.1 and trufflehog 3.95.6 against all eleven callers'
`origin` heads: every leg looked on each caller's last push (diff scope) and over each full tree,
hadolint aside (not installed for the rehearsal; its leg only warns for every caller). semgrep's
per-file warnings (16 files in 4 callers) are listed, not faulted, and no caller file drew a
per-file entry at level "error". A 40-commit diff of agency.example hit one registry stall (exit 2 after ~100 s, no output)
that did not recur in three re-runs: the case that used to pass silently. **Caller-visible:** a
leg that could not look is now in the report and, where it could have blocked, a FAULT (exit 1)
instead of a PASS. A semgrep registry outage now reads as a red run; re-run it, or vendor the
config through `semgrep-config`. No input changed, and on the measured state the `v1` move
newly-blocks nobody.

**v1.18.1** *(anchor `70de55d`, shipped with the v1.19.1 move; `v1` never pointed here)* — `deps-currency` prints what
happened to its tracking issue. `scan.mjs` emitted the report, `### ℹ️ scanner notes` included,
before it called `manageIssue`, which then pushed its outcome into the same notes list (`opened
tracking issue`, `failed to open tracking issue: <gh stderr>`, `gh CLI not available — issue
management skipped`, …) where nothing printed it. A caller whose workflow lacks `permissions:
issues: write` got a green run, no tracking issue, and no line in the log or the summary saying the
open had failed. Those notes now follow the report as a `### ℹ️ issue lifecycle` block, through the
report's own `emit()` (job log first, then the step summary) and before the annotations; every line
starts with the action's own text, and gh's stderr goes through `safe()`. The report itself is
byte-identical: the old and new `scan.mjs`, run over 504 env combinations, match byte for byte under
`manage-issue: false`, and with it on differ only by that block, with the same exit codes. Two notes
the block would have printed wrong are fixed: an update of an already-open issue said `updated
tracking issue #N` without checking that the comment went through (a refused comment now reads
`failed to update tracking issue #N: <reason>`), and a failed close now names gh's reason.
`scripts/selftest.mjs`'s end-to-end leg gains a stub `gh` that opens, updates and closes the issue
and refuses each with a 403 whose second line plants a workflow command. Every note must reach the
log and the summary exactly once, with the report unchanged, the same exit code and no new
command-shaped line; 16 targeted mutants turn it red. **Caller-visible:** with `manage-issue` on
(the default), a short `ℹ️ issue lifecycle` block after the report in the log and the summary. No
input, verdict or exit code changed; a failed issue call still never fails the run. The `v1` move
newly-blocks nobody.

**v1.18.0** — `seo-aeo`, `contract-check`, `form-protection` and `deps-currency` print their report
to the **job log** as well as the step summary, and annotate every CRITICAL: v1.16.0's
`security-baseline` change, ported to the four siblings whose report still reached only
`$GITHUB_STEP_SUMMARY`, where a blocked run's `gh run view --log-failed` said `Process completed
with exit code 1` and nothing else. Each entrypoint echoes the report lines to stdout through
`fs.writeSync(1, …)` first, byte-identical to the summary, which is unchanged outside a crash: the
old and new entrypoints write byte-identical summaries and the same exit codes on 17 fixture runs.
Then one annotation per CRITICAL: the three live-URL gates grade pages and endpoints, not files of
the repo, so they carry no `file=` and put the location in the message, `::error title=<action>
<check>::<check> at <url>` (`form-protection` adds the probe, `server-rejects tokenless at
<endpoint>`; `contract-check` names the endpoint as the manifest does). `deps-currency` annotates
each at/above-floor advisory, the findings `fail-on-vuln` blocks on, as `::error
file=<lockfile>,title=deps-currency <SEVERITY>::<SEVERITY> <pkg>@<version> <ids> at <lockfile>`,
with osv-scanner's absolute runner path made workspace-relative. A run that does not enforce (the
default for all four) annotates at `::warning`, at most 10 per step with one line counting the
rest; a WARN, a below-floor advisory or an unpinned-action advisory is never annotated. The
CRITICALs that have no check annotate as `no-urls-resolved`, `no-endpoints-resolved` and
`config-error`. An annotation never carries a finding's message; what it does carry (a URL, which a
sitemap may supply; for `deps-currency` the package, version and advisory ids) goes through
`safe()` and is escaped (`%`, CR, LF, and `:`/`,` in properties). Every page/payload/tool string in
a report line already went through the action's `safe()`, which strips CR/LF and brackets, so no
hostile value reaches the start of a log line (`::…`) or spells the runner's legacy `##[…]` form;
`deps-currency`'s `[:]//` URL defang can write `##[:]`, which names no command. The crash line now
goes through `safe()` too, where it printed a raw multi-line stack. A local run with no
`GITHUB_STEP_SUMMARY` writes through fd 1 instead of appending to `/dev/stdout`, which on Linux
fails with ENXIO when stdout is a socket. The crash path survives an unwritable summary and exits
under the caller's setting; in the three URL gates it used to throw again inside the crash handler
and exit 1 even in report-only. Each `scripts/selftest.mjs` gains an end-to-end leg that runs the
real entrypoint (against a local `node:http` server, or a stub osv-scanner) with workflow commands
planted in page, payload and tool strings. It asserts the whole report in the log once, one
annotation per CRITICAL and none for a WARN, nothing else command-shaped, a local run printing
once, `::warning` under report-only, an unwritable summary still reaching the log, and the early
exits that run before the first `await`; 21, 24, 24 and 23 targeted mutants turn them red.
**Caller-visible:** more log output, and annotations on a run with CRITICALs (`::warning` ones on a
report-only caller). No input and no verdict changed; the one exit-code change is that crash path,
which now follows `fail-on-critical` like every other fault. The `v1` move newly-blocks nobody.

**v1.17.0** — `security-baseline` gains **`argv-secret`** (T1, promotable WARN): a `-H` /
`--header` whose value expands a `*TOKEN*` / `*SECRET*` / `*KEY*` / `*PASS*` variable into a child
process's argv, where `ps` and `/proc` show it to every process on the runner. v1.15.1 and v1.15.2
fixed that class by hand in `a11y-audit` and `linkcheck`; the fleet had shipped it in more places
than those, and nothing would have caught the next one. The matcher is the one this repo's lint
gained as rule 4 (a99163c). It moved into `security-baseline/scripts/argv-secret.mjs`, with the
JavaScript scrubber it needs in `js-scrub.mjs`, and the lint imports both, so the fleet gate and the
repo lint run one copy. It grades shell, Python and CI-side JS/TS on the diff (the whole tree under
`scan-scope: full`), and `.github` YAML on every run, so a workflow leak that predates the check is
reported on the first run. Prose, UI components, vendored code and selftest/fixture corpora are
not graded, and `lint-allow-argv-secret: <reason>` waives a non-secret. Measured before release
over every caller's tree and full history: every hit on non-fixture code was a real secret in argv,
and nothing else fired. A rehearsal of this `scan.mjs` against each caller's HEAD matched the
measurement, and a leak planted in each caller was found. `scripts/selftest.mjs` gains unit and
end-to-end legs (the shapes the fleet shipped, the `-H @file` fix, comments, the pragma, file
selection, promotion annotating `header ← variable`), 20 targeted mutants each turn it red, and
the lint's 101 fixtures pass unchanged over the moved code. **Caller-visible:** a ⚠️ `argv-secret`
group on a run that finds one — WARN, so it blocks nobody until a caller lists it in
`critical-checks`. No input and no existing verdict changed. The `v1` move newly-blocks nobody.

**v1.16.1** *(anchor `e840c7e`, cut after the v1.17.0 move that shipped it; `v1` never pointed
here)* — `linkcheck` refuses a sitemap
that declares a DOCTYPE, and caps every sitemap body at the protocol's 50 MB. `sitemap-urls.py`
parsed whatever a sitemap URL returned with `xml.etree.ElementTree`, and that body can come from
any host a sitemap index or a redirect names. ElementTree resolves no external entity, but it
leaves internal entity expansion to the libexpat Python links, and only expat ≥ 2.4.1 bounds it.
macOS's system Python 3.9 links 2.2.8, where a 487-byte document expanded to 30 MB in half a
second; the billion-laughs payload is ~3 GB. The ubuntu runner's `python3` links expat 2.6.1
(logged by the selftest), so the exposure was local and self-hosted runs. `parse()` now runs a bare expat pass whose DOCTYPE
handler raises, so the declaration is refused inside the parser, in any encoding, before
ElementTree reads the bytes. An entity can only be declared in a DTD, and no sitemap has one.
Separately, the gunzip that `.gz` sitemaps go through was unbounded on every platform. The body
is now capped at 52,428,800 bytes as read back from curl and again as it inflates. A refused
sitemap gets a `WARN: failed to fetch/parse <url>: refused: …` line that names the DOCTYPE
(`<!DOCTYPE html>` for an HTML page), and contributes no pages, exactly like an unreachable one.
Found by this repo's own security-baseline self-scan (run 36124011254, semgrep
`use-defused-xml`). No dependency was added: `defusedxml` would have been the repo's first
Python dependency, for one handler. The imports carry a `nosemgrep` for that rule, which flags
the import and cannot see the guard. `scripts/selftest.py` gains 16 checks: real generator
output still parses (BOM, `xml-stylesheet` PI, UTF-16); a DOCTYPE with a harmless entity is
refused (the case a missing guard fails on every expat); then the billion-laughs payload, a
UTF-16 DOCTYPE a byte search cannot see, an external-DTD DOCTYPE and an HTML page by name;
both caps at their boundary; and end to end, an index whose DOCTYPE child is dropped with a
WARN while its real sibling is listed. Each of 8 targeted mutants turns it red.
**Caller-visible:** nothing. The seven callers' six live sitemap URLs (agency.example ×2,
store.example, shop.example, portal.example, author.example) expand to byte-identical
URL lists under both versions: 5,668 URLs, zero WARNs (2026-09-25).

**v1.16.0** — `security-baseline` prints its report to the **job log** as well as the step
summary, and annotates every CRITICAL. The report went only to `$GITHUB_STEP_SUMMARY`, so
`gh run view --log-failed` showed `Process completed with exit code 1` and nothing else, the
check-run API's `output` was empty, and a private repo's summary needs a signed-in browser. On
portal-wp 739c623 (2026-09-23) a headless session learned that the gate blocked, never why,
and rebuilt gitleaks' `generic-api-key` rule by hand to find the two lookalikes. Now
`scan.mjs` echoes the same report lines to stdout through `fs.writeSync`, byte-identical to the
summary (which is unchanged; off Actions stdout is the only output, so nothing doubles),
then emits one `::error file=…,line=…,title=security-baseline <check>::<check> <rule> at
<file>:<line>` per CRITICAL: a T0, or a T1 the caller promoted. It emits `::warning` when the
run does not enforce (`report-mode`, `fail-on-critical: false`), and at most 10 per step,
GitHub's cap, with one line counting the rest. `gh run view <id>` and
`gh api repos/<o>/<r>/check-runs/<job-id>/annotations` both list them. No secret value reaches
either: the log carries the summary's own lines (gitleaks runs with `--redact`, and trufflehog's
raw credential is never read), and an annotation names a secret by rule id only. Annotation
values are escaped (`%`, CR, LF, and `:`/`,` in properties), so a hostile path cannot rewrite
or stop commands. A crash in the summary write itself now still reaches the log and exits under
the caller's setting, not as an unhandled throw. A run with no `GITHUB_STEP_SUMMARY` (a local
run) writes through fd 1 instead of opening `/dev/stdout`: on Linux that open fails with ENXIO
when stdout is a socket, as under node's `child_process`, so the scan crashed there with nothing
printed and an exit code that looked like its verdict — the new test caught it on the Linux
runner. `scripts/selftest.mjs` gains an end-to-end leg that runs the real `scan.mjs` against stub
scanners planting secret values (a gitleaks that ignores `--redact`, trufflehog's `Raw`). It
asserts the whole report in the log, one annotation per CRITICAL and none for a WARN, no planted
value in any output, `--redact` on every gitleaks call, a local run printing once, and
`::warning` under report-mode; each of 19 targeted mutants turns it red. **Caller-visible:**
more log output, and annotations on a run with CRITICAL findings. No input and no verdict
changed; the one exit-code change is that crash path, which now follows `report-mode` like every
other fault. The `v1` move newly-blocks nobody.

**v1.15.3** — `a11y-audit` strips the sitemap's `<loc>` tags under BSD sed too. `audit.sh`
extracted each sitemap URL with `sed 's#</\?loc>##g'`, and `\?` is a GNU BRE extension:
BSD sed (macOS) reads it as a literal `?`, so neither tag matched and the pa11y-ci config
listed `"<loc>https://…</loc>"` strings, not URLs, for pa11y to load. The strip is now two
literal substitutions, `sed -e 's#<loc>##g' -e 's#</loc>##g'`; nothing else in the script
changed. GNU sed honours `\?`, so the Linux runners were never affected. A
local run on macOS was, and the self-test's macOS leg ran the broken path green because
nothing asserted the URL list (found measuring v1.15.1 on macOS). `scripts/selftest.sh`
case H now asserts that the config pa11y-ci receives lists the sitemap's URL bare, with no
`<loc>` or `</loc>` left. Both checks go red on bash 3.2 with BSD sed under the old line and
under three other mutants (opening tag only, closing tag only, no strip). **Caller-visible:**
nothing. All seven callers run on `ubuntu-latest` (GNU sed) and pass `urls`, not
`sitemap-url`.

**v1.15.2** — `linkcheck` keeps `verify-token` out of curl's argv and environment, the
same class v1.15.1 closed in `a11y-audit`. `linkcheck.py` and `sitemap-urls.py` handed
every internal fetch `-H "X-Verify-Source: <token>"` (thousands of curl processes per
run, each readable by `ps` from any process on the runner), and every curl inherited
`VERIFY_HOMEPAGE_TOKEN`. Each script now writes the header once to a mode-600 file in a
private `tempfile.mkdtemp` dir (0700, under `$TMPDIR`) that `atexit` removes, passes
curl `-H @file`, and runs curl with the variable removed from its environment.
`linkcheck.py` makes the file under a lock, because its worker threads race for it.
Host scoping is untouched: the file goes only where the token went before (internal
hops, re-scoped per redirect). `scripts/selftest.py` now puts an argv-logging `curl`
first on `PATH` for the whole run and asserts, over every call, that the token is never
in argv, that no curl inherits it, and that internal hops get a 0600 file in a 0700 dir.
Two end-to-end legs through `main()` prove the dir is gone after exit. The unfixed
scripts fail 8 of those 13 checks, and each of 11 targeted mutants turns its own check
red. **Caller-visible:** nothing. No input changed, and the six callers that pass a
token (store, shop-site, author-site, agency-astro, agency.example, portal) need no edit.

**v1.15.1** — `a11y-audit` keeps `verify-token` out of argv, out of its children's
environment and out of world-readable files. The sitemap `curl` took the token as
`-H "X-Verify-Source: <token>"`, so it sat in curl's argv, which `ps` shows to every
process on the runner and an argv-logging wrapper on `PATH` records. The pa11y-ci
config that carries it was `/tmp/pa11y-ci.json`, written under the default umask
(world-readable) and never removed, and `VERIFY_TOKEN` stayed exported into pa11y-ci,
Chromium and their npm dependencies. `audit.sh` now works in a private `mktemp -d` dir
that the crash guard's EXIT handler removes on every path. curl reads the header from a
mode-600 file there (`-H @file`), the config is written there under `umask 077`, and
`export -n` drops the variable from the children's environment; nothing downstream reads
it, since the config is built from the shell variable. That is the shape of the fleet's
`verify-homepage-t1.sh` v2.2 and portal's `smoke-rest.sh`. Token **scope** is unchanged:
the config pa11y-ci reads is byte-identical, so the header still rides only each audited
URL's navigation request, and the sitemap curl still follows no redirect. A bash 3.2 bug
on the same line is fixed too: with a `sitemap-url` and no token, `"${hdr[@]}"` on the
empty array aborted the sitemap fetch under `set -u`, and the run reported a clean skip
(macOS only; the runners are bash 5). `scripts/selftest.sh` cases H–I stand in `curl`
(argv log), `pa11y-ci` (its environment, its config's mode mid-run) and `mktemp` (every
dir it made is gone on pass, crash and skip, and a failure injected there is a tool
fault). Each assertion goes red under a targeted mutant. **Caller-visible:** nothing. No
input changed, and none of the seven callers reads either `/tmp` path.

**v1.15.0** —
`verify-homepage` **retires `checks: links`** and deletes `scripts/link-crawl.sh`.
Checked before removal: all seven `verify-homepage` callers across both owners
leave `checks` at `render,nav`, so nothing ran it. It was a v1-lineage copy of the
per-repo `verify-homepage-t1.sh` that fell three versions behind — serial, one
exit code, and its same-origin filter was the ARGUMENT, so a URL that redirected
to another host crawled almost nothing and passed (the fleet's per-repo copy
fixed that in v2.2). The one thing it did better, keeping the WAF token off
cross-host redirects, is in v2.2 too. Folding T1 into this action is abandoned
rather than deferred: the callers run T1 inside their own deploy steps and
branch on its exit code (warn on 1, fail on 3), which a composite step's
pass/fail cannot carry. **Newly blocks nobody**, which is why this stays in `v1`:
no caller passes `links`, and one that did would fail the step loudly rather
than silently lose its crawl.
**v1.14.0** — two
actions that take the Astro push path from minutes to seconds. `pull-tier`
decides whether a deploy run must re-pull the CMS content: a code push that
touched no pull input builds from the catalogue `actions/cache` restored, trusted
only on the cache's own evidence (the marker `mode: record` left after the last
successful pull, ≤ 8 days old, fingerprint intact); content events, pull-input
changes and every unknown pull. Measured 2026-09-21: the pull was 136 s of a
393 s shop-site code push, 106 s of 242 s on agency-astro. And `latin-urls`: the ASCII page-URL gate the fleet's pre-push hook ran on a
LOCAL `bun run build` (src/pages directories, dist/ page paths, pulled product
slugs), taken where the build already happens — the Astro deploy job, after
`astro build`, before wrangler. A caller whose `deploy.yml` carries the step tells
the hook so (it greps the pushed tree for `ci-actions/latin-urls@`), and the hook
stops building locally: every astro push drops from a full pull+build to seconds,
and the 2026-06-25 class of incident — the hook's `bun run pull` with the backend
URL unset wiping local gitignored content — cannot recur (PUSH-GATE.md §14m).
Exit 0 clean · 1 finding (the deploy is refused) · 2 fault, no verdict.

**v1.13.0** — `linkcheck` no longer publishes a verdict about a site it only
partly crawled. A run whose page count collapses below `crawl-floor-fraction` ×
the median of the last 13 good runs is `fault`: rc 2, step red, tracking issue
untouched. It downgrades **`clean` as well as `broken`** — a collapsed crawl that
happens to find nothing would otherwise CLOSE the issue and declare a site
verified when 99% of it was never fetched, which is the same defect pointing the
quieter way.

From `creme-ypsilon/shop-astro` run `33382684973`: `48 checked | 10 fatal`
against ten URLs that all return 200, because the sitemap yielded 18 pages
instead of 1824 and `[ "$N" -gt 0 ]` was satisfied.

**Caller-visible:** nothing to change. The history lives in the Actions cache, so
no caller edit and no repo write; a caller with no history yet is never faulted,
and the floor arms after three good runs. `crawl-floor-fraction: '0'` disables it.
Cache eviction (7 days unused) disarms it and it re-arms — the report says which
state it is in, so *not judged* never renders as *healthy*.

**v1.12.0** — the three entrypoints that had **no crash guard at all** now have
one, closing the split v1.11.0 left open. A fault in a scanner is a fault in the
GATE, and it must not arrive in a caller's repo dressed as a finding about their
site:

| entrypoint | language | before | after |
| --- | --- | --- | --- |
| `verify-homepage/scripts/render-check.mjs` | top-level-await ESM | any throw → exit 1 | reports the fault, exits `fail-on-structure ? 1 : 0` (`fail-on-<check> ? 1 : 0` for a run of opt-in checks only — `affordance` v1.26.0, `focus`/`forms`/`target`/`motion`/`consent` v1.27.0) |
| `linkcheck/scripts/linkcheck.py` | plain `main()` | traceback → exit 1, **and a false "broken links found" issue filed** | exit **2** = "no verdict", distinct from 1 = "links are broken"; issue steps key on the crawler's rc, so no issue is filed or closed on a crash |
| `a11y-audit/scripts/audit.sh` | bash | abort → exit 1; any non-zero `pa11y-ci` rc reported as **"WCAG errors found"** | reports the fault, exits `fail-on-violations ? 1 : 0`; a scanner that never produced a per-URL result is no longer reported as accessibility debt |

**Caller-visible:** a report-mode caller whose scanner crashes now goes green
instead of red; an enforcing caller still blocks. `linkcheck` is unchanged in
exit-code terms (it has no report mode — it is structurally always-enforcing);
what changed there is **attribution**, which is what actually bit: a crashed
crawler used to open a bug report blaming the caller's site for links that were
never checked, with the body "(report unavailable — open the run log)".

Three languages, so three behavioural regression suites — each injects a fault
into the **real** entrypoint and runs it, never grepping the source for a
handler's position (a textual assertion goes vacuous the moment the file is
restructured, and cannot tell a live guard from a dead one):
`verify-homepage/scripts/selftest.mjs` (two faults — one at `chromium.launch`,
one inside the const block, which is what pins the handler to reading
`process.env` instead of a TDZ const), `linkcheck/scripts/selftest.py`, and the
new `a11y-audit/scripts/selftest.sh` + `a11y-audit-selftest.yml` (a11y-audit had
no self-test at all before this; the workflow runs it on **bash 5 and bash 3.2**,
because the guard is built out of `trap … EXIT` and `set -u` abort semantics).

Statically, `lint-entrypoint-output.mjs` grew **rule 3** — crash-guard presence
across `.mjs` / `.py` / `.sh`, scoped to the scripts an `action.yml` actually
executes (pure library modules cannot set an exit code, so a guard in one would
be noise). Two entrypoints carried a documented `lint-allow-no-crash-guard:`
exemption: `linkcheck/scripts/sitemap-urls.py` and
`verify-homepage/scripts/link-crawl.sh` (deleted in v1.15.0). **The test for the exemption is
misattribution, not the exit code** — both were wrapped by steps that already
report their failure for what it is, so there is nothing to realign; `linkcheck.py`
is guarded despite equally having no report mode precisely because its wrapper
did misattribute.

**v1.11.0** — `deps-currency`'s crash guard was **dead code** from the action's
first commit until 2026-08-05: `process.on('uncaughtException', …)` sat *below*
the `main()` IIFE, which is evaluated at module load and exits, so the handler
was never registered. A scanner fault therefore exited 1 regardless of
`fail-on-vuln` **and** wrote nothing to the step summary (the report is appended
at the end of `main`), losing the intended exit code and the diagnostic
together. Hoisted, so a scanner fault now reports itself and exits
`fail-on-vuln ? 1 : 0` — the report-mode-first rule the other five JS
entrypoints already got for free from their `(async () => {…})().catch(…)`
shape. **Caller-visible:** a report-mode caller whose scan crashes goes green
instead of red; an enforcing caller is unchanged. The sibling sweep found the
pattern was never copied — `deps-currency` was the only instance —
and `verify-homepage` / `linkcheck` / `a11y-audit` keep no guard at all, which
is honest rather than dead. Now blocked statically by `.github/workflows/lint.yml`
(rule 2) and asserted behaviourally by `deps-currency/scripts/selftest.mjs`,
which crashes the real scanner rather than grepping it for a line position.
_(Superseded by **v1.12.0**: "honest rather than dead" was the right call about
the COMMENT and the wrong call about the BEHAVIOUR — an absent guard still
blocks a report-mode caller, and in `linkcheck`'s case still filed a false issue.
All three are guarded as of v1.12.0.)_

**v1.10.0** — `deps-currency` + `security-baseline` stop deriving "first-party"
from the **caller's** owner, because the action's owner and the caller's owner
are no longer the same account (2026-08-05). On **2026-08-02..04** eleven fleet
repos moved from the personal account `mvalasis` into the org `creme-ypsilon`;
`mvalasis/ci-actions` did **not** move. Both actions read first-party off
`github.repository` alone — a definition that was only ever right while one
account owned everything — so from the moment of the split every
`mvalasis/ci-actions/<action>@v1` ref inside an org-owned caller scanned as an
unpinned **third-party** action: `deps-currency` would have gone 2 → 6 rows on
`shop-astro` and 2 → 5 on `author-astro` at the next Monday cron.
`security-baseline` was spared that symptom only by a SECOND defect: its `uses:`
pattern could not match a three-segment ref at all (below), so all **32** of our
own refs across the six migrated callers stayed **invisible** rather than
mis-reported — measured, the pre-widening pattern matches **0 of 55**. Its
ownership filter is therefore PREVENTIVE, and has to ship in the same release as
the widening, which would otherwise surface every one of those 32 as third-party
noise on the first push. (Every number here measured by replaying the shipped
engine and the live rule over those repos' default-branch workflows, not
estimated.) Nothing blocks — both signals are WARN — but
`deps-currency`'s tracking issue only auto-closes at **zero** advisories, so the
noise pins it open permanently, and an issue that can never close is one people
stop reading. **First-party is now the union of** the caller's owner, **the
action's own owner** (`github.action_repository` — the clause that survives an
ownership split), and a new optional **`first-party-owners`** input (space/comma
separated) for a third account you also control. Matching is lowercased;
`actions/*` and `github/*` stay exempt as before; both reports now print the
resolved owner set, because the defect was undiagnosable from a report that just
looked like four extra rows of real debt.
**A real false NEGATIVE closes in the same release.** An action ref may carry
**subdirectory segments** — `gradle/actions/setup-gradle@v4` is one action in a
subdirectory, not two path components — and `gha-unpinned-third-party-action`'s
`uses:` pattern stopped at `owner/repo@`. Since `[A-Za-z0-9._-]` cannot consume
a second `/`, a three-segment ref never reached the `@` and was never tested for
a SHA pin at all: not exempt, **invisible**, from the day the rule shipped in
v1.3.0. That silently unflagged `gradle/actions/setup-gradle@v4` at
`mvalasis/portal-mobile` `.github/workflows/e2e.yml:76` — a genuine
third-party action on a mutable tag — for the rule's **entire life**: the ref
landed 2026-06-24 (363dde6), five days *before* the rule that was supposed to
catch it, so there is no window in which it was ever seen. The widened pattern and
the ownership filter ship **together** on purpose: widening alone would have
added 55 of our own refs as noise, which is how a fix becomes the reason the
signal gets ignored.
**Newly-blocks nobody — verified, not argued.** Both signals are WARN
(`deps-currency`'s unpinned rows never feed its block decision;
`gha-unpinned-action` is T1 and, checked live across all ten callers, promoted
by none — the only `critical-checks` anywhere in the fleet are
`wp-rest-error-detail` ×4 and `robots-sitemap-directive` ×2, the latter on
`seo-aeo`); the new input defaults empty, so **no caller workflow changes**; and
the exemption set can only ever GROW, so a row count can only shrink. Replayed
over every live caller's default-branch workflows: `deps-currency` (**7**
callers — four `creme-ypsilon`, three `mvalasis`) 6 → 2 and 5 → 2 on two of the
org callers, byte-identical on the other five;
`security-baseline` suppresses 55 first-party refs, loses **zero** existing
warnings, and adds exactly **one** — the gradle ref above. Two traps are
recorded in the code rather than left to be rediscovered: (1) the action's own
owner is read from **both** `${{ github.action_repository }}` (passed as
`ACTION_REPOSITORY`, deliberately **not** the `GITHUB_`-prefixed name, which
would *shadow* the runner's ambient copy) and the ambient
`GITHUB_ACTION_REPOSITORY` — GitHub documents neither for a **composite**
action's own steps, the only shape these ever run in, and a single-source read
that turned out wrong would revert to the pre-split defect silently, on a weekly
cron, with nothing red; reading both can only add an owner, never remove one.
(2) `github.action_repository` is **empty** for a local `./` invocation (this
repo's own selftest workflows), so empties are dropped rather than admitted as
an `''`-owner that would match every ref. **36** and **45** new offline
self-test assertions respectively, each mutation-checked — and the owner
fixtures deliberately use **different** literals for the caller and the action,
since the original fixture used the same literal for both, which is exactly why
it stayed green straight through the split.
**v1.9.0** — `contract-check` gains a THIRD presence tier, **`requiredNullable`**
(2026-08-01). The manifest could say "present and non-null" (`required`) or
"tolerated absent" (`optional`), but not **"the producer always sends this key,
and null is a legitimate value"** — the shape a consumer schema writes as
`z.number().nullable()`, *nullable but not optional*, where an outright key
omission fails its parse while null is expected. Both existing tiers mis-model
it, and the failure is asymmetric: `optional` fires `optional-null` on **every
healthy run** (a full-catalogue probe found shop-site's `sale_cents` null on
**1712 / 1712** live products — a weekly WARN nobody can action, which trains the
gate to be ignored), while the `types`-only workaround callers were using
type-checks a non-null value but catches **neither the null nor the omission**,
leaving the field silently unchecked for presence. That was live exposure, not a
hypothetical: shop-site's `sale_cents` / `stock_qty` / `image` are hard-required
by its content-collection schema, so the backend could have dropped any of them
with the ENFORCING gate green and the break surfacing as a failed Zod parse
mid-content-pull. An absent key now reports under the **existing**
`required-present` id (the consumer breaks identically, so the documented T0 core
neither grows nor changes meaning); a null is silent; a non-null value is still
type-graded via `types`. `optional-null` is suppressed for any path also declared
`requiredNullable`, and `required` wins — reported once — if a manifest
contradicts itself by naming a path in both. **Additive and verdict-neutral:** a
manifest without the key is graded identically, asserted in `selftest.mjs` and
verified empirically by running the old and new engines over both live callers
(`shop-astro`, `author-astro`) for **byte-identical** reports. Twelve new
self-test assertions, each mutation-checked against a deliberately broken engine.
Picking the tier is the part that goes wrong — see contract-check's README
["Which presence tier?"](contract-check/README.md#which-presence-tier), including
why *over*-tiering a field the consumer tolerates (shop-site's `short`) is its own
false block.
**v1.8.0** — `verify-homepage` **self-diagnosing landmark resolution** (2026-07-30).
A landmark verdict named the *selector* and nothing else, which cost a month:
shop-site's weekly run reported `collapsed landmark footer (0-height)` at desktop
+ laptop, PASS at mobile, from 2026-07-01 to 07-30, and nothing in that message
said the flagged element was a mobile drawer's chrome `<footer>` (first in
document order) rather than the site footer. Landmarks resolve with
`document.querySelector` — first match wins — and at ≥1024px the drawer's
`lg:hidden` ancestor went `display:none`, collapsing the descendant's rect to
`0×0` while the descendant's **own** computed display stayed `block`, so it tripped
`display !== 'none' && h <= 0`. Fixed at the source in shop-site (e2ff769, drawer
chrome → `<div>`); fixed *here* so the next one is a two-minute read. Landmark
findings now carry (1) the element the selector resolved to, (2) the `display:none`
ancestor that is the actual cause, or the drawer/blockquote/article container it is
nested in, (3) the match count and the runner-up match that actually renders. The
**overlap** path gets the same annotation and needs it more — there an ambiguous
selector yields a *false FAIL* (`main ∩ footer` when `footer` resolved to a
`<blockquote><footer>` citation nested inside main; author.example is one populated
`author` field away from exactly that, gate ENFORCING). A run that saw an
ambiguous resolution also prints one advisory block **before the verdict, on PASS
too** — the regression signal the scoped-selector callers were structurally unable
to see (full reasoning + the measured fleet data + the standing call:
`verify-homepage/README.md` → "Selector precision vs. catching markup
regressions"). Plus one latent trap disarmed: the nav file is now read whenever it
exists, not only when `nav` is in `checks` — `checks: render` alone had been
silently falling back to the DEFAULT `header/main/footer` selectors instead of the
caller's declared `landmarks` (no fleet caller sets `checks:`, so no live verdict
moves). **Report-only, verdict-neutral** — no input changed, and the new
`scripts/selftest.mjs` pins exit `1` unscoped-and-enforcing, exit `0` scoped, on
the same fixture. First offline fixture layer for this action (real Chromium,
`file://` fixtures) — necessary because the live site that carried the defect has
since been fixed and can no longer exercise the path.
**v1.7.1** — `verify-homepage` **report-output plumbing**, surfaced by the sibling
audit after v1.7.0 (2026-07-29). (1) When the step-summary write threw, the `catch`
printed the whole report *and* the unconditional line below printed it again — a
doubled report in the job log on exactly the run you are trying to read; the catch
is now a no-op, since the unconditional mirror already covers it. (2) Every terminal
path was a `console.log`/`console.error` immediately followed by `process.exit()`:
`process.stdout`/`stderr` writes are **async on macOS pipes** (synchronous on
Linux/Windows) and `process.exit()` does not drain a pending write, so a piped local
run truncated at the 65,536-byte pipe buffer. Reachable, not theoretical, and worst
exactly where it hurts: a 12-URL run against a badly-wrong nav puts every mismatch
on one line, and that 78,083-byte report arrived on a Mac pipe as 65,536 bytes —
the lost tail included the `---` verdict. Both paths (the report, and the `no URLs
provided` diagnostic that is the *only* output of the `exit 2` path) now go through
the same `fs.writeSync` helper `test-suite` adopted in v1.7.0. CI is Linux, so this
was latent rather than live — the point is that the two actions no longer disagree
about how a verdict reaches the log. **No gutter prefix here, deliberately:** every
`verify-homepage` line starts with code-controlled markdown (`### `, `- **`, `| `)
and page-derived strings are `safe()`-stripped and embedded mid-line, so a hostile
page title cannot reach line-start to forge a workflow command — re-verify that
property if you ever change how a `note()` line is composed. **Behavior-compatible**
— no input, verdict or exit code changed.
**v1.7.0** — `test-suite` **job-log mirror + the false-green documented**, both
surfaced wiring the action to a new caller (2026-07-28). (1) The action captured
the test command's stdout and reported ONLY to `$GITHUB_STEP_SUMMARY`, echoing a
tail solely on FAIL — so a green run left the job log **empty** and
`gh run view --log` could not answer "did my tests actually run?" (fleet-wide: all
six callers). Now every terminal path prints one `test-suite: … status=…` line with
the resolved command, mode and parsed counts, and the output tail is echoed on
**success as well as failure**. Captured output keeps the existing `safe()`
defanging **and** gains a `│ ` gutter — GitHub parses a log line as a workflow
command only at line-start, so a hostile test name can't forge an `::error::`
annotation or fire `::stop-commands::` now that runner output reaches stdout
(selftest pins it). (2) The **auto-detect false-green** is now in
`test-suite/README.md` instead of only in two callers' workflow headers: with no
`test-command` and no root `package.json`/`composer.json` the action reports
"PASS — no stack to test" and exits `0` **even under `fail-on-fail: 'true'`** —
`test-command:` is load-bearing for repos whose suites are plain scripts rather
than a framework. The two nothing-ran paths now render `⚠️ … NOTHING RAN …` in the
log and name `test-command`, so the trap is visible at the point of failure.
**Behavior-compatible** — no input added or changed, no verdict or exit code
changed; callers get strictly more log output, so the `v1` move newly-blocks
nobody. Intervening patch line: **v1.6.3** `seo-aeo` robots-sitemap-directive
T2→T1, **v1.6.2**/**v1.6.1** `test-suite` bun-native count parsing + bun PM
detection.
**v1.6.0** — NEW action **`form-protection`**: bot-gate enforced-END-TO-END gate
(the DISCIPLINES.md §Security "no-op class" — a test/placeholder sitekey shipped to
prod, or a server that skip-verifies the token; both shipped silently on agency-site 2026-06).
Per wired form page: CRITICAL `sitekey-real` (missing/empty/known-test `data-sitekey`;
built-in Turnstile `1x/2x/3x` + `0x000…0`, reCAPTCHA `6LeIxAcT…`, hCaptcha test keys;
client-rendered widgets classified via the inline-script sitekey literal) + CRITICAL
`server-rejects` (tokenless + junk-token POST must hard-reject; `form-endpoints`
map takes `mode=json token=<field> expect=<reject-signature>` so a field-validation
4xx can't mask a skip-verifying JSON endpoint — probes send a minimal body, read-safe
by design). Offline selftest incl. a local-http-server e2e of the real CLI + exit
codes. **Purely additive** — no existing action or caller changes, so the `v1` move
newly-blocks nobody. First callers (report-mode): agency-astro contact+employers,
shop-astro checkout.
**v1.5.0** — NEW action **`verify-homepage`**: multi-viewport structure/render +
nav-inventory gate (Playwright/Chromium) + the canonical copy of the per-repo
`verify-homepage-t1.sh` link crawl (`checks: links`). Ships with a live-smoke
selftest workflow; validated locally against shop-site (nav 6-in-order, 4 clean
viewports, 24-link T1 green). **Purely additive** — no existing action or
caller changes, so the `v1` move newly-blocks nobody.
**v1.4.7** — docs only: `test-suite`
gitignored-phar `test-command` override note (WP-on-shared-host repos; no action-behavior change).
**v1.4.6** — `security-baseline` now catches the
**laundered CWE-209** error-detail shapes the inline accessor-grep MISSES (a 2026-06-30 dataflow
re-audit of agency-billing/portal-wp/store-site found real public-unauth leaks reported "clean"
because the detail is routed through an intermediate object/array/redirect before the sink). Four
new vendored WP/PHP rules under a **separate** `wp-rest-error-detail-laundered` **T1** id (so
promoting the inline `wp-rest-error-detail` does not auto-promote — and possibly newly-block on —
these heuristics; a caller opts in independently): (a) a `WP_Error::get_error_data()` value flowing
(semgrep **taint** mode, through `array_merge`/an intermediate var) into a `WP_REST_Response` /
`rest_ensure_response` / `wp_send_json*` body; (b) a debug-labeled array key
(`detail`/`debug`/`trace`/`sql`/…) set to a raw accessor (`$e->getMessage()`, `$wpdb->last_error`,
`$wpe->get_error_message()`); (c) an exception/`get_error_message()` accessor reflected into a
`wp_safe_redirect()`/`wp_redirect()`/`add_query_arg()` URL; (d)
`new WP_Error('code', $body['error_description'] ?? $body['error'])` wrapping upstream/provider text.
Admin-gated (`current_user_can`) handlers are exempt and the in-sink case is left to the inline rule
(no double-report). New `wp-rest-error-detail-laundered` is **WARN** and promoted by no caller, so the
`@v1` move newly-blocks nobody; `semgrep --test` (14 wp-php rules) + `selftest.mjs` green.
**v1.4.5** — `security-baseline`'s
`wp-rest-exception-detail` (T1) + `wp-rest-wp-error-detail` (T2) now **also cover the `wp_die()`
sink**: `wp_die($e->getMessage())` / `wp_die($e->getTraceAsString(), …)` (plus the WP_Error
`wp_die($wpe->get_error_message())` advisory variant) — the frontend/admin terminator that leaks
raw exception detail exactly like the AJAX/REST sinks (a request the v1.4.4 work named but did not
wire). Additive under the same `wp-rest-error-detail` **T1** id (still `WARNING`), so the `@v1` move
newly-blocks nobody; `semgrep --test` + `selftest.mjs` green. **v1.4.4** — `security-baseline`'s
**`wp-rest-exception-detail` now also catches the WordPress AJAX leak path**:
`wp_send_json_error($e->getMessage())`, `wp_send_json_error(['message'=>$e->getMessage()], 500)`,
`wp_send_json_success(['debug'=>$e->getMessage()])`, `wp_send_json([...$e->getTraceAsString()...])`
— the common companion to the REST `WP_REST_Response` / `rest_ensure_response` leak it already
caught (`getLine()`, already named in the rule message, is now matched too). Backward-compatible — catches strictly **more** under the
same `wp-rest-error-detail` **T1** id, so the `@v1` move newly-blocks nobody. Also adds a separate
**T2 advisory** `wp-rest-wp-error-detail` for `WP_Error::get_error_message()` reaching those sinks —
**never promotable**, since that string is usually the *intended* client-facing message (folding it
into the promotable T1 rule would risk false CRITICALs). The agency-site custom plugins leak via exactly
this AJAX pattern (a companion task fixes the agency-site code); the clean WP repos can promote
`wp-rest-error-detail` once released. **v1.4.3** — `security-baseline` hardened the `hadolint`
install (`curl -f` fail-closed + a post-install `--version` smoke check, mirroring the v1.4.2 osv
fix). **v1.4.2** — **critical osv-scanner
install fix**: both `deps-currency` and `security-baseline` downloaded the
*versioned* asset name (`osv-scanner_2.4.0_linux_amd64`), but osv-scanner v2.x
dropped the version from its release-asset filename — the URL 404'd, `curl -sSL`
(no `-f`) silently saved the error page as the "binary", and the SCA scan was
**skipped → false clean, fleet-wide**. Fixed: unversioned asset name (version
still pinned by the release tag), `curl -fsSL` so a missing asset fails the step
red, + an `osv-scanner --version` smoke check. Surfaced by the `deps-currency`
portal-pm pilot (osv.dev had 6 advisories / 4 ≥HIGH for its phpspreadsheet, gate
reported 0). **v1.4.1** — `deps-currency`'s
unpinned-action scan now excludes the repo's **own org** (`mvalasis/*`) as
first-party (it was flagging the fleet's own `mvalasis/ci-actions@v1` callers,
which are deliberately floating-tag-pinned by policy — pure noise on every
caller; surfaced by the agency-site pilot). *(Historical, and **superseded by v1.10.0**
— do not read it as current behaviour: "own org" here meant the **caller's**
owner, which stopped being the action's owner at the 2026-08 split. First-party
is now an owner **set**.)* **v1.4.0** — three NEW actions for the
disciplines rethink (the 8 software-house lifecycle lenses): **`test-suite`**
(per-stack node/php test runner; a repo with no tests stays green),
**`contract-check`** (live WP/WC REST JSON probe vs a committed manifest —
required fields + types + money/encoding invariants; `seo-aeo`-shaped live
probe), and **`deps-currency`** (scheduled full-lockfile osv scan — the TIME
axis `security-baseline`'s diff scan misses — + unpinned-action flag, with a
linkcheck-style auto-issue). All three **report-mode-first** (`fail-on-*`
defaults `false`), each ships an **offline selftest** (run green: 50 / 36 / 47
assertions). **Purely additive** — no existing action or caller changes, so the
`v1` move newly-blocks nobody; not yet wired to any caller (a separate deploy
step pins `mvalasis/ci-actions/<action>@v1`).
History: **v1.3.0** was the **`security-baseline`
rebuild**: the 2-tool air-gapped script (semgrep + gitleaks) becomes a tiered
gate — a tiny **T0 CRITICAL** core that still blocks exactly what it blocked
before (semgrep community ERROR on diff + gitleaks pattern on diff) plus a NEW
diff-scoped trufflehog `--only-verified` live-secret check, and a deep
**T1 promotable-WARN** layer (osv-scanner SCA + 22 vendored WP/PHP & Astro/TS
semgrep rules + GitHub-Actions supply-chain) elevated per-caller via the additive
`critical-checks` input. **Backward-compatible** (the callers' `scan-scope` +
`semgrep-severity` inputs are unchanged) and **validated against all 9 checkouts —
CRITICAL=0 everywhere, so the tag move newly-blocks nobody.** Offline guards:
`security-baseline/scripts/selftest.mjs` (tier engine) + `selftest-rules.sh`
(`semgrep --test`). Full detail: [`security-baseline/README.md`](security-baseline/README.md).
History: **v1.2.1** was a `linkcheck` verify-token cross-origin leak fix
(redirects followed manually, `X-Verify-Source` re-scoped per hop); **v1.2.0**
was the `seo-aeo` parsed Node+cheerio rebuild (T0/T1/T2 + `critical-checks`).

## A tool fault is never a finding about the caller's site

**Rule:** when an action's own scanner faults, it reports the fault **as a
fault** and exits under the caller's own enforcement setting —
`FAIL_ON_<X> ? 1 : 0`. Our bug must never newly-BLOCK a caller who asked for
report mode, and must never arrive dressed as a verdict about their site.

The six JS entrypoints that use `(async () => {…})().catch(…)` get this shape for
free. Everything else has to arm a guard explicitly, and **before any statement
that can fault** — which in practice means reading the enforcement setting from
the *environment* rather than from the program's own state:

| language | guard | why the env read matters |
| --- | --- | --- |
| `.mjs` | `process.on('uncaughtException'/'unhandledRejection', …)` hoisted above the main invocation | a crash during const init leaves module consts in the **temporal dead zone**; reading one there throws `ReferenceError` *inside the handler*, which loses the diagnostic and the exit code together (node then exits 7) |
| `.py` | `try/except` around `main()` under `if __name__` | `SystemExit` is not an `Exception`, so deliberate verdict exits pass through untouched and are never relabelled a crash |
| `.sh` | `trap … EXIT` on the **first** executable line + a sentinel that deliberate exits set | **not `trap … ERR`**: `set -u` aborts *without* firing `ERR`, and with errexit off `ERR` fires on commands that are not faults |

Mechanized as **rule 3** of the entrypoint lint (below) and asserted
behaviourally by each action's self-test, which crashes the real entrypoint
rather than grepping it for a handler. An entrypoint may opt out with
`lint-allow-no-crash-guard: <reason>`, but the test is **misattribution, not the
exit code**: `sitemap-urls.py` is exempt because its wrapper step already
reports its failure for what it is (as `link-crawl.sh` was, until v1.15.0), while `linkcheck.py`
is guarded despite equally having no report-mode input, because its wrapper
filed a false "broken links found" issue on a crawler crash.

**The same rule one level down: a scanner that could not look.** A crash guard
covers only the entrypoint dying. An action that shells out to a scanner also has
to read that scanner's exit status and report shape, because "it printed nothing"
and "it found nothing" look the same to a JSON parser. Each run is classified
looked / could not look, and a run that could not look is a fault on the same
terms: never a PASS, never a reason to open or close a tracking issue, exit
`FAIL_ON_<X> ? 1 : 0`. `security-baseline` does this per scanner leg since v1.19.0
(`scripts/outcome.mjs`), `deps-currency` for osv-scanner since v1.19.4
(`osvOutcome` in `scripts/engine.mjs`). A "nothing to scan" answer is checked against
an inventory of the action's own: osv-scanner's exit 128 means "no lockfile" and
"could not read the lockfile" alike, so both actions read it against their own lockfile
list and osv's per-file stderr (v1.19.5).

## Repo hygiene — action entrypoints never write to stdout asynchronously

**Rule:** inside an action entrypoint (`<action>/scripts/*.mjs`, except
`selftest.mjs`), all output goes through a **synchronous** write — a
`say`/`sayErr` helper over `fs.writeSync`, or `fs.appendFileSync(summaryFile, …)`.
No `console.*(…)`, no `process.std{out,err}.write(…)`.

**Why:** those writes are ASYNC when the fd is a pipe on macOS (synchronous on
Linux/Windows), and `process.exit()` does **not** drain a pending async write —
so the report truncates at the 65,536-byte pipe buffer, silently, with a zero
exit code. CI is Linux, so the bug is **latent** in CI and only bites on local
runs; that is why it shipped twice. `test-suite` **v1.7.0** introduced the fix,
and `verify-homepage` **v1.7.1** had to apply it again (a measured 78,083-byte
report arrived as 65,536 bytes, losing the `---` verdict) — caught only because
a sibling audit happened to look.

```js
const say    = (s = '') => { try { fs.writeSync(1, `${s}\n`); } catch { console.log(s); } };
const sayErr = (s = '') => { try { fs.writeSync(2, `${s}\n`); } catch { console.error(s); } };
```

One `fs.writeSync` is not always every byte, though. Once anything in the process
creates `process.stdout` (playwright's import does), libuv has opened a pipe or
socket stdout **non-blocking**, on Linux too, and a write then takes only what the
fd has room for and returns the short count. `verify-homepage`'s `say` ignored it,
so its job log stopped at 65,536 bytes until v1.29.6; its `say`/`sayErr` now loop
until every byte is out (`writeAll`, waiting out `EAGAIN`). The lint below cannot
see what an import does, so this one is not mechanized.

Mechanized by [`.github/scripts/lint-entrypoint-output.mjs`](.github/scripts/lint-entrypoint-output.mjs),
run as a **blocking** job on every push and PR
([`lint.yml`](.github/workflows/lint.yml)); its own fixture suite
(`lint-entrypoint-output.selftest.mjs`) runs first, because a scrubber bug would
fail permissively. Entrypoints are discovered from `action.yml` presence, so a
new action is covered the day it lands. The lint flags **any** raw call, not just
one adjacent to a `process.exit()` — in the v1.7.1 case the two sat lines apart.
Two allowances: the `catch` fallback of an `fs.writeSync` on the same line, and
`// lint-allow-raw-output: <reason>` (a reason is required).

It carries **five** rules, all of the same shape — defects a green run cannot
distinguish from correct code:

1. **raw async stdout writes** (above) — `.mjs` only.
2. **crash guards registered after `main` runs** — dead code that has never run;
   `.mjs` only. Added v1.11.0 after `deps-currency` shipped one for its whole life.
3. **no crash guard at all** — `.mjs` / `.py` / `.sh`, added v1.12.0. Scoped to
   the scripts an `action.yml` actually **executes** (`discoverExecuted`), since a
   pure library module cannot set an exit code. Both discovery passes fail
   **closed** on an empty result: a rule that has silently switched itself off
   looks exactly like a rule with nothing to report.
4. **a secret spelled into a child process's argv** — `.mjs` / `.py` / `.sh`, the
   same executed set as rule 3. Fires on a `-H` / `--header` whose value expands a
   variable named like `TOKEN` / `SECRET` / `KEY` / `PASS` (case-insensitive):
   `hdr=(-H "X-Verify-Source: $VERIFY_TOKEN")` and `["-H", f"X-Verify-Source: {TOKEN}"]`
   are the shapes v1.15.1 and v1.15.2 fixed. `ps` shows argv to every process on
   the runner. The fix, `-H @file` from a mode-600 file, never matches. Comments are
   skipped. A name that only looks secret takes
   `# lint-allow-argv-secret: <reason>` (`//` in `.mjs`) on the line or the line
   above it, and the reason is required.
5. **stdout or stderr opened by path** — `.mjs` / `.py` / `.sh`, every discovered
   file, libraries included, since a helper runs inside the entrypoint's process.
   Fires on `/dev/stdout`, `/dev/fd/1` or `/proc/self/fd/1` (and the fd-2 spellings)
   anywhere in code except as an operand of an equality comparison.
   `env.GITHUB_STEP_SUMMARY || '/dev/stdout'` is the shape fixed by hand in
   security-baseline v1.16.0, four gates in v1.18.0, verify-homepage v1.19.1 and
   test-suite v1.19.3; a `${VAR:-/dev/stdout}` sink, a redirect or an fs call's
   argument fire the same way. Opening the path re-opens the fd: on Linux that fails
   (ENXIO) when stdout is a socket, which is what node's `child_process` hands a
   child, and elsewhere a report also echoed to the log prints twice. The allowed
   form is the fix's own guard, `GITHUB_STEP_SUMMARY !== '/dev/stdout'`, and it must
   name the path exactly. Comments are skipped (whole `#` lines only in bash and
   Python, as for rule 4). A deliberate fallback takes
   `# lint-allow-stdio-path: <reason>` (`//` in `.mjs`) on the line or the line
   above it, and the reason is required: `a11y-audit` and `latin-urls` keep a guarded
   summary fallback and `pull-tier` a `GITHUB_OUTPUT` one, each annotated with why.
   Not seen: a path built at run time, and a user-set
   `GITHUB_STEP_SUMMARY=/dev/stdout` appended to without the guard. Each action's
   local-run self-test legs cover that.

Known limit, stated rather than papered over: for bash, rule 3 matches any
`trap … EXIT`, so a pure **cleanup** trap reads as a guard. That is why
`link-crawl.sh` carried an explicit pragma instead of relying on detection (until
it was deleted in v1.15.0), and why the behavioural self-tests — not this lint —
are the load-bearing layer.

The eight `*/scripts/selftest.mjs` are **exempt on purpose** — they do end in
`console.log(…)` then `process.exit(…)`, but emit well under the pipe buffer (the
lint's header keeps the measured sizes), so they cannot truncate. Don't "fix" them.

Repo-internal only: no caller consumes this lint, so changing it needs **no
version bump and no `v1` tag move**.

## Repo hygiene — no variable printed into a reader that stops early

**Rule:** in any shell file or `run:` of this repo, hand a reader that stops early the value
whole, `grep -q x <<<"$v"` or `head -1 <<<"$v"`, never `printf '%s\n' "$v" | grep -q x` or
`| head -1`. grep `-q`/`-m`/`-l`/`-L` exits at its first match and `head` at its count while
printf is still writing, so under pipefail (every `shell: bash` step, every composite action
step) a large value reads as no match: 141, or 1 and "write error: Broken pipe" on the runners,
which ignore SIGPIPE. A 1.2 MB value matching on its first line missed 50 times in 50 through the
pipe and never through a here-string; the small fixtures of a green run never race. Mechanized by
[`.github/scripts/lint-var-pipe.mjs`](.github/scripts/lint-var-pipe.mjs) in
[`lint.yml`](.github/workflows/lint.yml), after its fixture suite; a pipe that must stay takes
`# lint-allow-var-pipe: <reason>`. It lints another repo's tree too,
`node .github/scripts/lint-var-pipe.mjs <root>`: a tree there with `run:` blocks but no printf/echo
pipe at all passes on its own `⚪ 0 printf/echo pipes to read` line, while in this repo's own tree
that count fails closed. Repo-internal: changing it needs no version bump and no `v1` tag move.

## Repo hygiene — no client identifier in this public repo

This repository is public, so a client name, client domain, host name or team member's name that
lands here is published on push. `lint.yml`'s `identifiers` job runs
`.github/scripts/scan-identifiers.py` over every tracked file and over the messages of the commits
being pushed; `.githooks/pre-commit` (staged blobs) and `.githooks/commit-msg` do the same before a
commit exists. Install the hooks once per clone:
`cp .githooks/pre-commit .githooks/commit-msg "$(git rev-parse --git-common-dir)/hooks/"`.

- **The list is digests only.** `.identifier-denylist.sha256` holds a salted SHA-256 of each 1- or
  2-word term, never the term. Add one with
  `python3 .github/scripts/scan-identifiers.py --hash 'Term' >> .identifier-denylist.sha256`, then
  re-sort the file. Plaintext lives only in the gitignored `.identifier-denylist.local`. A guess can
  still be tested against the public file: the hashing hides which names are listed, not whether a
  given guess is.
- **Fail-closed.** No denylist, a malformed entry, an unknown flag, an unreadable file or a crash exit 2
  and fail the job. A hit prints the file, the line and a digest prefix, never the matched term.
- **Known debt, shrink-only.** Hits that predate the scan are in `.identifier-baseline` as
  `sha256(path NUL line)`. Editing such a line makes it a new hit; a line that is gone fails the run
  until `--prune-baseline` drops it. Never `--write-baseline` to turn a red run green.
- **Live self-tests take their target from a secret.** `SELFTEST_SHOP_HOST`, `SELFTEST_FORM_HOST`,
  `SELFTEST_FORM_ENDPOINTS` and `SELFTEST_LINK_HOST` are repository secrets, never a literal in a workflow: a
  secret is masked in the public run log, and an unset one fails the job's first step by name.

## `linkcheck` — full-site broken-link / image / outbound crawl

Curl-based (not lychee — lychee 0.24.2 hard-panics on CF/Kinsta edges that
close a connection without a TLS `close_notify`). Expands a Rank Math
`sitemap_index.xml`, fetches every page, grades each page's own response
as it would a link to it, and checks every `<a href>` and `<img src>` once, read
as a browser reads them (any quoting, `&amp;` decoded, comments skipped,
`<base href>` honoured).
A broken **internal** link/image, a sitemap page that itself 404s or 500s,
or a clearly-dead **outbound** (404/410) fails the run; flaky externals
(timeout / 5xx / bot-block) are reported but non-fatal. Optionally opens and
auto-closes a GitHub issue with the report.

### Use it

```yaml
name: Weekly link & image check (full site)
on:
  schedule: [{ cron: '0 2 * * 1' }]      # pick your own off-peak slot
  workflow_dispatch: {}
concurrency: { group: linkcheck-weekly, cancel-in-progress: true }
permissions:
  contents: read
  issues: write                          # only needed if manage-issue (default) is on
jobs:
  linkcheck:
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v7        # brings your scripts/linkcheck-allow.txt
      - uses: creme-ypsilon/ci-actions/linkcheck@v1
        with:
          sitemap-url: https://www.example.com/sitemap_index.xml
          host: example.com
          verify-token: ${{ secrets.VERIFY_HOMEPAGE_TOKEN }}
```

### Inputs

| Input | Required | Default | Notes |
|---|---|---|---|
| `sitemap-url` | yes | — | Rank Math `sitemap_index.xml` to expand. |
| `host` | yes | — | Internal host; links here (+ subdomains) are fatal if broken. Upper case and a trailing dot make no difference. `www.example.com` also means `example.com`, but no other subdomain of it: give the bare domain to have those graded as your own. |
| `verify-token` | no | `''` | `X-Verify-Source` WAF-bypass token, sent **only** to `host` (+ subdomains), re-scoped per redirect hop so it never rides a cross-host redirect, and over plain `http` only when `sitemap-url` is itself `http://`. |
| `allow-file` | no | `scripts/linkcheck-allow.txt` | Per-repo baselined-URL list, read from the caller checkout. A path that is no file is an empty list; a file that cannot be read as UTF-8 is exit `2`. |
| `workers` | no | `10` | Concurrent curl workers: a whole number of at least 1, or empty for the default. Anything else is exit `2`. |
| `manage-issue` | no | `true` | Open/auto-close a GitHub issue on failure/clean (needs `issues: write`). |
| `crawl-floor-fraction` | no | `0.5` | Fault the run when it crawled fewer than this × the median page count of previous good runs. A number from 0 to 1; anything else counts as `0.5`. `0` disables the floor **and starts the history over** (below). |
| `crawl-floor-min-history` | no | `3` | Good runs needed before the floor arms. Below this, no run is judged. At most 13, the runs the history keeps. |
| `manage-baseline` | no | `true` | Persist the crawl-size history in the Actions cache. `false` = read a `.linkcheck-baseline.json` already in the workspace and skip the cache. |

### The crawl-size floor — a collapsed crawl is not a verdict

Added **v1.13.0**, from `creme-ypsilon/shop-astro` run `33382684973`
(2026-08-31). That scheduled run reported `48 checked | 10 fatal` → FAIL and
named ten `/katigoria/…` URLs as broken. Every one of them returns 200. The
next full run crawled 1824 pages / 5113 links with **0 fatal**. The tell was
one line above the verdict:

```
Collected 18 page URLs across the sitemap        # the good run: 1824
```

The page set had collapsed ~100×, `[ "$N" -gt 0 ]` was satisfied, and the
action published a confident verdict about a site it had seen 1% of. Nothing
inside a single run can tell *"this site has 18 pages"* from *"we saw 18 of
1824"* — only the site's own history can.

So each run's page count is compared against the median of the last 13 good
runs. Below `crawl-floor-fraction ×` that median, the run is **`collapsed`**:
the verdict becomes `fault`, the step goes red, and the tracking issue is left
exactly as it was.

**It downgrades `clean` as well as `broken`, and the clean half is the reason
this exists.** Had those 18 pages happened to be link-clean, the action would
have reported `clean` and *closed* the broken-links issue — declaring a site
verified when 99% of it was never fetched. Same defect, quieter, and nothing
downstream could tell.

What it deliberately does **not** do is fault a run it cannot judge. No
history, an unparseable baseline, or a crashed floor script all leave the
crawl's own verdict standing, each printing its own line in the report so
*"not judged"* never renders as *"healthy"*. A floor that red-lights every new
caller is a floor that gets switched off.

It measures **collapse, not decay** — the median moves with the site, so a
site that shrinks over weeks re-baselines by itself, and a genuinely small
site is never flagged. A site that **halves at once** looks exactly like a
truncated crawl: every later run is `collapsed`, none is recorded, and the
median never moves. Say that the shrink is real with one run at
`crawl-floor-fraction: '0'`: it starts the history over from its own page
count. Then take the input out again; the floor arms after three good runs.

The history lives in the **Actions cache** (`linkcheck-baseline-v1-<host>-*`),
so no caller edit and no repo write are needed. Cache eviction (7 days unused)
disarms the floor on a weekly cron that skips a run; it re-arms after three
good runs. Only a run with a real verdict on a complete, non-collapsed page set
extends the history — otherwise the guard would train itself to accept the
collapse.

### Per-repo baseline

Keep a `scripts/linkcheck-allow.txt` in each caller repo (one URL per line,
`#` comments). Any URL listed is treated as OK — use it only to silence
genuinely-low-value legacy cruft, never to hide a real outage. It is read
from **your** checkout, not from this action. Copy a URL as the report prints
it; a line in the spelling printed up to v1.33.0 (`&amp;` not decoded, the URL
cut off at a `&#038;`) still counts.

### A dead sitemap page is a finding (v1.29.1)

Until v1.29.1 each sitemap page was fetched only for its links. A page that
404'd or 500'd was never graded itself: it failed the run only if another
crawled page happened to link to it, and a theme's 404 template has working
nav. Each sitemap page's own response now gets the verdict a link to it would
get:

- internal 404 / 410 / 500 / 502 / 504 (any other non-2xx/3xx) or no
  response → **FATAL**, listed `on: sitemap`;
- 401 / 403 / 429 / 503 / 999 → alive, as for a link;
- a WAF fingerprint → **REVIEW** (`linkcheck-review.txt`), never FATAL;
- one re-check on no response or a 500 / 502 / 503 / 504;
- an excluded path (`/cart/`, `/checkout/`, `/wp-admin`…) is fetched for its
  links but not graded, and an `allow-file` entry counts as OK here too.

A page that is also a link target is fetched once and listed once, as
`on: sitemap, <first linking page> (+N more)`. The summary line splits the
count: `=== link check: N checked (P sitemap pages + L other links/images) |
F fatal | W warn | R review ===`. A dead page that belongs in the sitemap is a
fix on the site; one that should be gone belongs out of the sitemap, not in
the allow-list.

### A huge report still reaches the issue and the summary (v1.29.2, v1.29.3)

GitHub refuses an issue or comment body over 65,536 characters, and a step
summary over 1 MiB. A body over 60,000 bytes, or a summary over 900,000,
keeps the summary line and as many whole rows as fit, FATAL first, then
REVIEW, then WARN, then the verdict line and anything after it (on a
collapsed crawl, the notice that the verdict is void), and ends with
`(truncated — N more rows; the full report is in the run log: <run URL>)`.
The run log holds every row whatever the size. A report under the caps is
posted as before.

### A hostile sitemap is refused, not parsed

A sitemap body can come from any host your index or a redirect names. `sitemap-urls.py`
refuses one that declares a DOCTYPE (the only place an entity can be declared, so the
billion-laughs class ends there, whatever libexpat the machine links), and one over the
protocol's 50 MB, as fetched or as gunzipped (v1.16.1). A refused sitemap contributes no
pages, leaves the page set incomplete (below) and says why in a `WARN: failed to
fetch/parse <url>: refused: …` line. An HTML page
answering for a sitemap is named there as `<!DOCTYPE html>`. A lowercase `<!doctype html>`
is not XML at all, so it fails as a syntax error, as it always did. A seed sitemap that is
refused ends the run as `sitemap expansion produced no URLs`, with the WARN just above it.

### A sitemap that is not there is named, not parsed (v1.30.3)

A sitemap index can go on listing a child the site no longer serves, and the site then
answers with its 404 page. A final response that is not 2xx, or that holds no XML, is never
parsed: its WARN names it, and the index that listed it, as `WARN: <url>:
HTTP 404 text/html (listed in <index>)` (or `HTTP 200 text/html, not XML`, or `HTTP 301
after 8 redirects`). `text/xml`, `application/xml`, `application/gzip`,
`application/x-gzip`, `application/octet-stream`, `binary/octet-stream` and no Content-Type
at all are parsed as before; under any other type (a host that serves `.xml` as `text/plain`)
a body whose first element is a sitemap's is too, whatever its namespace (v1.34.0). A body is
gunzipped when it begins like gzip, whatever its URL ends in. A child that answers 404 or 410 is
not there: it contributes no pages and the run goes on; fix it in the index, or on the site. Any
other one is a sitemap nobody read:

### A sitemap that could not be read is never a clean site

One 502 on one child sitemap used to drop every page in it with a WARN: the rest was
crawled, found clean, and the tracking issue was closed. A 5xx, a 429 or no answer is now
asked for once more. A sitemap that is still unread after that, or that answered anything
but a sitemap, a 404 or a 410, leaves the page set **incomplete**:

- a crawl that found nothing broken is a `fault` (exit `2`), and the issue stays as it is;
- one that found broken links is `broken`, as always;
- either way the report names the unread sitemaps (the first ten) under
  `PAGE SET INCOMPLETE`, and the run is not recorded as the site's size.

### A dead external host is asked about three links, not all of them

A link to a host that drops packets took 127 s to give up on, so some 140 links to one dead
partner site filled a 30-minute job, and the run ended with no verdict at all. An external
host now gets 10 s to accept a connection, and once three links in a row end with no answer
at all it is not asked again in that run: its other links are `conn-fail` WARNs at once, and
the run log says so in one line. Any answer starts the count over. Your own host is always
asked, since its rows are FATAL.

A redirect loop ends where it closes. It used to be walked ten redirects deep, five times over,
and called `conn-fail`: a library catalogue that asks for a cookie and redirects back took 9
minutes, for one link. It is asked once round by HEAD, by GET and as another client, and its
row says `[redirect-loop]`: FATAL on your own host, a WARN elsewhere, as before.

### Token scoping & self-test

The WAF-bypass token is attached **only** to requests on `host` and its
subdomains, and redirects are followed **manually** (re-evaluating the host at
every hop) so the token is never carried to a cross-origin redirect target —
`curl -L` would otherwise re-send a custom `-H` across hosts (it strips only
`Cookie`/`Authorization`). It goes over plain `http` only when `sitemap-url` is
itself `http://`: a page that redirects down to `http`, or a `<loc>` still
written with it, is fetched without the token. When the edge then answers 403,
the page counts as alive, or as REVIEW if a WAF signed the answer, never as
FATAL. A host with a `%` in it is nobody's: curl drops an IPv6 zone, so
`https://[::1%25.example.com]/` opens `::1`. Reading the sitemap, `host:
www.example.com` still stands for every host of `example.com`, as up to
v1.33.0. `scripts/selftest.py` is an offline, network-free
regression guard: it stands up two loopback servers on different hostnames and
asserts the token never reaches the external host across a redirect chain
(`python3 linkcheck/scripts/selftest.py`; also runs in CI on `linkcheck/**`).

The same self-test also pins the **crash-guard attribution** added in v1.12.0,
and the **crawl-size floor** added in v1.13.0 — the latter both as unit checks
of the pure decision and by executing the real crawl `run:` body out of
`action.yml` under the same bash flags GitHub uses, because a static check
proves a condition exists and never that it fires. `linkcheck-selftest.yml`'s
`issue-lifecycle` job adds the server-side half: its COLLAPSED pass crawls the
**same one-page clean fixture as the CLEAN pass** and differs only in the
baseline file, so a broken floor does not fail quietly — it closes the issue,
which is the production defect itself. The **issue-body and step-summary
caps** (v1.29.2, v1.29.3) are pinned the same way: the real issue and crawl
`run:` bodies, on reports from the real `linkcheck.main()`.

### Exit codes, and why the issue lifecycle keys on them

`linkcheck` has no report mode — a broken internal link is always fatal — so
there is no exit code to soften when the crawler faults. What matters is telling
a **verdict** apart from a **fault**:

| exit | meaning | issue lifecycle |
| --- | --- | --- |
| `0` | crawled clean, and every sitemap was read | close the tracking issue |
| `1` | crawled, found broken links/images or a dead sitemap page | open / comment on it |
| `2` | **no verdict** — the tool faulted, `host` is empty, `workers` or `allow-file` cannot be used, the page set **collapsed** (v1.13.0), or it is **incomplete** and nothing else is broken | do **neither** |

Before v1.12.0 the issue steps keyed on `failure()`, which cannot see the
difference: a crashed crawler filed a "Weekly link check: broken links found"
issue against the caller's repo, blaming their site for links that were never
checked, with the body `(report unavailable — open the run log)`. The crawl step
now publishes its own `rc` as a step output and the issue steps key on that, so a
fault leaves the tracking issue untouched in **both** directions — it is not
opened on a crash, and just as importantly not *closed*, because a run that never
checked the links is not evidence that they are healthy.

### What a caller sees change after v1.33.0

- **New FATAL rows** for dead links that were never seen: an `href` or `src` in single quotes
  or none, one with a space in it, one that ends in a no-break space character (`/x` was asked
  for instead), one after a `>` inside the same tag, a host with an underscore or in Greek. A
  URL no client can open (`https://[domain]/page`) is a FATAL `[bad-url]` row; a page that
  linked to one used to crash the run.
- **FATAL where it was a WARN:** a 5xx or no answer on your own host, when `host` is written
  in upper case or with a trailing dot, or is `www.example.com` and the link goes to `example.com`.
- **Fewer false ones:** `&amp;` and `&#038;` are decoded, `[1-3]` and `{a,b}` in a URL are no
  longer expanded by curl, and links in comments are not links.
- **More pages crawled:** a `.xml.gz` sitemap sent with `Content-Encoding: gzip` is read. Its
  pages used to be left out with a WARN.
- **No token over plain `http`** unless `sitemap-url` is `http://` too.
- **Exit `2` where it was `0`:** a child sitemap that could not be read, with nothing else
  broken. **Exit `2` where it was `1`** (an issue opened): an unusable `workers` or `allow-file`.
- **Some external 404s become `conn-fail` WARNs:** those on a host that has just gone silent.
- **`[redirect-loop]` where it said `[conn-fail]`**, with the same verdict.

## Adding the action to a new repo

1. Drop in the caller workflow above (set `sitemap-url` + `host`).
2. Commit an empty `scripts/linkcheck-allow.txt`.
3. (If using a WAF token) add the `VERIFY_HOMEPAGE_TOKEN` secret.

## `verify-homepage` — structure + cross-viewport render gate

Renders each live page in headless Chromium across a viewport matrix
(desktop/laptop/mobile) and BLOCKS on broken layout (horizontal overflow,
collapsed / overlapping landmarks) + a **nav-inventory assert** (the primary-nav
items present, in declared order, against a per-repo `scripts/verify-nav.json`) —
so a silently wrong / missing / reordered menu fails the gate. The mechanical
half of the UI/UX discipline (`~/.claude/DISCIPLINES.md`); visual taste stays
advisory. Also carries the **one canonical copy** of the per-repo
`verify-homepage-t1.sh` link crawl (`checks: links`). Full inputs +
`verify-nav.json` schema: [`verify-homepage/README.md`](verify-homepage/README.md).

The browser matrix is the costly tier — wire it on the **weekly schedule +
manual dispatch only, never per-push** (a standalone `verify-render.yml` per
caller). Report-mode-first (`fail-on-structure: false`), then flip to BLOCK once
clean. Wired 2026-06-29; status as of 2026-07-30: **ENFORCING** — agency-astro
(pilot), shop-astro, store-site, author-astro (the last three flipped
2026-07-07); **report-only** — portal-wp + portal-wp-staging (responsive debt outstanding).

Opt-in **`checks: affordance`** (v1.26.0) adds the interaction-affordance check — checkbox/radio labelled,
label-in-name (WCAG 2.5.3), a real click on the label text toggles it, computed `cursor: pointer` on
clickable controls — judged by its own `fail-on-affordance` (default `false`), never by `fail-on-structure`.
Rules, limits and what was left out: [`verify-homepage/README.md`](verify-homepage/README.md) → "Affordance check".

Opt-in **`checks: focus | forms | target | motion | consent`** (v1.27.0) add the keyboard-focus (skip link visible,
focused element not covered, a focus indicator), form-usability (visible label, `autocomplete`, 16px phone inputs,
a required cue), WCAG 2.5.8 target-size (axe-core `wcag22aa`), reduced-motion + layout-shift (`cls-budget`) and
first-visit consent-banner (`consent-selector`) checks — each judged by its own `fail-on-<check>` (default
`false`), never by `fail-on-structure`. Rules, limits and what was left out:
[`verify-homepage/README.md`](verify-homepage/README.md) → "UX families".

Landmark selectors resolve **first-match-wins**, so a precise selector and a gate
that catches markup regressions pull against each other — the reasoning, the
measured fleet data, and the standing call are in
[`verify-homepage/README.md`](verify-homepage/README.md) →
"Selector precision vs. catching markup regressions". Open call as of 2026-07-30;
the recommendation there is to keep scoped selectors and let the v1.8.0 advisory
carry the regression signal.

## `pull-tier` — does this deploy run need to re-pull the CMS content?

An Astro deploy job's `bun run pull` was running on **every** push (44–136 s,
measured 2026-09-21), although content changes arrive by `repository_dispatch`
incrementally and `actions/cache` had already restored the last pulled state.
`pull-tier` makes the pull conditional on evidence, never on hope:

| `decide` says **pull** when | otherwise |
| --- | --- |
| the event is a content event (`repository_dispatch`, `schedule`, `workflow_dispatch` — `force-events`) | |
| the push / PR changed a file matching `paths` (pull scripts, the transforms they import, the content schema, the lockfile, the workflow), or moved one out of them | |
| the files matching `paths` are not the ones the cached content was pulled with: an earlier push changed one and its run died before `record`, or a pull request takes back a change its last run had | |
| there is no marker, the marker is older than `max-age-days` (8) or does not say which pull inputs made the content, or the on-disk fingerprint of `count-paths` differs from the marker's (a partly evicted / clobbered cache) | **`pull=false`** — build from the cached content |
| the base commit is unknown or not in the checkout (first push, new branch, shallow clone, rewritten history), git cannot list the files, or the script faulted | |

Check out with `fetch-depth: 0`: a base commit the checkout lacks is an unknown, and an unknown pulls.

`mode: record` writes the marker after a successful pull — put it inside a path
the caller caches (`content-cache/pull-marker.json` by default). The marker holds one hash over
the files matching `paths` as git has them (mode, content, path). It names the commit too, for
whoever reads it, but nothing is decided by that: a pull request's merge commit is made anew for
every run. On a `force-events` event `record` keeps the older marker's hash: that pull may have
fetched only the changed items, so the next push still owes the full pull an input change asked for.

The changed files are read with `git diff -z` (v1.24.2): without it git prints a
non-ASCII path C-quoted, and a changed pull input with a Greek name matched no glob. And with
`--no-renames`: a file moved out of a watched path is otherwise listed by its new path alone.

**What a caller sees change after v1.33.0:** each cache pulls once more, since a marker written by
v1.33.0 does not say which pull inputs made the content. After that a run pulls where it used to
skip in two cases: a file was moved out of `paths`, or the cached content was pulled with other
inputs (the third row). `reason` says why, none fails for it, and no input is new.

```yaml
      - name: Pull tier
        id: tier
        uses: creme-ypsilon/ci-actions/pull-tier@v1
        with:
          mode: decide
          paths: |
            scripts/migrate-*.ts
            src/lib/**
            src/content.config.ts
            package.json
            bun.lock
            .github/workflows/deploy.yml
          count-paths: |
            src/content/posts
            src/content/pages

      - name: Pull latest from WP
        if: steps.tier.outputs.pull == 'true'
        run: bun run pull

      - name: Record the pull marker
        if: steps.tier.outputs.pull == 'true'
        uses: creme-ypsilon/ci-actions/pull-tier@v1
        with:
          mode: record
          count-paths: |
            src/content/posts
            src/content/pages
```

Drift is bounded twice: any content edit dispatches (incremental pull, marker
refreshed), and a weekly `schedule:` on the deploy workflow forces a full pull,
so a taxonomy edit that dispatches nothing waits at most a week. A dispatch
`client_payload` still drives the incremental product list exactly as before —
this action only decides whether the pull step runs. Pair it with skipping
`astro check` on `repository_dispatch` (no code changed) and each event does
only its half.

## `verify-signature` — was this tip signed by a listed operator key?

Anything holding a repo-scoped token can move a branch, and GitHub Free has no ruleset on a private
repository. What a token cannot do is sign with an operator's SSH key. Nor can a PAT or an OAuth token
without the `workflow` scope edit a list that lives in the workflow file — which is exactly whom the
inline list keeps out: a token holder. An SSH key with write access, a deploy key with write, or a
GitHub App installation token granted the `workflows` permission CAN push a workflow edit, so the list
stops the credential this gate exists for, not every credential. Put the step right after the checkout
and before the build, on the workflow's own branch events:

```yaml
- uses: creme-ypsilon/ci-actions/verify-signature@v1
  with:
    allowed-signers: |
      alice namespaces="git" ssh-ed25519 AAAA…
```

Keep the list inline. Read from a variable, a secret or a tracked file, it is back within reach of
the token this gate exists to stop. To retire a key, **remove its line**. A `valid-before` does not
retire it: git holds that date against the commit's own committer date, which whoever signs writes.

| Exit | Meaning |
|---|---|
| 0 | an SSH signature that verifies against a listed key; the log names the signer |
| 1 | unsigned; GPG-signed, which is what GitHub does to a merge it makes (the web button, `gh pr merge`, Dependabot); SSH-signed by a key not listed; a signature of another kind; the tip of a push that replaced history, whoever signed it (`github.event.forced`, v1.32.0); a tip that does not contain `deployed-sha`, whoever signed it |
| 2 | it could not verify: an empty list, a commit the checkout lacks, a checkout on another commit than `github.sha` (v1.32.0), a `deployed-sha` that is no full commit id or not in the checkout, a runner without `ssh-keygen -Y`, its own crash |

Every path but exit 0 fails the step: the action has no report mode. A caller still rolling it out
sets `continue-on-error: true` on the step, so the deploy carries on and the refusal stays an error
annotation on the run; deleting that line is the flip. A `pull_request` run checks out
GitHub's test merge, which nobody signed, so guard the step with `if: github.event_name != 'pull_request'`
where a deploy workflow also runs on PRs.

**Before wiring a caller:** every machine that lands on its deploy branch has `commit.gpgsign true`
and `gpg.format ssh`, and PRs are merged locally with `--no-ff`. Wired first, the next unsigned tip
stops that site's deploys. A workflow whose deploy also fires on a dispatch or a schedule grades
whatever tip the branch holds, so the branch's existing tip needs a signature too.

**What a signature does not say (v1.32.0).** It says who made a commit, not that the commit belongs on
this branch now: any commit an operator ever signed verifies — an old one, or `dev`'s signed tip
fast-forwarded onto `main` — so a token holder could still force, or fast-forward, a signed commit onto
the deploy branch. Three of those shapes are refused here: a push that replaced history
(`github.event.forced`; exit 1 whoever signed the tip — a deploy's tip must be a fast-forward of what was
there), a checkout on another commit than `github.sha` (a dispatch's `ref` input would verify one
commit and build another; exit 2, naming both), and, for a caller that passes `deployed-sha`, a tip that
does not contain the commit production serves.

**Without `deployed-sha` a refused force-push still deploys, one run later.** The refused tip stays on the
branch, and `github.event.forced` is empty on a dispatch or a schedule, and `false` on the next push. Read
the live commit first and hand it over, with `fetch-depth: 0` on the checkout:

```yaml
- name: The commit production serves
  id: live
  run: |
    sha=$(curl -fsS --max-time 20 https://www.example.com/version.txt | tr -cd '0-9a-f')
    echo "sha=${sha:-unknown}" >> "$GITHUB_OUTPUT"
- uses: creme-ypsilon/ci-actions/verify-signature@v1
  with:
    deployed-sha: ${{ steps.live.outputs.sha }}
    allowed-signers: |
      alice namespaces="git" ssh-ed25519 AAAA…
```

An empty value checks nothing, so a step that could not read the id passes a word such as `unknown`, which
is refused (exit 2). A first deploy has nothing live yet: leave the input out until then. What stays the
caller's to judge is a signed commit that does contain the live one, such as `dev`'s tip ahead of `main`.
shop-site's `deploy.yml` and portal-wp `dev`'s `deploy-kinsta.yml` (`Refuse a rollback`) carry a check of
their own against the live commit, from before this input.

**What a caller sees change after v1.33.0:** nothing until it passes `deployed-sha`.

**Self-test:** `bash verify-signature/scripts/selftest.sh` (real git and `ssh-keygen`, throwaway keys;
since v1.32.0 the force-push, `event.forced: false`, an unsigned force-push, the checkout mismatch and
the `action.yml` wiring of `EVENT_FORCED`); `verify-signature-selftest.yml` runs it and drives the real
`action.yml`.

## `latin-urls` — ASCII page-URL gate for Astro sites

Shareable **page** URLs must be ASCII: a non-ASCII path percent-encodes (breaks
WhatsApp/SMS/email link previews) and a pulled product slug outside
`[a-zA-Z0-9._-]` 404s in prod. Three audits, run **after the build step and
before wrangler**, so nothing non-ASCII reaches Cloudflare Pages through a job
that carries the step:

1. every directory under `pages-dir` (`src/pages`) is ASCII — Astro dynamic
   routes (`[slug]`, `[...path]`) are literal and allowed;
2. every page path (`.html`) under `dist` is ASCII, in the same strict set. Any other
   file fails only on what breaks its own URL: a byte that is not printable ASCII, or a
   `%`, `?` or `#`, so `_astro/logo@2x.png` passes. `uploads-exclude`
   (`/wp-content/uploads/`) is exempt, those are downloads, not page URLs;
3. every entry under `products-dir` (`src/content/products`, shop-site shape) is
   `[a-zA-Z0-9._-]` with no `%` — skipped when the directory is absent.

Each of the three may be a symlink to a directory. A symlink inside one is not followed.

`greek-urls-ok: 'true'` exempts 1 + 2 for a site whose page slugs are
deliberately Greek (author-astro); 3 still runs — a bad product slug 404s
regardless of policy.

```yaml
      - name: Build
        run: bun run astro build

      - name: Latin URLs (ASCII page-URL gate)
        uses: creme-ypsilon/ci-actions/latin-urls@v1
        # with:
        #   greek-urls-ok: 'true'   # author-astro only

      - name: Deploy to Cloudflare Pages
        uses: cloudflare/wrangler-action@…
```

Exit `0` clean · `1` a finding — the step fails, so the deploy never runs ·
`2` the gate faulted (no `dist/`, one with no file to grade, an abort) — also fails,
and says it is a fault, never a verdict. A finding's title counts every bad path; the log and the
step summary list the first 20 of each audit, then `…and N more` (v1.29.8).
The regex is the fleet's regression anchor
`[^]a-zA-Z0-9._/[-]` (literal `]` first, `-` last, no backslashes: the
backslashed form was a permanent no-op on every grep, 2026-07-31);
`latin-urls/scripts/selftest.sh` pins it by mutation, and the self-test
workflow runs it on bash 5 (ubuntu) and bash 3.2 (macos).

**What a caller sees change after v1.33.0:** an asset with an ASCII name such as `logo@2x.png` no
longer stops the deploy. Two things do that used to pass: an existing but empty `dist/` (exit `2`),
and a bad name in a `dist/`, `src/pages` or products directory that is a symlink (exit `1`).

**Why this exists (2026-09-22).** The same three audits lived in the fleet's
pre-push hook, which needed a full local `bun run build` — on the content sites
`build` = `pull && astro build && pagefind`, so every push hit the WP backend and
built twice (hook, then CI), and a hook `pull` with the backend URL unset once
wiped a worktree's gitignored content. CI is the deploy on every Astro repo: a
broken build there never reaches prod. The hook now greps the pushed tree's
`.github/workflows/*.yml` for `ci-actions/latin-urls@` and, when present, skips
its build and dist audit (keeping the instant `src/pages` audit + the secret
scan) — a repo migrates itself the moment its `deploy.yml` adopts the step, with
no window where neither side grades `dist/` (PUSH-GATE.md §14m).

## `agent-benchmark` — what public agent-readiness scanners say

Asks **ora.ai** (score 0-100, grade, four layers, top fixes) and Cloudflare's **isitagentready.com**
(level, and what the next level needs) about one site, and reports both: the second opinion next
to `seo-aeo`'s own `### Agent readiness` block, which stays what a caller promotes and blocks on.
**Report-only** — it always exits 0, and a scanner that could not look is listed as such, never as
a score. **Not air-gapped, by design:** the URL (and nothing else) goes to both services, and ora.ai
lists every scan on its public leaderboard (`ora: 'false'` for a host that must not appear). Wire
it on a **weekly schedule + manual dispatch** and upload the `json` output as an artifact to keep
the history. No npm dependency. Inputs, quotas, the 202 poll and why Lighthouse's
`agentic-browsing` category is run by hand instead: [`agent-benchmark/README.md`](agent-benchmark/README.md).

## Roadmap

- ~~`verify-homepage` — fold the per-repo `verify-homepage-t1.sh` copies into a
  shared action~~ **DONE 2026-06-29** (`verify-homepage`, `checks: links`). The
  per-repo copies can migrate to `uses: …/verify-homepage@v1` with `checks:
  links` incrementally; the per-deploy crawls still use the local copy for now.
