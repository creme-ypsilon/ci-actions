# security-baseline

Air-gapped **security gate** for the fleet — the one CI check that **blocks on
every repo** (the callers span two GitHub owners since the 2026-08 split, so this line names
none; ownership is resolved at runtime — see §First-party ownership). Rebuilt from a 2-tool script (semgrep + gitleaks) into a **tiered** gate that adds
verified-live secrets, dependency/SCA, custom WordPress & Astro/TS rules, and GitHub-Actions
supply-chain auditing — while keeping the **blocking core tiny** so a strict upgrade never
newly-blocks a currently-green repo. **No source ever leaves the runner** (see §Sovereignty for
the exact, opt-out-able egress).

## Severity model — tiny CRITICAL core, deep WARN coverage

Like `seo-aeo`, the model is **T0/T1/T2 + per-caller promotion**. Unlike `seo-aeo`, it is
**BLOCK-BY-DEFAULT** — this is the fleet's always-on gate, so turning it report-only would
silently un-enforce every repo.

| Tier | Behaviour | Checks |
|---|---|---|
| **T0 — CRITICAL** | always blocks (when `fail-on-critical`, the default) | `sast-critical` (semgrep community ERROR on the diff — *today's block, unchanged*); `secret-pattern` (gitleaks pattern on the diff — *today's block, unchanged*); `secret-verified` (trufflehog `--only-verified` on the **diff range** — NEW; a provider just authenticated it → ~zero FP) |
| **T1 — promotable WARN** | reports; a caller ELEVATES any id to CRITICAL via `critical-checks` | `sca-critical`, `sca-high` (osv-scanner); the custom **WP/PHP** rules (`wp-nonce-missing`, `wp-cap-missing`, `wp-sql-unprepared`, `wp-unserialize`, `wp-file-include`, `wp-rest-error-detail`, `wp-rest-error-detail-laundered`, `wp-weak-crypto`, `turnstile-test-key`, and since v1.34.0 `wp-sql-from-request`, `wp-code-exec`, `wp-ssrf`, `wp-tls-verify-off`); the custom **Astro/TS/RN** rules (`ts-dangerous-html`, `ts-eval`, `ts-child-process`, `ts-public-secret-leak`, `ts-ssrf`, `ts-open-redirect`, `ts-secret-in-log`, `rn-insecure-storage`, `rn-cleartext-http`); the **GitHub-Actions** rules (`gha-unpinned-action`, `gha-script-injection`, `gha-pr-target`); `dockerfile-lint`; `argv-secret` (a secret spelled into a child's argv — §argv-secret); `wp-rest-gate-case` (a REST gate that tests the route case-sensitively — §wp-rest-gate-case) |
| **T1 — hardening** (v1.30.0) | as above: WARN until a caller promotes it | `wf-no-permissions`, `wf-cancel-deploy`, `wf-ssh-keyscan`, `wf-secret-in-run`, `vendor-pin` (§Workflow hardening and vendor pins) |
| **T1 — the scanned commit configuring its scanner** (v1.32.0) | as above: WARN until a caller promotes it | `sast-suppressed` (a semgrep finding a `nosemgrep` comment on its line would have removed), `secret-suppressed` (a gitleaks finding a `gitleaks:allow` comment on its added line would have removed; since v1.34.0 also an added line with `trufflehog:ignore`), `scan-config-changed` (a `.gitleaks.toml`, `.gitleaksignore`, `.semgrepignore`, `osv-scanner.toml` or `.hadolint.yaml` added or changed in the range) — §Honest limits |
| **T2 — advisory** | reports (WARN/INFO); never promotable | `sca-moderate`/`sca-low` (INFO); `wp-unescaped-output` (syntactic XSS — too FP-heavy to promote); `wp-rest-wp-error-detail` (`WP_Error::get_error_message()` in a REST/AJAX body — usually the *intended* client message, so advisory-only); `ts-cors-wildcard`; `secrets-history` (full-history baseline — clearing needs a history rewrite, so it can **never** be a merge precondition — and what the diff's secret legs find in a commit the base already holds: trufflehog since v1.19.7, gitleaks since v1.19.8) |

The CRITICAL core is exactly what a clean repo always passes; **a failure there is always a real
defect.** Everything else is real signal but site-/dependency-/editorial-variable, so it
**surfaces as WARN** and never blocks a shared deploy. The default `critical-checks` is empty,
so **adding a new check or moving `@v1` can never newly-block a caller** — proven against all
8 repos (CRITICAL = 0 on every one).

> **`secret-verified` is the only ADDED blocking signal, and it is safe by construction.** It is
> scoped to the new commits (§What the verified probe walks), and to what the range's merges add
> themselves (§What a merge adds), so it fires only on a **newly-committed** live
> credential — never on pre-existing state — and a verified hit is a true positive (the
> credential's own provider authenticated it). It does **not** replace the gitleaks pattern floor
> (which still blocks unverifiable shapes like a private key or a dead-host DB string).

## Use it

```yaml
# .github/workflows/security-baseline.yml
name: security-baseline
on:
  pull_request:
  push: { branches: [main] }
  workflow_dispatch: {}
permissions: { contents: read }
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }       # diff scope + history secrets need git history
      - uses: creme-ypsilon/ci-actions/security-baseline@v1
        with:
          scan-scope: diff               # changed files vs base-ref
          semgrep-severity: ERROR        # community-rule block severity
          # critical-checks: 'sca-critical,wp-sql-unprepared'   # opt-in stricter, per caller
          # verified-secrets: off        # fully air-gapped runner (no provider probe)
```

The 8 existing callers pass only `scan-scope: diff` + `semgrep-severity: ERROR` — **the rebuild
keeps those working with zero edits**; the new WARN tiers ride along automatically.

## Inputs

`true` and `false` are read in any case (v1.34.0; until then a quoted `False` or `TRUE` took the other
branch in silence). A value an input does not know is named in the scanner notes and read as the
default, except `scan-scope`, where it means `full`. A scanner a run will not call is not installed:
no trufflehog under `verified-secrets: off`, no osv-scanner under `enable-sca: false`, no hadolint in a
repository that tracks no Dockerfile.

| Input | Default | Notes |
|---|---|---|
| `scan-scope` | `diff` | `diff` (changed files vs base) or `full` (whole tree). Keep `diff` — `full` re-scans vendored WP core / deps and can newly-block. |
| `base-ref` | _(auto)_ | PR base → push `event.before` (full pushed range) → `HEAD~1`. trufflehog is handed commit ids, never this ref (§What the verified probe walks). |
| `fail-on-critical` | `true` | `true` = BLOCK on any CRITICAL (T0 or a promoted T1), and FAULT when a scanner leg that could have found one could not look (§When a scanner cannot look). |
| `critical-checks` | `''` | Comma/space list of **T1** ids to elevate to CRITICAL for **this** caller. T0 ids are already critical; T2/unknown ids are reported and ignored. |
| `first-party-owners` | `''` | **Extra** owners exempt from `gha-unpinned-action`. Already exempt with no config: `actions`/`github`, the caller's own owner, and **this action's own owner**. Only needed for a *third* owner (a second org whose actions you also control). |
| `report-mode` | `false` | Onboarding escape hatch: report even T0 without blocking (loud banner). Must stay `false` for an enforcing caller. Pair with `report-mode-reason`. |
| `semgrep-config` | `p/security-audit` | Community SAST ruleset (registry id or a vendored local path for full air-gap); several are separated by commas or spaces. **`p/security-audit` holds no rule for PHP** (none of its 225 on 2026-12-23), so by default nothing in PHP blocks as `sast-critical`: the vendored WP/PHP pack grades it, and warns until promoted. Adding `p/php` blocks on PHP too; it does not know WordPress's own escaping, so rehearse it under `report-mode` first. The custom rule packs are always vendored-local. |
| `semgrep-severity` | `ERROR` | The lowest community-rule severity that blocks: `WARNING` blocks on WARNING and ERROR rules, `INFO` on all three. Until v1.34.0 it named one level, so `WARNING` ran no ERROR rule. |
| `verified-secrets` | `auto` | `auto`/`on` = trufflehog `--only-verified` (provider test-auth egress); `off` (or `false`) = air-gap mode (gitleaks pattern floor still blocks), and the way to run without trufflehog. |
| `enable-sca` | `true` | osv-scanner dependency audit (WARN; package-coordinate egress to osv.dev). `false` runs without osv-scanner. |
| `enable-secrets-history` | `true` | Full-history secret baseline (WARN). Set `false` on huge repos to save CI minutes. |
| `*-version` | _(pinned)_ | `semgrep` `1.178.0` / `gitleaks` `8.30.1` / `trufflehog` `3.95.6` / `osv` `v2.4.0` / `hadolint` `2.12.0`. Overriding one requires the matching `*-sha256` (§Pinned tools). |
| `*-sha256` | `''` | The digest of what an overridden `*-version` downloads. Empty = the pin's own digest, which applies only to the pinned version: a moved version with no digest fails the step, and so does one whose download does not match. |

## Pinned tools — checked before they are installed (v1.21.0)

Every third-party tool the gate runs is checked against a SHA-256 before it is installed, by
`scripts/install-pinned.sh`. A release download that fails in any way is tried up to 4 times, 2 s
apart (v1.32.4; no retry starts more than 300 s after the first attempt did). Before that, only
timeouts and the HTTP codes curl's `--retry` lists were retried, and a curl older than 7.71.0, which
has no `--retry-all-errors`, still retries only those. A mismatch is never retried. A mismatch, a
missing digest, a malformed input or a download that keeps failing fails that install step with
`::error title=<tool> install::…`, before the scan runs. There is no report-mode path around it: a binary that does not hash to its pin is never run. Until v1.21.0 the
release binaries were pinned by release TAG only (`curl | tar`, trufflehog's without `-f`) and
semgrep was whatever `pip install semgrep` resolved on the day, so a replaced release asset or a
compromised maintainer account ran on every caller's runner.

| Tool | Pinned in | Checked against | Installed as |
|---|---|---|---|
| gitleaks, trufflehog | `tool-pins.txt` | SHA-256 of the linux x86_64 `.tar.gz`, then the binary is extracted from it | `/usr/local/bin/<tool>` |
| osv-scanner, hadolint | `tool-pins.txt` | SHA-256 of the linux x86_64 binary | `/usr/local/bin/<tool>` |
| semgrep | `semgrep-requirements.txt` | pip `--require-hashes --only-binary :all:`: semgrep **and every package it pulls**, each pinned `==` with the hashes of its files (68 entries) | a fresh virtualenv in `$RUNNER_TEMP`, linked as `/usr/local/bin/semgrep` |
| chrome-for-testing (v1.22.0; `a11y-audit`'s) | `tool-pins.txt` | SHA-256 of `chrome-linux64.zip`, then extracted from it | `$INSTALL_DIR/chrome-linux64/` (a11y-audit: a private dir under `$RUNNER_TEMP`) |

`deps-currency` installs osv-scanner through the same script and pin. Each pin was checked three
ways on 2026-09-28 (`tool-pins.txt` says how for each): GitHub's recorded asset digest, the vendor's
checksums file (trufflehog's cosign signature and osv-scanner's SLSA provenance verified as well),
and a download hashed locally. hadolint 2.12.0 predates GitHub's asset digests (June 2025); its
asset was never replaced (`updated_at` is its 2022 upload). semgrep's manylinux x86_64 wheel matches
PyPI's digest and its PyPI publish attestation (semgrep's own release workflow). semgrep installs
into a new virtualenv so no package is taken from what the runner already had (pip checks no hash
on a package it finds installed), nothing is built from source, and its dependencies never shadow
the caller's own Python packages; the lock resolved nothing uploaded in the week before it was cut
except semgrep itself, which callers already ran, and osv.dev lists no advisory for any of the 68.

Chrome for Testing (v1.22.0) publishes no checksum or signature, so its pin is the digest of a
download, checked against the md5 Google's bucket records for the object and its generation (never
replaced since its 2026-04-28 upload), and downloaded again by every run of `a11y-audit`'s
real-install self-test. It has no action input: it is the build puppeteer-core in
`a11y-audit/package-lock.json` launches, and it moves with that lock (`a11y-audit/README.md`
§Refreshing the lockfile). The npm packages `a11y-audit`, `seo-aeo`, `form-protection` and
`verify-homepage` run are pinned by their committed lockfiles (`npm ci`, each tarball checked
against its sha512 integrity).

**Overriding a version.** Set the version and the digest of what it downloads, together:

```yaml
      - uses: creme-ypsilon/ci-actions/security-baseline@v1
        with:
          gitleaks-version: '8.30.0'
          gitleaks-sha256: '79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e'
```

A release asset's digest: `gh api repos/<owner>/<repo>/releases/tags/<tag> --jq '.assets[] |
{name, digest}'` (cross-check it against the vendor's checksums file). For `semgrep-version`,
`semgrep-sha256` is the digest of the wheel pip installs on the runner, on GitHub-hosted ubuntu the
manylinux x86_64 one: `curl -s https://pypi.org/pypi/semgrep/<v>/json | jq -r '.urls[] |
select(.filename | test("manylinux.*x86_64")) | .digests.sha256'`. Only semgrep's own line moves;
its dependencies stay the lock's, so a version they do not satisfy fails the step.

**Bumping a pin** (a release, like any change here):

1. Pick a release at least a week old: a compromised release is usually caught within days.
2. Take the asset's digest from GitHub's API and check it against the vendor's checksums file, and
   its signature or provenance where one is published. Record what was checked in `tool-pins.txt`.
3. Change the version and digest in `tool-pins.txt` and the `*-version` default in `action.yml`
   (for osv-scanner, in `deps-currency/action.yml` too). For gitleaks, also refresh
   `rules/gitleaks.toml` (v1.32.0): the body below its sentinel line is `config/gitleaks.toml` at the
   new tag, byte for byte, and the header's `source`, `gitleaks-version` and `sha256` (of that body)
   name it. `scripts/selftest-pins.sh` fails while any of them disagree.
4. semgrep: rerun the `uv pip compile` command in `semgrep-requirements.txt`'s header with the new
   version, `--exclude-newer` a week back and semgrep's own upload day in
   `--exclude-newer-package`; set `semgrep-version`'s default; check the lock's packages against
   osv.dev.
5. `bash security-baseline/scripts/selftest-pins.sh` locally (its semgrep legs need Linux x86_64),
   then the release ritual; the self-test workflow installs every pin through `action.yml`.
6. chrome-for-testing moves only with `a11y-audit`'s lock: its procedure is `a11y-audit/README.md`
   §Refreshing the lockfile.

## Promoting checks per-caller (without forking)

```yaml
with:
  fail-on-critical: 'true'
  critical-checks: 'sca-critical,wp-sql-unprepared,wp-rest-error-detail,gha-unpinned-action'
```

A caller that has eyeballed a clean run ratchets up its own gate while the shared default stays
conservative. A report-mode caller can **rehearse** a strict posture (`critical-checks` +
`fail-on-critical: false`) to see what *would* block, at zero risk. Only the **T1** ids are
promotable; the CRITICAL core is always on and cannot be disabled.

## Where to read the result — job log, annotations, step summary

Since **v1.16.0** the report is in three places, so "why did it block?" never needs a browser:

- **Job log** — the whole report, the same lines as the step summary, byte for byte:
  `gh run view <run-id> --log-failed` (or `--log`). Before v1.16.0 the log said only
  `Process completed with exit code 1`.
- **Annotations** — one per CRITICAL (a T0, or a T1 you promoted), at the end of the log:
  `::error file=<path>,line=<n>,title=security-baseline <check>::<check> <rule> at <path>:<n>`.
  `gh run view <run-id>` lists them under ANNOTATIONS; the API has them at
  `gh api repos/<owner>/<repo>/check-runs/<job-id>/annotations`. A run that does not enforce
  (`report-mode`, `fail-on-critical: false`) annotates at `::warning` instead. GitHub keeps 10 per
  step; past that, one log line counts the rest (the report lists every finding either way). A
  WARN or INFO finding is never annotated. Since v1.19.0 a scanner leg that could not look, and
  could have blocked, gets one too, listed first:
  `::error title=security-baseline could not look::<leg> could not look — <why>`.
- **Step summary** — unchanged: the same report, rendered.

A secret finding names the commit it was found in: `generic-api-key **** in commit 2bc10a3`, and
` in commit 2bc10a3` on its annotation. gitleaks reads commit patches, so its `file:line` is the line
in that commit, which under `scan-scope: full` is often not the tip's.

An SCA finding names its lockfile relative to the workspace, the repository root, which is what
`file=` means to the runner: `apps/web/package-lock.json`, in the report row and on a promoted
`sca-critical` or `sca-high` annotation alike (v1.29.7). osv-scanner prints each lockfile by its
absolute real path, and until v1.29.7 both carried it as printed,
`/home/runner/work/<repo>/<repo>/apps/web/package-lock.json`. A lockfile outside the workspace keeps
osv-scanner's path in the row and the message, and its annotation has no `file=`.

No secret value reaches any of them. The log carries the summary's own lines: gitleaks runs with
`--redact` (a finding reads `generic-api-key ****`; if gitleaks ever returned the value anyway,
`redact()` would keep first4…last4), and trufflehog's raw credential is never read — a verified
secret is detector + `file:line`. An annotation names a secret by rule id only, never by its
message. Every tool-controlled string is `safe()`-stripped and every report line starts with
code-controlled text, so a hostile path cannot reach line-start and forge a workflow command;
annotation values are escaped (`%`, CR, LF, and `:`/`,` in properties) so it cannot rewrite one.
Off Actions (a local run) the report prints once to stdout, with no annotations.

## Workflow hardening and vendor pins (v1.30.0)

`scripts/workflow-hardening.mjs` reads every tracked `.github/workflows/*.yml` on every run, and
needs no scanner. Each id is a T1 WARN.

| Check | Fires on |
|---|---|
| `wf-no-permissions` | a workflow with no top-level `permissions:`, which inherits the repository default |
| `wf-cancel-deploy` | `cancel-in-progress: true`, literally, on a workflow whose `run:` calls `rsync`, `scp`, `ssh`, `wrangler deploy` or `eas build/submit/update`: a cancel mid-transfer leaves a site half-written. A `${{ … }}` value is left alone |
| `wf-ssh-keyscan` | `ssh-keyscan` in a `run:`: pin the host key in a tracked `known_hosts` and connect with `StrictHostKeyChecking yes` |
| `wf-secret-in-run` | `${{ secrets.* }}` inside a `run:`: read it through the step's `env:` |
| `vendor-pin` | a public-CDN `<script>`/`<link>` with no `integrity`; a CDN URL in a tag or a `wp_enqueue_*`/`wp_register_*` call that `deps.json` does not record; a recorded CDN entry with no `sri`, or an enqueue whose version differs from the record; a vendored file that is missing, unlisted or does not hash to its entry |

`deps.json` is optional and takes the shape `{ "vendored": [{ "name", "dir", "files": { "<path>":
"<sha256>" } }], "cdn": [{ "name", "version", "url", "sri" }] }`; other keys are ignored. With none,
every CDN load is unrecorded. Google Fonts is left out, since its CSS differs per browser and can
carry no integrity. `wp-admin/`, `wp-includes/`, `vendor/`, `node_modules/`, `dist/`, `build/` and
`*.min.*` are not read.

**The `actions/*` and `github/*` exemption stays** (decided in v1.30.0): those owners keep their
tags, and `gha-unpinned-action` stays a promotable WARN, so `actions/checkout@v6` is per contract. A
caller who wants full SHA pins, as portal-wp does, enforces that itself.

## When a scanner cannot look — FAULT, not PASS

Since **v1.19.0** a scanner that failed is not a scanner that found nothing. Until then every
adapter read a failure as "no findings": semgrep's exit status and `errors[]` went unread, a
gitleaks run that died before writing its report parsed as `[]`, and a failed trufflehog or
osv-scanner run read as empty output. A registry outage for `p/security-audit`, a rule pack that
did not load or a gitleaks config it rejected all ended in **`PASS — no critical findings`** about
code nothing had scanned. Only "not installed" reached the report, as a note
under the same PASS.

`scripts/outcome.mjs` now answers three ways for every scanner run: it looked and found something,
it looked and found nothing, or it **could not look**:

| Scanner | Could not look |
|---|---|
| any | not installed; killed or timed out; output over the 64 MB cap; its collector crashed. A run of 10 s or more says how long it took: a registry stall leaves no other trace. |
| semgrep | exit 2 or higher, or 1 with no results (without `--error`, which this gate never passes, 1 is not "findings"); no JSON report; an `errors[]` entry at `level: "error"`: a rule or config that did not load, or semgrep's engine failing on a file (an AST builder or fatal error, which semgrep itself exits 2 for); an `.astro`, `.mts` or `.cts` file that could not be read to make its `.ts` copy (v1.34.0). A per-file `warn` (a file it could not fully parse or finish) is listed under scanner notes and is not a fault. |
| gitleaks | exit other than 0 (it runs with `--exit-code 0`); exit 0 with no report written; a report that is not a JSON array; no git history to read, checked before it runs, because outside a repository gitleaks exits 0 with `[]`; on the diff, a finding whose commit's ancestry git cannot tell (the key blocks as new; v1.19.8); on the diff, what the range's merges add that it could not read (§What a merge adds, v1.20.0); on the diff, a range whose log git cannot finish (`git log -p -U0 <base>..HEAD`, gitleaks' own, run first because gitleaks exits 0 with `[]` on it; §The scanners' own logs, v1.20.1) |
| trufflehog | exit other than 0 — it runs with `--fail-on-scan-errors`, since without it a `--since-commit` it cannot resolve exits 0 having scanned nothing; a JSON result line cut short; on the diff, no commit to stop a walk at (`git merge-base` of the base and a walk's tip failed, timed out or was killed; for a second tip, only a clean "they share no commit" walks it to its root instead), a range git cannot list (`git rev-list`), or a checkout it cannot clone, each checked before trufflehog runs; a finding whose commit's ancestry git cannot tell (the key blocks as new). With several walks the reason names the first that failed and its tip (v1.19.7), or the merge whose own changes it walked; and what the range's merges add that could not be read (§What a merge adds, v1.20.0); a walk whose log git cannot finish in the clone (trufflehog's own, run first because trufflehog exits 0 having read nothing on it; §The scanners' own logs, v1.20.1) |
| osv-scanner | exit other than 0, 1 or 128; exit 1 with no results; 128 with `Error during extraction` on stderr (a lockfile it could not parse), or with a tracked npm/composer lockfile and no `Scanned … found N packages` line (one it did not read, such as a `bun.lockb`). Otherwise 128 is nothing to audit: no lockfile, or every lockfile read and empty (v1.19.5; measured on v2.4.0) |
| hadolint | no JSON array; exit other than 0 or 1 (1 = a rule fired) |
| wp-rest-gate-case | the `git grep` for the hooks, or for the hooked callbacks' bodies, failed: an exit other than 0, or 1 with a `fatal`/`error` line on stderr (1 alone is "no match"); a PHP file it found but could not grade: unreadable, over 2 MB, or one the parser gave up on (brackets nested over 256 deep). What it did grade is still reported (v1.25.0) |
| git | the diff that lists the changed files failed: a `base-ref` or PR base that does not resolve, which gitleaks would read as an empty range and exit 0 on; `git ls-files` failed; on the diff, the search of the range for `trufflehog:ignore` comments failed (v1.34.0; its one check, `secret-suppressed`, only warns unless promoted) |

Each failure belongs to a **leg** (one scanner pass: semgrep's community, rule-pack and GitHub-Actions
runs are three legs), and a leg is judged by the checks it could have found:

- **❌ it could have blocked**: a T0 leg (semgrep community SAST, gitleaks, trufflehog on the diff,
  the changed-file list), or a T1 leg with a check this caller promoted. The five callers that
  promote `wp-rest-error-detail` fault when the WP/PHP pack does not load. Under `fail-on-critical`
  (the default) the run **FAULTs**: exit 1, the verdict `FAULT — … No verdict: a tool fault in
  security-baseline, not a finding about this repository.`, and one `::error` annotation per leg.
  Under `report-mode` or `fail-on-critical: false` it exits 0, the verdict says it would FAULT, and
  the annotation is a `::warning`. A run that also has criticals is `BLOCKED` and names the legs.
- **⚠️ its checks only warn here**: listed the same way, never a fault. `PASS` stands and says how
  many legs could not look. A T2 leg (a history baseline) can never block, so it is always this kind.

**A trufflehog walk that exits non-zero runs once more** (same sha, same arguments; v1.30.0), since
its faults have cleared on rerun while no reproduction by hand ever failed. A retry that comes back
clean is a scanner note carrying the first attempt's log, and anything the faulted attempt reported
stands. A timeout or a kill is not retried. When both fail, the fault row quotes the last 20 lines of
trufflehog's log: level, message and error only, with every value the run reported, every URL's
userinfo and every token-shaped run removed outright. A secret that is short and letters-only is not
token-shaped, so treat that quote as you would the job log.

**The rerun order on a caller with a deploy gate is the baseline first, then the deploy run.** A
consumer-side gate such as `scripts/deploy-gate.sh` refuses the deploy run until this check is green
for the sha, so rerunning the deploy first only fails again.

A fault is never counted as a finding: the tally keeps `critical: N` and adds `· could not look: N`,
and "✅ no findings across …" prints only when every leg looked. To run without a scanner, say so:
`verified-secrets: off` (trufflehog), `enable-sca: false` (osv-scanner), `enable-secrets-history:
false`. A missing binary is a fault, not an opt-out. The reason quotes the tool's own error line
after `scrub()`: URL userinfo is dropped and any 20+-character run of letters and digits is cut to
first4…last4. trufflehog's stderr is never quoted, since a live credential must not reach the log
even redacted.

Measured on the pinned tools (semgrep 1.178.0, gitleaks 8.30.1, trufflehog 3.95.6, osv-scanner
2.4.0) before release, not taken from their docs: the gitleaks and trufflehog exit-0 cases above,
and semgrep's own shapes (a registry config that will not download exits 7 with the reason in
`errors[]`; no network exits 2 with no JSON at all; its exit code follows only the last error it
recorded, which is why `errors[]` is read in full).

## What the verified probe walks

trufflehog does not scan a range. It clones `file://.` into a temp directory (it does not trust the
checkout's git config), walks `git log` there from `--branch` (from every ref without it), newest
commit date first, and stops at `--since-commit`. Measured on 3.95.6 and read in its source
(`PrepareRepo`, `normalizeConfig`, `ScanCommits`), both halves of that broke every `pull_request`
run until **v1.19.6**:

- **A ref name resolves in trufflehog's clone, not in the checkout.** actions/checkout leaves a
  pull_request run detached on GitHub's test merge (`refs/remotes/pull/N/merge`) with no local
  branch, and trufflehog's clone files every ref of the checkout under `refs/remotes/origin/`
  (`git clone -c remote.origin.fetch=+refs/*:refs/remotes/origin/*`), so `origin/main` arrives as
  `refs/remotes/origin/remotes/origin/main`. The PR base, `origin/main`, never resolved: `unable to
  resolve ref: no base refs succeeded for base: "origin/main"`. Without `--fail-on-scan-errors` that
  exits 0, so every PR run's verified probe scanned nothing from v1.3.0 to v1.18.x; with it
  (v1.19.0) every PR run FAULTed.
- **Walked from the test merge, it stops too early.** The base branch's tip comes before every PR
  commit dated earlier than it, so the walk never reached the commits of a PR behind its base.

So the probe gets commit ids (v1.19.6): `--branch` is the PR's own head
(`github.event.pull_request.head.sha`, used only when the checkout holds it; else HEAD) and
`--since-commit` is where that head left the base (`git merge-base <base> <head>`). For a linear
range the walk is exactly its commits: not the test merge, not base commits newer than the fork.
Off a pull_request the walk is HEAD back to the base.

**A range that holds a merge is walked from every segment tip (v1.19.7).** One walk holds both
parents of a merge and takes the newer first, so it reaches its stop before the other side's
commits dated earlier. It skipped the commits of a PR branch that merged its base in, dated before
the newest base commit it merged, and on a push a merged branch's commits dated before
`event.before`: a `--no-ff` merge, or a branch that merged main in and was then pushed onto it.
Replayed from GitHub's activity log and run history on the 11 callers, from each one's first run of
the gate to 2026-09-25 (652 pushes, 541 `pull_request` runs), 19 runs skipped commits: 19 of the 56
whose range held a merge, 85 skipped commits summed over those runs. Five commits that landed were
walked by no run at all (portal-mobile 1, agency-astro 2, shop-astro 2), and 18 more on
portal-wp, where the 2026-09-02 history rewrite hides whether their earlier versions were.

The range is `git rev-list --parents <base>..<head>`, and its segment tips are the head plus every
in-range parent of an in-range merge, an octopus merge's included. Each tip is walked back to where
it left the base, `git merge-base <base> <tip>`, and a tip that shares no commit with the base (an
unrelated history merged in) to its root. A walk holds one commit, and so cannot stop, until it
reaches its first merge or leaves the range, and every commit of the range sits on such a run below
some tip: together the walks cover the range whatever the commit dates. A linear range is still one
walk. Replayed on the same runs, the walks skipped no commit and walked none outside the range; they
numbered 1.10 a push and 1.03 a PR run, and at most 6 on any of the 1,407 recorded pushes still in
history (all of them, not only since adoption: 1,343 need one walk, 54 two, 7 three, 3 six).
gitleaks' `<base>..HEAD` range, the T0 pattern floor, is the same range, date cutoff included, and
since v1.19.8 its findings are judged by the same ancestry test (§Honest limits).

- **One clone.** Every walk runs on one clone of the checkout, the clone trufflehog would make of
  `file://.` on each run (same refspec), made once, without a worktree, and named with
  `--trust-local-git-config`, under which trufflehog scans the repository it is given in place.
  Nothing of the checkout's git config reaches a clone, so trusting it trusts only what `git clone`
  wrote. With no index, trufflehog's staged-changes pass reads nothing. A CI checkout has nothing
  staged; v1.19.6's per-run clone copied the checkout's index, so on a local run it also read
  staged changes, and v1.19.7 does not. The clone is named `sb-trufflehog-*`: after a scan
  trufflehog deletes a repository it read whose path starts with `$TMPDIR/trufflehog` (measured).
- **Once, and never pre-existing.** Walks that meet report the commits they share twice, so findings
  are deduplicated by commit, file, line and detector. A walk stops at a commit the base holds, but
  only once it gets there: a commit dated before its own parent, or a second merge base, can take it
  through older base commits first. Whether the base holds a finding's commit is asked of git by
  ancestry (`git merge-base --is-ancestor <commit> <base>`), not read off the range list: past a
  clock skew `git rev-list <base>..<head>` lists base commits too, since it stops walking the base's
  side once that side is dated older than everything left (measured on git 2.54: seven base commits
  dated before the fork put the fork in the list). A live key in a commit the base holds is
  `secrets-history` (WARN), never `secret-verified`; v1.19.6 would have blocked on it. One whose
  ancestry git cannot tell blocks as new, and the leg could not look.
- **What only a merge commit adds** is one more walk, of a commit built for it (§What a merge adds,
  v1.20.0). `git log -p` shows no patch for a merge, so until then a key typed into a conflict
  resolution passed both gitleaks' range and every walk.

## What a merge adds (v1.20.0)

Both secret legs read commits as `git log -p` prints them: gitleaks over `<base>..HEAD`, trufflehog
on each walk. `git log -p` prints no patch for a merge, so until v1.20.0 what only a merge commit
adds passed both: a key typed into a conflict resolution, or added while merging. Measured on
gitleaks 8.30.1 and trufflehog 3.95.6, beside a control commit both reported.

**How often it matters (measured 2026-09-26).** The 11 callers' branches and pull-request heads hold
113 merge commits; 76 of them were made after the caller adopted the gate. `git show --remerge-diff`
prints what a merge changed against git's own merge of its parents. It is non-empty for 30 of the
76, 25 of them add lines, and 17 add lines that neither parent's copy of the file holds: 673 lines
on 5 callers (agency.example 6 merges, portal-wp 5, portal-mobile 4, agency-astro 1, shop-astro
1). They are PHP, workflow, test and API-doc lines, not only lockfiles. Read by both real scanners,
the own changes of all 40 merges in the fleet's history that have any hold no finding (the
unverified trufflehog results included). So the gap had carried nothing, but it was open on one
merge in four.

**The pass.** Each merge of the range (the verified probe's range, `<base>..<head>`, less any merge the
base holds, asked by ancestry as above) is merged again from its parents, in the checkout's clone, by `git merge-tree --write-tree`: git's own merge,
conflict markers and all. An octopus merge is merged one head at a time onto the merge of those
before it, as git's octopus strategy merges. A merge whose tree differs from that is handed to both
legs as one ordinary commit, whose parent holds git's merge and whose tree is the merge's. Its patch
is what `git show --remerge-diff` prints for the merge: a line git's merge already holds, where it
holds it, is context, and neither parent's commits are read again. A key there is named as the merge's
(`… in merge <sha>'s own changes`), is new in the range, and blocks: `secret-pattern` from gitleaks,
`secret-verified` from trufflehog. gitleaks reads the pass's commits in a run of its own
(`--log-opts "<commit> ^<parent> …"`), with the clone as an alternate object directory, and
trufflehog walks each one (`--branch <commit> --since-commit <parent>`). The commits have a fixed
author, committer and date, so the same merge gives the same commit on every run. A range whose
merges add nothing runs exactly as it did before. The scanner notes say which:
`merges: the range holds 2 merges; 1 adds lines of its own, …` or `…, and none adds anything to
git's own merge of their parents`.

- **Why not `git log --remerge-diff`.** gitleaks takes it in `--log-opts` and finds the keys, but its
  diff parser stops at the `remerge CONFLICT` header line. It then names every conflicted file
  `b/<path>` (measured on 8.30.1), and path allowlists and `.gitleaksignore` entries match on that
  name. An octopus merge gets no patch at all (`Skipping remerge-diff for octopus merges`), and
  trufflehog takes no log options.
- **Why in the clone.** trufflehog resolves a commit in the repository it is given and reads no
  alternate object directory. With the pass kept in one, 3.95.6 fails with `unable to resolve
  commit: object not found`. When its `git log` dies on an object the repository lacks, it exits 0
  having read nothing, `--fail-on-scan-errors` or not. git writes into the clone whatever it lacks,
  so the pass is built there, with no inherited `GIT_ALTERNATE_OBJECT_DIRECTORIES` or
  `GIT_OBJECT_DIRECTORY` for the clone or the pass: through one, git would skip an object it could
  already see there.
- **Could not look, never a PASS.** gitleaks 8.30.1 also exits 0 with `[]` when its `git log` dies
  (`0 commits scanned`). So the pass's `git log -p` is run first where each scanner will run it: in
  the clone, and in the checkout with the clone as an alternate. A pass commit either one could not
  read is could-not-look on that leg, as is a merge git cannot merge again or a commit it cannot
  write, naming the merge and the git call. The range's own gitleaks run is left as it was.
- **GitHub's test merge is never merged again.** It is GitHub's own commit, not the author's, and
  where its result differed from git's, the parents' lines would be read as its own. On a
  pull_request run the range ends at the PR head, which leaves it out. When the walk starts from
  HEAD instead (a PR head the checkout lacks), it is skipped by name.
- **`.gitleaksignore`.** gitleaks pins a finding to the commit it read the line in, here the pass's.
  An entry pinned to one of the range's merges (`<merge>:<file>:<rule>:<line>`, the form the fleet
  uses) is handed to gitleaks pinned to the pass's commit as well, beside the rest of the file — the
  BASE commit's copy since v1.32.0, never the checkout's (§Honest limits). A global entry
  (`<file>:<rule>:<line>`) matches as before, since the file and line are the merge's.
- **Cost.** A range that holds a merge clones the checkout, under `verified-secrets: off` too, and
  runs one `git merge-tree` per merge (one per head of an octopus). Merges that add lines cost one
  more gitleaks run for all of them, and a trufflehog walk each. It needs git 2.38 or later
  (`merge-tree --write-tree`; GitHub's ubuntu-24.04 runners have 2.55). An older git is
  could-not-look on a range that holds a merge.
- **Not read:** what a merge outside the diff range added. `scan-scope: full` and the full-history
  legs (`secrets-history`) still read `git log -p` alone, so a key in an old merge's own changes is
  not in the history baseline. On 2026-09-26 no caller's history held one (above).

## The scanners' own logs (v1.20.1)

Both secret legs read commits through a `git log -p` of their own, and both exit 0 having read
nothing when it dies. Measured on the pinned binaries (2026-09-26):

- **gitleaks 8.30.1** prints `[git] fatal: …`, `0 commits scanned` and `no leaks found`, and exits 0
  with `[]` (run with `--exit-code 0`, as the gate runs it) on a `--log-opts` naming an object the
  repository lacks (`fatal: bad object`), a range one of whose blobs or trees is gone, a blob that
  does not inflate, and a partial clone whose promisor remote is gone.
- **trufflehog 3.95.6** exits 0 with `chunks: 0`, `--fail-on-scan-errors` or not, when its `git log`
  dies on a tree or blob the repository it walks lacks (`fatal: unable to read tree …`).

Until v1.20.1 the range's own reads had no guard but the changed-file list, which faults on a base
git cannot resolve. It reads the range's two ends, so a commit between them that git could not read
left gitleaks reporting that it had looked: the gitleaks leg read as clean, and under
`verified-secrets: off` so did the verdict. The trufflehog leg was covered on the checkout's side
since v1.19.7: cloning the checkout fails on an object the checkout lacks or cannot read, because
`upload-pack` reads every object and fetches none lazily. What could still go wrong was in the clone
itself, and there a walk that read nothing read as a walk that found nothing.

**The check.** Before a scanner reads the range, the same log runs in the same repository with the
same env, its output discarded (any size). An exit other than 0 is could-not-look, naming the log;
the scanner runs all the same, and what it read before git died stands. As each scanner runs it
(measured with a `git` on `PATH` that logged every call's argv and env):

| | The scanner's own log | The check |
|---|---|---|
| gitleaks, the range | `git -C . log -p -U0 <base>..HEAD`, in the checkout, with the scan's env | the same |
| trufflehog, each walk | `git -C <clone> log --patch --full-history --date=iso-strict --pretty=fuller --notes <tip>`, with git looked up on `PATH` and started with `GIT_DIR=<clone>/.git` as its only variable. It reads toward the root and stops itself at `--since-commit`. | the same over `<tip> ^<since>`. A walk to the root has no `--since-commit`, and trufflehog adds `--diff-filter=AM` to it: so does the check |

- **Why `<tip> ^<since>`.** Verbatim, trufflehog's log reads all of history on every walk, and would
  fault on an old object no walk reads. A walk is one chain of range commits from its tip until its
  first merge, read before anything the base holds can come up, and every range commit sits on such
  a chain of some walk. So a log that dies before trufflehog reaches a range commit dies on a range
  commit, which `<tip> ^<since>` reads, each patch against its parent, the parent's side included.
- **Why not something cheaper.** `git rev-list --objects <range> | git cat-file --batch-check` passes
  on two failures that blind both scanners (measured): a blob the range's first patch reads from the
  base (a file's old side), and a blob whose header inflates but whose body does not.
- **Pinned.** `selftest-pr-shape.sh` runs both real scanners behind a `git` that logs every `git
  log`, and fails unless each check has its scanner's argv and env. A `gitleaks-version` or
  `trufflehog-version` bump that changes how the scanner runs its log fails there.
- **Cost.** On portal-wp, the largest caller, over the 79 push ranges its activity log still
  resolves (2026-09-26; a median of 1 commit, at most 33), gitleaks' check took a median of 9 ms and
  at most 14 ms, beside a median of 204 ms for gitleaks' own run on the same range. The walks'
  checks took together a median of 9 ms and at most 65 ms, on a range of 6 walks; trufflehog's own
  walks of the largest ranges took 0.7 to 1.4 s. On `main~100..main` (125 commits, 1.9 MB of patch)
  they took 52 and 58 ms, beside 265 ms for gitleaks. Measured on an idle laptop (git 2.54, Apple
  silicon), where most of each is git starting up. Neither check failed on any of the 838 push
  ranges the 11 callers' activity logs still resolve.
- **Not checked:** `scan-scope: full`'s gitleaks run, which reads all of history under the T0 check,
  and the full-history legs (`secrets-history`, which only warn). No caller runs `scan-scope: full`
  (2026-09-26). The merge pass's commits were checked from v1.20.0 (§What a merge adds).
- **A partial clone cannot be scanned by trufflehog.** A checkout made with `filter: blob:none`
  lacks blobs it fetches lazily, and `upload-pack` does not fetch them, even with the promisor
  remote reachable (measured on git 2.54). Cloning it fails, so the trufflehog leg is could-not-look
  on every run (since v1.19.7). No caller checks out a partial clone (2026-09-26).

## Sovereignty — honest egress enumeration

The gate's selling point is air-gapped, EU-runner-safe operation. To be precise rather than
overclaim "zero egress": **your repository source NEVER leaves the runner.** What *does* leave,
and how to remove it:

| Egress | What is sent | Remove it by |
|---|---|---|
| semgrep's hashed lock from PyPI, release downloads (gitleaks/trufflehog/osv/hadolint), each checked against a pinned SHA-256 | nothing of yours — fetching the tools at install | mirror the tools on a self-hosted runner |
| semgrep `p/security-audit` registry fetch | rule **definitions** (no code) | set `semgrep-config` to a vendored local path |
| **custom rule packs** (`rules/*.yaml`) | nothing — **vendored-local, zero fetch** | — (already offline) |
| trufflehog `--only-verified` | a **test-auth** to the credential's OWN provider (only when a candidate secret is found) | `verified-secrets: off` |
| osv-scanner | package **coordinates** (`name@version`) to osv.dev — never your lockfile body | (offline OSV DB — roadmap) |
| gitleaks / hadolint | nothing — self-contained binaries | — |

`SEMGREP_SEND_METRICS=off` + `--metrics=off` + `--disable-version-check`: no telemetry, no
update pings. trufflehog runs `--no-update`.

## Custom rule packs (vendored semgrep)

`rules/wp-php.yaml`, `rules/astro-ts.yaml`, `rules/gha.yaml` model the real vuln classes the
community pack barely covers. Each rule is `severity: WARNING` (never blocks at the ERROR cut),
carries a stable `metadata.checkId`, and is **FP-disciplined** against the real fleet:

- **WP/PHP** rules exclude committed `wp-admin/`/`wp-includes/`/`vendor/`/`*.phar`, require request
  data to reach a sink directly (low FP), and treat a guard call (`check_admin_referer`,
  `current_user_can`) in **any** position (statement, `if`, `||`) as present.
  `wp-sql-unprepared` reads a query's text wherever the call holds it, concatenated or with a second
  argument too since v1.34.0, and lets pass what `prepare()` could not bind or need not: a table name,
  an integer, a value already escaped. Since v1.34.0 the pack also follows request data, through
  variables of one function, into the text of a `$wpdb` query (`wp-sql-from-request`, a table name
  included), into a command or code sink (`wp-code-exec`) and into the origin of a server-side request
  (`wp-ssrf`; a fixed host with a request-built path or query is silent, and so is `wp_safe_remote_*`),
  and flags TLS verification switched off (`wp-tls-verify-off`).
- **Astro/TS** rules match only **request/props-derived** / non-constant operands — a fixed-origin
  `fetch`, `createSecureStore()` do not fire. `child_process` is receiver-constrained so `RegExp.exec`
  doesn't false-fire. The `PUBLIC_*_SITE_KEY` (a Turnstile *site* key is public by design) is excluded.
  `turnstile-test-key` knows the keys Cloudflare publishes for tests since v1.34.0, and leaves test
  files alone, where such a key belongs.
  semgrep reads no `.astro`, `.mts` or `.cts` file, even one named on its command line, so until
  v1.34.0 no rule here had graded one. Each is now scanned as a `.ts` copy: for `.astro` that is its
  frontmatter and its `<script>` bodies, on their own lines. The template is not graded (§Honest limits).
  A full scan copies what semgrep's own walk would read: nothing under `tests/`, `build/`, `dist/` and the
  rest of its default list, or, where the repository has a `.semgrepignore`, nothing that file names.
  A rule's own path filter sees a copy's file name alone, not its directories.
- **GHA** rules audit the fleet's own CI: a third-party `uses:` not SHA-pinned, `github.event.*`
  in a `run:` block, the `pull_request_target` trigger. An action ref may carry **subdirectory
  segments** (`gradle/actions/setup-gradle@v4` is one action, not two path components); the
  original pattern stopped at `owner/repo@`, so every three-segment ref was **invisible** — a false
  NEGATIVE that silently unflagged a genuine mutable-tag third-party action in
  `portal-mobile`. Fixed; the `actions/*` and `github/*` exemptions now cover their
  three-segment forms too (`github/codeql-action/analyze@v3`).

### First-party ownership (why the rule flags your own actions, and what removes them)

`rules/gha.yaml` is **static YAML evaluated by semgrep** — no inputs, no env, no workflow context —
so it cannot know whose actions these are, and it flags the caller's own shared actions along with
everything else. Hard-coding an owner into the rule is not an option: it becomes a lie the day that
owner changes. So ownership is decided at **runtime** by `scripts/firstparty.mjs`, which drops
`gha-unpinned-action` findings whose `uses:` ref belongs to the union of:

1. the **caller's** owner (`github.repository`),
2. **this action's own** owner (`github.action_repository`),
3. any owners named in **`first-party-owners`**.

Clause 2 is what survives an ownership split. On 2026-08-02..04 eleven repos moved from `mvalasis`
into the org `creme-ypsilon` while `mvalasis/ci-actions` stayed put — deriving "first-party" from
the caller alone would report all 32 `mvalasis/ci-actions/<action>@v1` refs on those six callers as
unpinned third-party actions. Owner comparison is lowercased. `github.action_repository` is **empty**
for a local `./` invocation (this repo's own smoke job): empty owners are dropped rather than
admitted as an `''`-owner that would match everything. Every uncertain branch — unrecoverable ref,
unparseable owner, empty owner set — **keeps** the finding: a spurious warning is a nuisance, a
silently dropped supply-chain finding defeats the rule.

The packs already surface **real findings** the old gate missed — e.g. exception detail leaked in
store-headless REST 500s (`wp-rest-error-detail`), a request-derived `fetch` in shop-site's
newsletter route (`ts-ssrf`), and the fleet's unpinned `webfactory/ssh-agent` / `wrangler-action`
/ `pnpm/action-setup` — joined in v1.10.0 by `gradle/actions/setup-gradle@v4` in
`portal-mobile`, which the pre-v1.10.0 two-segment pattern could not see at all
(`gha-unpinned-action`) — all as **WARN**. A 2026-06-30 dataflow re-audit of
portal-wp found two **laundered** CWE-209 leaks the plain accessor-grep called clean —
`array_merge($payload, $err->get_error_data())` normalized into a REST 502 (flight-confirm), and a
provider `error_description` reflected via `add_query_arg`/`wp_safe_redirect` on the public `/login/`
page — now caught by **`wp-rest-error-detail-laundered`** (see §Honest limits for the four shapes).

## argv-secret — a secret spelled into a child's argv

A `-H` / `--header` whose **value expands a variable named like** `TOKEN`, `SECRET`, `KEY` or `PASS`
(a substring, any case): `$VAR`, `${VAR}`, a Python f-string `{VAR}`, a GitHub Actions
`${{ secrets.X }}`, a JS template `${…}`, or `"Name: " + VAR`. argv is world-readable — `ps` and
`/proc/<pid>/cmdline` show it to every process on the machine (on a runner: the caller's other steps
and every action they use), and an argv-logging wrapper first on `PATH` records it verbatim. No green
run shows it. The fix is always the same: hand curl the header from a mode-600 file (`-H @file`),
the shape `a11y-audit` (v1.15.1) and `linkcheck` (v1.15.2) moved to.

- **What it grades.** Shell (`.sh`/`.bash`/`.zsh`, or an extensionless file by its shebang), Python,
  and the JS/TS a build or CI step runs (`.mjs`/`.cjs`/`.js`/`.ts`) — on the **diff** (the whole tree
  under `scan-scope: full`), like the rule packs. `.github` YAML (workflows, local composite actions)
  on **every run**, like `gha.yaml`: a workflow is rarely edited, so a diff-only pass would never
  report a leak that predates the check. Not prose (a README's `curl` example is a one-off on a
  person's own machine, not a script re-running under whatever `PATH` it inherits), not UI
  components, not vendored or minified code, and not `selftest*` / `fixtures/` corpora, which must
  spell the banned form to test it (unlike the rule packs' fixtures, which the self-scan grades on
  purpose — §Self-test — a hit on one proves nothing: the end-to-end leg of `selftest.mjs` is this
  check's proof that it runs through `scan.mjs`). Only tracked files are read; a tree it cannot
  list or a file it cannot read is a scanner note, never a silent clean.
- **One matcher, two gates.** `scripts/argv-secret.mjs` is also rule 4 of this repo's own lint
  (`.github/scripts/lint-entrypoint-output.mjs`, over the action entrypoints here), which imports it.
- **Waive a non-secret, with a reason:** `# lint-allow-argv-secret: <why this is not a secret>`
  (`//` in JS) on the flagged line or the line above; a bare pragma does not count. The known false
  positive is a value that merely looks like a secret — `$CACHE_KEY`, an idempotency key.
- **Not seen** (stated, not implied): a header built on an earlier line and passed as `-H "$hdr"`
  (that is dataflow); `.format()` / `%` formatting; other argv spellings (`-u user:$PASS`,
  `-d token=…`, a query string, `--api-token $T`); a secret held in a variable not named like one
  (`$AUTH`). A trailing `#` comment on a code line is scanned, so it can fire.
- **Measured before it shipped (2026-09-25),** over every caller's tree and full history and this
  repo's: every hit on non-fixture code was a real secret in argv — the WAF token in shell arrays,
  Python argv lists and workflow `--header` flags, and a workflow expanding `${{ secrets.* }}` inside
  a `-H` — and nothing else fired.
- **Promote** it with `critical-checks: argv-secret` once a run is clean.

## wp-rest-gate-case — a REST gate a re-cased route walks past

WordPress matches a request to its REST route **case-insensitively**.
`WP_REST_Server::match_request_to_handler()` narrows the routes by namespace with a case-sensitive
prefix test, falls back to every route when none matches, then runs
`preg_match('@^' . $route . '$@i', $path)`. So `/wp-json/My-Plugin/v1/x` and
`?rest_route=/MY-PLUGIN/v1/x` both reach the handler registered as `my-plugin/v1/x`. A plugin that
guards its namespace in a `rest_pre_dispatch`, `rest_request_before_callbacks` or
`rest_authentication_errors` filter by testing the route case-sensitively reads "not our namespace"
and lets the re-cased request through to the handler, past its secret or login check (CWE-178). The
fleet shipped it twice: a CF7 proxy gate, then a second plugin's namespace gate.

- **What it flags.** Inside a function hooked to one of those three filters (`add_filter` or
  `add_action`, a plugin-boilerplate loader's `->add_filter`, a closure, an arrow function, an
  `[$this, 'm']` / `'Class::m'` / first-class callable), a case-sensitive comparison of a
  route-derived string with anything that may hold letters. Route-derived: `$request->get_route()`,
  `$_SERVER['REQUEST_URI']` / `['PATH_INFO']`, anything subscripted or fetched by `'rest_route'`, and
  a variable assigned from one. Comparisons: `===` `==` `!==` `!=`, `str_starts_with` /
  `str_ends_with` / `str_contains`, `strpos` / `strstr` / `strcmp` / `strncmp`, `substr_compare`
  without its case-insensitive flag, `in_array` / `array_search` / `array_key_exists`, `preg_match`
  without `/i`, `switch` / `match`. One level of helper is followed. A lower-cased route compared
  with a literal holding capitals is reported too: it never matches, so that gate never applies.
- **What it leaves alone.** A route passed through a case fold: `strtolower`, `mb_strtolower`,
  `wc_strtolower`, `sanitize_key`, `sanitize_title`, or `strtoupper` / `mb_convert_case` (only the
  first five make a literal with capitals dead code); a case-insensitive comparator (`stripos`, `stristr`,
  `strcasecmp`, a `/i` regex or one starting `(?i)`, `substr_compare` with a literal `true`); a value
  with no letters (`'/'`, `''`, `rest_get_url_prefix()`,
  `wp-json`, a prefix core's rewrite already matches case-sensitively); and a test that **fails
  closed**, whose match exempts (`if (match) return $result;`) or whose mismatch denies
  (`if (!match) return new WP_Error(…)`, or `$result = new WP_Error(…); return $result;`), so a
  re-cased route is refused rather than let through. A shape whose direction cannot be read (a
  ternary, an assignment, any other reassignment of what the branch returns) is reported.
- **The fix.** Lower-case the route before the test:
  `str_starts_with( strtolower( $request->get_route() ), '/my-plugin/' )`. Prefer
  `$request->get_route()` to `REQUEST_URI`, which has bypasses lower-casing does not close (a
  `?rest_route=` request never contains `/wp-json/`). Better still, check in each route's
  `permission_callback`, which runs only for the route it guards.
- **Waive one, with a reason:** `// lint-allow-wp-rest-gate-case: <why>` on the flagged line or in
  the comment lines directly above it; a bare pragma does not count.
- **What it grades.** Tracked PHP outside WP core, `vendor/`, WooCommerce, `node_modules/` and test
  or fixture corpora. A gate's registration, body and helper can sit in three files, so the tree is
  searched (`git grep`) on every run that touches PHP. On the **diff** a finding is kept when any of
  those files changed; a diff with no PHP in it grades nothing. A search that fails could not look,
  and so does a file it found but could not grade (unreadable, over 2 MB, brackets nested over 256
  deep): that FAULTs once the check is promoted. A callback it cannot resolve to a body is a scanner
  note.
- **Not seen** (stated, not implied): a callback or a hook name held in a variable, or a
  named-argument registration; a route kept in an object property or an array element
  (`$ctx['route']`); `$wp->request`; a helper more than one call deep, one called on another object
  (`$this->router->is_ours()`), or one whose name more than three functions share; a route test
  inside a `permission_callback`; `isset($map[$route])` and `$map[$route] ?? …`. A regex built at run
  time, a case-insensitive flag held in a variable, and a case-folding wrapper not listed above are
  graded as case-sensitive, so they can fire.
- **Measured before it shipped (2026-10-05)** over every caller's tracked PHP: no false positive;
  the CF7 gate's `stripos` fix and a JWT plugin's gate stay silent. All 1,666 PHP files of three
  WordPress trees parse, in under a second together, and an adversarial review's pathological
  inputs (unbalanced and deeply nested brackets, one gate registered thousands of times) each finish
  in under 2 s.
- **Promote** it with `critical-checks: wp-rest-gate-case` once a run is clean.

## Honest limits

- **The scanned commit no longer configures its scanner (v1.32.0).** Until v1.31.0 every gitleaks run
  took its configuration from the tree under test, so the commit that added a key could add, in the
  same push, what silenced it. Measured on gitleaks 8.30.1 (`cmd/root.go`, `detect/`): without
  `--config` it loads a `.gitleaks.toml` found in its `--source` directory, and an `[allowlist]` there
  took 2 findings to 0, exit 0, `[]`; it ALWAYS adds `<source>/.gitleaksignore` to whatever
  `--gitleaks-ignore-path` names (the flag's file, then the source's, every entry honoured — the flag
  replaces nothing), so a 3-field entry (`<file>:<rule>:<line>`, no sha needed) committed in the range
  did the same, flag or no flag; and a `gitleaks:allow` comment on the added line took 1 finding to 0.
  Now every gitleaks run gets `--config rules/gitleaks.toml`, gitleaks' own default rules vendored whole
  (held to `gitleaks-version` by `selftest-pins.sh`: the header's version and the body's sha256);
  `--gitleaks-ignore-path`, a file of the run's holding the BASE commit's `.gitleaksignore` — what the
  base already waived — and the run's own entries (§What a merge adds); and `--source`, an EMPTY
  directory of the run's with `GIT_DIR` naming the checkout's repository, so the `git log` gitleaks runs
  is this repository's and nothing of the checkout's is beside it. The range's runs also pass
  `--ignore-gitleaks-allow`, and a finding whose line carries the comment is `secret-suppressed`, a T1
  WARN naming the rule it would have silenced, its commit and its redacted value. semgrep's `nosemgrep`
  comment was the same hole: every semgrep leg runs with `--disable-nosem`, under which a finding the
  comment covers is kept instead of removed — and since semgrep 1.178.0 marks nothing in its JSON (no
  `extra.is_ignored`), the files the results name that say `nosem` are scanned once more without the
  flag, and a finding that control run lacks is the one the comment covers: emitted as `sast-suppressed`,
  a T1 WARN naming the rule. A control run that could not look, or skipped one of those files, leaves
  the leg at fault and its findings under their own id, never silent. Both halves are the pinned
  semgrep's, pinned on the runner's real one by `selftest-nosem.sh`. A `.gitleaks.toml`,
  `.gitleaksignore`, `.semgrepignore` or `osv-scanner.toml` the range adds or changes is
  `scan-config-changed` (T1 WARN, one per file, CWE-693). So a waiver is a merge behind, by design: it
  takes hold once it is in the base, and the run whose range adds it reports the finding beside the
  WARN. Honoured on purpose: the base's
  `.gitleaksignore`; the `gitleaks:allow` comment on the history leg, and on a run with no base
  (`scan-scope: full`), which also honours the checkout's own ignore file, as gitleaks would, and says
  so in the scanner notes. Still read from the checkout: `osv-scanner.toml` and `.hadolint.yaml` (their legs are WARN-tier, and
  a change to either is flagged), and `.semgrepignore` under `scan-scope: full` alone: a diff run names
  each file to semgrep, which then ignores that list. trufflehog drops a key on a line that says
  `trufflehog:ignore` and has no flag to stop it, so an added line that says so is `secret-suppressed`
  too (v1.34.0). The fleet on 2026-11-04: no checkout root
  holds a `.gitleaks.toml`; `gitleaks:allow` appears in agency.example (one test file) and portal-mobile
  (docs), `.gitleaksignore` in ci-actions, shop-astro, portal-wp `dev` (39 entries) and
  portal-mobile — all in their bases, so no diff run newly reports one.
- **gitleaks' range lists base commits past a clock skew; what it finds there is history (v1.19.8).**
  `--log-opts <base>..HEAD` is `git log`'s range, and git stops walking the base's side once that
  side is dated older than everything left on the head's, so it can list commits the base holds.
  Measured on git 2.54: seven main commits dated before the fork put the fork and the root in the
  range (six do not, and a commit-graph changes nothing), and gitleaks 8.30.1 reported a token
  already in the fork beside the PR's own, which blocked as `secret-pattern` until v1.19.8. Now each
  finding's commit is asked of git, `git merge-base --is-ancestor <commit> <base>`, the test the
  verified probe uses (§What the verified probe walks): one the base holds is `secrets-history`
  (WARN), and a scanner note says why; one git cannot answer for blocks as new, and the leg could
  not look; one with no commit counts as new. The range is unchanged, so gitleaks still reads those
  base commits, and `scan-scope: full`, which has no base, grades as before. The changed-file list
  that every other diff-scoped leg grades is `git diff <base>...HEAD`, trees compared at the merge
  base, which git finds whatever the dates (on the same fixture it lists the PR's file alone).
  Replayed over every range the callers recorded to 2026-09-26 (1,757 branch updates in GitHub's
  activity log and 85 `pull_request` ranges, 1,490 of them still in history), git's list held no
  base commit: the cutoff has not yet reached a caller.
- **Until v1.24.2 a changed file with a non-ASCII name was never graded on a diff run.** The
  changed-file list read `git diff --name-only` without `-z`, and git's default `core.quotePath`
  prints a path holding a non-ASCII byte C-quoted (`"app/\317\203….php"`): the extension tests and
  `fs.existsSync` dropped it, so semgrep community SAST, the rule packs, hadolint and argv-secret
  never saw a Greek-named file, and the run passed. hadolint's full-tree `git ls-files` dropped a
  Dockerfile under a Greek directory the same way. Every git path listing in `scan.mjs` now reads
  `-z`; a full-scope semgrep run, which walks `.` itself, was never affected.
- **An `.astro` template is not graded (v1.34.0).** Its expressions are not TypeScript, so `set:html={…}`
  and a request value printed in the markup are nobody's finding here. A changed file in a language no
  pack reads (`.vue`, `.cs`, `.swift`, …) is counted by extension in the scanner notes: a PASS says
  nothing about it.
- **A malicious package is `sca-critical` (v1.34.0).** An advisory whose id starts `MAL-` says the
  package itself is malware and carries no CVSS score, so it used to be graded as high.
- **No reachability.** OSS semgrep + osv-scanner are syntactic / present-in-tree; there is no
  dataflow-reachability (a Pro/cloud feature, air-gap-forbidden). A dep CVE means "present", not
  "exploitable" — the report says so.
- **WordPress.org plugin CVEs are out of scope.** osv.dev does not index WP plugin versions;
  catching those needs WPScan/Patchstack (paid + plugin-inventory egress). SCA covers
  composer/npm/pnpm/bun transitive deps only.
- **Intraprocedural taint.** A request value laundered through a helper in **another file** is a
  documented false-negative (semgrep OSS taint is intraprocedural). The inline `wp-rest-error-detail`
  rule fires only when the accessor is *inline* in the sink body (`WP_REST_Response`,
  `rest_ensure_response`, `wp_send_json`/`_error`/`_success`, `wp_die()`). The **laundered** CWE-209
  shapes — detail routed through an intermediate object/array/redirect *within a function* before the
  sink, which the inline grep reports "clean" — are now caught by the separate
  **`wp-rest-error-detail-laundered`** id (T1, promotable; **not** auto-promoted with
  `wp-rest-error-detail`, so a strict caller opts in once verified): (a) a `WP_Error::get_error_data()`
  value flowing (semgrep **taint** mode, through `array_merge`/an intermediate var) into a response;
  (b) a debug-labeled array key (`detail`/`debug`/`trace`/`sql`/…) set to a raw accessor
  (`$e->getMessage()`, `$wpdb->last_error`, `$wpe->get_error_message()`); (c) a `get_error_message()` /
  exception accessor interpolated into a `wp_safe_redirect()`/`wp_redirect()`/`add_query_arg()` URL;
  (d) `new WP_Error('code', $body['error_description'] ?? $body['error'])` wrapping unsanitized
  upstream/provider text. Admin-gated handlers (`current_user_can` in-function) are exempt, and the
  in-sink case is left to the inline rule (no double-report). FP discipline (proven against the
  fleet, 2026-06-30): (b) matches only clearly-DEBUG keys — a plain `'error'`/`'message'` key is
  **not** matched (it is the dominant idiom and usually the intended client string; ~70 of 98 raw
  hits), and `error_log()`/`trigger_error()` builders are excluded. Residual FP: a labeled detail
  passed to a **custom-named** logger (`my_plugin_log(['detail' => …])`) still fires — obvious on
  review, WARN-only. Still **not** covered (genuine FNs): cross-*file* laundering, a bare
  `return new WP_Error('code', $e->getMessage())` whose message is a plain accessor (not the
  upstream-body fallback shape), and `echo` of exception HTML.
- **Reserved checkIds (defined, not yet emitted by a scanner):** `secret-worktree` (a working-tree
  gitignored-`.env` scan — primarily a *local* pre-push concern; in CI the gitignored file isn't
  checked out), `license-denied`, `lockfile-integrity`, `iac-misconfig`. They are wired into the
  tier engine so a future collector emits them with no engine change. **SBOM is deliberately
  deferred** — generating one with no diff/attestation consumer is write-only theatre.
- **The live-probe class is a separate gate.** Turnstile/server-reject end-to-end checks need a
  live HTTP probe of the deployed site → the proposed `form-protection` action, NOT this
  air-gapped static scan. `turnstile-test-key` here only catches a literal test key in *source*.
- **Could-not-look is only as honest as each tool's exit status.** A scanner that exits cleanly
  after quietly skipping part of its work still reads as having looked: osv-scanner passing over a
  `bun.lockb` beside a lockfile it can read (it exits 0 or 1 on the readable one and says nothing
  of the other), trufflehog unable to reach a provider for one candidate (it reports it
  unverified, which `--only-verified` drops), and semgrep's per-file parse failures, which are
  listed but not faulted. A lockfile osv-scanner cannot parse is no longer one of them: beside a
  readable lockfile it exits 127, and alone it exits 128 with `Error during extraction`, both could
  not look (v1.19.5). A lockfile it skips (under `node_modules`, or a path `.gitignore` covers even
  when tracked) goes unaudited; as the only lockfile, and outside `node_modules`, it reads as could
  not look.
- **First-party exemption is by OWNER, not by ref.** `gha-unpinned-action` trusts *every* action
  under a first-party owner at *whatever* tag it is pinned to — not just `ci-actions`. That is the
  deliberate trade for the fleet's floating-`@v1` policy (the whole point of `@v1` is that it
  moves), and it is the one place v1.10.0 made the gate weaker rather than stronger: a compromised
  action published under one of your own owners is not caught here. Keep the set as small as the
  fleet actually needs — the two derived owners cover it today, and `first-party-owners` exists for
  a third account you control, not as a general silencer.

## Self-test

- `node scripts/selftest.mjs` — offline tier-engine test (block-by-default, never-newly-block,
  promotion, T2-not-promotable, report-mode, redaction) **plus** first-party owner resolution, the
  `gha-unpinned-action` post-filter, and the `rules/gha.yaml` `uses:` regex — the last read **live
  out of the rule file**, so the three-segment behaviour is provable on a machine with no semgrep
  installed (CI still runs the real `semgrep --test`). It also asserts the ownership **wiring**
  (`scan.mjs`'s three clauses + the `action.yml` env) against those files' source, because
  `firstparty.mjs` can be perfect while the CLI feeds it the caller's owner alone — which is the
  2026-08 bug restored, with every unit assertion still green. The regression guard.
  Its **end-to-end** leg runs the real `scan.mjs` as a process against stub scanners on a two-commit
  fixture repo: a gitleaks that ignores `--redact` and a trufflehog whose `Raw` carries the value,
  both planting values minted at run time. It asserts the job log carries the whole report byte for
  byte, one annotation per CRITICAL (none for a WARN), no 8-character run of a planted value in the
  log, the summary or stderr, `--redact` on every gitleaks call, a local run printing once with no
  commands (stdout a socket, as node's child_process gives it — the case that crashed the old
  `/dev/stdout` fallback on Linux), report-mode annotating as `::warning`, and an unwritable summary
  still reaching the log under the caller's exit setting. 19 targeted mutants each turn it red.
  Its **Greek-path** case (v1.24.2) commits a PHP file, a script and a Dockerfile under Greek names,
  asserts first that git prints them C-quoted without `-z` (else the case is vacuous), then that on
  a diff run semgrep's community and rule-pack runs and hadolint are each handed them (stubs that log
  their argv) and argv-secret reports the script, and that hadolint's full-tree listing finds the
  Dockerfile. 3 targeted mutants each turn it red.
  Its **argv-secret** leg asserts that every shape the fleet shipped fires and the `-H @file` fix,
  comment lines and a reasoned pragma do not; the file selection (languages, the always-on `.github`
  pass, the skipped corpora); and, end to end, an untouched workflow reported on a diff run, an
  untouched script only under full scope, a selftest fixture never, and a promoted finding
  annotating `header ← variable` with no value. 20 targeted mutants each turn it red.
  Its **wp-rest-gate-case** leg (v1.25.0) grades the three fixtures in `rules/selftest/rest-gate-case/`
  (the two shipped shapes; every spelling of a case-sensitive route test; lower-cased,
  case-insensitive, letter-free, fail-closed and waived gates, silent) and a gate split over three
  files. End to end, on a repo of its own: a re-registered gate whose body the diff never touched is
  reported, an untouched one only under full scope, a test file never; a promoted finding blocks with
  one `::error` each; a refused `git grep`, or one exiting 1 with a `fatal` line, FAULTs once promoted
  and is listed before; a refused body search still reports what it graded; a hooked file over 2 MB
  FAULTs once promoted; and a diff with no PHP is never searched. It also pins each shape the
  pre-release review found mis-graded, and bounds the pathological inputs' run time; and the
  Greek-path case above commits a Greek-named gate it must report on a diff and a full run (its own
  `git grep` reads `-z`; without it the gate was dropped and the run passed). 26 targeted mutants
  each turn it red.
  Its **could-not-look** legs (v1.19.0) feed `outcome.mjs` canned scanner processes (every exit code,
  signal and report shape in §When a scanner cannot look, both ways) and pin every rule pack's
  `metadata.checkId` to its leg. End to end, on a stub set where every scanner is clean (asserted
  first, so no FAULT can pass for the wrong reason), each case breaks one scanner: semgrep exiting 2
  on a registry outage, gitleaks exiting 1 without a report, a rule pack that does not load
  (unpromoted and promoted), trufflehog exiting 1, osv-scanner exiting 128, 1 and 127, semgrep not
  installed, an unresolvable diff base, a collector that crashes and a scanner killed by a signal.
  Each asserts the note, the verdict and the exit under `fail-on-critical`, `report-mode` and
  `fail-on-critical: false` as it applies, and that a value in a tool's error text never reaches an
  output whole (trufflehog's, not even redacted). 52 targeted mutants each turn it red. Since
  v1.19.5 the unit legs also feed osv-scanner exit 128 with each stderr v2.4.0 prints (an
  extraction error, with and without a listed lockfile and beside one read empty; no `Scanned` line
  beside a listed lockfile; `found 0 packages` and `found 1 package`), and a second fixture
  repository tracks a truncated `web/package-lock.json` plus one force-added under `node_modules`:
  exit 128 with the extraction error notes it and PASS stands, and FAULTs once `sca-critical` is
  promoted; with no `Scanned` line it names `web/package-lock.json` alone, since `node_modules` stays
  out of the list; read and empty, it is nothing to audit. 17 targeted mutants each turn it red.
  Its **pull_request** leg (v1.19.6) builds the checkout actions/checkout leaves a PR on: detached
  on a test merge, no local branch, a PR commit dated before main's tip, and origin/main moved on
  after the merge. Its trufflehog stub behaves as 3.95.6 does: it clones the repository it is given
  with trufflehog's refspec, or under `--trust-local-git-config` reads it in place, resolves there,
  walks `git log` and stops at the base. Controls first: v1.19.5's `--since-commit origin/main`
  exits 1; origin/main's tip as a sha resolves (the clone carries every ref) and stops the walk
  before any commit; a walk from the test merge looks but never reaches the PR commit. Then the run,
  with the env of the faulting runs: PASS, and the walk is exactly the PR's commit, handed over as
  `--branch <PR head> --since-commit <fork point>`. A PR head the checkout lacks is a scanner note
  and a walk from HEAD, an unresolvable base is could-not-look before trufflehog runs, and
  `action.yml` must wire `PR_HEAD_SHA`. 9 targeted mutants each turn it red.
  Since v1.19.7 it also asserts one walk and no note for a linear range, on a clone named with
  `--trust-local-git-config` and gone afterwards, and adds seven ranges that hold a merge, each behind
  a control that reproduces v1.19.6's walk (or git's own behaviour) on the stub. They are: a PR that
  merged its base in (one PR commit older than the base commit it merged, one newer, so two walks
  meet); a push of a `--no-ff` merge whose branch commit is older than `event.before`; a commit dated
  before its own parent, which takes a walk through a base commit; an unrelated history merged in;
  a key on the file and line of a pre-existing one a walk meets first; a pushed octopus merge whose
  branch commit adds two keys; and seven base commits dated before the fork, which make git's own
  `rev-list <base>..<head>` list the fork. Each commit adds a `.live` file the stub reports as a
  verified key. It asserts the walks cover exactly the range; every walk's argv; one finding for a
  commit two walks share and two for two keys in one commit; a base commit's key a WARN never a
  block, judged by ancestry; the unrelated side walked to its root; the note; full scope's verified
  key a WARN. Could-not-look is asserted for a range git cannot list, a clone it cannot make, a
  second tip whose base git cannot find or whose git is killed, a head sharing no commit with the
  base, an ancestry check git cannot answer (the key blocks as new) and one walk of several (named;
  a failed walk keeps its findings, and the walks after it run). The stub also deletes a repository
  it read under `$TMPDIR/trufflehog*`, as trufflehog does. An independent test-critic's 14 mutants
  of the first draft left 10 surviving, and its fixtures broke two of the claims: a killed `git
  merge-base` read as "no common commit", and the range list taken as the test of "pre-existing".
  Both are fixed, and each survivor now has a test. 40 of 42 targeted mutants of `scan.mjs`, the
  stub and the fixtures, the reviewer's included, turn it red. The other two are equivalent: a clone
  with a worktree, and a clone without trufflehog's refspec (every walk's tip and stop is an
  ancestor of HEAD).
  Its **clock-skew** leg (v1.19.8) runs the gitleaks leg through a stub that is 8.30.1 as its source
  reads: `git log -p -U0` over `--log-opts` split on spaces, each added line holding a minted key
  reported with its commit, file and line. The fixture is the measured shape: a fork that adds a
  key, a PR commit with or without one, seven main commits dated before the fork, the PR merging main
  in. Controls first: `git rev-list <base>..<head>` lists the fork and the root, which the base holds,
  and the stub's range reads the fork's key beside the PR's. Then, on a push and on a pull_request
  checkout: the PR's key blocks with one annotation and the fork's is `secrets-history` with the
  note; a range whose only key the base holds is PASS; with the history baseline on, the fork's key
  is reported once; a git that cannot answer the ancestry check leaves both keys blocking and the
  leg could not look, naming the check; `--log-opts` is still `<base>..HEAD`; and `scan-scope: full`
  asks nothing and grades as before. The end-to-end fixture's gitleaks finding now names HEAD, since
  git cannot place a minted commit. 13 new assertions; 13 targeted mutants each turn it red, and
  every new assertion goes red under at least one.
  Its (U) leg (v1.20.0) covers what a merge commit adds, on the clock-skew leg's gitleaks stub, which
  also reads the `--gitleaks-ignore-path` file AND the `--source` directory's own `.gitleaksignore`,
  additively, as 8.30.1 does (so only an empty `--source` keeps the checkout's copy out), honours a
  `gitleaks:allow` comment unless `--ignore-gitleaks-allow`, runs its `git log` in `--source` (`GIT_DIR`
  is what makes an empty one read the repository), carries no line text in its report, and exits 0 with
  `[]` when that log dies (v1.32.0). The fixture is a
  push of a merge whose conflict resolution keeps a key its base held and adds one, and which adds a
  file; the control is the range's own gitleaks run, which reads neither of the merge's keys. It asserts
  the range's run as before plus one run of the pass commit, checked against a reference computation
  of it; BLOCKED on the merge's two keys and the topic's, each named where it was added, never the
  base's, with no leg that could not look; trufflehog's walk of the same commit graded
  `secret-verified`; the note; nothing written to the checkout; and the same under
  `verified-secrets: off`. Then an ignore entry of the BASE's pinned to the merge (a base that moved on
  to waive it, as origin/main after a reviewer waived what the PR's report showed), its control pinned
  to another commit, and the checkout's own file pinning the merge, which is not read (v1.32.0); a
  merge that adds nothing (the runs exactly as without the pass); an octopus (its last head's key read
  once, in its own commit); a PR that merged its base in, walked from its head and, with a test merge
  that is not git's own, from HEAD; an inherited alternate object directory, with trufflehog reading
  only the clone; a merge the base holds, listed past a clock skew (seven base commits dated before
  the fork), never read; and could-not-look for a merge git cannot merge again, a commit it cannot
  write, a log that dies in the clone and in the checkout, a failed gitleaks run of the pass, and the
  pass's walk. 25 assertions; each of 36 targeted mutants of `scan.mjs` turns it red. A 37th, the
  trufflehog dedup key taken from the pass commit instead of its merge, proved equivalent (no walk
  reports a merge commit, which `git log -p` prints no patch for), and that line keeps the code it had.
  Its **scanners' own logs** leg (v1.20.1) feeds `outcome.mjs` git's own answers (an object the
  repository lacks, one that does not inflate, a git killed, timed out or not found), then builds a
  range whose middle commit adds a blob that later leaves the object store, while the head commit,
  whose own patch needs that blob, adds a key. Controls first: `git log -p` of the range dies there
  while the changed-file list does not; the gitleaks stub (8.30.1 as measured) exits 0 with `[]`;
  a trufflehog stub that runs 3.95.6's own log, with `GIT_DIR` alone, exits 0 having walked
  nothing. Then, end to end: a clone that lacks the blob (a `git` on `PATH` takes it out after
  cloning) is could-not-look on trufflehog's leg, naming the walk's log, while gitleaks on the whole
  checkout still blocks, and an inherited alternate that holds the blob changes nothing, since
  trufflehog's git is given `GIT_DIR` alone; a checkout that lacks it is could-not-look on the
  gitleaks leg, naming its log, gitleaks still runs, and with the verified probe on, cloning it
  fails too; there an alternate that holds the blob is read by gitleaks' git and the check alike, so
  the key blocks and nothing faults. An object only the history below the range reads, lost from
  the clone, is no fault; a log longer than `run()`'s 64 MB buffer is read to its end; one walk of
  several whose log git cannot finish is named, and a walk to the root is read with
  `--diff-filter=AM`. It adds 17 assertions. Of 24 targeted mutants of `scan.mjs` and `outcome.mjs`,
  22 turn it red, and each assertion goes red under at least one of them, or, for the fixture's own
  controls, under one of 3 mutants of the stubs and the fixture. The other two are equivalent: `-U0`
  implies `-p`, so a gitleaks log without `-p` reads the same, and a pass walk checked a second time
  costs only time. v1.20.0's `scan.mjs` fails 6 of them, and on the checkout that lacks a range
  object, with the verified probe off, it says PASS.
  Its **lockfile-location** leg (v1.29.7) unit-tests `repoRelative()`: an absolute osv path under
  the workspace and a path relative to a sub-directory read repository-relative; a path outside it
  (a sibling sharing its prefix included), the workspace itself and none read `''`. It holds the
  function to `deps-currency`'s copy case for case, and an annotation with no `file` to naming
  `source` in its message. End to end, a stub osv-scanner prints two CVSS 9.8 advisories by absolute
  real path, one lockfile in the workspace and one outside it, with `sca-critical` promoted and
  `GITHUB_WORKSPACE` handed over through a symlink: the row and `file=` read
  `apps/web/package-lock.json`; the outside lockfile keeps osv's path in the row and the message,
  with no `file=`; a local run (no `GITHUB_WORKSPACE`) reads the same row. v1.29.5's `scan.mjs` fails
  4 of the 5 end-to-end checks (the fifth pins the outside row, unchanged); 9 targeted mutants each turn it red, and
  each new check goes red under at least one.
  Its **scan-configuration** legs (v1.32.0) hold what §Honest limits' first bullet says, on the stub
  above (8.30.1 as measured); each case first runs a control on the stub as `scan.mjs` ran gitleaks
  until v1.31.0 — the range's own `.gitleaksignore` read and the key gone, the same with
  `--gitleaks-ignore-path` naming an empty file and `--source` the checkout (the flag alone leaves the
  hole open, which is why `--source` must be empty), the `gitleaks:allow` comment honoured — so no case
  passes for the wrong reason. (X): a range that adds a key and, in the same
  commit, a `.gitleaksignore` entry for it, an allow-all `.gitleaks.toml`, a `.semgrepignore` and an
  `osv-scanner.toml`. The key BLOCKS; every gitleaks run carries `--config`, the vendored rules, and
  `--gitleaks-ignore-path`, a file of the run's outside the checkout, handed over empty since the base
  has no ignore file; the run's `--source` is an empty directory outside the checkout, `GIT_DIR` the
  checkout's `.git` and `GIT_WORK_TREE` that directory; the four files are `scan-config-changed` WARNs
  naming the file, and promoted they block with one `::error file=<f>` each; no planted value reaches
  the log or stderr. (X-b) a waiver the base holds stands: its line silent, the other key BLOCKS, the
  file handed over is the base's, and the note names the base and its entry count. (X-c) the range
  widening that waiver changes nothing for the run: the key still BLOCKS and the file is a WARN. (X-d)
  `scan-scope: full` honours the checkout's own file, says so, still runs with the vendored config and
  emits no `scan-config-changed`. (X-e) a `gitleaks:allow` comment on an added line: the range's run
  passes `--ignore-gitleaks-allow`, the commented key is `secret-suppressed` naming `secret-pattern
  generic-api-key`, its redacted value and its commit, and the bare one BLOCKS; promoted, the
  suppression blocks too, annotated `secret-suppressed generic-api-key at allowed.txt:1`; under
  `scan-scope: full` no flag, the comment honoured, the bare key alone. (Y) semgrep: every leg runs with
  `--disable-nosem`, and the community leg once more without it over exactly the file that says `nosem`;
  a result that control run lacks is `sast-suppressed`, naming `sast-critical` and the rule, never
  `sast-critical`, while the one sharing its line and the one sharing its rule BLOCK; promoted, the
  suppression blocks and annotates by the rule; a control run that could not look, or skipped the file,
  marks nothing and faults the leg naming it, the three findings standing under their own id; a fixture
  with no `nosem` text gets no control run. (Z) a base that fell back to `HEAD~1` is said: on a
  push whose `event.before` is the all-zero sha (a new branch), or one the checkout lacks (after a
  force-push), the scanner notes name the fallback and why, and a given base is never said to be one.
  The unit legs pin `rules/gha.yaml`'s widened `gha-script-injection` regex live out of the rule file
  (`github.head_ref`, `github.event.inputs.*` and `github.event.client_payload.*` flagged; `github.sha`,
  `github.event_name`, a PR number and an `env:` read not), that the three ids are claimed by the right
  legs (`sast-suppressed` by every semgrep leg, `secret-suppressed` by the gitleaks range leg and never
  the history leg, `scan-config-changed` by its own; all T1), and that the worst-case step summary,
  every emittable id at `safe()`'s caps, renders under 900,000 bytes (829,130 at 13 rows a group; at 15
  it no longer fits). 37 new checks. 34 targeted mutants of `scan.mjs`, `tiers.mjs`,
  `outcome.mjs`, `rules/gha.yaml`, the stub and the fixture each turn it red — the vendored `--config`
  dropped; the base's ignore file replaced by an empty one, or by the checkout's own; `--source` dropped;
  `GIT_DIR` and `GIT_WORK_TREE` not set; `--disable-nosem` dropped; `is_ignored` never read; the control
  run dropped, run with the flag too, or its answer never marked; the `nosem` gate inverted; the result
  key short of its rule, or of its position; a control run that could not look, or skipped the file, passed
  over; the scan-config collector unwired; the `HEAD~1` note dropped, or said of a given base too;
  `pinnedToMerges` reading the checkout's file; 15 rows a group; `--ignore-gitleaks-allow` dropped;
  `allowCommented` always false; the comment honoured on the range too; `redact` returning the value;
  `sast-suppressed` unclaimed
  by the community leg; `scan-config-changed` missing from `CHECKS`; the rule's regex as before v1.32.0,
  matching `github.` alone, matching everything, or without the title and body shapes; its tier T2; the
  stub not reading the source's ignore file, reading none at all, or ignoring the comment — and every new
  check goes red under at least one. `selftest-pins.sh` holds `rules/gitleaks.toml` to the
  pin (the header's version and source URL, the body's sha256 below the sentinel, at least 200
  `[[rules]]`): 5 targeted mutants of the file each turn it red.
- `node scripts/selftest-scope.mjs` (v1.34.0) — what each scanner is handed: which files, under which
  flags, in which batches, and that a finding in a staged copy comes back under its own file and line;
  what `needs.mjs` tells the install step; the reading of every input. The pure modules first, then the
  real `scan.mjs` over throwaway repositories with stub scanners that log their argv.
- `bash scripts/selftest-semgrep.sh` (v1.34.0) — the same asked of the real pinned semgrep: a finding in
  an `.astro` file's code and in a `.mts` file, a file whose name starts with a dash, a severity floor
  that keeps the levels above it, a query with 20,000 characters before its variable, and a full scan
  whose copies follow semgrep's own walk, with and without a `.semgrepignore`. The runner runs it; no network.
- `bash scripts/selftest-rules.sh` — `semgrep --test` over every rule pack (each bad fixture
  fires, each good fixture stays silent).
- `bash scripts/selftest-nosem.sh` (v1.32.0) — the semgrep behaviour `sast-suppressed` rests on, on the
  REAL pinned semgrep: a one-rule config over a two-line file, scanned with `--disable-nosem` (two
  results: the `nosemgrep`'d line kept beside the other) and without it (the control: one result; the
  comment removed the other) — the two runs `scan.mjs` makes, in that order. Whether the JSON marks the
  kept result is printed, not asserted: 1.178.0 writes no `extra.is_ignored`, which is why the control
  run exists (the first cut of v1.32.0 asserted the field, and was red on the runner). `selftest.mjs`
  stubs semgrep, so only this run can say a semgrep bump still keeps and removes that way. The self-test
  workflow runs it after `selftest-rules.sh`; locally it needs a semgrep on `PATH` (or `SEMGREP_BIN`).
- `bash scripts/selftest-pr-shape.sh` — the shapes this repo's own pushes never produce, scanned
  with the REAL trufflehog and gitleaks: `--only-verified` is swapped for an offline pass that prints
  unverified results, and per-run minted tokens in every commit show what was read. Five shapes: the
  pull_request checkout; a PR that merged its base in, with one commit dated before the base commit
  it merged (v1.19.7); a push of a merge whose branch commit is dated before `event.before`
  (v1.19.7); a push of an octopus merge of three such branches (v1.19.7); gitleaks' range past a
  clock skew, as a push and as a pull_request (v1.19.8). Each walk shape fails unless the walks
  reach every commit of the range and none of the base's, and every failure is reported before it
  exits. It pins the walk on every `trufflehog-version` bump. v1.19.5's `scan.mjs` fails it, and so
  do the two near-misses (a walk from the test merge, and a walk without `--branch`). v1.19.6's
  fails the three merge shapes. So do the mutants that walk from the head alone, skip the head's
  walk, keep two parents of an octopus, walk a tip to its root, drop `--since-commit`, name the
  clone `trufflehog-*` or drop the note. The skew shape fails unless the PR's key is
  `secret-pattern` and the fork's `secrets-history` with the note, and its controls fail when git or
  gitleaks stop reading the fork into the range, since the shape would then test nothing: it pins
  the range on every `gitleaks-version` bump. v1.19.7's `scan.mjs` fails it, and so do the mutants
  that drop the note, ask ancestry of HEAD or read every finding as held; a fixture without the
  skew fails its controls.
  Since v1.20.0 it also scans what merges add, with both real scanners: a push of a merge whose
  conflict resolution keeps main's key and adds one, and which adds a file; a PR that merged its base in with a key in the resolution; an octopus that adds a file; and a merge the
  base holds, listed past a clock skew. Each fails unless gitleaks reports exactly the keys the
  range added, each merge's named as its own, and trufflehog walks them, neither reading a key the
  base held. v1.19.8's `scan.mjs` fails 12 of their checks. Each of 9 targeted mutants run on them
  fails at least one, among them a pass run without its parent excluded (it reads git's own merge as
  a root commit) and a pass over a merge the base holds.
  Since v1.20.1, with the REAL gitleaks too: a clone that lacks a range object (the real trufflehog
  reads nothing there and exits 0; the walk's log is could-not-look), a checkout that does (the real
  gitleaks reads nothing and exits 0 with `[]`; its log is could-not-look, and cloning the checkout
  fails), each behind a control on the real binary, and a `git` on `PATH` that logs every `git log`
  both scanners and both checks run: each check must have its scanner's argv (trufflehog's with its
  walk's `^<since>`) and env (trufflehog's `GIT_DIR` alone). v1.20.0's `scan.mjs` fails all three,
  and so do 6 targeted mutants: a gitleaks log without a patch, a walk's log handed the scan's env,
  read to the root, started by name without `PATH`, without `--notes`, and a walk to the root
  without `--diff-filter=AM`. Only this pin sees the one without `--notes`. Since v1.32.0 gitleaks' two
  log lines must come from the scan's own empty `--source` (an absolute path, never `.`) with `GIT_DIR`
  and `GIT_WORK_TREE` in the env: a `scan.mjs` that let gitleaks read the checkout's own
  `.gitleaksignore` again fails here, on the real binary.

- `bash scripts/selftest-pins.sh` (v1.21.0) — the installer and its pins. Offline: each pin in
  `tool-pins.txt` is well-formed and equals its `*-version` default here and in
  `deps-currency/action.yml`, semgrep's default equals the lock's, every `*-sha256` defaults to
  empty (so a moved version never borrows the pinned digest), the lock pins every package `==`
  with hashes and allows wheels only, and no `action.yml` or workflow downloads a release,
  pip-installs, pipes `curl` into a shell or `tar`, or npm-installs a package at anything but an
  exact version. Also offline (v1.32.4), the real `curl` against a local server: a download that
  fails once (618, 404, a connection cut halfway) is retried and installs, a retry that gets another
  file is refused, one that always fails stops after 4 attempts, and a `curl` without
  `--retry-all-errors` still installs.
  Against the real assets: each pin installs an ELF executable (never the archive
  it came in); the digest of another asset, a version moved without a digest (nothing downloaded,
  as a logging `curl` stub proves, behind a control), a malformed digest or version, a release
  that does not exist and an unknown tool each exit 1 with their own message and install nothing,
  leaving a binary already in place as it was; a moved version with its right digest, and the pin
  spelled `sha256:<HEX>`, install. On Linux x86_64 (CI) the semgrep legs: a moved version with no
  digest is refused before a venv exists, another wheel's digest is refused by pip and links
  nothing, the lock installs a semgrep that runs, and the override path installs. 20 targeted
  mutants of the installer, the pins, the lock and the three `action.yml` files each turn it red
  (the semgrep path's three on a Linux runner); one, the archive installed in place of its binary,
  survived until the ELF check was added.
  Since v1.22.0 the offline legs also hold the npm side: no `action.yml` or workflow runs a local
  `npm install`; every committed `package-lock.json` gives each package a registry tarball and a
  sha512 integrity and agrees with its `package.json`, whose dependencies are exact; `a11y-audit`
  installs through `scripts/install.sh` (`npm ci --ignore-scripts` on its lock, Chrome for Testing
  through the installer with no `PIN_*` from the job); `audit.sh`'s token-scope note names the
  pa11y and pa11y-ci the lock installs; every `osv-scanner.toml` ignore gives a reason and expires
  within 100 days; chrome-for-testing's pin is well-formed. 24 targeted mutants each turn them red.
  `lint.yml` runs the offline legs on every push and PR, since they read files well outside
  `security-baseline/`. chrome-for-testing's real download, a wrong digest refused and its build
  checked against the lock are `a11y-audit`'s real-install self-test.
  The workflow's `pinned-installs` job first runs the action itself with a wrong
  `gitleaks-sha256` on a fresh runner and asserts the step failed after semgrep was installed and
  before any gitleaks was; `self-scan-smoke` installs every pin through `action.yml`.

All of these run in CI (`.github/workflows/security-baseline-selftest.yml`) plus a report-mode self-scan,
after which the same job runs `scan.mjs` over this repo with the real scanners the action just
installed, in both scopes, and fails if any leg could not look: the one place real scanner output,
not a stub's, goes through `outcome.mjs` before a release. Both of those runs are a push of this
repo's linear history; the pull_request, merge and clock-skew shapes are `selftest-pr-shape.sh`'s.

The self-scan (`scan-scope: full`) covers this repo's whole tree, the rule fixtures included,
and should report **critical: 0**. The fixtures' T1/T2 findings are expected: they are the
only run of the real vendored packs through `scan.mjs` (`selftest-rules.sh` calls semgrep
directly), so they are left in, not excluded. Three waivers keep the T0 count at zero, and
each is scoped to named findings:

- `rules/selftest/astro-ts.ts` carries a `nosemgrep` for the community `react-insecure-request`
  rule on its cleartext-`fetch` fixture line only. The pack's own rule still fires there.
- `linkcheck/scripts/sitemap-urls.py` carries one for `use-defused-xml` on its `xml` imports.
  That rule flags the import itself and cannot see the parse under it, which refuses any
  DOCTYPE before ElementTree runs (linkcheck v1.16.1).
- The repo-root `.gitleaksignore` pins two historical gitleaks lookalikes to the commits that
  added them. In full scope the T0 gitleaks leg reads all of history, where reshaping a file
  cannot reach.

Under `--disable-nosem` (v1.32.0) the two `nosemgrep` waivers surface in the self-scan as
`sast-suppressed` WARNs naming the rule each suppresses — expected, like the fixtures' T1/T2
findings, and the one shape a waiver now takes. The `.gitleaksignore` is read as the checkout's own
because the self-scan is `scan-scope: full`, which has no base; on a diff run the base's copy is.

A new critical in the self-scan is therefore a real one.

## Implementation

`scripts/tiers.mjs` — pure, network-free tier engine (the `CHECKS` map is the single source of
truth; unit-tested by `selftest.mjs`). `scripts/firstparty.mjs` — pure first-party owner resolution
and the `gha-unpinned-action` post-filter (see §First-party ownership); kept out of `tiers.mjs`
because it is an ownership question, not a severity one. `scripts/argv-secret.mjs` — the pure
`argv-secret` matcher and file selection, shared with the repo lint; `scripts/js-scrub.mjs` — the
JavaScript comment/literal scrubber it and the lint run (both moved out of the lint in v1.17.0, so a
change to either is a release). `scripts/rest-gate-case.mjs` — the pure `wp-rest-gate-case` matcher:
a small PHP tokenizer, the callbacks hooked to the REST filters, one level of helper; `scan.mjs`
finds and reads the files. `scripts/outcome.mjs` — pure classification of each finished
scanner process (looked, or could not look and why) and the map of legs to the checks each can emit
(§When a scanner cannot look). `scripts/inputs.mjs` — one reading of every input, shared by `scan.mjs` and
`scripts/needs.mjs`, which tells the install step which optional scanners this run calls.
`scripts/targets.mjs` — pure file selection: what is a Dockerfile, a name safe to hand a scanner, the
batches, the `.ts` copy of a file semgrep would skip, the lines a `trufflehog:ignore` covers.
`scripts/scan.mjs` — CLI: resolves the diff base, runs the
scanners, normalizes their output into `{checkId, rule, file, line, msg}` findings, tiers + promotes
via the engine, renders a per-check report to `GITHUB_STEP_SUMMARY` and the job log, annotates each
CRITICAL (`annotations()` in `tiers.mjs`), exits non-zero under `fail-on-critical` only on a
CRITICAL or on a FAULT. Zero npm dependencies (pure Node 22). `scripts/install-pinned.sh` installs
the tools, each checked against a pinned SHA-256 first (`tool-pins.txt`; semgrep's is the hashed
lock `semgrep-requirements.txt`) — §Pinned tools.
