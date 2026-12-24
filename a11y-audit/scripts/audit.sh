#!/usr/bin/env bash
# a11y-audit: WCAG audit of live URLs via pa11y-ci (axe + HTML_CodeSniffer).
# Report-mode by default; FAIL_ON_VIOLATIONS=true makes it BLOCK.
# VERIFY_TOKEN (optional) → X-Verify-Source header, to clear a WAF/CF bot-challenge.
set -uo pipefail

# ---- crash guard — armed before EVERY other statement ---------------------
# A fault in this SCRIPT or in pa11y-ci is a fault in the GATE, not WCAG debt on
# the caller's page. It is reported as such and exits under the caller's own
# `fail-on-violations` setting, so our bug never newly-BLOCKS a report-mode
# caller — the report-mode-first rule the JS entrypoints already follow.
#
# WHY `trap … EXIT` AND NOT `trap … ERR`. Measured, not assumed:
#   * `set -u` (line 5) aborts the shell on an unbound variable with status 1
#     even though errexit is off — and it does NOT fire the ERR trap, only EXIT.
#     An unbound variable is the single most likely fault in this script, so an
#     ERR trap would miss precisely the class it was written for.
#   * With errexit off, ERR fires on every non-zero command while the script
#     carries on regardless — including the deliberate `grep -q` probes below —
#     so an ERR trap would also report crashes that never happened.
# EXIT fires exactly once, on every path, and can rewrite the status. It is the
# only hook that is both complete and non-spurious here.
#
# ORDER AND ENV-IMMUNITY, both the hard way. The first draft of this guard sat
# below the config block and read the script's own `$FAIL_ON_VIOLATIONS` — and a
# behavioural test injecting an unbound variable into that block walked straight
# past it: an abort ABOVE the `trap` line never reaches the handler, and a handler
# that dereferences a not-yet-assigned variable would re-abort inside itself under
# `set -u`. So the guard is armed on the first executable line, and every value it
# needs is read as `${VAR:-default}` from the ENVIRONMENT, never from a script
# variable that may not be assigned yet. That is the same rule, for the same
# reason, as render-check.mjs reading `process.env` instead of its TDZ consts.
#
# The sentinel separates a deliberate verdict from an abort: every intentional
# exit goes through `finish`, which sets it. Anything reaching the trap without it
# aborted early.
#
# The /dev/stdout fallback serves local runs only: Actions always sets
# GITHUB_STEP_SUMMARY. The notes then print on stdout, their one copy there (pa11y-ci's
# per-URL results reach the log on their own), and note() swallows a failed append, so
# where /dev/stdout will not open (ENXIO on Linux when stdout is a socket) a local run
# loses only the notes, never the results or the exit code. Kept on purpose (README,
# v1.19.3).
# lint-allow-stdio-path: the notes' one local copy, and a failed append is swallowed
summary="${GITHUB_STEP_SUMMARY:-/dev/stdout}"
# `|| true`: the crash reporter runs THROUGH note, so note must never be the thing
# that fails while reporting that something failed (an unwritable summary sink is
# itself one of the faults worth reporting). The stderr mirror in report_fault is
# what guarantees the diagnostic survives that case.
note() { printf '%s\n' "$*" >>"$summary" 2>/dev/null || true; }

verdict_reached=0
# The private work dir (created below the config block). Assigned HERE, before
# the trap, for the same reason as verdict_reached: on_exit reads it on every
# path, and a name bash imported from the environment must never reach its rm -rf.
workdir=""
finish() { verdict_reached=1; exit "$1"; }
# `true` in any case enforces: when only the exact word did, `True` was report-only and nothing said so.
enforcing() { case "${FAIL_ON_VIOLATIONS:-false}" in [Tt][Rr][Uu][Ee]) return 0 ;; esac; return 1; }

# The audited page's own text reaches the log, and the runner reads a workflow command (`::error::`,
# `::add-mask::`) wherever a line starts with one, leading spaces or not. Between these two it reads
# none until it sees the token again, which is random and new each time.
resume_word=""
commands_off() {
  [ "${GITHUB_ACTIONS:-}" = "true" ] || return 0
  resume_word=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  if [ "${#resume_word}" -ne 32 ]; then resume_word=""; crash "no random bytes from /dev/urandom, so page text could not be kept from issuing workflow commands. No page was audited."; fi
  printf '::stop-commands::%s\n' "$resume_word"
}
commands_on() {   # the leading newline: the output before it may not end in one
  [ -n "$resume_word" ] || return 0
  printf '\n::%s::\n' "$resume_word"
  resume_word=""
}

report_fault() {   # $1 = one-line reason
  note ""
  note "- ❌ **a11y-audit crashed** — the GATE faulted. This is not a verdict on the page."
  note "  - $1"
  if enforcing; then
    note "  - \`fail-on-violations: true\` → exiting **1** (conservative for an enforcing caller)."
  else
    note "  - \`fail-on-violations: false\` → exiting **0** — a tool fault must not newly-block a report-mode caller."
  fi
  # Mirror to stderr: if the summary sink is what broke, this is the only copy.
  printf 'a11y-audit crashed: %s\n' "$1" >&2
}

# Report a tool fault and exit under the caller's enforcement setting.
crash() {
  report_fault "$1"
  if enforcing; then finish 1; else finish 0; fi
}

on_exit() {
  rc=$?
  commands_on
  # The work dir holds the pa11y-ci config, which carries the token, so it goes on EVERY path: verdict, crash, abort. `|| true`: the tail
  # of this script runs under errexit, and a failed rm must not replace $rc.
  if [ -n "${workdir:-}" ]; then rm -rf "$workdir" 2>/dev/null || true; fi
  # A verdict was reached — pass its status through untouched.
  if [ "$verdict_reached" -eq 1 ]; then exit "$rc"; fi
  report_fault "unexpected exit $rc before any verdict was reached (unbound variable under \`set -u\`, an errexit abort, or a fatal signal)"
  if enforcing; then exit 1; fi
  exit 0
}
trap on_exit EXIT

STANDARD="${STANDARD:-WCAG2AA}"
RUNNER="${RUNNER:-axe htmlcs}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Neither true nor false stays report-only, and the run says so. %q keeps the value on one line.
fov_unread=""
case "${FAIL_ON_VIOLATIONS:-false}" in
  [Tt][Rr][Uu][Ee]|[Ff][Aa][Ll][Ss][Ee]) ;;
  *) fov_unread="fail-on-violations is neither true nor false ($(printf '%q' "$FAIL_ON_VIOLATIONS")), so this run is report-only"
     printf 'a11y-audit: %s\n' "$fov_unread" >&2 ;;
esac
MAX_URLS="${MAX_URLS:-25}"
GRADE_BEHIND_DIALOG="${GRADE_BEHIND_DIALOG:-report}"
case "$GRADE_BEHIND_DIALOG" in report|block|off) ;; *) crash "grade-behind-dialog must be report, block or off, got $(printf '%q' "$GRADE_BEHIND_DIALOG"). No page was audited." ;; esac
# A whole number, or nothing is audited. The URL list is cut at it below, and until
# v1.29.10 the cut was `head -n`: a value head could not read emptied the list, which
# then reported a clean skip, so an enforcing caller went green on an audit that never
# ran. %q keeps a newline in the value from starting a line of its own in the log.
case "$MAX_URLS" in ''|*[!0-9]*) crash "max-urls must be a whole number, got $(printf '%q' "$MAX_URLS"). No page was audited." ;; esac

# Everything this script writes goes in a private dir: the URL lists, the pa11y-ci
# configs (which carry the token) and pa11y-ci's log.
# mktemp -d makes it 0700 and on_exit removes it. Before v1.15.1 the config and
# the log were fixed /tmp paths, written under the default umask (world-readable)
# and never removed. The explicit template is what makes macOS honour $TMPDIR;
# a bare `mktemp -d` there ignores it.
workdir=$(mktemp -d "${TMPDIR:-/tmp}/a11y-audit.XXXXXX") || crash "mktemp -d failed, so there is no private work dir for the pa11y-ci config, which carries the token. No page was audited."

# `export -n` keeps the token out of the environment pa11y-ci, Chromium and their npm
# dependencies inherit; the shell variable survives it. A job-level VERIFY_HOMEPAGE_TOKEN,
# the name the expander reads, goes the same way: only the `verify-token` input counts here.
export -n VERIFY_TOKEN
unset VERIFY_HOMEPAGE_TOKEN

# max-urls 0 audits nothing, so it reads no sitemap either.
case "$MAX_URLS" in *[!0]*) ;; *) SITEMAP_URL="" URLS="" ;; esac

# The sitemap, through the repo's one expander: it follows redirects hop by hop with the token on
# the sitemap's own host only, reads indexes, and refuses hostile XML. The token is in that one
# process's environment, never an argv. LINKCHECK_HOST would widen the token's hosts.
: > "$workdir/sitemap-urls.txt"
sitemap_unread=0
if [ -n "${SITEMAP_URL:-}" ]; then
  ( unset LINKCHECK_HOST
    VERIFY_HOMEPAGE_TOKEN="${VERIFY_TOKEN:-}" python3 "$here/../../linkcheck/scripts/sitemap-urls.py" "$SITEMAP_URL" \
  ) > "$workdir/sitemap-urls.txt" 2> "$workdir/sitemap-log.txt"
  sitemap_rc=$?
  if [ -s "$workdir/sitemap-log.txt" ]; then
    commands_off
    sed 's/^/sitemap: /' "$workdir/sitemap-log.txt"
    commands_on
  fi
  sitemap_unread=$(grep -c '^WARN: ' "$workdir/sitemap-log.txt")
  if [ "$sitemap_rc" -ne 0 ]; then
    crash "the sitemap expander exited $sitemap_rc (python3 missing, or a fault in it; its output is in the log). No page was audited."
  fi
  # A sitemap that was asked for and gave nothing is a fault, beside explicit urls too:
  # read as "no URLs to audit" it passed an enforcing caller with no page audited.
  if ! grep -q . "$workdir/sitemap-urls.txt"; then
    if [ "$sitemap_unread" -gt 0 ]; then
      crash "\`sitemap-url\` gave no page to audit: $sitemap_unread sitemap file(s) could not be read (each is named in the log, with the reason). No page was audited."
    fi
    crash "\`sitemap-url\` gave no page to audit: it was read, and lists none. No page was audited."
  fi
fi

# The explicit urls first, then the sitemap's, each once, cut at max-urls, so a sitemap never crowds
# out a URL the caller named. To YAML a `# note` inside a `urls: |` block is text: it is dropped, to the
# end of its line. Every reader reads to the end: a runner ignores SIGPIPE, and one that
# stops early leaves "Broken pipe" in the caller's log (v1.29.10).
printf '%s\n' "${URLS:-}" | sed -E 's/(^|[[:space:]])#.*//' | tr '[:space:]' '\n' | cat - "$workdir/sitemap-urls.txt" | awk 'NF && !seen[$0]++' > "$workdir/all-urls.txt"
awk -v cap="$MAX_URLS" 'NR <= cap + 0' "$workdir/all-urls.txt" > "$workdir/urls.txt"
total=$(awk 'END { print NR }' "$workdir/all-urls.txt")
count=$(awk 'END { print NR }' "$workdir/urls.txt")

note "## ♿ a11y-audit"
if [ -n "$fov_unread" ]; then note "- ⚠️ $fov_unread"; fi
if [ "$count" -eq 0 ]; then
  # Green, and it guards nothing: inputs that came out empty read like a pass unless it is said out loud.
  # `max-urls: 0` asks for it.
  if [ -z "$(printf '%s' "$MAX_URLS" | tr -d 0)" ]; then note "- no URLs to audit — skipped"; finish 0; fi
  note "- ⚠️ no URLs to audit — skipped: neither \`urls\` nor \`sitemap-url\` is set"
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then echo "::warning title=a11y-audit::neither urls nor sitemap-url is set, so no page was audited"; fi
  finish 0
fi
if [ "$count" -lt "$total" ]; then shown="$count of $total audited (\`max-urls: $MAX_URLS\`)"; else shown="$count"; fi
note "- standard: \`$STANDARD\` · runners: \`$RUNNER\` · URLs: $shown"
if [ "$sitemap_unread" -gt 0 ]; then
  note "- ⚠️ $sitemap_unread sitemap file(s) could not be read, so any page listed only there is missing from this audit (each is named in the log)"
fi

# The two pa11y-ci configs (JSON): the audit, and the second pass below. Written by node, so a quote
# or a backslash in a URL, the standard or the token stays inside its string.
#
# headers: a dummy `_lscache_vary` cookie makes LiteSpeed "Guest Mode" SKIP its
# first-visit JS reload — the client only reloads when that cookie is absent, and
# on a cookie-less CI runner the reload navigates mid-audit and throws "Execution
# context was destroyed", failing the gate on a compliant page (wait alone loses
# the race; the cookie removes the reload deterministically). Harmless without
# Guest Mode. X-Verify-Source is added when a token is set (WAF/CF bypass).
#
# TOKEN SCOPE (measured on pa11y@10.0.0 / pa11y-ci@5.0.0 with Chrome for Testing 156, the
# versions the lock installs): these go into pa11y-ci's `defaults.headers`, which
# pa11y applies via first-request-only Puppeteer request interception — NOT
# page.setExtraHTTPHeaders. Its handler overrides headers only while an
# `interceptionHandled` flag is false, then sets it true (lib/pa11y.js: "We only
# want to make changes to the first request … which is the request for the page
# we're testing"). So X-Verify-Source rides ONLY the navigation request to each
# audited URL — never a subresource or a fetch, first- or third-party
# (fonts/CDNs/analytics), and never a redirect target (the 3xx target is a later
# request → empty overrides → no token). The token is therefore confined to the
# first-party origins you point this action at. This no-broadcast property depends
# on pa11y NOT switching to setExtraHTTPHeaders, so the lock's pa11y is a SECURITY
# control. The real-install self-test (selftest-install.sh + selftest-fixtures.mjs)
# measures the scope against two loopback origins on every change to the lock and
# weekly, and selftest-pins.sh fails while the versions on the first line of this
# note are not the lock's: a lock that moves pa11y or pa11y-ci is measured again
# before it ships. (`_lscache_vary=1` is a public literal, not a secret; only
# X-Verify-Source is sensitive.)
#
# levelCapWhenNeedsReview: cap axe "incomplete" (needsFurtherReview) findings
# to a warning. axe emits these when it CAN'T determine pass/fail automatically
# (e.g. text over a position:fixed overlay, gradients, bg images) — they are
# judgment items, not confirmed violations, so a hard gate must not BLOCK on
# them (DISCIPLINES.md: mechanical → gate, judgment → advisory). Confirmed
# axe violations + htmlcs errors still report as errors and block.
# wait: a short settle so any post-load entrance animation finishes first.
# http-status-runner.cjs goes first in both: a page the server answered with an error is not audited.
# umask 077: the config carries the token, so it is mode 600 inside the 0700 dir, and node gets the
# token in its own environment, never its argv.
( umask 077
  VERIFY_TOKEN="${VERIFY_TOKEN:-}" STANDARD="$STANDARD" RUNNER="$RUNNER" node - "$workdir" "$here" <<'JS'
const fs = require('fs');
const [dir, here] = process.argv.slice(2);
const { VERIFY_TOKEN: token, STANDARD: standard, RUNNER } = process.env;
const urls = fs.readFileSync(`${dir}/urls.txt`, 'utf8').split('\n').filter(Boolean);
const write = (name, runners) => fs.writeFileSync(`${dir}/${name}`, JSON.stringify({
  defaults: {
    headers: { Cookie: '_lscache_vary=1', ...(token ? { 'X-Verify-Source': token } : {}) },
    standard,
    runners: [`${here}/http-status-runner.cjs`, ...runners],
    timeout: 60000,
    wait: 3000,
    levelCapWhenNeedsReview: 'warning',
    chromeLaunchConfig: { args: ['--no-sandbox', '--disable-dev-shm-usage'] },
  },
  urls,
}, null, 1));
write('pa11y-ci.json', RUNNER.split(/\s+/).filter(Boolean));
write('behind-dialog.json', [`${here}/behind-dialog-runner.cjs`]);
JS
) || crash "could not write the pa11y-ci config (node missing, or an unwritable work dir). No page was audited."

# Run pa11y-ci, capturing the log so we can tell a flaky *run* error apart from a
# URL that ran and reported violations. pa11y-ci prints one structured summary
# line per URL: "> <url> - Failed to run" for a run error, "> <url> - N errors"
# for a real violation. We key off those reporter lines (not free text) so the
# audited page's own HTML — which is echoed in the error detail and could contain
# strings like "Failed to run" — can never spoof the decision.
# NO_COLOR + ANSI strip: pa11y-ci's reporter (kleur) emits colour when a CI sets
# FORCE_COLOR even on a non-TTY pipe; the ">"-anchored greps below would then
# match nothing and silently disable the retry. Force plain output and strip any
# stray escapes so summary-line detection is deterministic across colour envs.
# Capture pa11y-ci's real exit via PIPESTATUS[0] (the pipe ends in sed|tee).
run_audit() {
  local status
  commands_off
  NO_COLOR=1 pa11y-ci --config "$workdir/pa11y-ci.json" 2>&1 | sed $'s/\x1b\\[[0-9;]*m//g' | tee "$workdir/pa11y-out.txt"
  status="${PIPESTATUS[0]}"
  commands_on
  return "$status"
}

# A genuine WCAG violation is always a "> <url> - N errors" line; a transient
# failure is a "> <url> - Failed to run" line. Anchor to the reporter's per-URL
# summary shape (leading ">") so error-detail lines (which start with " • " or
# whitespace, never ">") can't match even when the page HTML echoes these words.
# A count of zero is a pass: pa11y-ci prints "> <url> - 0 errors" for a clean page.
ran_errline='^[[:space:]]*>[[:space:]].*-[[:space:]]Failed to run[[:space:]]*$'
viol_errline='^[[:space:]]*>[[:space:]].*-[[:space:]][1-9][0-9]*[[:space:]]error'

set +e
run_audit
rc=$?
# Retry ONCE only when the failure was purely a flaky run error AND no URL
# reported real violations. The "no violations" guard is the safety invariant:
# if any "- N errors" line is present, we never retry, so a passing re-run can
# never clear a real WCAG failure (which would be worse than the flake itself).
# A persistent run error (both attempts fail) still falls through non-zero, so
# enforce mode blocks. A page that is gone (404, 410) will be gone again: with no
# other failure beside it, the whole list is not audited twice.
gone_line='^ [^ ]+ Error: the page answered HTTP (404|410), so it was not audited$'
if [ "$rc" -ne 0 ] \
   && [ "$(grep -cE "$ran_errline" "$workdir/pa11y-out.txt")" -gt "$(grep -cE "$gone_line" "$workdir/pa11y-out.txt")" ] \
   && ! grep -qE "$viol_errline" "$workdir/pa11y-out.txt"; then
  note "- ⚠️ run error only (no WCAG violations) — retrying once"
  run_audit
  rc=$?
fi

# The second pass (behind-dialog-runner.cjs): the two rules axe passes unread while a modal is open.
# Under `fail-on-violations` a failure here newly blocks a caller whose banner hid a missing h1, so
# only `grade-behind-dialog: block` lets it take the verdict. A pass that could not run is a note,
# never a verdict: the page's main audit stands.
behind_failed=0
grade_behind_dialog() {
  local unread
  NO_COLOR=1 pa11y-ci --json --config "$workdir/behind-dialog.json" > "$workdir/behind-dialog-out.json" 2>/dev/null
  node - "$workdir/behind-dialog-out.json" > "$workdir/behind-dialog-notes.txt" <<'JS'
const fs = require('fs');
const clean = (s) => String(s).replace(/[\r\n`|<>]/g, ' ').slice(0, 200);
let report;
try { report = JSON.parse(fs.readFileSync(process.argv[2], 'utf8')); } catch { console.log('unread'); process.exit(0); }
const rows = [];
let unrun = 0;
const results = Object.entries(report.results || {});
for (const [url, issues] of results) {
  for (const i of issues) {
    if (i && i.code) rows.push(`${clean(url)} — ${clean(i.code)}: ${clean(i.message)}`);
    else unrun++;
  }
}
if (unrun && unrun === results.length) console.log('unread');
else {
  rows.slice(0, 20).forEach((r) => console.log(`row ${r}`)); // a summary grows with max-urls
  if (rows.length > 20) console.log(`row …and ${rows.length - 20} more`);
  if (unrun) console.log(`skipped ${unrun}`);
}
JS
  if [ "$(sed -n 1p "$workdir/behind-dialog-notes.txt" 2>/dev/null)" = unread ] || [ ! -s "$workdir/behind-dialog-out.json" ]; then
    note "- ⚠️ the page-behind-a-dialog pass could not run; \`page-has-heading-one\` and \`landmark-one-main\` were graded in the main pass only, where an open dialog passes them unread"
    return 0
  fi
  if grep -q '^row ' "$workdir/behind-dialog-notes.txt"; then
    behind_failed=1
    note "- ⚠️ page behind a dialog: \`page-has-heading-one\` / \`landmark-one-main\` graded on the page, not the banner (\`grade-behind-dialog: $GRADE_BEHIND_DIALOG\`)"
    sed -e 's/^row /  - /' "$workdir/behind-dialog-notes.txt" | while IFS= read -r l; do note "$l"; done
  else
    note "- ✅ \`page-has-heading-one\` and \`landmark-one-main\` also pass with any open dialog out of the way"
  fi
  unread=$(sed -n 's/^skipped //p' "$workdir/behind-dialog-notes.txt")
  if [ -n "$unread" ]; then note "  - $unread of $count URLs could not be read in this pass"; fi
}
if [ "$GRADE_BEHIND_DIALOG" != off ]; then grade_behind_dialog; fi

# NB this ENABLES errexit rather than restoring it — line 5 sets `-uo pipefail`,
# never `-e` — so the verdict block below runs under errexit that the rest of the
# script does not. Left as-is (it is not this change's bug, and it only tightens
# the tail), but it is no longer silent: an abort it triggers now lands in the
# EXIT trap and is reported as a tool fault instead of vanishing into a bare
# non-zero exit.
set -e

behind_blocks=0
if [ "$behind_failed" -eq 1 ] && [ "$GRADE_BEHIND_DIALOG" = block ] && enforcing; then behind_blocks=1; fi

if [ "$rc" -eq 0 ]; then
  note "- ✅ no WCAG $STANDARD errors"
  if [ "$behind_blocks" -eq 1 ]; then note "- ❌ a page failed behind its dialog — BLOCKING"; finish 1; fi
  finish 0
fi

# A non-zero rc is NOT automatically "WCAG errors found". pa11y-ci exits non-zero
# for a fault too — a missing binary (127), an unwritable config, a Chromium
# that will not launch — and until now every one of those was reported to the
# operator as accessibility debt and BLOCKED an enforcing caller under a verdict
# the tool never actually reached. The per-URL reporter lines are the evidence
# that a verdict exists; without one there is nothing to report but the fault.
# (Anchored on the leading ">" reporter shape, same as the retry logic above, so
# the audited page's own HTML can never spoof its way into looking like one.)
have_viol=0
if grep -qE "$viol_errline" "$workdir/pa11y-out.txt" 2>/dev/null; then have_viol=1; fi
# What was not audited: "<failed> <answered an HTTP error>", then one row per URL, 20 at most (a
# summary grows with max-urls). The status is http-status-runner.cjs's error text, read only for a
# URL pa11y-ci itself reported as "Failed to run".
awk '
  /^[[:space:]]*>[[:space:]].*-[[:space:]]Failed to run[[:space:]]*$/ {
    u = $0; sub(/^[[:space:]]*>[[:space:]]/, "", u); sub(/[[:space:]]-[[:space:]]Failed to run[[:space:]]*$/, "", u)
    if (!(u in why)) { why[u] = "could not be loaded"; order[++n] = u }
    next
  }
  /^Errors in .*:$/ { cur = substr($0, 11, length($0) - 11); next }
  /^ [^ ]+ Error: the page answered HTTP [0-9][0-9][0-9], so it was not audited$/ && (cur in why) && why[cur] !~ /HTTP/ {
    match($0, /HTTP [0-9]+/); why[cur] = "the page answered " substr($0, RSTART, RLENGTH); http++
  }
  END {
    print n + 0, http + 0
    for (i = 1; i <= n && i <= 20; i++) {
      u = substr(order[i], 1, 300); gsub(/[`|<>]/, " ", u)
      print "  - " why[order[i]] ", so it was not audited: `" u "`"
    }
    if (n > 20) print "  - …and " n - 20 " more (see log)"
  }' "$workdir/pa11y-out.txt" > "$workdir/not-audited.txt"
read -r failed http_failed < "$workdir/not-audited.txt"
if [ "$failed" -gt 0 ]; then
  note "- ⚠️ $failed of $count URLs were not audited:"
  sed 1d "$workdir/not-audited.txt" | while IFS= read -r l; do note "$l"; done
fi

if [ "$have_viol" -eq 0 ]; then
  if [ "$failed" -gt 0 ]; then
    reason=""
    if [ "$failed" -gt "$http_failed" ]; then reason="$((failed - http_failed)) could not be loaded (site unreachable from the runner, or Chromium failed to start)"; fi
    if [ "$http_failed" -gt 0 ]; then reason="${reason:+$reason, }$http_failed answered with an HTTP error"; fi
    if [ "$failed" -lt "$count" ]; then rest="The rest reported no WCAG errors."; else rest="No page was audited."; fi
    crash "$failed of $count URLs were not audited, after one retry: $reason. $rest"
  else
    crash "pa11y-ci exited $rc without reporting a per-URL result (missing binary, unwritable config, or a Chromium launch failure). No page was audited."
  fi
fi

# From here a real WCAG verdict exists.
if enforcing; then
  note "- ❌ WCAG errors found (see log) — BLOCKING"
  finish 1
fi
note "- ⚠️ WCAG errors found (see log) — report-only; set \`fail-on-violations: true\` to block once clean"
finish 0
