#!/usr/bin/env bash
# Offline self-test for a11y-audit — the CRASH-GUARD + ATTRIBUTION layer, and
# (cases H–I) where the verify-token may and may not go.
#
# No network, no Chromium, no real pa11y-ci: every case stubs `pa11y-ci` on PATH
# and runs the REAL audit.sh, then reads the exit code and the step summary an
# operator would actually see. H–I also stand in `curl` and `mktemp`; (L) reads
# its sitemaps with the real curl, from selftest-fixtures.mjs on loopback.
#
# WHY BEHAVIOURAL. The guard is a `trap … EXIT` plus a sentinel, and both halves
# fail silently when wrong: a trap armed one line too late still LOOKS armed, and
# a `grep -q 'trap.*EXIT' audit.sh` cannot tell the difference. The first draft of
# this guard really was armed below the config block, and case (B) below — an
# unbound variable injected ABOVE the old position — is what caught it. Assert by
# crashing the script, never by reading it.
#
# Run: bash a11y-audit/scripts/selftest.sh   (exit 0 = pass, 1 = a regression)
# Written for bash 3.2 (macOS) as well as bash 5 — no assoc arrays, no mapfile.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
AUDIT="$HERE/audit.sh"
WORK="$(mktemp -d)"
server=""
trap '[ -z "$server" ] || kill "$server" 2>/dev/null; rm -rf "$WORK"' EXIT
# audit.sh writes its config with node, which need not be in /usr/bin.
mkdir -p "$WORK/bin"; ln -s "$(command -v node)" "$WORK/bin/node"

fails=0
check() {  # $1 = name, $2 = 0/1 condition result
  if [ "$2" -eq 0 ]; then
    printf '  ✅ %s\n' "$1"
  else
    printf '  ❌ %s\n' "$1"
    fails=$((fails + 1))
  fi
}

# Write a `pa11y-ci` stub that prints $2… and exits $1.
stub_pa11y() {
  local rc="$1"; shift
  mkdir -p "$WORK/bin"
  {
    printf '#!/usr/bin/env bash\n'
    for line in "$@"; do printf 'printf "%%s\\n" %q\n' "$line"; done
    printf 'exit %s\n' "$rc"
  } > "$WORK/bin/pa11y-ci"
  chmod +x "$WORK/bin/pa11y-ci"
}

# Run audit.sh in a clean env. $1 = script path, $2 = fail-on-violations,
# rest = extra KEY=VAL. Sets: RC, SUMMARY (file), STDOUT (file), STDERR (file).
run_audit_sh() {
  local script="$1" fov="$2"; shift 2
  SUMMARY="$WORK/summary.md"; STDOUT="$WORK/stdout.txt"; STDERR="$WORK/stderr.txt"
  : > "$SUMMARY"; : > "$STDERR"
  env -i PATH="$WORK/bin:/usr/bin:/bin" \
      GITHUB_STEP_SUMMARY="$SUMMARY" \
      FAIL_ON_VIOLATIONS="$fov" \
      "$@" \
      bash "$script" >"$STDOUT" 2>"$STDERR"
  RC=$?
}

in_summary() { grep -qi -- "$1" "$SUMMARY"; }
in_stdout() { grep -q -- "$1" "$STDOUT"; }

echo
echo "# (A) pa11y-ci missing (exit 127) — a TOOL fault, not WCAG debt"
stub_pa11y 0 >/dev/null 2>&1; rm -f "$WORK/bin/pa11y-ci"   # ensure absent
run_audit_sh "$AUDIT" false URLS=https://example.com/
check "report mode exits 0 (a scanner fault must not block a report-mode caller)" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check "…and the crash is reported" "$(in_summary 'a11y-audit crashed' && echo 0 || echo 1)"
check "…and is NOT misattributed as WCAG errors" "$(in_summary 'WCAG errors found' && echo 1 || echo 0)"
run_audit_sh "$AUDIT" true URLS=https://example.com/
check "fail-on-violations exits 1 (conservative for an enforcing caller)" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
check "…and the enforcing crash is reported too" "$(in_summary 'a11y-audit crashed' && echo 0 || echo 1)"

echo
echo "# (B) unbound variable under \`set -u\` — the class an ERR trap CANNOT catch"
# Injected into the CONFIG block, which sits ABOVE where a naively-placed guard
# would be armed. This is the regression test for guard POSITION: move the trap
# back below the config block and these two go red while everything else stays
# green. `set -u` aborts without firing ERR, so this also pins the EXIT choice.
sed 's|^STANDARD="${STANDARD:-WCAG2AA}"|STANDARD="${DELIBERATELY_UNBOUND_XYZ}"|' "$AUDIT" > "$WORK/audit-unbound.sh"
grep -q 'DELIBERATELY_UNBOUND_XYZ' "$WORK/audit-unbound.sh"
check "fault injection applied (fails closed if the config block was renamed)" $?
stub_pa11y 0 "> https://example.com/ - 0 errors"
run_audit_sh "$WORK/audit-unbound.sh" false URLS=https://example.com/
check "report mode exits 0 on an abort above the config block" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check "…and the abort is reported as a crash" "$(in_summary 'a11y-audit crashed' && echo 0 || echo 1)"
run_audit_sh "$WORK/audit-unbound.sh" true URLS=https://example.com/
check "fail-on-violations exits 1 on the same abort" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
# The exit code ALONE is vacuous here: an unguarded `set -u` abort also exits 1,
# so that assertion passes whether or not the guard ran (verified by mutation —
# it stayed green with the trap moved below the config block AND with it on ERR).
# The report is the only evidence that distinguishes the two.
check "…and reports the crash, which the bare abort would not" "$(in_summary 'a11y-audit crashed' && echo 0 || echo 1)"

echo
echo "# (C) real WCAG violations — a VERDICT, and the guard must keep its hands off"
stub_pa11y 2 "> https://example.com/ - 3 errors" " • Error: Images must have alternate text"
run_audit_sh "$AUDIT" false URLS=https://example.com/
check "report mode exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check "…reports WCAG errors" "$(in_summary 'WCAG errors found' && echo 0 || echo 1)"
check "…and does NOT claim a crash" "$(in_summary 'a11y-audit crashed' && echo 1 || echo 0)"
run_audit_sh "$AUDIT" true URLS=https://example.com/
check "fail-on-violations BLOCKS with exit 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
check "…reports BLOCKING" "$(in_summary 'BLOCKING' && echo 0 || echo 1)"
check "…and still does NOT claim a crash" "$(in_summary 'a11y-audit crashed' && echo 1 || echo 0)"

echo
echo "# (D) clean audit — the sentinel must let a PASS through untouched"
stub_pa11y 0 "> https://example.com/ - 0 errors"
run_audit_sh "$AUDIT" true URLS=https://example.com/
check "exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check "reports the PASS" "$(in_summary 'no WCAG' && echo 0 || echo 1)"
check "no crash claimed" "$(in_summary 'a11y-audit crashed' && echo 1 || echo 0)"

echo
echo "# (E) pa11y-ci ran but could not load the page (persistent 'Failed to run')"
# The page was never audited, so there is no WCAG verdict to report. Before the
# fix this fell through to 'WCAG errors found' and BLOCKED an enforcing caller on
# a verdict that was never reached.
stub_pa11y 1 "> https://example.com/ - Failed to run"
run_audit_sh "$AUDIT" true URLS=https://example.com/
check "enforcing mode exits 1 (loud, as before)" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
check "…but reports a TOOL fault, not WCAG debt" "$(in_summary 'a11y-audit crashed' && echo 0 || echo 1)"
check "…and says no page was audited" "$(in_summary 'No page was audited' && echo 0 || echo 1)"
check "…and does NOT say WCAG errors found" "$(in_summary 'WCAG errors found' && echo 1 || echo 0)"
run_audit_sh "$AUDIT" false URLS=https://example.com/
check "report mode exits 0 on the same run error" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"

echo
echo "# (F) no URLs — a deliberate skip, not a crash"
stub_pa11y 0 "> x - 0 errors"
run_audit_sh "$AUDIT" true
check "exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check "reports the skip as a ⚠️ naming the two inputs" "$(in_summary '⚠️ no URLs to audit — skipped: neither .urls. nor .sitemap-url. is set' && echo 0 || echo 1)"
check "no crash claimed" "$(in_summary 'a11y-audit crashed' && echo 1 || echo 0)"
check "off Actions, no workflow command" "$(in_stdout '^::' && echo 1 || echo 0)"
run_audit_sh "$AUDIT" true GITHUB_ACTIONS=true
check "on Actions, a ::warning says no page was audited; exit 0" "$([ "$RC" -eq 0 ] && in_stdout '^::warning title=a11y-audit::neither urls nor sitemap-url is set' && echo 0 || echo 1)"
run_audit_sh "$AUDIT" true GITHUB_ACTIONS=true MAX_URLS=0 URLS=https://example.com/
check "max-urls: 0 asked for it: no warning" "$([ "$RC" -eq 0 ] && in_summary 'no URLs to audit' && ! in_summary '⚠️' && ! in_stdout '^::warning' && echo 0 || echo 1)"

echo
echo "# (G) the summary sink itself is unwritable — the diagnostic must survive"
# `note` swallows its own write failure so the reporter cannot fail while
# reporting; the stderr mirror is then the only surviving copy. Without it this
# fault would be completely silent.
rm -f "$WORK/bin/pa11y-ci"
: > "$WORK/stderr.txt"
env -i PATH="$WORK/bin:/usr/bin:/bin" \
    GITHUB_STEP_SUMMARY=/nonexistent-dir/summary.md \
    FAIL_ON_VIOLATIONS=false URLS=https://example.com/ \
    bash "$AUDIT" >/dev/null 2>"$WORK/stderr.txt"
rc=$?
check "still exits 0 in report mode with an unwritable summary" "$([ "$rc" -eq 0 ] && echo 0 || echo 1)"
grep -q 'a11y-audit crashed' "$WORK/stderr.txt"
check "the crash reaches stderr when the summary cannot be written" $?

echo
echo "# (H) the verify-token stays out of argv, the environment and readable files"
# Before v1.15.1 the token rode curl's ARGV (-H "X-Verify-Source: $VERIFY_TOKEN"),
# which `ps` shows to every process on the runner and an argv-logging wrapper on
# PATH records; it sat in /tmp/pa11y-ci.json under the default umask, never
# removed; and it stayed exported into pa11y-ci, Chromium and their npm deps.
# Each stand-in records what one of those surfaces saw: `curl` logs its argv and
# the headers it was told to send, `pa11y-ci` records its environment and stats
# its --config WHILE audit.sh runs, and `mktemp` logs every dir it makes, so a dir
# left behind on any exit path is caught. They find their log dir from their own
# path, so nothing is added to the environment under test.
# A canary, minted per run. A fixed literal here is exactly the shape gitleaks'
# generic-api-key matches (a key-named variable, a 10+ char value), and the
# security-baseline self-scan reported the old one as a T0 critical.
TOKEN="a11y-canary-$$-$RANDOM"
cat > "$WORK/bin/curl" <<'EOF'
#!/usr/bin/env bash
W="$(cd "$(dirname "$0")/.." && pwd)"
{ printf 'curl'; for a in "$@"; do printf ' [%s]' "$a"; done; printf '\n'; } >> "$W/curl-argv.log"
prev=""; out=/dev/null
for a in "$@"; do
  if [ "$prev" = "-o" ]; then out="$a"; fi
  if [ "$prev" = "-H" ] || [ "$prev" = "--header" ]; then
    case "$a" in
      @*) ls -l "${a#@}" | cut -c1-10 >> "$W/curl-hdrfile-mode.log"; cat "${a#@}" >> "$W/curl-headers.log" ;;
      *) printf '%s\n' "$a" >> "$W/curl-headers.log" ;;
    esac
  fi
  prev="$a"
done
printf '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"><url><loc>https://example.com/</loc></url></urlset>\n' > "$out"
printf '200 \napplication/xml'
EOF
cat > "$WORK/bin/mktemp" <<'EOF'
#!/usr/bin/env bash
W="$(cd "$(dirname "$0")/.." && pwd)"
if [ -e "$W/mktemp-fail" ]; then echo "mktemp: injected failure" >&2; exit 1; fi
out=$(/usr/bin/mktemp "$@") || exit $?
printf '%s\n' "$out" >> "$W/mktemp-made.log"
printf '%s\n' "$out"
EOF
cat > "$WORK/bin/pa11y-ci" <<'EOF'
#!/usr/bin/env bash
W="$(cd "$(dirname "$0")/.." && pwd)"
env > "$W/pa11y-env.txt"
cfg=""
while [ $# -gt 0 ]; do case "$1" in --config) cfg="$2"; shift 2 ;; *) shift ;; esac; done
printf '%s\n' "$cfg" > "$W/pa11y-cfg-path.txt"
if [ -f "$cfg" ]; then
  ls -l "$cfg" | cut -c1-10 > "$W/pa11y-cfg-mode.txt"
  ls -ld "$(dirname "$cfg")" | cut -c1-10 > "$W/pa11y-cfgdir-mode.txt"
  cp "$cfg" "$W/pa11y-cfg-seen.json"
fi
[ -e "$W/pa11y-fault" ] && exit 1
echo "> https://example.com/ - 0 errors"
exit 0
EOF
chmod +x "$WORK/bin/curl" "$WORK/bin/mktemp" "$WORK/bin/pa11y-ci"
# node and python3 log their argv too, then run for real: both are handed the token.
real_node="$(command -v node)"; rm -f "$WORK/bin/node"
for t in "node $real_node" "python3 $(command -v python3)"; do
  printf '#!/usr/bin/env bash\nprintf "%%s\\n" "%s $*" >> %q\nexec %q "$@"\n' "${t%% *}" "$WORK/interp-argv.log" "${t#* }" > "$WORK/bin/${t%% *}"
  chmod +x "$WORK/bin/${t%% *}"
done
reset_h() {
  rm -f "$WORK"/curl-argv.log "$WORK"/curl-headers.log "$WORK"/curl-hdrfile-mode.log \
        "$WORK"/mktemp-made.log "$WORK"/mktemp-fail "$WORK"/pa11y-fault "$WORK"/pa11y-env.txt \
        "$WORK"/pa11y-cfg-path.txt "$WORK"/pa11y-cfg-mode.txt "$WORK"/pa11y-cfgdir-mode.txt \
        "$WORK"/pa11y-cfg-seen.json
}
# every dir the mktemp stand-in made is gone (fails closed when it made none)
workdirs_gone() {
  [ -s "$WORK/mktemp-made.log" ] || return 1
  while IFS= read -r d; do [ -e "$d" ] && return 1; done < "$WORK/mktemp-made.log"
  return 0
}
in_file() { [ -f "$2" ] && grep -qF -- "$1" "$2"; }

reset_h; mkdir -p "$WORK/tmp-h"
run_audit_sh "$AUDIT" true VERIFY_TOKEN="$TOKEN" SITEMAP_URL=https://example.com/sitemap.xml TMPDIR="$WORK/tmp-h"
check "a clean audit still exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
# A bare `mktemp -d` ignores $TMPDIR on macOS; only an explicit template honours it.
tmpl=1
if [ -f "$WORK/mktemp-made.log" ]; then
  while IFS= read -r d; do case "$d" in "$WORK/tmp-h/a11y-audit."*) tmpl=0 ;; esac; done < "$WORK/mktemp-made.log"
fi
check "the work dir honours \$TMPDIR (an explicit mktemp template)" "$tmpl"
check "curl fetched the sitemap (the token path was exercised)" "$([ -s "$WORK/curl-argv.log" ] && echo 0 || echo 1)"
check "the token is NOT in curl's argv (what ps, or an argv-logging wrapper, sees)" "$(in_file "$TOKEN" "$WORK/curl-argv.log" && echo 1 || echo 0)"
check "…nor in node's or python3's, both of which ran" "$(in_file 'node -' "$WORK/interp-argv.log" && in_file 'python3 ' "$WORK/interp-argv.log" && ! in_file "$TOKEN" "$WORK/interp-argv.log" && echo 0 || echo 1)"
check "…yet curl still sends X-Verify-Source: <token>" "$([ -f "$WORK/curl-headers.log" ] && grep -qxF "X-Verify-Source: $TOKEN" "$WORK/curl-headers.log" && echo 0 || echo 1)"
check "…read from a mode-600 file" "$(grep -qx -- '-rw-------' "$WORK/curl-hdrfile-mode.log" 2>/dev/null && echo 0 || echo 1)"
# -L would replay the token to whatever host a 3xx names; so would a cluster like -fsSL.
check "…and follows no redirect (no -L / --location)" "$(grep -qE '\[(-[A-Za-z]*L[A-Za-z]*|--location|--location-trusted)\]' "$WORK/curl-argv.log" 2>/dev/null && echo 1 || echo 0)"
check "pa11y-ci does NOT inherit the token (nor do Chromium and its deps)" "$(in_file "$TOKEN" "$WORK/pa11y-env.txt" && echo 1 || echo 0)"
check "…but its config still sends X-Verify-Source to the audited page" "$(in_file "\"X-Verify-Source\": \"$TOKEN\"" "$WORK/pa11y-cfg-seen.json" && echo 0 || echo 1)"
# `\?` is a GNU BRE extension that BSD sed reads as a literal `?`. Until v1.15.3
# the <loc> strip was `sed 's#</\?loc>##g'`, so on macOS both tags survived and
# the config handed pa11y-ci "<loc>https://…</loc>" to load. GNU sed stripped
# them, so only the macOS leg can go red here.
check "the sitemap's URL reaches the config bare (\"https://example.com/\")" "$(in_file '"https://example.com/"' "$WORK/pa11y-cfg-seen.json" && echo 0 || echo 1)"
check "…with no <loc> or </loc> left in it" "$([ -s "$WORK/pa11y-cfg-seen.json" ] && ! grep -qF 'loc>' "$WORK/pa11y-cfg-seen.json" && echo 0 || echo 1)"
check "the config is not the shared, fixed /tmp/pa11y-ci.json" "$([ -s "$WORK/pa11y-cfg-path.txt" ] && ! grep -qx '/tmp/pa11y-ci.json' "$WORK/pa11y-cfg-path.txt" && echo 0 || echo 1)"
check "…it is mode 600 while the script runs" "$(grep -qx -- '-rw-------' "$WORK/pa11y-cfg-mode.txt" 2>/dev/null && echo 0 || echo 1)"
check "…inside a 0700 dir" "$(grep -qx 'drwx------' "$WORK/pa11y-cfgdir-mode.txt" 2>/dev/null && echo 0 || echo 1)"
check "…which is gone after exit" "$(workdirs_gone && echo 0 || echo 1)"
check "…and so is everything else the run wrote to \$TMPDIR (the expander's header file)" "$([ -z "$(ls -A "$WORK/tmp-h")" ] && echo 0 || echo 1)"
check "a job-level VERIFY_HOMEPAGE_TOKEN is not sent, nor inherited by pa11y-ci" "$(
  reset_h
  run_audit_sh "$AUDIT" true VERIFY_HOMEPAGE_TOKEN="$TOKEN" SITEMAP_URL=https://example.com/sitemap.xml
  [ -s "$WORK/curl-argv.log" ] && [ -s "$WORK/pa11y-env.txt" ] && ! in_file "$TOKEN" "$WORK/curl-headers.log" && ! in_file "$TOKEN" "$WORK/pa11y-env.txt" && echo 0 || echo 1)"
reset_h
run_audit_sh "$AUDIT" true VERIFY_TOKEN="$TOKEN" SITEMAP_URL=https://example.com/sitemap.xml TMPDIR="$WORK/tmp-h"
check "the token reaches neither the step summary nor stderr" "$( { in_file "$TOKEN" "$SUMMARY" || in_file "$TOKEN" "$STDERR"; } && echo 1 || echo 0)"

reset_h
run_audit_sh "$AUDIT" true SITEMAP_URL=https://example.com/sitemap.xml
# bash 3.2 reads "${arr[@]}" on an empty array as unbound under `set -u`: with no
# token the sitemap command substitution died before curl ran, and the run
# reported a clean skip. Only the macOS (3.2) leg can go red here.
check "no token: the sitemap is still fetched (bash 3.2 empty-array abort)" "$([ -s "$WORK/curl-argv.log" ] && echo 0 || echo 1)"
check "…and audited, not reported as a skip" "$(in_summary 'no URLs to audit' && echo 1 || echo 0)"
check "…with no X-Verify-Source header" "$(in_file 'X-Verify-Source' "$WORK/curl-headers.log" && echo 1 || echo 0)"

reset_h; touch "$WORK/pa11y-fault"
run_audit_sh "$AUDIT" true VERIFY_TOKEN="$TOKEN" URLS=https://example.com/
check "a pa11y-ci fault is still a crash, not a verdict" "$(in_summary 'a11y-audit crashed' && echo 0 || echo 1)"
check "…and the work dir holding the token is still removed" "$(workdirs_gone && echo 0 || echo 1)"
reset_h
run_audit_sh "$AUDIT" true VERIFY_TOKEN="$TOKEN"
check "a no-URL skip removes the work dir too" "$(in_summary 'no URLs to audit' && workdirs_gone && echo 0 || echo 1)"

echo
echo "# (I) no private work dir (mktemp fails) — a TOOL fault, and nothing is written"
reset_h; touch "$WORK/mktemp-fail"
run_audit_sh "$AUDIT" false VERIFY_TOKEN="$TOKEN" URLS=https://example.com/
check "report mode exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check "…and reports the crash, naming the work dir" "$(in_summary 'a11y-audit crashed' && in_summary 'private work dir' && echo 0 || echo 1)"
check "…and pa11y-ci never ran" "$([ -e "$WORK/pa11y-env.txt" ] && echo 1 || echo 0)"
touch "$WORK/mktemp-fail"
run_audit_sh "$AUDIT" true VERIFY_TOKEN="$TOKEN" URLS=https://example.com/
check "fail-on-violations exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
reset_h
rm -f "$WORK/bin/curl" "$WORK/bin/mktemp" "$WORK/bin/python3" "$WORK/bin/node"
ln -s "$real_node" "$WORK/bin/node"

echo
echo "# (J) a sitemap of thousands of URLs, on a runner that ignores SIGPIPE"
# GitHub's runners run every job with SIGPIPE ignored, so a writer whose reader has
# gone gets EPIPE and says so, where a laptop's shell kills it silently. Until v1.29.10
# the list was cut by `sort -u | head -n`: head exits at its count while sort is still
# writing, so a list past the pipe's 64 KiB put "sort: write failed: 'standard output':
# Broken pipe" in the caller's log (the verdict was right, nothing read that status).
# 6,000 URLs of 28 bytes is 168 KB, far past the pipe and head's first read. SIGPIPE is
# ignored here explicitly, so the leg races on a laptop as on a runner; the sitemap
# lists them backwards and URLS repeats two, so the cut depends on the order and the
# de-duplication: the two explicit URLs first, as given, then the sitemap's, sorted.
{ printf '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
  n=6000
  while [ "$n" -gt 0 ]; do printf '<url><loc>https://example.com/p/%06d</loc></url>\n' "$n"; n=$((n - 1)); done
  printf '</urlset>\n'; } > "$WORK/big-sitemap.xml"
{ printf 'https://example.com/p/%06d\n' 5999 2; n=1
  while [ "$n" -le 49 ]; do [ "$n" -eq 2 ] || printf 'https://example.com/p/%06d\n' "$n"; n=$((n + 1)); done; } > "$WORK/want-urls.txt"
# The URLs of a config pa11y-ci was handed, one per line.
cfg_urls() { node -p 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).urls.join("\n")' "$1" 2>/dev/null; }
cat > "$WORK/bin/curl" <<'EOF'
#!/usr/bin/env bash
while [ $# -gt 0 ]; do case "$1" in -o) cat "$(cd "$(dirname "$0")/.." && pwd)/big-sitemap.xml" > "$2"; shift 2 ;; *) shift ;; esac; done
printf '200 \napplication/xml'
EOF
cat > "$WORK/bin/pa11y-ci" <<'EOF'
#!/usr/bin/env bash
W="$(cd "$(dirname "$0")/.." && pwd)"
while [ $# -gt 0 ]; do case "$1" in --config) cp "$2" "$W/pa11y-cfg-seen.json"; shift 2 ;; *) shift ;; esac; done
echo "> https://example.com/p/000001 - 0 errors"
exit 0
EOF
chmod +x "$WORK/bin/curl" "$WORK/bin/pa11y-ci"
# `trap - PIPE` cannot restore a disposition the shell was started with (bash ignores
# it), so on a runner SIGPIPE stays ignored throughout, as it already was.
trap '' PIPE
{ grep -oE '<loc>[^<]+</loc>' "$WORK/big-sitemap.xml" | sed -e 's#<loc>##g' -e 's#</loc>##g' | sort -u | head -n 50 >/dev/null; } 2>"$WORK/control.err"
trap - PIPE
check "control: sort -u | head -n 50 over these URLs prints Broken pipe here (else the next checks are vacuous)" "$(grep -qi 'broken pipe' "$WORK/control.err" && echo 0 || echo 1)"
rm -f "$WORK/pa11y-cfg-seen.json"
trap '' PIPE
run_audit_sh "$AUDIT" true SITEMAP_URL=https://example.com/sitemap.xml MAX_URLS=50 \
  URLS="https://example.com/p/005999 https://example.com/p/000002 https://example.com/p/005999"
trap - PIPE
check "a clean audit still exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check "no Broken pipe, nor any write error, in the job log" "$(grep -qiE 'broken pipe|write (failed|error)' "$STDERR" && echo 1 || echo 0)"
check "the config gets the explicit urls first, in their order, then the sitemap's, 50 in all, none twice" "$(cfg_urls "$WORK/pa11y-cfg-seen.json" | cmp -s - "$WORK/want-urls.txt" && echo 0 || echo 1)"
check "…and the summary says the cap cut the list: 50 of 6000 audited" "$(in_summary 'URLs: 50 of 6000 audited' && echo 0 || echo 1)"
run_audit_sh "$AUDIT" true SITEMAP_URL=https://example.com/sitemap.xml MAX_URLS=025
check "max-urls 025 cuts at 25, as head -n did (decimal, never octal)" "$(in_summary 'URLs: 25 of 6000 audited' && echo 0 || echo 1)"

echo
echo "# (K) max-urls must be a whole number; anything else is a fault, never a clean skip"
# Until v1.29.10 a value head -n could not read emptied the list, which then reported
# "no URLs to audit — skipped" and exited 0 under fail-on-violations, no page audited.
for bad in abc 1e1 '-5' '25 ' "$(printf '5\n::error::injected')"; do
  rm -f "$WORK/pa11y-cfg-seen.json"
  run_audit_sh "$AUDIT" true SITEMAP_URL=https://example.com/sitemap.xml MAX_URLS="$bad"
  shown=$(printf '%q' "$bad")
  check "max-urls $shown: enforcing exits 1" "$([ "$RC" -eq 1 ] && echo 0 || echo 1)"
  check "…reported as a crash naming max-urls, not a skip" "$(in_summary 'a11y-audit crashed' && in_summary 'max-urls must be a whole number' && ! in_summary 'no URLs to audit' && echo 0 || echo 1)"
  check "…and pa11y-ci never ran" "$([ -e "$WORK/pa11y-cfg-seen.json" ] && echo 1 || echo 0)"
done
# The last value carries a newline: quoted, it cannot start a workflow-command line.
check "a newline in max-urls stays on the crash line (no log line starts with ::)" "$(grep -q '^::' "$STDERR" && echo 1 || echo 0)"
run_audit_sh "$AUDIT" false SITEMAP_URL=https://example.com/sitemap.xml MAX_URLS=abc
check "report mode exits 0 on the same fault" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
run_audit_sh "$AUDIT" true SITEMAP_URL=https://example.com/sitemap.xml MAX_URLS=0
check "max-urls 0 audits nothing: the skip it always was, not a crash" "$([ "$RC" -eq 0 ] && in_summary 'no URLs to audit' && ! in_summary 'a11y-audit crashed' && echo 0 || echo 1)"
run_audit_sh "$AUDIT" true URLS="https://example.com/b https://example.com/a" MAX_URLS=2
check "a list the cap does not cut keeps the plain count" "$(in_summary 'URLs: 2$' && echo 0 || echo 1)"
run_audit_sh "$AUDIT" true MAX_URLS=9 \
  URLS=$'# the pages we sell from https://example.com/no\r\nhttps://example.com/b   # the front one\n\t#https://example.com/no\nhttps://example.com/a#top'
check "a # note in urls is no page, wherever its line starts; a URL's own fragment stays" \
  "$([ "$RC" -eq 0 ] && in_summary 'URLs: 2$' && [ "$(cfg_urls "$WORK/pa11y-cfg-seen.json" | tr '\n' ' ')" = "https://example.com/b https://example.com/a#top " ] && echo 0 || echo 1)"
rm -f "$WORK/bin/curl" "$WORK/big-sitemap.xml" "$WORK/pa11y-cfg-seen.json"

echo
echo "# (L) sitemaps as sites serve them, read with the real curl from a loopback origin"
# The pa11y-ci stand-in from (J) still answers a pass, so only the URL list is under test.
node "$HERE/selftest-fixtures.mjs" serve "$WORK/requests.log" "$WORK/ports.json" >/dev/null 2>&1 &
server=$!
disown "$server"
for _ in $(seq 1 50); do [ -s "$WORK/ports.json" ] && break; sleep 0.1; done
A="http://127.0.0.1:$(node -p 'JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).A' "$WORK/ports.json" 2>/dev/null)"
check "the fixture server listens" "$(curl -fsS -o /dev/null "$A/page" && echo 0 || echo 1)"
got_urls() { cfg_urls "$WORK/pa11y-cfg-seen.json" | tr '\n' ' '; }
audit_sitemap() { rm -f "$WORK/pa11y-cfg-seen.json"; run_audit_sh "$AUDIT" "$@"; }
audit_sitemap true SITEMAP_URL="$A/sitemap-index.xml"
check "an index is expanded to its pages, with &amp; decoded and CDATA and split lines read" "$([ "$RC" -eq 0 ] && [ "$(got_urls)" = "$A/amp?a=1&b=2 $A/banner-fixed $A/page " ] && echo 0 || echo 1)"
audit_sitemap true SITEMAP_URL="$A/sitemap-moved.xml"
check "a sitemap that redirects is followed" "$([ "$RC" -eq 0 ] && [ "$(got_urls)" = "$A/page " ] && echo 0 || echo 1)"
audit_sitemap true SITEMAP_URL="$A/sitemap-plain.xml"
check "a sitemap served as text/plain with no namespace is read" "$([ "$RC" -eq 0 ] && [ "$(got_urls)" = "$A/page " ] && echo 0 || echo 1)"
audit_sitemap true SITEMAP_URL="$A/sitemap-partial.xml"
check "an index with one dead child: its pages are audited, and the summary counts the child" "$([ "$RC" -eq 0 ] && [ "$(got_urls)" = "$A/page " ] && in_summary '1 sitemap file(s) could not be read' && echo 0 || echo 1)"
check "…which the log names, with the reason" "$(grep -q "WARN: $A/sitemap-none.xml: HTTP 404" "$STDOUT" && echo 0 || echo 1)"
audit_sitemap true SITEMAP_URL="$A/sitemap-partial.xml" GITHUB_ACTIONS=true
check "…where, on Actions, the sitemap's text cannot issue a command either" "$(awk '/^::stop-commands::/ { w = substr($0, 18) } /WARN: / { ok = (w != "") } w != "" && $0 == "::" w "::" { w = "" } END { exit !(ok && w == "") }' "$STDOUT" && echo 0 || echo 1)"
for dead in "$A/sitemap-none.xml" "$A/sitemap-empty.xml" http://127.0.0.1:1/sitemap.xml; do
  name="${dead##*/} on ${dead%/*}"; name="${name%% on "$A"}"
  audit_sitemap true SITEMAP_URL="$dead"
  check "$name, enforcing: exit 1, a crash naming sitemap-url, never a skip" "$([ "$RC" -eq 1 ] && in_summary 'a11y-audit crashed' && in_summary 'sitemap-url. gave no page' && ! in_summary 'no URLs to audit' && echo 0 || echo 1)"
  audit_sitemap true SITEMAP_URL="$dead" URLS="$A/page"
  check "…beside an explicit url too" "$([ "$RC" -eq 1 ] && in_summary 'sitemap-url. gave no page' && [ ! -e "$WORK/pa11y-cfg-seen.json" ] && echo 0 || echo 1)"
  audit_sitemap false SITEMAP_URL="$dead"
  check "…report mode: exit 0, the crash still reported" "$([ "$RC" -eq 0 ] && in_summary 'sitemap-url. gave no page' && echo 0 || echo 1)"
done
audit_sitemap true SITEMAP_URL="$A/sitemap-none.xml" MAX_URLS=0
check "max-urls 0 beside a dead sitemap is still the documented skip" "$([ "$RC" -eq 0 ] && in_summary 'no URLs to audit' && echo 0 || echo 1)"
kill "$server" 2>/dev/null; server=""

echo
echo "# (M) a quote or a backslash in an input stays inside its JSON string"
odd='https://example.test/?q="a"\b'
rm -f "$WORK/pa11y-cfg-seen.json"
run_audit_sh "$AUDIT" true URLS="$odd" STANDARD='WCAG"2\AA' RUNNER='axe  "x\y"' VERIFY_TOKEN="$TOKEN\"\\z" GRADE_BEHIND_DIALOG=off
node -e '
  const c = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const ok = c.urls.length === 1 && c.urls[0] === process.argv[2] && c.defaults.standard === "WCAG\"2\\AA"
    && c.defaults.runners[0].endsWith("/http-status-runner.cjs") && c.defaults.runners.slice(1).join(" ") === "axe \"x\\y\"" && c.defaults.headers["X-Verify-Source"] === process.argv[3];
  process.exit(ok ? 0 : 1);' "$WORK/pa11y-cfg-seen.json" "$odd" "$TOKEN\"\\z" 2>/dev/null
check "the config is valid JSON and carries each value as given" $?

echo
echo "# (N) a URL that was not audited is counted and named, and never called WCAG debt"
# Lines as pa11y-ci 5.0.0 prints them, measured on the real one (selftest-install.sh runs it).
RUNS="$WORK/pa11y-runs.txt"
stub_counted() { stub_pa11y "$@"; { sed 1q "$WORK/bin/pa11y-ci"; printf 'echo run >> %q\n' "$RUNS"; sed 1d "$WORK/bin/pa11y-ci"; } > "$WORK/bin/counted"; mv "$WORK/bin/counted" "$WORK/bin/pa11y-ci"; chmod +x "$WORK/bin/pa11y-ci"; : > "$RUNS"; }
two="https://x.test/ https://x.test/down"
stub_counted 2 " > https://x.test/ - 0 errors" " > https://x.test/down - Failed to run" "" "Errors in https://x.test/down:" "" " • Error: net::ERR_CONNECTION_REFUSED at https://x.test/down"
run_audit_sh "$AUDIT" true URLS="$two" GRADE_BEHIND_DIALOG=off
check "one clean, one unreachable: retried once" "$([ "$(grep -c run "$RUNS")" -eq 2 ] && echo 0 || echo 1)"
check "…enforcing: exit 1 as a crash, with no WCAG errors claimed" "$([ "$RC" -eq 1 ] && in_summary 'a11y-audit crashed' && ! in_summary 'WCAG errors found' && echo 0 || echo 1)"
check "…1 of 2, the URL named, and not 'No page was audited'" "$(in_summary '1 of 2 URLs were not audited' && in_summary 'could not be loaded, so it was not audited: .https://x.test/down' && ! in_summary 'No page was audited' && echo 0 || echo 1)"
run_audit_sh "$AUDIT" false URLS="$two" GRADE_BEHIND_DIALOG=off
check "…report mode: exit 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
gone=(" > https://x.test/gone - Failed to run" "" "Errors in https://x.test/gone:" "" " • Error: the page answered HTTP 404, so it was not audited")
stub_pa11y 2 " > https://x.test/ - 0 errors" "${gone[@]}"
run_audit_sh "$AUDIT" true URLS="https://x.test/ https://x.test/gone" GRADE_BEHIND_DIALOG=off
check "a page that answered 404: a crash naming the status and the URL, no WCAG errors claimed" "$([ "$RC" -eq 1 ] && in_summary 'the page answered HTTP 404, so it was not audited: .https://x.test/gone' && in_summary '1 answered with an HTTP error' && ! in_summary 'WCAG errors found' && echo 0 || echo 1)"
run_audit_sh "$AUDIT" false URLS="https://x.test/ https://x.test/gone" GRADE_BEHIND_DIALOG=off
check "…report mode: exit 0" "$([ "$RC" -eq 0 ] && in_summary 'HTTP 404' && echo 0 || echo 1)"
stub_counted 2 " > https://x.test/ - 0 errors" "${gone[@]}"
run_audit_sh "$AUDIT" true URLS="https://x.test/ https://x.test/gone" GRADE_BEHIND_DIALOG=off
check "…and the list is audited once: a 404 is not retried" "$([ "$RC" -eq 1 ] && [ "$(grep -c run "$RUNS")" -eq 1 ] && ! in_summary 'retrying once' && echo 0 || echo 1)"
stub_counted 2 "${gone[@]}" " > https://x.test/busy - Failed to run" "" "Errors in https://x.test/busy:" "" " • Error: the page answered HTTP 503, so it was not audited"
run_audit_sh "$AUDIT" true URLS="https://x.test/busy https://x.test/gone" GRADE_BEHIND_DIALOG=off
check "…a 503 beside it is" "$([ "$RC" -eq 1 ] && [ "$(grep -c run "$RUNS")" -eq 2 ] && in_summary 'retrying once' && echo 0 || echo 1)"
stub_counted 2 " > https://x.test/ - 3 errors" "${gone[@]}"
run_audit_sh "$AUDIT" true URLS="https://x.test/ https://x.test/gone" GRADE_BEHIND_DIALOG=off
check "beside real violations: the WCAG verdict stands, the 404 is listed apart, nothing is retried" "$([ "$RC" -eq 1 ] && in_summary 'WCAG errors found' && in_summary 'HTTP 404' && ! in_summary 'crashed' && [ "$(grep -c run "$RUNS")" -eq 1 ] && echo 0 || echo 1)"
many=(); urls_many=""; n=1
while [ "$n" -le 30 ]; do many+=(" > https://x.test/$n - Failed to run"); urls_many="$urls_many https://x.test/$n"; n=$((n + 1)); done
stub_pa11y 2 "${many[@]}"
run_audit_sh "$AUDIT" false URLS="$urls_many" MAX_URLS=30 GRADE_BEHIND_DIALOG=off
check "30 of them: 20 rows and a count of the rest" "$([ "$(grep -c 'could not be loaded, so' "$SUMMARY")" -eq 20 ] && in_summary 'and 10 more' && echo 0 || echo 1)"
node -e '
  const { run } = require(process.argv[1]);
  const at = async (nav) => { globalThis.performance = { getEntriesByType: () => nav }; try { return (await run()).length; } catch (e) { return e.message; } };
  Object.defineProperty(globalThis, "performance", { writable: true, value: null });
  (async () => {
    const got = [await at([{ responseStatus: 200 }]), await at([{ responseStatus: 399 }]), await at([{ responseStatus: 0 }]), await at([{}]), await at([]), await at([{ responseStatus: 400 }]), await at([{ responseStatus: 503 }])];
    const no = (n) => `the page answered HTTP ${n}, so it was not audited`;
    process.exit(JSON.stringify(got) === JSON.stringify([0, 0, 0, 0, 0, no(400), no(503)]) ? 0 : 1);
  })();' "$HERE/http-status-runner.cjs" 2>/dev/null
check "http-status-runner.cjs stops at 400 and over; 0, absent or no entry says nothing" $?

echo
echo "# (O) page text in the log cannot issue workflow commands"
# commands_held FILE: every line the runner would read as a command (it trims leading spaces, and
# finds ##[ anywhere) sits between ::stop-commands::<token> and ::<token>::, and the last is closed.
commands_held() {
  awk '
    /^::stop-commands::[0-9a-f]+$/ && word == "" { word = substr($0, 18); if (length(word) != 32 || (word in seen)) bad = 1; seen[word] = 1; next }
    word != "" { if ($0 == "::" word "::") word = ""; else if ($0 ~ /^[ \t]*::/ || index($0, "##[")) held++; next }
    /^[ \t]*::/ || index($0, "##[") { bad = 1 }
    END { exit !(held > 0 && !bad && word == "") }' "$1"
}
hostile=(" > https://x.test/ - 1 errors" "   ::error::injected" "::add-mask::e" "x ##[error]injected")
stub_pa11y 2 "${hostile[@]}"
run_audit_sh "$AUDIT" true URLS=https://x.test/ GRADE_BEHIND_DIALOG=off GITHUB_ACTIONS=true
check "on Actions, pa11y-ci's output is held between stop-commands and its token" "$([ "$RC" -eq 1 ] && in_summary 'BLOCKING' && commands_held "$STDOUT" && echo 0 || echo 1)"
first=$(sed -n 's/^::stop-commands:://p' "$STDOUT")
run_audit_sh "$AUDIT" true URLS=https://x.test/ GRADE_BEHIND_DIALOG=off GITHUB_ACTIONS=true
check "…with a new token each run" "$([ -n "$first" ] && [ "$first" != "$(sed -n 's/^::stop-commands:://p' "$STDOUT")" ] && echo 0 || echo 1)"
sed 's|^  status="${PIPESTATUS\[0\]}"|  status="${DELIBERATELY_UNBOUND_XYZ}"|' "$AUDIT" > "$WORK/audit-midway.sh"
check "fault injection applied (inside the held output)" "$(grep -q 'DELIBERATELY_UNBOUND_XYZ' "$WORK/audit-midway.sh" && echo 0 || echo 1)"
run_audit_sh "$WORK/audit-midway.sh" true URLS=https://x.test/ GRADE_BEHIND_DIALOG=off GITHUB_ACTIONS=true
check "…and an abort in the middle still resumes commands" "$([ "$RC" -eq 1 ] && in_summary 'a11y-audit crashed' && commands_held "$STDOUT" && echo 0 || echo 1)"
run_audit_sh "$AUDIT" true URLS=https://x.test/ GRADE_BEHIND_DIALOG=off
check "off Actions the output is as it was" "$(grep -q 'stop-commands' "$STDOUT" && echo 1 || echo 0)"

echo
echo "# (P) fail-on-violations: true and false in any case; anything else is said out loud"
stub_pa11y 2 " > https://x.test/ - 3 errors"
for v in True TRUE; do
  run_audit_sh "$AUDIT" "$v" URLS=https://x.test/ GRADE_BEHIND_DIALOG=off
  check "$v blocks" "$([ "$RC" -eq 1 ] && in_summary 'BLOCKING' && echo 0 || echo 1)"
done
run_audit_sh "$AUDIT" False URLS=https://x.test/ GRADE_BEHIND_DIALOG=off
check "False is report-only, with nothing to say" "$([ "$RC" -eq 0 ] && in_summary 'report-only; set' && ! in_summary 'neither true nor false' && echo 0 || echo 1)"
for v in yes 1 "$(printf 'x\n::error::injected')"; do
  run_audit_sh "$AUDIT" "$v" URLS=https://x.test/ GRADE_BEHIND_DIALOG=off
  check "$(printf '%q' "$v") stays report-only, and the run says so" "$([ "$RC" -eq 0 ] && in_summary 'neither true nor false' && grep -q 'neither true nor false' "$STDERR" && ! grep -q '^::' "$STDERR" && echo 0 || echo 1)"
done
rm -f "$WORK/bin/pa11y-ci"
run_audit_sh "$AUDIT" True URLS=https://x.test/
check "a crash under True exits 1" "$([ "$RC" -eq 1 ] && in_summary 'a11y-audit crashed' && echo 0 || echo 1)"

echo
# ---- the second pass: page-has-heading-one and landmark-one-main behind a dialog --------------
# The stub answers the main run with a clean page and the --json run with $1, as pa11y-ci prints it.
stub_behind() {
  mkdir -p "$WORK/bin"
  printf '%s' "$1" > "$WORK/behind.json"
  { printf '#!/usr/bin/env bash\n'
    printf 'case "$*" in *--json*) cat %q ;; *) printf "> https://x.test/ - 0 errors\\n" ;; esac\n' "$WORK/behind.json"
  } > "$WORK/bin/pa11y-ci"
  chmod +x "$WORK/bin/pa11y-ci"
}
ROW='{"results":{"https://x.test/":[{"code":"page-has-heading-one","message":"Page should contain a level-one heading (graded with 1 open dialog(s) removed)"}]}}'
echo '# the page behind a dialog'
stub_behind "$ROW"
run_audit_sh "$AUDIT" true URLS=https://x.test/
check 'a failure behind a dialog, default: reported, exit 0 under fail-on-violations' "$([ "$RC" = 0 ] && grep -q 'graded with 1 open dialog(s) removed' "$SUMMARY"; echo $?)"
run_audit_sh "$AUDIT" true URLS=https://x.test/ GRADE_BEHIND_DIALOG=block
check 'block, under fail-on-violations: exit 1, BLOCKING' "$([ "$RC" = 1 ] && grep -q 'BLOCKING' "$SUMMARY"; echo $?)"
run_audit_sh "$AUDIT" false URLS=https://x.test/ GRADE_BEHIND_DIALOG=block
check 'block, report mode: exit 0, still listed' "$([ "$RC" = 0 ] && grep -q 'page-has-heading-one:' "$SUMMARY"; echo $?)"
stub_behind "$(node -e 'const r = {}; for (let i = 1; i <= 22; i++) r[`https://x.test/${i}`] = [{ code: "page-has-heading-one", message: "m" }]; console.log(JSON.stringify({ results: r }))')"
run_audit_sh "$AUDIT" true URLS=https://x.test/
check '22 pages failing behind a dialog: 20 rows, then the count of the rest' "$([ "$(grep -c 'page-has-heading-one: m' "$SUMMARY")" = 20 ] && grep -q '^  - …and 2 more$' "$SUMMARY"; echo $?)"
stub_behind "$ROW"
run_audit_sh "$AUDIT" true URLS=https://x.test/ GRADE_BEHIND_DIALOG=off
check 'off: no second pass' "$([ "$RC" = 0 ] && ! grep -q 'page-has-heading-one' "$SUMMARY"; echo $?)"
stub_behind '{"results":{}}'
run_audit_sh "$AUDIT" true URLS=https://x.test/ GRADE_BEHIND_DIALOG=block
check 'a clean second pass says so' "$([ "$RC" = 0 ] && grep -q 'also pass with any open dialog' "$SUMMARY"; echo $?)"
for bad in 'not json' '{"results":{"https://x.test/":[{"message":"Failed to run"}]}}'; do
  stub_behind "$bad"
  run_audit_sh "$AUDIT" true URLS=https://x.test/ GRADE_BEHIND_DIALOG=block
  check "a second pass that could not run is a note, never a verdict: $bad" "$([ "$RC" = 0 ] && grep -q 'could not run' "$SUMMARY" && ! grep -q 'crashed' "$SUMMARY"; echo $?)"
done
stub_behind '{"results":{"https://x.test/":[],"https://x.test/gone":[{"message":"the page answered HTTP 404, so it was not audited"}]}}'
run_audit_sh "$AUDIT" true URLS="https://x.test/ https://x.test/gone"
check 'one page the second pass could not read, one clean: the pass is reported, and the gap with it' "$([ "$RC" = 0 ] && grep -q 'also pass with any open dialog' "$SUMMARY" && grep -q '1 of 2 URLs could not be read in this pass' "$SUMMARY"; echo $?)"
run_audit_sh "$AUDIT" false URLS=https://x.test/ GRADE_BEHIND_DIALOG=maybe
check 'an unknown grade-behind-dialog is a tool fault, no page audited' "$(grep -q 'grade-behind-dialog must be' "$SUMMARY"; echo $?)"

if [ "$fails" -eq 0 ]; then
  echo "✅ all a11y-audit self-tests passed"
  exit 0
fi
echo "❌ $fails a11y-audit self-test(s) failed"
exit 1
