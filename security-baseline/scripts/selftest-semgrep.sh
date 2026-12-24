#!/usr/bin/env bash
# selftest-semgrep.sh — what scan.mjs asks of semgrep, asked of the real one (v1.34.0).
#
#   bash security-baseline/scripts/selftest-semgrep.sh        (needs git, node, semgrep or $SEMGREP_BIN)
#
# selftest-scope.mjs pins what each leg is handed, over a stub. That the pinned semgrep then reads it is
# semgrep's to say, and it says nothing when it does not: a file it takes no language from is skipped
# without a word, a name that starts with a dash is a flag, and --severity selects one level, not a floor.
# So this runs the real scan.mjs over a throwaway repository whose head commit adds, each with one sink:
#   src/pages/go.astro   the frontmatter (line 3), a <script> (line 8), and    scanned as a .ts copy
#                        two on line 10, the first ending in a // comment
#   src/run.mts          line 1                                              the same
#   --exclude=a.php      a tracked file with that name, beside a.php          neither may be left out
#   src/long.php         a query with 20,000 characters before its variable   the SQL rule's regex has a limit
# under a local two-rule config (one ERROR rule, one WARNING) and semgrep-severity: WARNING, so no
# network is touched, and with the other scanners off or stubbed. Then two full scans of a tree with a .ts
# and an .mts in each directory: the copies must follow semgrep's own walk. Exit 0 = every assertion held.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
SG="${SEMGREP_BIN:-semgrep}"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/selftest-semgrep.XXXXXX")" || { echo "::error title=security-baseline self-test::selftest-semgrep: cannot create a work dir"; exit 1; }
trap 'rm -rf "$work"' EXIT
fail=0
# check DESCRIPTION COMMAND...: one assertion (a compound test goes through eval).
check() {
	local d="$1"
	shift
	if "$@"; then echo "  ✅ $d"; else fail=1; echo "::error title=security-baseline self-test::selftest-semgrep: $d"; fi
}
has() { grep -qF -- "$1" "$work/report"; }
hasnt() { ! grep -qF -- "$1" "$work/report"; }

cat >"$work/rules.yaml" <<'EOF'
rules:
  - { id: selftest-error, languages: [typescript, javascript], severity: ERROR, message: selftest error, pattern: dangerous($X) }
  - { id: selftest-warning, languages: [php], severity: WARNING, message: selftest warning, pattern: dangerous($X) }
EOF
repo="$work/repo"
mkdir -p "$repo/src/pages"
g() { git -C "$repo" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false "$@" >/dev/null 2>&1; }
g init -b main
echo base >"$repo/README.md"
g add -A
g commit -m base
cat >"$repo/src/pages/go.astro" <<'EOF'
---
const to = Astro.url.search;
dangerous(to);
---
<h1>dangerous(text)</h1>

<script>
  dangerous(location.hash);
</script>
<script>ready() // note</script><script>dangerous(name)</script>
<script>dangerous(origin)</script>
EOF
printf 'dangerous(process.argv);\n' >"$repo/src/run.mts"
printf '<?php dangerous($a);\n' >"$repo/a.php"
printf '<?php dangerous($b);\n' >"$repo/--exclude=a.php"
# shellcheck disable=SC2016   # the $ are PHP's
{ printf '<?php\nfunction f($v) { global $wpdb;\n\treturn $wpdb->get_results("SELECT a FROM t WHERE '; printf 'col_1 = 1 AND %.0s' $(seq 1430); printf 'b = $v"); }\n'; } >"$repo/src/long.php"
for f in src/key.ts src/key.mts tests/key.ts src/key.test.mts; do
	mkdir -p "$repo/${f%/*}" && printf 'export const key = "1x00000000000000000000AA";\n' >"$repo/$f"
done
g add -A
g commit -m head
# gitleaks cannot be turned off: this one looked and found nothing.
cat >"$work/gitleaks" <<'EOF'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = --report-path ] && echo '[]' >"$2"; shift; done
exit 0
EOF
chmod +x "$work/gitleaks"

# scan DIR SCOPE SEMGREP: scan.mjs over DIR, its report and stderr kept, its exit status returned.
scan() {
	(
		cd "$1" || exit 9
		env -u GITHUB_ACTIONS -u GITHUB_STEP_SUMMARY -u GITHUB_BASE_REF -u GITHUB_EVENT_BEFORE \
			SEMGREP_BIN="$3" GITLEAKS_BIN="$work/gitleaks" VERIFIED_SECRETS=off ENABLE_SCA=false ENABLE_SECRETS_HISTORY=false \
			SEMGREP_CONFIG="$work/rules.yaml" SAST_SEVERITY=WARNING SCAN_SCOPE="$2" FAIL_ON_CRITICAL=true \
			node "$here/scan.mjs"
	) >"$work/report" 2>"$work/err"
}
# show: the last report, once something in it was not as expected.
shown=0
show() {
	[ "$fail" = "$shown" ] && return
	shown=1
	echo "  -- the report:"
	sed 's/^/     /' "$work/report"
	[ -s "$work/err" ] && { echo "  -- stderr:"; sed 's/^/     /' "$work/err"; }
}

echo "== semgrep $("$SG" --version 2>/dev/null | tail -1): staged copies, a dash in a name, a minimum severity, a long query"
scan "$repo" diff "$SG"
rc=$?
check "it blocked, on findings and not on a fault (exit 1; got $rc)" eval '[ "$rc" = 1 ] && hasnt "could not look"'
check "an .astro page: its frontmatter, on its own line" has 'src/pages/go.astro:3'
check "an .astro page: its <script>, on its own line" has 'src/pages/go.astro:8'
check "an .astro page: its template's text is not code" hasnt 'src/pages/go.astro:5'
check "…a // comment that ends one script hides neither the next on its line nor the line after" eval \
	'has "src/pages/go.astro:10" && has "src/pages/go.astro:11" && hasnt "src/pages/go.astro:12"'
check "an .mts file" has 'src/run.mts:1'
check "a file whose name is a semgrep flag is scanned" has '--exclude=a.php:1'
check "…and hides no other file" eval 'grep -F "a.php:1" "$work/report" | grep -vF -- "--exclude=" | grep . >/dev/null'
check "semgrep-severity: WARNING keeps the ERROR rule beside the WARNING one" eval 'has "selftest error" && has "selftest warning"'
check "no copy's own path reaches the report" hasnt 'sb-stage-'
check "a variable after 20,000 characters of SQL is still reported" has 'src/long.php:3'
check "a rule's own path filter holds, for a copy by its file's name: a test key in a test is not reported" eval \
	'has "src/key.ts:1" && has "src/key.mts:1" && hasnt "tests/key" && hasnt "src/key.test.mts"'
show

echo "== a full scan: a copy is made exactly where semgrep's own walk would have gone"
tree="$work/tree"
for d in node_modules build dist vendor .env .venv .tox .npm .yarn test tests testsuite .semgrep .semgrep_logs __tests__ out src; do
	mkdir -p "$tree/in/$d"
	printf 'dangerous(1);\n' | tee "$tree/in/$d/ts-$d.ts" >"$tree/in/$d/mts-$d.mts"
done
t() { git -C "$tree" -c user.name=t -c user.email=t@example.com -c commit.gpgsign=false "$@" >/dev/null 2>&1; }
t init -b main
t add -f -A
t commit -m tree
cat >"$work/semgrep-kept" <<EOF
#!/bin/sh
out=\$("$SG" "\$@"); rc=\$?
printf '%s\n' "\$out" >>"$work/json"
printf '%s\n' "\$out"
exit \$rc
EOF
chmod +x "$work/semgrep-kept"
# walked EXT: the directories whose EXT file semgrep read, by the name of the file (a copy keeps it).
walked() { grep -oE "/$1-[A-Za-z_.]+\\.$1(\\.ts)?\"" "$work/json" | sed -E "s/^\\/$1-(.*)\\.$1(\\.ts)?\"\$/\\1/" | sort -u | tr '\n' ' '; }
walks() {   # walks TITLE DIR-IT-READS DIR-IT-SKIPS
	local reads="$2" skips="$3" ts mts
	: >"$work/json"
	scan "$tree" full "$work/semgrep-kept"
	ts="$(walked ts)" mts="$(walked mts)"
	check "$1: the same directories for .ts and .mts (.ts: $ts/ .mts: $mts)" test "$ts" = "$mts"
	check "…and it is semgrep's own walk: $reads read, $skips not" eval '[[ " $ts" == *" $reads "* && " $ts" != *" $skips "* ]]'
	show
}
walks "no .semgrepignore" src tests
printf '# ours\nsrc/\nin/out\n' >"$tree/.semgrepignore"
t add -A
t commit -m ignore
walks "with a .semgrepignore, which replaces semgrep's own list" tests src

if [ "$fail" != 0 ]; then
	echo "❌ selftest-semgrep failed"
else
	echo "✅ selftest-semgrep: the real semgrep reads what scan.mjs hands it"
fi
exit "$fail"
