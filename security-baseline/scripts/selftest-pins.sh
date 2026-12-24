#!/usr/bin/env bash
#
# selftest-pins.sh — install-pinned.sh and the pins it reads, tested (v1.21.0; npm locks v1.22.0).
#
#   bash security-baseline/scripts/selftest-pins.sh [--offline]
#
# (O) offline: every pin in tool-pins.txt is well-formed and equals its `<tool>-version` default
#     in security-baseline/action.yml (osv-scanner's in deps-currency/action.yml too); semgrep's
#     default equals the lock's; every `*-sha256` input defaults to empty, so a moved version can
#     never borrow the pinned digest; the lock pins every package `==` with hashes and allows
#     wheels only; rules/gitleaks.toml, the configuration every gitleaks run is given (v1.32.0), is
#     the pinned gitleaks' own: its header names that version and the digest of the upstream file
#     below its sentinel, and both agree with the pin; and no action.yml or workflow downloads a
#     release binary, pip-installs, pipes curl into a shell or tar, or npm-installs a package at
#     anything but an exact version, outside the installer. npm (v1.22.0): no action.yml or workflow runs a local `npm install` (it resolves
#     ranges; a committed lock goes through `npm ci`); every committed package-lock.json names each
#     package with a registry tarball and its sha512 integrity, and agrees with its package.json,
#     whose dependencies are exact versions; a11y-audit installs through scripts/install.sh (`npm
#     ci --ignore-scripts` on its lock, Chrome for Testing through the installer), and audit.sh's
#     token-scope note names the pa11y and pa11y-ci the lock installs, so a lock that moves either
#     fails here until that scope is measured again; every osv-scanner.toml ignore says why and
#     expires within 100 days. Needs node.
# (R) also under --offline (v1.32.4): the installer's real curl against a local server. A download
#     that fails once (618, 404, a connection cut halfway) is retried and installs the verified
#     file; a retry that gets another file is refused; one that always fails stops after 4
#     attempts and installs nothing; a curl without --retry-all-errors still installs. Needs node.
# (I) also under --offline: semgrep's install, started in a tree holding its own venv.py, pip.py and
#     logging.py, runs none of them. Needs a python3 with venv.
# (N) the real release assets (the four binaries; chrome-for-testing's install is a11y-audit's
#     real-install self-test): each binary's pin installs; the digest of another asset, a version
#     moved without a digest (nothing downloaded: a curl stub on PATH logs every call, and a
#     control proves the stub is the curl the installer runs), a malformed digest or version, a
#     failed download and an unknown tool each exit 1 with their own message and install nothing,
#     and a binary already in place stays as it was; a moved version with its right digest, and
#     the pin in GitHub's `sha256:<HEX>` spelling, install. No temp dir outlives a run.
# (S) semgrep, on Linux x86_64 with python3 >= 3.10 (required on CI, skipped with a note on a
#     laptop): a version moved without a digest is refused before any venv exists; the digest of
#     another wheel is refused by pip and links nothing; the lock installs a semgrep that runs;
#     the pinned version with its right digest (the override path) installs.
#
# Each installer run gets its own INSTALL_DIR and RUNNER_TEMP under one private dir, so nothing
# lands on the runner's PATH and nothing here sees an install another step made. The installer's
# own `::error` lines are printed indented, so they are not raised as annotations of this run.
# Exit 0 = every assertion held.

set -uo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
sb="$root/security-baseline"
installer="$sb/scripts/install-pinned.sh"
pins="$sb/tool-pins.txt"
lock="$sb/semgrep-requirements.txt"
tools='gitleaks trufflehog osv-scanner hadolint'
pinned="$tools chrome-for-testing"
offline=0
[ "${1:-}" = --offline ] && offline=1

fail=0
n=0
ok() { n=$((n + 1)); echo "ok   $1"; }
bad() { n=$((n + 1)); fail=1; echo "::error title=selftest-pins::$1"; }
# check DESCRIPTION COMMAND...: one assertion.
check() {
	local d="$1"
	shift
	if "$@"; then ok "$d"; else bad "$d"; fi
}
has() { case "$1" in *"$2"*) return 0 ;; esac; return 1; }
sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# default_of FILE INPUT: an action.yml input's `default:`, quotes stripped.
default_of() {
	awk -v k="  $2:" '
		index($0, k) == 1 && length($0) == length(k) { f = 1; next }
		f && /^  [A-Za-z]/ { exit }
		f && /^    default:/ { sub(/^    default:[ \t]*/, ""); gsub(/["\047]/, ""); print; exit }' "$1"
}
pin_version() { awk -v t="$1" '$1 == t { print $2 }' "$pins"; }
pin_sha() { awk -v t="$1" '$1 == t { print $3 }' "$pins"; }

echo "== (O) the pins agree with every action.yml, and nothing installs around them"
for t in $pinned; do
	check "tool-pins.txt: exactly one pin for $t" [ "$(awk -v t="$t" '$1 == t' "$pins" | wc -l | tr -d ' ')" = 1 ]
	check "tool-pins.txt: $t's digest is 64 lowercase hex digits" eval '[[ "$(pin_sha '"$t"')" =~ ^[0-9a-f]{64}$ ]]'
done
check "tool-pins.txt: pins these five tools and nothing else" \
	[ "$(awk '!/^#/ && NF { print $1 }' "$pins" | sort | tr '\n' ' ')" = "chrome-for-testing gitleaks hadolint osv-scanner trufflehog " ]
check "tool-pins.txt: chrome-for-testing's version is a Chrome build (four numbers)" \
	eval '[[ "$(pin_version chrome-for-testing)" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]'
for pair in gitleaks:gitleaks trufflehog:trufflehog osv:osv-scanner hadolint:hadolint; do
	input="${pair%%:*}-version" t="${pair#*:}"
	check "security-baseline/action.yml: $input defaults to $t's pin ($(pin_version "$t"))" \
		[ "$(default_of "$sb/action.yml" "$input")" = "$(pin_version "$t")" ]
done
check "deps-currency/action.yml: osv-version defaults to osv-scanner's pin" \
	[ "$(default_of "$root/deps-currency/action.yml" osv-version)" = "$(pin_version osv-scanner)" ]
lock_version="$(sed -n 's/^semgrep==\([^ ;\\]*\).*/\1/p' "$lock")"
check "the lock pins semgrep exactly once" [ "$(grep -c '^semgrep==' "$lock")" = 1 ]
check "security-baseline/action.yml: semgrep-version defaults to the lock's semgrep ($lock_version)" \
	[ "$(default_of "$sb/action.yml" semgrep-version)" = "$lock_version" ]
for input in semgrep-sha256 gitleaks-sha256 trufflehog-sha256 osv-sha256 hadolint-sha256; do
	check "security-baseline/action.yml: $input defaults to empty (the pin applies only to the pinned version)" \
		eval '[ -z "$(default_of "$sb/action.yml" '"$input"')" ] && grep -q "^  '"$input"':$" "$sb/action.yml"'
done
check "deps-currency/action.yml: osv-sha256 defaults to empty" \
	eval '[ -z "$(default_of "$root/deps-currency/action.yml" osv-sha256)" ] && grep -q "^  osv-sha256:$" "$root/deps-currency/action.yml"'
check "the lock allows wheels only (--only-binary :all:)" grep -qx -- '--only-binary :all:' "$lock"
lock_problems="$(awk '
	function done_req() { if (name != "" && hashes == 0) print name ": no --hash"; name = ""; hashes = 0 }
	/^[[:space:]]*#/ || /^[[:space:]]*$/ || /^--/ { next }
	/^[A-Za-z0-9]/ {
		done_req(); name = $1
		if ($1 !~ /^[A-Za-z0-9][A-Za-z0-9._-]*==[^=]+$/) print $1 ": not pinned with =="
		reqs++
	}
	{ hashes += gsub(/--hash=sha256:[0-9a-f]{64}/, "&") }
	END { done_req(); if (reqs < 2) print "fewer than two requirements: " reqs }' "$lock")"
check "the lock pins every package == and hashes each${lock_problems:+ ($lock_problems)}" [ -z "$lock_problems" ]
# gitleaks' configuration is rules/gitleaks.toml, vendored (v1.32.0): scan.mjs passes it as --config on
# every run, so the scanned commit's own .gitleaks.toml is never read. Its header names the gitleaks it
# was taken from and the sha256 of the upstream file below the sentinel line; a gitleaks bump that
# moves the pin and forgets the toml, or a toml edited by hand, fails here.
gl_toml="$sb/rules/gitleaks.toml"
gl_header() { awk -v k="# $1:" 'index($0, k) == 1 { sub(/^# [a-z0-9-]+: */, ""); print; exit }' "$gl_toml"; }
gl_body_sha() {
	sed '1,/^# --- upstream file follows/d' "$gl_toml" |
		if command -v sha256sum >/dev/null 2>&1; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1
}
check "rules/gitleaks.toml is vendored whole: the header's sentinel line, then at least 200 [[rules]]" \
	eval 'grep -q "^# --- upstream file follows" "$gl_toml" && [ "$(grep -c "^\[\[rules\]\]" "$gl_toml")" -ge 200 ]'
check "rules/gitleaks.toml: its gitleaks-version header ($(gl_header gitleaks-version)) is the pin ($(pin_version gitleaks))" \
	eval '[ -n "$(gl_header gitleaks-version)" ] && [ "$(gl_header gitleaks-version)" = "$(pin_version gitleaks)" ]'
check "rules/gitleaks.toml: its source header names that version's config/gitleaks.toml" \
	has "$(gl_header source)" "/v$(pin_version gitleaks)/config/gitleaks.toml"
check "rules/gitleaks.toml: the file below the sentinel hashes to the header's sha256" \
	eval '[ -n "$(gl_header sha256)" ] && [ "$(gl_body_sha)" = "$(gl_header sha256)" ]'
surfaces=("$root"/*/action.yml "$root"/.github/workflows/*.yml)
around="$(grep -nE 'releases/download|pip3? install([^a-z]|$)|curl[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba)?sh|curl[^|]*\|[[:space:]]*tar|wget ' "${surfaces[@]}" | sed "s|^$root/||")"
check "no action.yml or workflow downloads a release, pip-installs or pipes curl into sh/tar outside install-pinned.sh${around:+: $around}" [ -z "$around" ]
floating="$(grep -nE 'npm (i|install) (-g|--global)' "${surfaces[@]}" | grep -vE '@[0-9]+\.[0-9]+\.[0-9]+([^0-9A-Za-z.-]|$)' | sed "s|^$root/||")"
check "every global npm install names an exact version${floating:+: $floating}" [ -z "$floating" ]
local_install="$(grep -nE 'npm (i|install)([[:space:]]|$)' "${surfaces[@]}" | grep -vE 'npm (i|install) (-g|--global)' | sed "s|^$root/||")"
check "no action.yml or workflow runs a local npm install (a committed lock goes through npm ci)${local_install:+: $local_install}" [ -z "$local_install" ]

# Every committed npm lock (and any new one not yet ignored): a registry tarball and a sha512
# integrity for each package, in step with its package.json, whose dependencies and overrides are exact.
npm_locks="$(git -C "$root" ls-files -co --exclude-standard -- '*package-lock.json' 2>/dev/null)"
check "the repo has npm locks to check (git ls-files found some)" [ -n "$npm_locks" ]
for l in $npm_locks; do
	problems="$(node -e '
		const fs = require("fs"), path = require("path");
		const file = process.argv[1], lock = JSON.parse(fs.readFileSync(file, "utf8"));
		const pkg = JSON.parse(fs.readFileSync(path.join(path.dirname(file), "package.json"), "utf8"));
		const out = [];
		if (lock.lockfileVersion !== 3) out.push(`lockfileVersion ${lock.lockfileVersion}, not 3`);
		for (const [k, v] of Object.entries(lock.packages || {})) {
			// npm 11 refuses a lock that leaves out a dependency a locked package names, an optional one for
			// another OS included ("Missing: fsevents@2.3.2 from lock file"); npm 10 installs it without a word.
			// Looked up as node does: the package, then each one around it, then the root.
			const held = (n) => { for (let d = k; ; d = d.slice(0, d.lastIndexOf("node_modules/")).replace(/[/]$/, "")) { if (lock.packages[`${d}${d && "/"}node_modules/${n}`]) return true; if (!d) return false; } };
			for (const n of Object.keys({ ...v.dependencies, ...v.optionalDependencies })) if (!held(n)) out.push(`${k || "the root"} needs ${n}, which the lock leaves out`);
			if (!k) continue;
			if (v.link) { out.push(`${k} is a link`); continue; }
			if (!/^https:\/\/registry\.npmjs\.org\/.+\.tgz$/.test(v.resolved || "")) out.push(`${k} resolved from ${v.resolved}`);
			if (!/^sha512-[A-Za-z0-9+/]{86}==$/.test(v.integrity || "")) out.push(`${k} has no sha512 integrity`);
		}
		for (const f of ["devDependencies", "optionalDependencies", "peerDependencies", "bundleDependencies", "bundledDependencies"]) if (pkg[f]) out.push(`package.json has ${f}`);
		const deps = pkg.dependencies || {};
		for (const [n, r] of Object.entries(deps)) if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(r)) out.push(`package.json: ${n} ${r} is not an exact version`);
		const root = (lock.packages || {})[""] || {};
		if (JSON.stringify(root.dependencies || {}) !== JSON.stringify(deps)) out.push("the lock root and package.json list different dependencies");
		for (const [n, r] of Object.entries(deps)) if (((lock.packages || {})[`node_modules/${n}`] || {}).version !== r) out.push(`the lock does not install ${n} ${r}`);
		if (!Object.keys(deps).length) out.push("package.json has no dependencies");
		const exactOverrides = (o, at) => {
			for (const [n, r] of Object.entries(o)) {
				if (r && typeof r === "object") exactOverrides(r, `${at}${n} > `);
				else if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(r)) out.push(`package.json: override ${at}${n} ${r} is not an exact version`);
			}
		};
		exactOverrides(pkg.overrides || {}, "");
		for (const [n, r] of Object.entries(pkg.overrides || {})) {
			if (typeof r !== "string") continue;
			const at = Object.entries(lock.packages || {}).filter(([k]) => k.endsWith(`node_modules/${n}`));
			if (!at.length) out.push(`package.json overrides ${n}, which the lock does not install`);
			if (/^[0-9]+\.[0-9]+\.[0-9]+$/.test(r)) for (const [k, v] of at) if (v.version !== r) out.push(`the lock installs ${k} ${v.version}, not the override ${r}`);
		}
		console.log(out.join("; "));' "$root/$l" 2>&1)"
	check "$l: every package a registry tarball with a sha512 integrity, in step with package.json's exact versions${problems:+ ($problems)}" [ -z "$problems" ]
done

# a11y-audit (v1.22.0): pa11y-ci from its lock with no lifecycle script, Chrome for Testing from its pin.
a11y="$root/a11y-audit"
code_of() { grep -vE '^[[:space:]]*#' "$1"; }
check "a11y-audit/action.yml installs through scripts/install.sh and runs no npm or npx itself" \
	eval 'grep -q "scripts/install.sh" "$a11y/action.yml" && ! code_of "$a11y/action.yml" | grep -qE "(^|[^A-Za-z])(npm|npx)([^A-Za-z]|$)"'
check "a11y-audit/scripts/install.sh copies the vendored lock and runs npm ci --ignore-scripts on it" \
	eval 'code_of "$a11y/scripts/install.sh" | grep -q "package-lock.json" && code_of "$a11y/scripts/install.sh" | grep -qE "npm ci( --[a-z][a-z=-]*)* --ignore-scripts([[:space:]]|[)]|$)" && ! code_of "$a11y/scripts/install.sh" | grep -qE "npm (i|install)([[:space:]]|$)"'
check "a11y-audit/scripts/install.sh installs chrome-for-testing through install-pinned.sh, with no PIN_* from the job" \
	eval 'code_of "$a11y/scripts/install.sh" | grep -q "security-baseline/scripts/install-pinned.sh" && code_of "$a11y/scripts/install.sh" | grep -qE "env -u PIN_VERSION -u PIN_SHA256 .*\"\\\$installer\" chrome-for-testing"'
a11y_lockv() { node -p 'require(process.argv[1]).packages["node_modules/" + process.argv[2]].version' "$a11y/package-lock.json" "$1" 2>/dev/null; }
scope_line="$(grep -m1 'TOKEN SCOPE' "$a11y/scripts/audit.sh")"
check "audit.sh's token-scope note names the pa11y $(a11y_lockv pa11y) and pa11y-ci $(a11y_lockv pa11y-ci) the lock installs (a lock moving either re-measures the scope first): '$scope_line'" \
	eval 'has "$scope_line" "pa11y@$(a11y_lockv pa11y) " && has "$scope_line" "pa11y-ci@$(a11y_lockv pa11y-ci)"'

# osv-scanner reads an osv-scanner.toml beside a lock: every ignore in one says why, and expires.
for t in $(git -C "$root" ls-files -co --exclude-standard -- '*osv-scanner.toml' 2>/dev/null); do
	problems="$(node -e '
		const fs = require("fs");
		const blocks = fs.readFileSync(process.argv[1], "utf8").split(/^\[\[IgnoredVulns\]\][ \t]*$/m).slice(1);
		const out = [], limit = Date.now() + 100 * 86400e3;
		if (!blocks.length) out.push("no [[IgnoredVulns]] entry");
		for (const b of blocks) {
			const get = (k) => ((b.match(new RegExp(`^${k}[ \t]*=[ \t]*(.+)$`, "m")) || [])[1] || "").trim();
			const id = get("id").replace(/"/g, "") || "(no id)", until = Date.parse(get("ignoreUntil"));
			if (!/^"[^"]{20,}"$/.test(get("reason"))) out.push(`${id}: no reason`);
			if (!until) out.push(`${id}: no ignoreUntil`);
			else if (until > limit) out.push(`${id}: ignoreUntil ${get("ignoreUntil")} is more than 100 days out`);
		}
		console.log(out.join("; "));' "$root/$t" 2>&1)"
	check "$t: every ignore gives a reason and expires within 100 days${problems:+ ($problems)}" [ -z "$problems" ]
done

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/selftest-pins.XXXXXX")" || { echo "::error::cannot create a work dir"; exit 1; }
srv=''
trap '[ -z "$srv" ] || kill "$srv" 2>/dev/null; rm -rf "$work"' EXIT

# inst NAME TOOL [VAR=VALUE...]: run the installer for TOOL with its own INSTALL_DIR
# ($work/NAME/bin) and RUNNER_TEMP ($work/NAME/tmp); sets $rc and $out, and $bin.
inst() {
	local name="$1" tool="$2"
	shift 2
	bin="$work/$name/bin"
	mkdir -p "$bin" "$work/$name/tmp"
	out="$(env -u PIN_VERSION -u PIN_SHA256 INSTALL_DIR="$bin" RUNNER_TEMP="$work/$name/tmp" "$@" bash "$installer" "$tool" 2>&1)"
	rc=$?
	local a shown=''
	for a in "$@"; do case "$a" in PATH=*) shown="$shown PATH=<curl stub or wrapper first>" ;; *) shown="$shown $a" ;; esac; done
	echo "  -- $name: install-pinned.sh $tool$shown → exit $rc"
	printf '%s\n' "$out" | sed 's/^/     | /'
}

echo "== (R) a failed download is retried, by the real curl against a local server"
# The curl first on PATH hands the installer's own arguments to the real curl, with two changes: the
# release URL becomes the local server's, and http is allowed for it (the last --proto wins). Every
# retry is the real curl's. OLD_CURL=1 refuses --retry-all-errors as curl before 7.71.0 does.
mkdir -p "$work/wrap"
cat >"$work/wrap/curl" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$CURL_ARGS"
args=()
for a in "$@"; do
	if [ "${OLD_CURL:-}" = 1 ] && [ "$a" = --retry-all-errors ]; then
		echo "curl: option --retry-all-errors: is unknown" >&2
		exit 2
	fi
	case "$a" in https://*) a="$LOCAL_URL" ;; esac
	args+=("$a")
done
exec "$REAL_CURL" "${args[@]}" --noproxy '*' --proto '=http' --proto-redir '=http'
EOF
chmod +x "$work/wrap/curl"
# /<case>/<how>: <how> is the first answer ("always-<code>": every answer), then the asset. "cut" closes
# the connection halfway through the asset; "wrong" fails once, then serves another file.
cat >"$work/server.js" <<'EOF'
const fs = require("fs"), http = require("http");
const [, , portFile, log, assetFile] = process.argv, asset = fs.readFileSync(assetFile), seen = {};
const server = http.createServer((req, res) => {
	fs.appendFileSync(log, req.url + "\n");
	const first = !seen[req.url], how = req.url.split("/")[2];
	seen[req.url] = true;
	if (how === "cut" && first) {
		res.writeHead(200, { "content-length": asset.length });
		res.write(asset.subarray(0, asset.length / 2));
		setTimeout(() => res.socket.destroy(), 100);
	} else if (how.startsWith("always-") || (first && how !== "cut")) {
		res.writeHead(Number(how.replace("always-", "")) || 618);
		res.end("an error page");
	} else res.end(how === "wrong" ? "another file" : asset);
});
server.listen(0, "127.0.0.1", () => {
	fs.writeFileSync(portFile + ".new", String(server.address().port));
	fs.renameSync(portFile + ".new", portFile);
});
EOF
awk 'BEGIN { for (i = 0; i < 2000; i++) print "asset line " i }' >"$work/asset"
asset_sha="$(sha256_of "$work/asset")"
: >"$work/requests"
node "$work/server.js" "$work/port" "$work/requests" "$work/asset" &
srv=$!
for _ in $(seq 1 100); do [ -s "$work/port" ] && break; sleep 0.1; done
check "control: the local server is up" [ -s "$work/port" ]
# retried NAME HOW [VAR=VALUE...]: install hadolint from the local server's /NAME/HOW; sets $requests
# (how many reached it) and $took (seconds) beside inst's $rc, $out and $bin.
retried() {
	local name="$1" how="$2" t0=$SECONDS
	shift 2
	inst "$name" hadolint PIN_SHA256="$asset_sha" PATH="$work/wrap:$PATH" REAL_CURL="$(command -v curl)" \
		CURL_ARGS="$work/$name/args" LOCAL_URL="http://127.0.0.1:$(cat "$work/port" 2>/dev/null)/$name/$how" "$@"
	took=$((SECONDS - t0))
	requests="$(grep -cx "/$name/$how" "$work/requests")"
}
for how in 618 404 cut; do
	retried "retry-$how" "$how"
	check "a download that fails once ($how) is retried and installs the verified file (requests: $requests, want 2)" \
		eval '[ "$rc" = 0 ] && [ "$requests" = 2 ] && [ "$(sha256_of "$bin/hadolint")" = "$asset_sha" ]'
done
check "the installer still limits curl to https, redirects included" \
	grep -q -- "--proto =https --proto-redir =https .*https://github.com/hadolint/" "$work/retry-618/args"
check "no retry starts more than 300 s after the first attempt did (--retry-max-time 300)" \
	grep -q -- "--retry-max-time 300 .*https://github.com/hadolint/" "$work/retry-618/args"
retried retry-wrong wrong
check "a retry that gets another file: exit 1, SHA-256 mismatch, nothing installed (requests: $requests, want 2)" \
	eval '[ "$rc" = 1 ] && [ "$requests" = 2 ] && has "$out" "SHA-256 mismatch" && [ ! -e "$bin/hadolint" ]'
retried retry-permanent always-618
check "a download that always fails: exit 1 after 4 attempts, nothing installed (requests: $requests; ${took}s, want under 30)" \
	eval '[ "$rc" = 1 ] && [ "$requests" = 4 ] && [ "$took" -lt 30 ] && has "$out" "download failed" && has "$out" "Nothing was installed" && [ ! -e "$bin/hadolint" ]'
retried retry-old-curl 503 OLD_CURL=1
check "a curl without --retry-all-errors still installs, and still retries a 503 (requests: $requests, want 2)" \
	eval '[ "$rc" = 0 ] && [ "$requests" = 2 ] && [ "$(sha256_of "$bin/hadolint")" = "$asset_sha" ]'
check "no installer temp dir outlives a retried run" eval '[ -z "$(find "$work" -path "*/tmp/install-pinned.*" -print -quit)" ]'
kill "$srv" 2>/dev/null
wait "$srv" 2>/dev/null
srv=''

echo "== (I) semgrep's install runs no Python module of the scanned tree"
# The install step's working directory is the caller's checkout, and `python3 -m` looks for the module
# there first. The planted modules log that they ran and stop; pip has no index to ask, so the real one
# refuses at once. A python3 without venv cannot build one: skipped with a note, except on CI.
if ! python3 -I -c 'import ensurepip, venv' 2>/dev/null; then
	if [ "${GITHUB_ACTIONS:-}" = true ]; then
		bad "the planted-module legs need a python3 with venv; this runner's has none"
	else
		echo "skip the planted-module legs: this python3 has no venv; CI runs them"
	fi
else
	mkdir -p "$work/planted-tree"
	for m in venv ensurepip pip logging; do
		printf 'open("%s", "a").write("%s\\n")\nraise SystemExit("the scanned tree'\''s %s.py ran")\n' "$work/planted.log" "$m" "$m" >"$work/planted-tree/$m.py"
	done
	: >"$work/planted.log"
	(cd "$work/planted-tree" && python3 -m venv --help) >/dev/null 2>&1
	check "control: a plain \`python3 -m venv\` started in that tree runs the tree's own venv.py" \
		[ "$(cat "$work/planted.log")" = venv ]
	: >"$work/planted.log"
	cd "$work/planted-tree" || exit 1
	inst planted semgrep PIP_NO_INDEX=1
	cd "$root" || exit 1
	check "semgrep's install, started in that tree, runs none of it (ran: $(tr '\n' ' ' <"$work/planted.log"))" \
		[ ! -s "$work/planted.log" ]
	check "…and reached the real pip, which had no index: exit 1, nothing linked, no venv left" \
		eval '[ "$rc" = 1 ] && has "$out" "pip refused to install it" && [ ! -e "$bin/semgrep" ] && [ ! -e "$work/planted/tmp/semgrep-$lock_version-venv" ]'
fi

if [ "$offline" = 1 ]; then
	echo "== $n assertions (offline only)"
	exit "$fail"
fi

# Real digests of OTHER assets: well-formed, published, and wrong for what is downloaded.
gitleaks_8300='79a3ab579b53f71efd634f3aaf7e04a0fa0cf206b7ed434638d1547a2470a66e' # gitleaks_8.30.0_linux_x64.tar.gz
semgrep_mac='ba18dbf4f293ed20834b69aae62b9352a089f2c9308e66f6eb43d67ca780e633'   # semgrep 1.178.0, macosx_10_14_x86_64 wheel
semgrep_linux='b7c4a4ba5cad1a6b0e76f7143c164b3f2853b9d0f902f2db2f64006257c941f2' # semgrep 1.178.0, manylinux_2_34_x86_64 wheel

echo "== (N) the release binaries, against the real assets"
for t in $tools; do
	inst "pin-$t" "$t"
	check "$t: the pin installs (exit 0, executable, verified against tool-pins.txt)" \
		eval '[ "$rc" = 0 ] && [ -x "$bin/'"$t"'" ] && has "$out" "verified against the pin in tool-pins.txt"'
done
# The installed file is the program, not the archive it came in (gitleaks and trufflehog ship as
# tar.gz): all four are Linux ELF executables, whatever machine this runs on.
for t in $tools; do
	check "$t: what was installed is an ELF executable, not an archive" \
		[ "$(head -c 4 "$work/pin-$t/bin/$t" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = 7f454c46 ]
done
for t in osv-scanner hadolint; do
	check "$t: what was installed is the pinned file itself" [ "$(sha256_of "$work/pin-$t/bin/$t" 2>/dev/null)" = "$(pin_sha "$t")" ]
done

inst wrong-digest gitleaks PIN_SHA256="$gitleaks_8300"
check "gitleaks 8.30.1 with 8.30.0's digest: exit 1, SHA-256 mismatch, nothing installed" \
	eval '[ "$rc" = 1 ] && has "$out" "SHA-256 mismatch, refusing to install it" && has "$out" "expected $gitleaks_8300 (gitleaks-sha256)" && [ ! -e "$bin/gitleaks" ]'
inst wrong-digest-raw osv-scanner PIN_SHA256="$(pin_sha hadolint)"
check "osv-scanner with hadolint's digest: exit 1, SHA-256 mismatch, nothing installed" \
	eval '[ "$rc" = 1 ] && has "$out" "SHA-256 mismatch" && [ ! -e "$bin/osv-scanner" ]'
mkdir -p "$work/keeps/bin" && printf 'previous\n' >"$work/keeps/bin/gitleaks"
inst keeps gitleaks PIN_SHA256="$gitleaks_8300"
check "a mismatch leaves the binary already in place as it was" \
	eval '[ "$rc" = 1 ] && [ "$(cat "$bin/gitleaks")" = previous ]'

mkdir -p "$work/stub"
printf '#!/bin/sh\necho "curl $*" >>"%s/curl.log"\nexit 22\n' "$work" >"$work/stub/curl"
chmod +x "$work/stub/curl"
inst stub-control gitleaks PATH="$work/stub:$PATH"
check "control: with the curl stub first on PATH the installer's download is the stub's (logged, exit 1, download failed)" \
	eval '[ "$rc" = 1 ] && has "$out" "download failed" && grep -q "gitleaks_8.30.1_linux_x64.tar.gz" "$work/curl.log"'
: >"$work/curl.log"
inst moved-no-digest gitleaks PIN_VERSION=8.30.0 PATH="$work/stub:$PATH"
check "gitleaks-version moved to 8.30.0 without gitleaks-sha256: exit 1, named, nothing downloaded" \
	eval '[ "$rc" = 1 ] && has "$out" "gitleaks 8.30.0 is not the pinned 8.30.1, and no gitleaks-sha256 was given" && [ ! -s "$work/curl.log" ] && [ ! -e "$bin/gitleaks" ]'
inst moved-with-digest gitleaks PIN_VERSION=8.30.0 PIN_SHA256="$gitleaks_8300"
check "gitleaks-version 8.30.0 with its own digest: installs, verified against gitleaks-sha256" \
	eval '[ "$rc" = 0 ] && [ -x "$bin/gitleaks" ] && has "$out" "gitleaks 8.30.0: sha256 $gitleaks_8300 verified against gitleaks-sha256"'
inst github-spelling hadolint PIN_SHA256="sha256:$(pin_sha hadolint | tr 'a-f' 'A-F')"
check "the pinned digest spelled sha256:<UPPERCASE> (GitHub's API form) is accepted" \
	eval '[ "$rc" = 0 ] && [ -x "$bin/hadolint" ]'
inst bad-digest trufflehog PIN_SHA256=abc123
check "a digest that is not 64 hex digits: exit 1, named" \
	eval '[ "$rc" = 1 ] && has "$out" "trufflehog-sha256 is not a SHA-256" && [ ! -e "$bin/trufflehog" ]'
inst bad-version osv-scanner PIN_VERSION='v2.4.0/../../../evil' PIN_SHA256="$(pin_sha osv-scanner)"
check "a version that is not a version (a path): exit 1, named" \
	eval '[ "$rc" = 1 ] && has "$out" "osv-version is not a version" && [ ! -e "$bin/osv-scanner" ]'
inst bad-version-dots hadolint PIN_VERSION='2..12' PIN_SHA256="$(pin_sha hadolint)"
check "a version holding '..': exit 1" eval '[ "$rc" = 1 ] && has "$out" "is not a version"'
inst no-release gitleaks PIN_VERSION=0.0.0 PIN_SHA256="$gitleaks_8300"
check "a release that does not exist: exit 1, download failed (not a digest mismatch), nothing installed" \
	eval '[ "$rc" = 1 ] && has "$out" "download failed" && ! has "$out" "mismatch" && [ ! -e "$bin/gitleaks" ]'
inst unknown notatool
check "an unknown tool: exit 1, named" eval '[ "$rc" = 1 ] && has "$out" "unknown tool '\''notatool'\''"'
check "no installer temp dir outlives its run" eval '[ -z "$(find "$work" -path "*/tmp/install-pinned.*" -print -quit)" ]'

echo "== (S) semgrep, from the hashed lock"
if [ "$(uname -sm)" != "Linux x86_64" ] || ! python3 -c 'import sys, venv; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
	if [ "${GITHUB_ACTIONS:-}" = true ]; then
		bad "semgrep legs need Linux x86_64 and python3 >= 3.10 with venv; this runner has $(uname -sm), $(python3 --version 2>&1)"
	else
		echo "skip semgrep legs: need Linux x86_64 and python3 >= 3.10 (have $(uname -sm), $(python3 --version 2>&1)); CI runs them"
	fi
else
	inst sg-moved-no-digest semgrep PIN_VERSION=1.177.0
	check "semgrep-version moved without semgrep-sha256: exit 1, named, before any venv exists" \
		eval '[ "$rc" = 1 ] && has "$out" "semgrep 1.177.0 is not the pinned $lock_version, and no semgrep-sha256 was given" && [ -z "$(ls "$work/sg-moved-no-digest/tmp")" ]'
	inst sg-wrong-digest semgrep PIN_SHA256="$semgrep_mac"
	check "semgrep with another wheel's digest: pip refuses, exit 1, nothing linked, no venv left" \
		eval '[ "$rc" = 1 ] && has "$out" "pip refused to install it from semgrep-sha256" && has "$out" "THESE PACKAGES DO NOT MATCH THE HASHES" && [ ! -e "$bin/semgrep" ] && [ ! -e "$work/sg-wrong-digest/tmp/semgrep-$lock_version-venv" ]'
	inst sg-pin semgrep
	check "semgrep: the lock installs, and the linked semgrep runs as $lock_version" \
		eval '[ "$rc" = 0 ] && has "$out" "verified against the hashed lock" && [ "$(SEMGREP_SEND_METRICS=off "$bin/semgrep" --version 2>/dev/null)" = "$lock_version" ]'
	inst sg-override semgrep PIN_VERSION="$lock_version" PIN_SHA256="$semgrep_linux"
	check "semgrep $lock_version with its manylinux x86_64 digest (the override path): installs" \
		eval '[ "$rc" = 0 ] && has "$out" "verified against semgrep-sha256" && [ -L "$bin/semgrep" ]'
fi

echo "== $n assertions, $([ "$fail" = 0 ] && echo 'all held' || echo 'FAILED')"
exit "$fail"
