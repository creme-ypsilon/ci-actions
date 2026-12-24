#!/usr/bin/env bash
# pull-tier: does this deploy run need to re-pull the CMS content?
#
# `decide` writes pull=true|false (+ reason) to $GITHUB_OUTPUT. `record` writes the
# marker after a successful pull. Every unknown, every fault, resolves to PULL —
# a needless pull costs minutes; a skipped one ships stale content.
#
# Why: on the fleet's Astro sites a CODE push re-pulled the whole catalogue (44–136 s
# measured 2026-09-21) although content changes arrive by repository_dispatch,
# incrementally, and actions/cache had already restored the last pulled state. The
# cache is trusted only on its own evidence: the marker `record` left, young enough,
# whose fingerprint still matches the files on disk, and whose hash of the pull inputs is
# that of this run's commit too.
set -uo pipefail

# ---- crash guard — armed before EVERY other statement ------------------------
# A fault here must become "pull", loudly, never a silent skip: the handler reads
# only environment values with defaults (a script variable may be unassigned at the
# abort) and writes the fail-safe output itself. `trap … EXIT`, not ERR — `set -u`
# aborts without firing ERR (ci-actions README, "A tool fault is never a finding").
_finished=""
# shellcheck disable=SC2329  # invoked by the EXIT trap below
_on_exit() {
  local rc=$?
  [ -n "$_finished" ] && return 0
  echo "::warning title=pull-tier FAULT::tier.sh aborted (rc=$rc, mode=${MODE:-?}) — resolving to pull=true (fail-safe); fix the action" >&2
  # lint-allow-stdio-path: the same local-run fallback as $out below, and swallowed if it fails
  { printf 'pull=true\nreason=pull-tier faulted (rc=%s) — fail-safe pull\n' "$rc"; } >> "${GITHUB_OUTPUT:-/dev/stdout}" 2>/dev/null || true
  exit 0
}
trap _on_exit EXIT
finish() { _finished=1; exit "$1"; }

MODE="${MODE:-decide}"
PATHS="${PATHS:-}"
COUNT_PATHS="${COUNT_PATHS:-}"
MARKER="${MARKER:-content-cache/pull-marker.json}"
MAX_AGE_DAYS="${MAX_AGE_DAYS:-8}"
FORCE_EVENTS="${FORCE_EVENTS:-repository_dispatch schedule workflow_dispatch}"
EVENT_NAME="${EVENT_NAME:-}"
BEFORE_SHA="${BEFORE_SHA:-}"
PR_BASE_SHA="${PR_BASE_SHA:-}"
HEAD_SHA="${HEAD_SHA:-}"
# The /dev/stdout fallback serves local runs only: Actions always sets GITHUB_OUTPUT. By
# hand, stdout is where the step outputs show; stderr carries the human line. decide()'s
# append is not guarded, but errexit is off and every path exits 0, so where /dev/stdout
# will not open (ENXIO on Linux when stdout is a socket) bash prints its error and the
# run goes on: the decision still reaches stderr, and the exit code is unchanged.
# lint-allow-stdio-path: the outputs' one local copy; a failed open cannot change the exit
out="${GITHUB_OUTPUT:-/dev/stdout}"
summary="${GITHUB_STEP_SUMMARY:-/dev/null}"

decide() {  # decide <pull:true|false> <reason>
  printf 'pull=%s\nreason=%s\n' "$1" "$2" >> "$out"
  printf '%s\n' "pull-tier: pull=$1 — $2" >&2
  printf -- '- pull-tier: **pull=%s** — %s\n' "$1" "$2" >> "$summary" 2>/dev/null || true
  finish 0
}

# fingerprint → one line per count-path: "<path> <n>"; a dir counts files, a file its bytes,
# an absent path 0. Order = input order, so two fingerprints compare as strings.
fingerprint() {
  local p n
  printf '%s\n' "$COUNT_PATHS" | while IFS= read -r p; do
    p=${p## }; p=${p%% }
    [ -n "$p" ] || continue
    if [ -d "$p" ]; then n=$(find "$p" -type f 2>/dev/null | wc -l | tr -d ' ')
    elif [ -f "$p" ]; then n=$(wc -c < "$p" | tr -d ' ')
    else n=0; fi
    printf '%s %s\n' "$p" "$n"
  done
}

# GitHub `paths:` glob → bash case pattern: `**` matches across `/` (a bare `*` in
# `case` already does), so the translation is `**`→`*`. `**/x` → `*/x` does NOT match a
# top-level `x` — that errs toward "not matched", i.e. toward the fail-safe when this
# is used to skip; here a miss means NOT forcing a pull, so callers list top-level
# files explicitly (the fleet's lists do).
GLOBS=()                         # $PATHS so translated, once: inputs_hash asks about every file
while IFS= read -r g; do
  g=${g## }; g=${g%% }; g=${g//\*\*/\*}
  [ -z "$g" ] || GLOBS+=("$g")
done <<< "$PATHS"
matches_any() {  # matches_any <file>
  local pat
  for pat in ${GLOBS[@]+"${GLOBS[@]}"}; do      # bash 3.2 calls an empty array unbound
    # shellcheck disable=SC2254  # the pattern is meant to glob
    case "$1" in $pat) return 0 ;; esac
  done
  return 1
}

# One hash over the pull inputs as HEAD_SHA has them: mode, blob id and path of each file $PATHS
# matches. Not the commit: GitHub makes a pull request's merge commit anew for every run, so no
# later checkout has the one the content was pulled at. Fails when git cannot list the files.
inputs_hash() {
  local list line
  # -z (v1.24.2): git's default core.quotePath C-quotes a non-ASCII path, which no glob matches.
  # NULs become newlines for the loop, and pipefail keeps git's exit.
  list=$(git ls-tree -r -z "$HEAD_SHA" 2>/dev/null | tr '\0' '\n') || return 1
  [ -n "$list" ] || return 1
  while IFS= read -r line; do
    if matches_any "${line#*$'\t'}"; then printf '%s\n' "$line"; fi
  done <<< "$list" | git hash-object --stdin 2>/dev/null
}

# The object id the marker holds under <key>, or nothing.
marker_id() { sed -n "1s/.*\"$1\":\"\([0-9a-f]*\)\".*/\1/p" "$MARKER" 2>/dev/null; }

case "$MODE" in
  record)
    mkdir -p "$(dirname "$MARKER")" 2>/dev/null || true
    # A content event may have pulled only the changed items, so the rest of the cache is still
    # what the older marker's inputs made of it: keep their hash (and their commit, for whoever
    # reads the marker), or the next push would skip the full pull a changed input still owes.
    keep=""
    for ev in $FORCE_EVENTS; do
      [ "$EVENT_NAME" != "$ev" ] || [ ! -f "$MARKER" ] || keep=1
    done
    if [ -n "$keep" ]; then sha=$(marker_id sha); inputs=$(marker_id inputs)
    else sha=$HEAD_SHA; inputs=$(inputs_hash) || inputs=""; fi
    {
      printf '{"at":%s,"sha":"%s","inputs":"%s","fingerprint":[' "$(date +%s)" "$sha" "$inputs"
      first=1
      fingerprint | while IFS= read -r line; do
        [ "$first" = 1 ] && first=0 || printf ','
        printf '"%s"' "$line"
      done
      printf ']}\n'
    } > "$MARKER"
    printf '%s\n' "pull-tier: marker recorded at $MARKER ($(fingerprint | tr '\n' ';'))${inputs:+, pull inputs $inputs}" >&2
    finish 0 ;;
  decide) ;;
  *) echo "::warning title=pull-tier::unknown mode '$MODE' — resolving to pull" >&2; decide true "unknown mode '$MODE'" ;;
esac

# 1. Content events always pull.
for ev in $FORCE_EVENTS; do
  [ "$EVENT_NAME" = "$ev" ] && decide true "event '$EVENT_NAME' is a content event"
done

# 2. A push/PR that touched a pull input pulls. Unknown base → pull.
base=""
case "$EVENT_NAME" in
  pull_request) base="$PR_BASE_SHA" ;;
  push)         base="$BEFORE_SHA" ;;
esac
case "$base" in ""|0000000000000000000000000000000000000000) decide true "no known base for '$EVENT_NAME' (first push / new branch)" ;; esac
git cat-file -e "$base^{commit}" 2>/dev/null || decide true "base $base is not in this checkout (shallow clone?)"
# -z as in inputs_hash. --no-renames: a file moved OUT of a watched path is otherwise named by
# its new path only.
changed=$(git diff --name-only --no-renames -z "$base" "$HEAD_SHA" 2>/dev/null | tr '\0' '\n') || decide true "git diff $base..$HEAD_SHA failed"
while IFS= read -r f; do
  [ -n "$f" ] || continue
  if matches_any "$f"; then decide true "'$f' is a pull input (changed in $base..$HEAD_SHA)"; fi
done <<< "$changed"

# 3. The cache must vouch for itself: marker present, young, made by these pull inputs,
# fingerprint intact.
[ -f "$MARKER" ] || decide true "no marker at $MARKER (cold cache, evicted, or first run)"
at=$(sed -n 's/.*"at":\([0-9]*\).*/\1/p' "$MARKER" | head -1)
case "$at" in ''|*[!0-9]*) decide true "marker at $MARKER is unreadable" ;; esac
age_days=$(( ( $(date +%s) - at ) / 86400 ))
[ "$age_days" -le "$MAX_AGE_DAYS" ] || decide true "marker is ${age_days}d old (max ${MAX_AGE_DAYS}d)"
# The event's own range misses an input that an earlier push changed whose run died before
# `record`, and one that a pull request's last run had and this one takes back.
made_by=$(marker_id inputs)
[ -n "$made_by" ] || decide true "marker at $MARKER does not say which pull inputs made the cached content (an older version wrote it, or git could not list them)"
now=$(inputs_hash) || decide true "git could not list the files of $HEAD_SHA, so nobody knows its pull inputs"
[ "$now" = "$made_by" ] || decide true "the pull inputs are not the ones the cached content was pulled with (at commit $(marker_id sha))"
want=$(sed -n 's/.*"fingerprint":\[\(.*\)\].*/\1/p' "$MARKER" | head -1 | tr -d '"' | tr ',' '\n')
have=$(fingerprint)
[ "$want" = "$have" ] || decide true "on-disk fingerprint differs from the marker's ($(printf '%s' "$have" | tr '\n' ';') vs $(printf '%s' "$want" | tr '\n' ';'))"
decide false "cached content is ${age_days}d old and intact ($(printf '%s' "$have" | tr '\n' ';')); no pull input changed"
