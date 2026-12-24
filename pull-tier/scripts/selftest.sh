#!/usr/bin/env bash
# Offline self-test for pull-tier — every branch of `decide`, the `record` marker,
# and the crash guard, against a throwaway git repo. bash 3.2 + bash 5.
# Run: bash pull-tier/scripts/selftest.sh   (exit 0 = pass, 1 = a regression)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TIER="$HERE/tier.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fails=0
check() { if [ "$2" -eq 0 ]; then printf '  ✅ %s\n' "$1"; else printf '  ❌ %s\n' "$1"; fails=$((fails + 1)); fi; }

R="$WORK/repo"; mkdir -p "$R"; cd "$R" || exit 1
git init -q .; git config user.email t@t; git config user.name t
mkdir -p src/content/posts src/content/pages src/lib scripts content-cache
printf 'a\n' > src/content/posts/a.md; printf 'b\n' > src/content/posts/b.md; printf 'p\n' > src/content/pages/p.md
printf '// pull\n' > scripts/migrate-wp.ts; printf 'x\n' > src/lib/wp-record.ts; printf 'h\n' > src/pages.astro
printf 'content-cache/\n' > .gitignore          # a cache, as in a caller's repo: no checkout touches it
git add -A; git commit -qm base; BASE=$(git rev-parse HEAD)
printf 'h2\n' > src/pages.astro; git commit -qam "template change"; HEAD1=$(git rev-parse HEAD)

PATHS_IN=$'scripts/migrate-*.ts\nsrc/lib/**\nsrc/content.config.ts\n.github/workflows/deploy.yml'
COUNTS=$'src/content/posts\nsrc/content/pages'
run_tier() {  # run_tier <script> <mode> [KEY=VAL ...] → OUT (file), STDERR (file), RC
  local script="$1" mode="$2"; shift 2
  OUT="$WORK/out.txt"; STDERR="$WORK/err.txt"; : > "$OUT"; : > "$STDERR"
  env -i PATH="/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin" HOME="$WORK" GITHUB_OUTPUT="$OUT" \
      MODE="$mode" PATHS="$PATHS_IN" COUNT_PATHS="$COUNTS" MARKER="content-cache/pull-marker.json" \
      HEAD_SHA="$(git rev-parse HEAD)" "$@" bash "$script" >/dev/null 2>"$STDERR"
  RC=$?
}
pull_is() { grep -qx "pull=$1" "$OUT"; }
reason_has() { grep -qi -- "$1" "$OUT"; }

echo "# record → marker"
run_tier "$TIER" record
check "record exits 0" "$([ "$RC" -eq 0 ] && echo 0 || echo 1)"
check "marker written with the fingerprint" "$(grep -q '"fingerprint":\["src/content/posts 2","src/content/pages 1"\]' content-cache/pull-marker.json && echo 0 || echo 1)"

echo; echo "# decide: a template-only push with an intact, fresh marker → pull=false"
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$BASE"
check "pull=false" "$(pull_is false && echo 0 || echo 1)"; check "…reason says intact" "$(reason_has 'intact' && echo 0 || echo 1)"

echo; echo "# decide: content events always pull"
for ev in repository_dispatch schedule workflow_dispatch; do
  run_tier "$TIER" decide EVENT_NAME="$ev" BEFORE_SHA="$BASE"
  check "$ev → pull=true" "$(pull_is true && echo 0 || echo 1)"
done

echo; echo "# decide: a push that touched a pull input → pull=true (glob forms)"
printf '// pull2\n' > scripts/migrate-wp.ts; git commit -qam "pull script"; HEAD2=$(git rev-parse HEAD)
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD1"
check "scripts/migrate-*.ts changed → pull=true" "$(pull_is true && reason_has 'pull input' && echo 0 || echo 1)"
mkdir -p src/lib/deep; printf 'y\n' > src/lib/deep/z.ts; git add -A; git commit -qm "lib deep"; HEAD3=$(git rev-parse HEAD)
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD2"
check "src/lib/** matches a nested file → pull=true" "$(pull_is true && echo 0 || echo 1)"
run_tier "$TIER" decide EVENT_NAME=pull_request PR_BASE_SHA="$HEAD2"
check "pull_request diffs against the PR base sha" "$(pull_is true && echo 0 || echo 1)"
run_tier "$TIER" record
run_tier "$TIER" decide EVENT_NAME=pull_request PR_BASE_SHA="$HEAD3"
check "pull_request with no input change and a fresh marker → pull=false" "$(pull_is false && echo 0 || echo 1)"
# docs/ sorts first: the input is the diff's second path, so its NUL separator must survive too.
mkdir -p docs; printf 'n\n' > docs/note.md; printf 'g\n' > 'src/lib/λεξικό.ts'; git add -A; git commit -qm "greek lib"; HEAD4=$(git rev-parse HEAD)
quoted=$(env -i PATH="$PATH" HOME="$WORK" git diff --name-only "$HEAD3" "$HEAD4")
check "control: git prints the Greek path C-quoted without -z (else the next check is vacuous)" "$(grep -q '^"src/lib/[\]' <<<"$quoted" && echo 0 || echo 1)"
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD3"
check "a changed Greek-named pull input (src/lib/λεξικό.ts) → pull=true" "$(pull_is true && reason_has 'λεξικό.ts.*pull input' && echo 0 || echo 1)"
run_tier "$TIER" record
mkdir -p attic; git mv src/lib/wp-record.ts attic/wp-record.ts; git commit -qm "input moved out"; HEAD5=$(git rev-parse HEAD)
check "control: git names a moved file by its new path only (else the next check is vacuous)" "$([ "$(git diff --name-only "$HEAD4" "$HEAD5")" = attic/wp-record.ts ] && echo 0 || echo 1)"
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD4"
check "a pull input moved OUT of its watched path → pull=true" "$(pull_is true && reason_has 'src/lib/wp-record.ts.*pull input' && echo 0 || echo 1)"
# 100 KB of globs after the one that hits: more than a pipe holds, so a writer that is cut off
# at the first hit dies of SIGPIPE every time, not twice in 3000 (one env string is capped at 128 KB).
long=$(printf 'attic/**\n'; awk 'BEGIN { for (i = 0; i < 2500; i++) printf "never/matches/this/long/glob/%08d/**\n", i }')
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD4" PATHS="$long"
check "a glob that hits first in a long list is still a hit → pull=true" "$(pull_is true && reason_has 'attic/wp-record.ts.*pull input' && echo 0 || echo 1)"

echo; echo "# decide: the pull inputs are not the ones the cached content was pulled with"
printf 'c1\n' > src/pages.astro; git commit -qam "css only"; HEAD6=$(git rev-parse HEAD)
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
check "the push that changed an input died before record; the next push is template-only → pull=true" "$(pull_is true && reason_has "pull inputs.*$HEAD4" && echo 0 || echo 1)"
run_tier "$TIER" record EVENT_NAME=repository_dispatch
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
check "…a content event in between (it may pull a few items only) does not hide it → pull=true" "$(pull_is true && reason_has "pull inputs.*$HEAD4" && echo 0 || echo 1)"
run_tier "$TIER" record EVENT_NAME=push
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
check "…the pull that push forced clears it → pull=false" "$(pull_is false && echo 0 || echo 1)"
rm content-cache/pull-marker.json; run_tier "$TIER" record EVENT_NAME=repository_dispatch
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
check "a content event with no older marker records its own inputs → pull=false" "$(pull_is false && echo 0 || echo 1)"
cp content-cache/pull-marker.json "$WORK/good-marker.json"
printf 'g2\n' > 'src/lib/λεξικό.ts'; git commit -qam "greek input"; HEAD7=$(git rev-parse HEAD)
printf 'c2\n' > src/pages.astro; git commit -qam "css again"
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD7"
check "…a Greek-named one (src/lib/λεξικό.ts) is seen as well → pull=true" "$(pull_is true && reason_has "pull inputs.*$HEAD6" && echo 0 || echo 1)"
git checkout -q --detach "$HEAD6"
run_tier "$TIER" record PATHS=""; run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5" PATHS=""
check "no \`paths\` given: there is no input to differ → pull=false" "$(pull_is false && echo 0 || echo 1)"
hash=$(sed -n 's/.*"inputs":"\([^"]*\)".*/\1/p' "$WORK/good-marker.json")
for bad in '' zzz HEAD "${hash%??????????}" deadbeefdeadbeefdeadbeefdeadbeefdeadbeef; do
  sed "s/\"inputs\":\"[^\"]*\"/\"inputs\":\"$bad\"/" "$WORK/good-marker.json" > content-cache/pull-marker.json
  run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
  check "a marker whose inputs are '$bad' vouches for nothing → pull=true" "$(pull_is true && reason_has 'pull inputs' && echo 0 || echo 1)"
done
sed 's/"sha":"[^"]*"/"sha":"deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"/' "$WORK/good-marker.json" > content-cache/pull-marker.json
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
check "the commit it names is there for people: one this checkout does not have costs no pull" "$(pull_is false && echo 0 || echo 1)"
# Byte for byte what v1.33.0 wrote, whose commit is one of this checkout and changed no input since.
printf '{"at":%s,"sha":"%s","fingerprint":["src/content/posts 2","src/content/pages 1"]}\n' "$(date +%s)" "$HEAD6" > content-cache/pull-marker.json
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
check "a marker of v1.33.0, which says nothing of the inputs → pull=true" "$(pull_is true && reason_has 'marker.*pull inputs' && echo 0 || echo 1)"
run_tier "$TIER" record EVENT_NAME=repository_dispatch
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
check "…nor does a content event vouch for it → pull=true" "$(pull_is true && reason_has 'marker.*pull inputs' && echo 0 || echo 1)"
run_tier "$TIER" record EVENT_NAME=push
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
check "…and the pull that forced records them: once, not every time → pull=false" "$(pull_is false && echo 0 || echo 1)"

echo; echo "# decide: pull_request, where every run checks out a merge commit GitHub has just made"
forget() { rm -f ".git/objects/${1%"${1#??}"}/${1#??}"; }      # as if no checkout ever had that commit
pr_run() {  # pr_run <PR head> → MERGE, the commit such a run is on; the one before it is gone
  local last="${MERGE:-}"
  git checkout -q --detach "$HEAD6"; git merge -q --no-ff -m "test merge" "$1"; MERGE=$(git rev-parse HEAD)
  [ -z "$last" ] || forget "$last"
  run_tier "$TIER" decide EVENT_NAME=pull_request PR_BASE_SHA="$HEAD6"
}
pr_commit() { printf '%s\n' "$2" > "$1"; git commit -qam "pr"; PR=$(git rev-parse HEAD); }
git checkout -q --detach "$HEAD6"
pr_commit docs/note.md one; PR1=$PR; pr_commit docs/note.md two; PR2=$PR
pr_commit src/lib/deep/z.ts other; PR3=$PR; pr_commit src/lib/deep/z.ts y; PR4=$PR; pr_commit docs/note.md five; PR5=$PR
rm content-cache/pull-marker.json
pr_run "$PR1"; run_tier "$TIER" record EVENT_NAME=pull_request PR_BASE_SHA="$HEAD6"; first=$MERGE
pr_run "$PR2"
check "control: the merge commit the marker names is not in the next checkout" "$(grep -q "$first" content-cache/pull-marker.json && ! git cat-file -e "$first" 2>/dev/null && echo 0 || echo 1)"
check "a second run, no input changed → pull=false" "$(pull_is false && echo 0 || echo 1)"
pr_run "$PR3"; check "a run whose PR changes an input → pull=true" "$(pull_is true && reason_has 'z.ts.*pull input' && echo 0 || echo 1)"
run_tier "$TIER" record EVENT_NAME=pull_request PR_BASE_SHA="$HEAD6"
pr_run "$PR4"
check "…the next one takes it back: the PR changes no input now, but the cached content was made by one → pull=true" "$(pull_is true && reason_has "pull inputs.*pulled with" && echo 0 || echo 1)"
run_tier "$TIER" record EVENT_NAME=pull_request PR_BASE_SHA="$HEAD6"
pr_run "$PR5"; check "…and that pull clears it → pull=false" "$(pull_is false && echo 0 || echo 1)"

echo; echo "# decide: a force-pushed branch, whose replaced commits no checkout has"
for file in docs/note.md src/lib/deep/z.ts; do
  git checkout -q --detach "$HEAD6"; pr_commit "$file" replaced; run_tier "$TIER" record EVENT_NAME=push
  git checkout -q --detach "$HEAD6"; forget "$PR"; gone=$PR; pr_commit docs/note.md "instead of $file"; tip=$PR
  run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$gone"
  check "the forced push itself, whose base is gone ($file) → pull=true" "$(pull_is true && reason_has "$gone is not in this checkout" && echo 0 || echo 1)"
  printf 'c3\n' > src/pages.astro; git commit -qam "css on top"
  run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$tip"
  if [ "$file" = docs/note.md ]; then
    check "its run died before record, and the cache is the replaced tip's, with the same inputs → pull=false" "$(pull_is false && echo 0 || echo 1)"
  else
    check "…with an input only the replaced tip had → pull=true" "$(pull_is true && reason_has "pull inputs.*pulled with" && echo 0 || echo 1)"
  fi
done

echo; echo "# git cannot say what the pull inputs are → pull"
git checkout -q --detach "$HEAD6"; mkdir -p "$WORK/bin"; real=$(command -v git)
while IFS='|' read -r sub how what; do
  printf '#!/bin/sh\n[ "$1" != %s ] || { %s; }\nexec "%s" "$@"\n' "$sub" "$how" "$real" > "$WORK/bin/git"; chmod +x "$WORK/bin/git"
  cp "$WORK/good-marker.json" content-cache/pull-marker.json
  run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5" PATH="$WORK/bin:/usr/bin:/bin"
  check "decide, $what → pull=true" "$(pull_is true && reason_has 'git could not' && echo 0 || echo 1)"
  run_tier "$TIER" record EVENT_NAME=push PATH="$WORK/bin:/usr/bin:/bin"
  run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD5"
  check "record, $what: the marker vouches for nothing → pull=true" "$([ "$RC" -eq 0 ] && pull_is true && reason_has 'marker.*pull inputs' && echo 0 || echo 1)"
done <<'EOF'
ls-tree|exit 128|git ls-tree fails
ls-tree|exit 0|git ls-tree prints nothing
ls-tree|printf '100644 blob 0\tsrc/lib/a.ts\0'; exit 128|git ls-tree dies half way
hash-object|exit 128|git hash-object fails
EOF
cp "$WORK/good-marker.json" content-cache/pull-marker.json

echo; echo "# decide: the cache must vouch for itself"
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA=0000000000000000000000000000000000000000
check "all-zero base → pull=true" "$(pull_is true && reason_has 'no known base' && echo 0 || echo 1)"
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA=deadbeefdeadbeefdeadbeefdeadbeefdeadbeef
check "unknown base sha → pull=true" "$(pull_is true && echo 0 || echo 1)"
rm src/content/posts/b.md
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD6"
check "fingerprint mismatch (a file gone) → pull=true" "$(pull_is true && reason_has 'fingerprint' && echo 0 || echo 1)"
printf 'b\n' > src/content/posts/b.md
old=$(( $(date +%s) - 9*86400 )); sed -i.bak "s/\"at\":[0-9]*/\"at\":$old/" content-cache/pull-marker.json; rm -f content-cache/pull-marker.json.bak
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD6"
check "9-day-old marker → pull=true" "$(pull_is true && reason_has 'old' && echo 0 || echo 1)"
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD6" MAX_AGE_DAYS=30
check "…unless max-age-days allows it" "$(pull_is false && echo 0 || echo 1)"
rm content-cache/pull-marker.json
run_tier "$TIER" decide EVENT_NAME=push BEFORE_SHA="$HEAD6"
check "no marker → pull=true" "$(pull_is true && reason_has 'no marker' && echo 0 || echo 1)"

echo; echo "# crash guard: an abort resolves to pull=true, exit 0, and says so"
sed 's|^MAX_AGE_DAYS="${MAX_AGE_DAYS:-8}"|MAX_AGE_DAYS="${DELIBERATELY_UNBOUND_XYZ}"|' "$TIER" > "$WORK/tier-unbound.sh"
grep -q DELIBERATELY_UNBOUND_XYZ "$WORK/tier-unbound.sh"; check "fault injection applied" $?
run_tier "$WORK/tier-unbound.sh" decide EVENT_NAME=push BEFORE_SHA="$HEAD6"
check "abort exits 0 with pull=true" "$([ "$RC" -eq 0 ] && pull_is true && echo 0 || echo 1)"
check "…and the reason names the fault" "$(reason_has 'faulted' && grep -q 'FAULT' "$STDERR" && echo 0 || echo 1)"

echo; if [ "$fails" -eq 0 ]; then echo "pull-tier selftest: all green"; exit 0; fi
echo "pull-tier selftest: $fails regression(s)"; exit 1
