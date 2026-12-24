#!/usr/bin/env bash
# The shapes the selftest workflow's own runs never produce, scanned by scan.mjs with the REAL
# trufflehog (v1.19.6, v1.19.7) and gitleaks (v1.19.8). The workflow's other real-scanner runs are pushes of this repo's
# linear history: a sha for a base (event.before), a checkout on a branch.
# 1. A pull_request checkout. actions/checkout leaves it DETACHED on GitHub's test merge with no local
#    branch, and its base arrives as a ref NAME (origin/<base_ref>), which trufflehog resolves in its
#    own clone of the checkout, where that name does not exist: every PR run scanned nothing until
#    v1.19.0 and FAULTed from v1.19.0 to v1.19.5. And trufflehog walks `git log` newest commit date
#    first and stops at the base, so a walk from the test merge never reached a PR commit dated
#    before the base branch's tip. Here: a PR one commit off main, dated before main's tip.
# 2. A PR that merged its base in, with one commit dated before the base commit it merged. One walk
#    from the PR head stops at that base commit first (v1.19.6); v1.19.7 walks from every segment tip.
# 3. A push of a merge commit whose merged branch holds a commit dated before event.before.
# 4. A push of an octopus merge: three branches at once, each dated before event.before.
# Each fails unless the walk reaches every commit of the range and none of the base's.
# 5. gitleaks' range past a clock skew (v1.19.8), as a push and as a pull_request: main's seven commits
#    after the fork are dated before it, so `git log <base>..HEAD` lists the fork, which main holds,
#    and the REAL gitleaks reads its key. It fails unless the PR's key is secret-pattern and the
#    fork's secrets-history, never secret-pattern; its controls fail when git or gitleaks stop
#    reading the fork into the range, since the shape would then test nothing.
# 6-8. What only a merge commit adds (v1.20.0), which `git log -p` prints no patch for: a push of a
#    merge whose conflict resolution keeps main's key and adds one, and which adds a file; a PR that
#    merged its base in with a key in the resolution; an octopus that adds a file. Each fails unless
#    gitleaks reports, and trufflehog walks, every key the merge adds, and neither its base's.
# 9. A merge the base already holds, which `git rev-list <base>..<head>` lists past a clock skew
#    (seven base commits dated before the fork): neither scanner may read what it added.
# 10-12. A range whose own `git log` dies (v1.20.1): a clone that lacks a range object, then a checkout
#    that does, each read by the real scanner (which exits 0 having read nothing) and FAULTed by the
#    log scan.mjs runs first; and a git on PATH that logs every `git log` pins those logs to the
#    scanners' own, argv and env.
# --only-verified is swapped for an offline pass that prints unverified results, so planted tokens
# (minted per run, never live) show what was walked; it pins the walk on every trufflehog-version
# bump, and shape 5 pins gitleaks' range on every gitleaks-version bump. Needs git, node, openssl,
# trufflehog (or $REAL_TRUFFLEHOG) and gitleaks (or $GITLEAKS_BIN); semgrep has nothing in scope here.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/sb-pr-shape.XXXXXX")"
trap 'rm -rf "$work"' EXIT
# Every failed check is reported, and the script exits 1 at the end: one shape failing hides no other.
fail() { echo "::error title=security-baseline self-test::$1"; echo "$1" >> "$work/failed"; }
fails() { if [ -f "$work/failed" ]; then wc -l < "$work/failed" | tr -d ' '; else echo 0; fi; }
passed() { [ "$(fails)" -ne "$1" ] || echo "✅ $2"; }   # <failures before the shape> <what it showed>
g() { git -c user.name=selftest -c user.email=selftest@example.invalid -c commit.gpgsign=false -c init.defaultBranch=main "$@"; }
commit() { # <iso date> <file> <line> <message>
  printf '%s\n' "$3" > "$2"
  g add "$2"
  GIT_AUTHOR_DATE="$1" GIT_COMMITTER_DATE="$1" g commit -qm "$4"
}
# Token-shaped values are minted per run: a literal one committed here would trip this repo's scan.
tok() { printf 'ghp_%s' "$(openssl rand -hex 18)"; }
# What actions/checkout does on a pull_request: every branch as origin/*, GitHub's test merge of
# feature into main checked out detached, no local branch.
pr_checkout() { # <upstream> <checkout> <test merge's iso date>
  g init -q "$2"
  (
    cd "$2"
    g fetch -q --no-tags "$1" '+refs/heads/*:refs/remotes/origin/*'
    g checkout -q --detach refs/remotes/origin/main
    GIT_COMMITTER_DATE="$3" g merge -q --no-ff --no-edit refs/remotes/origin/feature
    g update-ref refs/remotes/pull/1/merge HEAD
    g checkout -q --detach refs/remotes/pull/1/merge
    [ -z "$(git for-each-ref refs/heads)" ] || fail 'the PR-shaped checkout has a local branch, so it is not the shape under test'
  )
}

wrap="$work/trufflehog-offline"
cat > "$wrap" <<'SH'
#!/usr/bin/env bash
a=()
for x in "$@"; do
  if [[ $x == --only-verified ]]; then a+=(--no-verification --results=unverified); else a+=("$x"); fi
done
"${REAL_TRUFFLEHOG:-trufflehog}" "${a[@]}" | tee -a "$HITS"
exit "${PIPESTATUS[0]}"
SH
chmod +x "$wrap"
# run_scan <checkout> <name> <env…>: scan.mjs over the checkout, its report in $work/<name>.log; every
# trufflehog result lands in $work/<name>.hits. GITHUB_ACTIONS empty: gitleaks flags the planted tokens
# too, and they are worth no annotation. scan: the same, for a shape where every leg must look.
run_scan() {
  local dir="$1" name="$2"
  shift 2
  : > "$work/$name.hits"
  (cd "$dir" && env HITS="$work/$name.hits" TRUFFLEHOG_BIN="$wrap" GITHUB_ACTIONS='' GITHUB_STEP_SUMMARY='' \
    SCAN_SCOPE=diff VERIFIED_SECRETS=on FAIL_ON_CRITICAL=false ENABLE_SECRETS_HISTORY=false ENABLE_SCA=false \
    SEMGREP_SEND_METRICS=off "$@" node "$here/scan.mjs") | tee "$work/$name.log" || true
}
scan() {
  run_scan "$@"
  ! grep -Eq 'could not look|security-baseline crashed' "$work/$2.log" || fail "$2: a scanner leg could not look; see the report above"
}
hit() { grep -q "\"file\":\"$2\"" "$work/$1.hits"; }

cd "$work"
# ---- 1. a pull_request checkout, the PR one commit off main and dated before main's tip ----
n=$(fails)
g init -q up
(
  cd up
  commit 2026-09-01T10:00:00Z README.md base 'where the PR leaves main'
  g checkout -qb feature
  commit 2026-09-01T11:00:00Z pr.txt "pr_token = \"$(tok)\"" 'the PR, dated before main tip'
  g checkout -q main
  commit 2026-09-01T12:00:00Z main.txt "main_token = \"$(tok)\"" 'main moves on'
)
pr_checkout "$work/up" "$work/pr" 2026-09-01T13:00:00Z
scan "$work/pr" pr BASE_REF='' GITHUB_BASE_REF=main GITHUB_EVENT_BEFORE='' PR_HEAD_SHA="$(git -C "$work/pr" rev-parse HEAD^2)"
hit pr pr.txt || fail "trufflehog did not walk the PR's commit (pr.txt), so a PR behind its base would pass unscanned"
! hit pr main.txt || fail "trufflehog walked a main commit the PR does not hold (main.txt), which is pre-existing state"
passed "$n" "pull_request checkout: trufflehog walked the PR's commit and none of main's"

# ---- 2. a PR that merged its base in: one PR commit older than the base commit it merged ----
n=$(fails)
g init -q up2
(
  cd up2
  commit 2026-09-02T10:00:00Z fork.txt "fork_token = \"$(tok)\"" 'where the PR leaves main'
  g checkout -qb feature
  commit 2026-09-02T10:30:00Z pr-old.txt "old_token = \"$(tok)\"" 'the PR, dated before the base commit it merges'
  commit 2026-09-02T12:30:00Z pr-mid.txt "mid_token = \"$(tok)\"" 'the PR, dated after it'
  g checkout -q main
  commit 2026-09-02T12:00:00Z base-merged.txt "base_token = \"$(tok)\"" 'main moves on; the PR merges this in'
  g checkout -q feature
  GIT_AUTHOR_DATE=2026-09-02T13:00:00Z GIT_COMMITTER_DATE=2026-09-02T13:00:00Z g merge -q --no-ff --no-edit main
  commit 2026-09-02T14:00:00Z pr-new.txt "new_token = \"$(tok)\"" 'the PR goes on'
  g checkout -q main
  commit 2026-09-02T15:00:00Z main-after.txt "after_token = \"$(tok)\"" 'main moves on again'
)
pr_checkout "$work/up2" "$work/pr2" 2026-09-02T16:00:00Z
scan "$work/pr2" pr2 BASE_REF='' GITHUB_BASE_REF=main GITHUB_EVENT_BEFORE='' PR_HEAD_SHA="$(git -C "$work/pr2" rev-parse HEAD^2)"
for f in pr-old.txt pr-mid.txt pr-new.txt; do
  hit pr2 "$f" || fail "a PR that merged its base in: trufflehog did not walk $f, a commit of the PR"
done
for f in base-merged.txt main-after.txt fork.txt; do
  ! hit pr2 "$f" || fail "a PR that merged its base in: trufflehog walked $f, a base commit, which is pre-existing state"
done
grep -q 'walked from 2 segment tips' "$work/pr2.log" || fail 'a PR that merged its base in: the report does not say it took two walks'
passed "$n" "a PR that merged its base in: trufflehog walked all three of the PR's commits and none of main's"

# ---- 3. a push: a branch merged onto main with a merge commit, its commit older than event.before ----
n=$(fails)
g init -q push
(
  cd push
  commit 2026-09-03T10:00:00Z fork.txt "fork_token = \"$(tok)\"" 'where the branch leaves main'
  g checkout -qb topic
  commit 2026-09-03T11:00:00Z topic.txt "topic_token = \"$(tok)\"" 'the branch, dated before event.before'
  g checkout -q main
  commit 2026-09-03T12:00:00Z before.txt "before_token = \"$(tok)\"" 'event.before: main tip before the push'
  GIT_AUTHOR_DATE=2026-09-03T13:00:00Z GIT_COMMITTER_DATE=2026-09-03T13:00:00Z g merge -q --no-ff --no-edit topic
)
scan "$work/push" push BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$(git -C "$work/push" rev-parse HEAD^1)" PR_HEAD_SHA=''
hit push topic.txt || fail "a push of a merge: trufflehog did not walk topic.txt, the merged branch's commit"
for f in before.txt fork.txt; do
  ! hit push "$f" || fail "a push of a merge: trufflehog walked $f, which main held before the push"
done
passed "$n" "a push of a merge: trufflehog walked the merged branch's commit and none of main's"

# ---- 4. a push of an octopus merge: three branches at once, each dated before event.before ----
n=$(fails)
g init -q octo
(
  cd octo
  commit 2026-09-04T10:00:00Z fork.txt "fork_token = \"$(tok)\"" 'where the branches leave main'
  g checkout -qb a
  commit 2026-09-04T10:10:00Z a.txt "a_token = \"$(tok)\"" 'branch a, dated before event.before'
  g checkout -q main && g checkout -qb b
  commit 2026-09-04T10:20:00Z b.txt "b_token = \"$(tok)\"" 'branch b, dated before event.before'
  g checkout -q main && g checkout -qb c
  commit 2026-09-04T10:30:00Z c.txt "c_token = \"$(tok)\"" 'branch c, dated before event.before'
  g checkout -q main
  commit 2026-09-04T12:00:00Z before.txt "before_token = \"$(tok)\"" 'event.before: main tip before the push'
  GIT_AUTHOR_DATE=2026-09-04T13:00:00Z GIT_COMMITTER_DATE=2026-09-04T13:00:00Z g merge -q --no-ff --no-edit a b c
)
scan "$work/octo" octo BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$(git -C "$work/octo" rev-parse HEAD^1)" PR_HEAD_SHA=''
for f in a.txt b.txt c.txt; do
  hit octo "$f" || fail "a push of an octopus merge: trufflehog did not walk $f, a merged branch's commit"
done
for f in before.txt fork.txt; do
  ! hit octo "$f" || fail "a push of an octopus merge: trufflehog walked $f, which main held before the push"
done
passed "$n" "a push of an octopus merge: trufflehog walked all three branches and none of main's"

# ---- 5. gitleaks' range past a clock skew: main's seven commits after the fork dated before it ----
n=$(fails)
g init -q skew
(
  cd skew
  commit 2026-09-08T09:00:00Z root.txt root "main's root"
  commit 2026-09-08T10:00:00Z fork.txt "fork_token = \"$(tok)\"" 'where the PR leaves main: a key that predates the PR'
  g checkout -qb feature
  commit 2026-09-08T11:00:00Z pr.txt "pr_token = \"$(tok)\"" "the PR's own key"
  g checkout -q main
  for i in 1 2 3 4 5 6 7; do commit "2026-09-08T08:0$((8 - i)):00Z" "x$i.txt" "x$i" 'main moves on, dated before its parent'; done
  g checkout -q feature
  GIT_AUTHOR_DATE=2026-09-08T12:00:00Z GIT_COMMITTER_DATE=2026-09-08T12:00:00Z g merge -q --no-ff --no-edit main
)
x7=$(git -C "$work/skew" rev-parse main)
fork=$(git -C "$work/skew" rev-parse main~7)
# Lists are read whole before grep sees them: under pipefail, a `grep -q` that stops reading early can
# fail the pipeline it matched in.
listed() { local l; l=$(git -C "$1" rev-list "$2"); grep -qx "$3" <<< "$l"; }   # <repo> <range> <commit>
git -C "$work/skew" merge-base --is-ancestor "$fork" "$x7" && listed "$work/skew" "$x7..HEAD" "$fork" \
  || fail "gitleaks' range past a clock skew: git's rev-list no longer lists the fork, which main holds, so this shape tests nothing"
"${GITLEAKS_BIN:-gitleaks}" detect --redact --no-banner --report-format json --report-path "$work/skew-range.json" --exit-code 0 \
  --source "$work/skew" --log-opts "$x7..HEAD" > /dev/null 2>&1 || true
node -e 'const a = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8") || "[]"); process.exit(a.some((f) => f.File === "fork.txt") ? 0 : 1)' "$work/skew-range.json" \
  || fail "gitleaks' range past a clock skew: gitleaks no longer reads the fork's key from <base>..HEAD, so this shape tests nothing"
# group <log> <check id>: that check's findings in the report.
group() { awk -v id="\`$2\`" 'index($0, "### ") == 1 { p = index($0, id) > 0; next } p' "$work/$1.log"; }
graded() { # <log> <shape>
  local sp sh
  sp=$(group "$1" secret-pattern)
  sh=$(group "$1" secrets-history)
  grep -q '^- ❌ pr\.txt:1 — ' <<< "$sp" || fail "$2: the PR's key is not secret-pattern"
  ! grep -q 'fork\.txt' <<< "$sp" || fail "$2: the fork's key, which the base holds, is secret-pattern: pre-existing state would block"
  grep -q '^- ⚠️ fork\.txt:1 — ' <<< "$sh" || fail "$2: the fork's key is not secrets-history"
  grep -q '^- gitleaks: its range listed a commit the base already holds' "$work/$1.log" || fail "$2: the report does not say why the fork's key is history"
}
scan "$work/skew" skew-push BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$x7" PR_HEAD_SHA=''
graded skew-push "gitleaks' range past a clock skew, on a push"
pr_checkout "$work/skew" "$work/skew-pr" 2026-09-08T13:00:00Z
listed "$work/skew-pr" refs/remotes/origin/main..HEAD "$fork" \
  || fail "gitleaks' range past a clock skew: the pull_request checkout's range does not list the fork, so that shape tests nothing"
scan "$work/skew-pr" skew-pr BASE_REF='' GITHUB_BASE_REF=main GITHUB_EVENT_BEFORE='' PR_HEAD_SHA="$(git -C "$work/skew-pr" rev-parse HEAD^2)"
graded skew-pr "gitleaks' range past a clock skew, on a pull_request"
passed "$n" "gitleaks' range past a clock skew: the fork's key, which main holds, warns as history; the PR's is secret-pattern, on a push and a pull_request"

# ---- 6-8. what only a merge commit adds (v1.20.0) ----
# `git log -p` prints no patch for a merge, so neither scanner read a key typed into a conflict
# resolution or added while merging. Each merge below adds keys of its own, beside a control commit
# both scanners always read, and keeps a key its base already held, which neither may read again:
# gitleaks is checked in the report (file, line, and whose change it names), trufflehog by the tokens
# it walked.
reported() { grep -qF -- "$2" "$work/$1.log"; }   # <name> <fragment of a report line>
walked() { grep -qF -- "$2" "$work/$1.hits"; }    # <name> <token>
short() { git -C "$1" rev-parse "$2" | cut -c1-7; }   # <repo> <rev>: as the report shortens a sha
dated() { GIT_AUTHOR_DATE="$1" GIT_COMMITTER_DATE="$1" g commit -qm "$2"; }   # <iso> <message>: commit what is staged
# <name> <n>: gitleaks reported exactly n keys, so none a parent or git's own merge of them held.
counted() { grep -qF -- "\`secret-pattern\` · T0 · $2 finding(s)" "$work/$1.log"; }
# ---- 6. a push of a merge: its resolution keeps main's key and adds one, and it adds a file ----
n=$(fails)
g init -q push2
ctl4=$(tok); pre4=$(tok); res4=$(tok); new4=$(tok)
(
  cd push2
  printf 'a\nshared=base\nz\n' > conf.txt; g add conf.txt; dated 2026-09-06T10:00:00Z fork
  g checkout -qb topic
  printf 'a\nshared=topic\nz\n' > conf.txt; g add conf.txt
  commit 2026-09-06T11:00:00Z control.txt "control_token = \"$ctl4\"" 'topic: a key, and its side of conf.txt'
  g checkout -q main
  printf 'a\nshared=%s\nz\n' "$pre4" > conf.txt; g add conf.txt; dated 2026-09-06T12:00:00Z 'main: a key that predates the push'
  g merge -q --no-ff --no-commit topic >/dev/null 2>&1 || true
  printf 'a\nshared=%s\nresolved=%s\nz\n' "$pre4" "$res4" > conf.txt
  printf 'evil_token = "%s"\n' "$new4" > evil.txt
  g add conf.txt evil.txt; dated 2026-09-06T13:00:00Z 'merge topic: keep main, add a key, and a file neither side had'
)
[ "$(git -C push2 rev-list --parents -n1 HEAD | wc -w | tr -d ' ')" = 3 ] || fail 'shape 6: no merge at HEAD, so the shape is not under test'
scan "$work/push2" push2 BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$(git -C "$work/push2" rev-parse HEAD^1)" PR_HEAD_SHA=''
m4="in merge $(short push2 HEAD)'s own changes"
reported push2 "conf.txt:3 — github-pat **** $m4" || fail "a push of a merge: gitleaks did not report the key its conflict resolution adds (conf.txt:3) as the merge's own"
reported push2 "evil.txt:1 — github-pat **** $m4" || fail "a push of a merge: gitleaks did not report the key in the file it adds (evil.txt:1) as the merge's own"
reported push2 "control.txt:1 — github-pat **** in commit $(short push2 HEAD^2)" || fail 'a push of a merge: gitleaks did not report the control commit'
! reported push2 'conf.txt:2' || fail "a push of a merge: gitleaks reported main's key (conf.txt:2), which the push did not add"
for t in "$res4" "$new4" "$ctl4"; do walked push2 "$t" || fail "a push of a merge: trufflehog did not walk a key the push added (${t:0:8}…)"; done
! walked push2 "$pre4" || fail "a push of a merge: trufflehog walked main's key, which the push did not add"
grep -q '^- merges: the range holds 1 merge; it adds lines of its own' "$work/push2.log" || fail 'a push of a merge: the report does not say the merge adds lines of its own'
counted push2 3 || fail "a push of a merge: gitleaks did not report exactly 3 keys, so it read something the range did not add"
passed "$n" "a push of a merge: both scanners read the keys its own changes add, and not main's it kept"

# ---- 7. a PR that merged its base in, resolving the conflict with a key ----
n=$(fails)
g init -q up5
pre5=$(tok); res5=$(tok)
(
  cd up5
  printf 'a\nshared=base\nz\n' > conf.txt; g add conf.txt; dated 2026-09-07T10:00:00Z fork
  g checkout -qb feature
  printf 'a\nshared=feature\nz\n' > conf.txt; g add conf.txt; dated 2026-09-07T11:00:00Z 'feature: its side'
  g checkout -q main
  printf 'a\nshared=%s\nz\n' "$pre5" > conf.txt; g add conf.txt; dated 2026-09-07T12:00:00Z 'main: a key the PR does not add'
  g checkout -q feature
  g merge -q --no-commit main >/dev/null 2>&1 || true
  printf 'a\nshared=%s\nresolved=%s\nz\n' "$pre5" "$res5" > conf.txt
  g add conf.txt; dated 2026-09-07T13:00:00Z 'merge main into feature: resolve, and add a key'
)
pr_checkout "$work/up5" "$work/pr5" 2026-09-07T14:00:00Z
scan "$work/pr5" pr5 BASE_REF='' GITHUB_BASE_REF=main GITHUB_EVENT_BEFORE='' PR_HEAD_SHA="$(git -C "$work/pr5" rev-parse HEAD^2)"
reported pr5 "conf.txt:3 — github-pat **** in merge $(short pr5 HEAD^2)'s own changes" || fail "a PR that merged its base in: gitleaks did not report the key its resolution adds as the PR merge's own"
! reported pr5 'conf.txt:2' || fail "a PR that merged its base in: gitleaks reported main's key, which the PR does not add"
walked pr5 "$res5" || fail "a PR that merged its base in: trufflehog did not walk the key its resolution adds"
! walked pr5 "$pre5" || fail "a PR that merged its base in: trufflehog walked main's key, which the PR does not add"
counted pr5 1 || fail "a PR that merged its base in: gitleaks did not report exactly 1 key, so it read something the range did not add"
passed "$n" "a PR that merged its base in: both scanners read the key its resolution adds, and not main's"

# ---- 8. an octopus merge that adds a file no head had ----
n=$(fails)
g init -q octo2
oct6=$(tok)
(
  cd octo2
  commit 2026-09-08T10:00:00Z fork.txt fork 'where the heads leave main'
  for b in o1 o2; do g checkout -q -b "$b" main; commit 2026-09-08T11:00:00Z "$b.txt" "$b" "$b"; done
  g checkout -q main
  commit 2026-09-08T12:00:00Z main.txt main 'event.before'
  g merge -q --no-commit o1 o2 >/dev/null 2>&1 || true
  printf 'octo_token = "%s"\n' "$oct6" > octo.txt
  g add octo.txt; dated 2026-09-08T13:00:00Z 'octopus, and a file no head had'
)
[ "$(git -C octo2 rev-list --parents -n1 HEAD | wc -w | tr -d ' ')" = 4 ] || fail 'shape 8: no octopus merge at HEAD, so the shape is not under test'
scan "$work/octo2" octo2 BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$(git -C "$work/octo2" rev-parse HEAD^1)" PR_HEAD_SHA=''
reported octo2 "octo.txt:1 — github-pat **** in merge $(short octo2 HEAD)'s own changes" || fail "an octopus merge: gitleaks did not report the key it adds as its own"
walked octo2 "$oct6" || fail 'an octopus merge: trufflehog did not walk the key it adds'
counted octo2 1 || fail "an octopus merge: gitleaks did not report exactly 1 key, so it read something the range did not add"
passed "$n" "an octopus merge: both scanners read the key it adds"
# ---- 9. a merge the base already holds, which `git rev-list <base>..<head>` lists past a clock skew ----
n=$(fails)
g init -q skew2
fork9=$(tok)
(
  cd skew2
  commit 2026-09-10T10:00:00Z a.txt a root
  g checkout -qb side; commit 2026-09-10T10:30:00Z s.txt s side
  g checkout -q main; commit 2026-09-10T10:40:00Z m.txt m main
  g merge -q --no-ff --no-commit side >/dev/null 2>&1 || true
  printf 'fork_token = "%s"\n' "$fork9" > own.txt
  g add own.txt; dated 2026-09-10T11:00:00Z 'the fork: a merge that adds a key of its own'
  g checkout -qb feature; commit 2026-09-10T12:00:00Z f.txt f feature
  g checkout -q main
  for i in 1 2 3 4 5 6 7; do commit "2026-09-10T09:0$i:00Z" "b$i.txt" "$i" "base $i, dated before the fork"; done
  g checkout -q feature
)
base9=$(git -C skew2 rev-parse main)
listed "$work/skew2" "$base9..HEAD" "$(git -C skew2 rev-parse HEAD^)" || fail 'shape 9: rev-list does not list the fork past the skew, so the shape is not under test'
scan "$work/skew2" skew2 BASE_REF="$base9" GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE='' PR_HEAD_SHA=''
! reported skew2 'own.txt' || fail 'a merge the base holds: gitleaks read what it added, which predates the range'
! walked skew2 "$fork9" || fail 'a merge the base holds: trufflehog walked what it added, which predates the range'
passed "$n" "a merge the base already holds, listed past a clock skew: neither scanner read what it added"

# ---- 10-12. a range whose own git log dies (v1.20.1) ----
# Both scanners exit 0 having read nothing when the `git log -p` they read the range through dies on
# an object the repository lacks: gitleaks with `[]`, trufflehog with no result, --fail-on-scan-errors
# or not. scan.mjs runs each one's log first. Here the range's middle commit adds a blob that then
# leaves the object store, and the head commit, whose own patch needs that blob, adds a token.
realgit=$(command -v git)
short4() { printf '%s…%s' "${1:0:4}" "${1: -4}"; }   # <sha>: as a reason quotes one (first4…last4)
unpack() { # <repo>: its packed objects, loose
  for p in "$1"/.git/objects/pack/*.pack; do
    [ -f "$p" ] || continue
    mv "$p" "$p.x" && rm -f "${p%.pack}.idx" && "$realgit" -C "$1" unpack-objects -q < "$p.x" && rm -f "$p.x"
  done
}
g init -q lost
tok10=$(tok)
(
  cd lost
  commit 2026-09-10T10:00:00Z a.txt base 'base'
  commit 2026-09-10T11:00:00Z b.txt b1 'the range: b.txt'
  printf 'b2\n' > b.txt; g add b.txt
  commit 2026-09-10T12:00:00Z key.txt "key_token = \"$tok10\"" 'the range: b.txt again, and a key'
)
base10=$(git -C lost rev-parse HEAD~2)
head10=$(git -C lost rev-parse HEAD)
blob10=$(git -C lost rev-parse HEAD~1:b.txt)
tho() { # <repo> <out>: the real trufflehog, offline, as scan.mjs walks the range
  "${REAL_TRUFFLEHOG:-trufflehog}" git "file://$1" --trust-local-git-config --no-verification --results=unverified --no-update --json \
    --fail-on-scan-errors --branch "$head10" --since-commit "$base10" > "$2" 2>/dev/null
}
# ---- 10. a clone that lacks a range object: the walk's own log, in the clone (v1.20.1) ----
# Cloning reads every object of the checkout, so a checkout that lacks one cannot be cloned (shape 11).
# What goes wrong in the clone itself is what a git on PATH does here: it takes the blob out of every
# clone it makes, as scan.mjs's clone is made.
n=$(fails)
g clone -q --no-checkout "file://$work/lost" lost-clone
rc=0; tho "$work/lost-clone" "$work/clone-ok.out" || rc=$?
{ [ "$rc" = 0 ] && grep -qF "$tok10" "$work/clone-ok.out"; } || fail "shape 10 control: the real trufflehog did not find the range's token in a whole clone (exit $rc), so the shape is not under test"
unpack "$work/lost-clone"; rm -f "$work/lost-clone/.git/objects/${blob10:0:2}/${blob10:2}"
rc=0; tho "$work/lost-clone" "$work/clone-lost.out" || rc=$?
{ [ "$rc" = 0 ] && ! grep -q '"DetectorName"' "$work/clone-lost.out"; } || fail "shape 10 control: on a clone that lacks a range object the real trufflehog did not exit 0 with no result (exit $rc), so the shape is not under test"
mkdir -p "$work/damage"
cat > "$work/damage/git" <<SH
#!/bin/sh
case " \$* " in *" clone "*) ;; *) exec '$realgit' "\$@" ;; esac
'$realgit' "\$@" || exit \$?
for d in "\$@"; do :; done
for p in "\$d"/.git/objects/pack/*.pack; do mv "\$p" "\$p.x" && rm -f "\${p%.pack}.idx" && '$realgit' -C "\$d" unpack-objects -q < "\$p.x" && rm -f "\$p.x"; done
rm -f "\$d/.git/objects/${blob10:0:2}/${blob10:2}"
SH
chmod +x "$work/damage/git"
run_scan "$work/lost" clone-lost PATH="$work/damage:$PATH" BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$base10" PR_HEAD_SHA=''
reported clone-lost "- ❌ trufflehog verified-live secrets — trufflehog could not read its walk: git log --patch ${head10:0:7} ^${base10:0:7}, the log trufflehog reads, failed in the clone, exit 128: fatal: unable to read $(short4 "$blob10")" \
  || fail "a clone that lacks a range object: the walk that read nothing was not could-not-look, naming its log"
reported clone-lost "key.txt:1 — github-pat ****" || fail 'a clone that lacks a range object: gitleaks, on the whole checkout, did not report the token'
passed "$n" "a clone that lacks a range object: the real trufflehog reads nothing and exits 0; the walk's log, run first, is could-not-look"

# ---- 11. a checkout that lacks a range object: gitleaks' own log, in the checkout (v1.20.1) ----
n=$(fails)
rm -f "lost/.git/objects/${blob10:0:2}/${blob10:2}"
rc=0; ( cd lost && "${GITLEAKS_BIN:-gitleaks}" detect --redact --no-banner --report-format json --report-path "$work/lost-gl.json" --exit-code 0 --log-opts "$base10..HEAD" > "$work/lost-gl.out" 2>&1 ) || rc=$?
{ [ "$rc" = 0 ] && [ "$(tr -d ' \n' < "$work/lost-gl.json")" = '[]' ] && grep -q 'commits scanned' "$work/lost-gl.out"; } \
  || fail "shape 11 control: on a range it cannot read the real gitleaks did not exit 0 with [] (exit $rc), so the shape is not under test"
lost_line="- ❌ gitleaks secret scan — the range could not be read: git log -p -U0 --text $base10..HEAD, the log gitleaks reads, failed, exit 128: fatal: unable to read $(short4 "$blob10")"
run_scan "$work/lost" lost VERIFIED_SECRETS=off BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$base10" PR_HEAD_SHA=''
reported lost "$lost_line" || fail 'a checkout that lacks a range object: gitleaks read nothing and the leg was not could-not-look, naming its log'
grep -q '^report-only — 1 scanner leg(s) that could have blocked could not look (gitleaks secret scan)' "$work/lost.log" || fail 'a checkout that lacks a range object: the verdict is not the fault (fail-on-critical: true would not FAULT)'
run_scan "$work/lost" lost-verified BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$base10" PR_HEAD_SHA=''
reported lost-verified "$lost_line" || fail 'a checkout that lacks a range object, verified probe on: the gitleaks leg was not could-not-look'
reported lost-verified '- ❌ trufflehog verified-live secrets — git clone of the checkout for trufflehog failed, exit 128: ' || fail 'a checkout that lacks a range object: cloning it did not fail, so trufflehog would walk it'
passed "$n" "a checkout that lacks a range object: the real gitleaks reads nothing and exits 0 with []; its log, run first, is could-not-look"

# ---- 12. each log run first is the scanner's own: argv and env, logged by a git on PATH (v1.20.1) ----
# A push of two merges, one of a branch dated before event.before and one of an unrelated history,
# so the walks include one with --since-commit and one to the root. A trufflehog or gitleaks bump that
# changes how it runs `git log` fails here. trufflehog's git gets GIT_DIR alone: no PATH, no HOME. gitleaks'
# git runs in the scan's empty --source directory with GIT_DIR naming the checkout (v1.32.0), so nothing of
# the checkout's — its .gitleaksignore — is beside it.
n=$(fails)
g init -q pin
(
  cd pin
  commit 2026-09-11T10:00:00Z fork.txt fork 'where the branch leaves main'
  g checkout -qb topic
  commit 2026-09-11T11:00:00Z topic.txt topic 'the branch, dated before event.before'
  g checkout -q --orphan imported; g rm -rfq .
  commit 2026-09-11T09:00:00Z imported.txt imported 'an unrelated history'
  g checkout -q -f main
  commit 2026-09-11T12:00:00Z before.txt before 'event.before'
  GIT_AUTHOR_DATE=2026-09-11T13:00:00Z GIT_COMMITTER_DATE=2026-09-11T13:00:00Z g merge -q --no-ff --no-edit topic
  GIT_AUTHOR_DATE=2026-09-11T14:00:00Z GIT_COMMITTER_DATE=2026-09-11T14:00:00Z g merge -q --no-ff --no-edit --allow-unrelated-histories imported
)
before12=$(git -C pin rev-parse HEAD~1^1)
mkdir -p "$work/logshim"
cat > "$work/logshim/git" <<SH
#!/bin/sh
case " \$* " in *" log "*) { printf '%s | env:' "\$*"; /usr/bin/env -0 | /usr/bin/tr '\n' ' ' | /usr/bin/tr '\0' '\n' | /usr/bin/cut -d= -f1 | /usr/bin/sort | /usr/bin/tr '\n' ' '; printf '\n'; } >> '$work/pin.gitlog' ;; esac
exec '$realgit' "\$@"
SH
chmod +x "$work/logshim/git"
: > "$work/pin.gitlog"
scan "$work/pin" pin PATH="$work/logshim:$PATH" BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$before12" PR_HEAD_SHA=''
node - "$work/pin.gitlog" "$before12" <<'JS' || fail "the logs run first are not the scanners' own; see above"
const [log, before] = process.argv.slice(2);
const lines = require('fs').readFileSync(log, 'utf8').split('\n').filter(Boolean);
const count = (l) => lines.filter((x) => x === l).length;
const bad = [];
// gitleaks: its log and the one run for it, the same argv and the same env — from the scan's own empty
// --source directory (an absolute path, never `.`), with GIT_DIR and GIT_WORK_TREE set (v1.32.0).
const GL = new RegExp(`^-C (\\S+) log -p -U0 --text ${before}\\.\\.HEAD \\| env:(.*)$`);
// `-C <source>` is how gitleaks calls git: the scan's own look for trufflehog:ignore (v1.34.0) is a `log -p` too.
const gl = lines.filter((l) => /^-C \S+ log -p -U0 /.test(l));
const glm = GL.exec(gl[0] || '');
// The runner cuts an annotation at 4,096 characters, so the env names are compared, never printed whole.
const [argv, names] = [(l) => l.split(' | env:')[0], (l) => (l.split(' | env:')[1] || '').split(' ')];
const odd = gl.length === 2 ? names(gl[0]).filter((x) => !names(gl[1]).includes(x)).concat(names(gl[1]).filter((x) => !names(gl[0]).includes(x))) : [];
if (gl.length !== 2 || gl[0] !== gl[1] || !glm) bad.push(`gitleaks: expected its log twice, alike, saw ${JSON.stringify(gl.map(argv))}; env names only one has: ${odd.join(' ') || 'none'}`);
else if (!glm[1].startsWith('/') || !/ GIT_DIR /.test(` ${glm[2]} `) || !/ GIT_WORK_TREE /.test(` ${glm[2]} `)) bad.push(`gitleaks' git is not run in an absolute --source with GIT_DIR and GIT_WORK_TREE: ${gl[0]}`);
// trufflehog: each walk's log, and the one run for it: the walk's commits (<tip> ^<since>), or, for a
// walk to the root, the very same line.
const TH = /^-C (\S+) log --patch --full-history --date=iso-strict --pretty=fuller --notes (--diff-filter=AM )?([0-9a-f]{40})( \^[0-9a-f]{40})? \| env:(.*)$/;
const th = lines.map((l) => [l, TH.exec(l)]).filter(([, m]) => m);
const walks = th.filter(([, m]) => !m[4] && !m[2]);
const roots = [...new Set(th.filter(([, m]) => m[2]).map(([l]) => l))];
for (const [l, m] of walks) if (!th.some(([, p]) => p[4] && p[1] === m[1] && p[3] === m[3] && p[5] === m[5])) bad.push(`no log run for the walk ${l}`);
for (const [l, p] of th.filter(([, m]) => m[4])) if (!walks.some(([, m]) => m[1] === p[1] && m[3] === p[3] && m[5] === p[5])) bad.push(`a log run for no walk: ${l}`);
for (const l of roots) if (count(l) !== 2) bad.push(`the walk to the root is not read twice, identically: ${l}`);
for (const [l, m] of th) if (!/ GIT_DIR /.test(` ${m[5]} `) || / (PATH|HOME) /.test(` ${m[5]} `)) bad.push(`trufflehog's git env is not GIT_DIR alone: ${l}`);
if (walks.length !== 3 || roots.length !== 1) bad.push(`expected 3 walks with a stop and 1 to the root, saw ${walks.length} and ${roots.length}`);
for (const b of bad) console.log(`::error title=security-baseline self-test::${b}`);
process.exit(bad.length ? 1 : 0);
JS
passed "$n" "each log run first is the scanner's own: gitleaks' argv and env, trufflehog's argv to its stop and its GIT_DIR-only env"
# ---- 13. a key in a path git attributes mark binary ----
# `*.pem binary` (.gitattributes, $GIT_DIR/info/attributes) makes `git log -p` print "Binary files differ" and no patch text, so a private key
# committed there was never read. The key is generated here (never a real one). Both passes must report it:
# the range's (secret-pattern) and the full-history leg's (secrets-history); the control, a range that adds
# only a text file, reports no key.
n=$(fails)
g init -q bin1
(
  cd bin1
  printf '*.pem binary\n' > .gitattributes; g add .gitattributes; dated 2026-09-20T10:00:00Z attrs
  printf 'hello\n' > README.md; g add README.md; dated 2026-09-20T11:00:00Z 'control: no key'
)
ctl_base=$(git -C bin1 rev-parse HEAD~1)
ctl_head=$(git -C bin1 rev-parse HEAD)
(
  cd bin1
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out deploy.pem 2>/dev/null
  g add deploy.pem; dated 2026-09-20T12:00:00Z 'a private key in a binary-attributed path'
)
git clone -q --no-hardlinks "$work/bin1" "$work/bin2"
git -C "$work/bin2" reset -q --hard "$ctl_head"
# The scan reads the log in an empty work tree, where the tree's own .gitattributes is not applied; the same
# rule in $GIT_DIR/info/attributes (or core.attributesFile) is, and is what blinds a scan without --text.
mkdir -p "$work/bin1/.git/info" "$work/bin2/.git/info"
printf '*.pem binary\n' | tee "$work/bin1/.git/info/attributes" > "$work/bin2/.git/info/attributes"
scan "$work/bin2" bin-ctl BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$ctl_base" PR_HEAD_SHA='' ENABLE_SECRETS_HISTORY=false
scan "$work/bin1" bin-key BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$ctl_head" PR_HEAD_SHA='' ENABLE_SECRETS_HISTORY=true
reported bin-key 'deploy.pem:1 — private-key' || fail "a key in a .gitattributes-binary path: the range pass did not report deploy.pem"
! grep -q 'private-key' "$work/bin-ctl.log" || fail "control: a range with no key reported a private-key"
scan "$work/bin1" bin-hist BASE_REF='' GITHUB_BASE_REF='' GITHUB_EVENT_BEFORE="$(git -C "$work/bin1" rev-parse HEAD)" PR_HEAD_SHA='' ENABLE_SECRETS_HISTORY=true
grep -q 'deploy.pem:1 — private-key' "$work/bin-hist.log" || fail "a key in a .gitattributes-binary path: the history pass did not report deploy.pem"
passed "$n" "a key in a path .gitattributes marks binary: reported by the range and the history pass, none in the control"
[ "$(fails)" -eq 0 ] || { echo "❌ $(fails) check(s) failed"; exit 1; }
