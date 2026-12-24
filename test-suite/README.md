# test-suite

Runs a repo's **own** test suite in CI — auto-detecting the stack (Node or PHP) and resolving the
command the repo already uses — **report-mode-first**. A repo with **no tests configured is PASS
(green)**, never a block, so you can wire this onto every repo (including ones that have no tests
yet) without newly-blocking anything. Air-gapped: it runs only the repo's own test command — no
SaaS, no telemetry.

## Severity model — report-mode-first, "no tests = green"

Like `seo-aeo`, the default is **report-only** (`fail-on-fail` defaults to `false`): wiring a
caller emits a step-summary table and exits `0` even when tests fail. Once the suite is green you
flip `fail-on-fail: true` to turn it into a real gate. Two floors keep it safe by construction:

| Situation | Exit | Why |
|---|---|---|
| No `package.json` / `composer.json` (**no stack**) | `0` (green) ⚠️ **nothing ran** | nothing to test |
| Stack present but **no test config** (no `test` script / no runner / npm-init placeholder) | `0` (green) ⚠️ **nothing ran** | a repo without tests is **never** blocked |
| The manifest (`package.json` / `composer.json`) is there but **does not parse** | `0`, or `1` under `fail-on-fail: true` | a fault (`status=error`): whether it configures a suite is unknown |
| Tests ran, all passed | `0` (green) | — |
| Tests ran, ≥1 failed, `fail-on-fail: false` (default) | `0` | **report-only** — surfaced, would block if enforcing |
| Tests ran, ≥1 failed, `fail-on-fail: true` | `1` | **BLOCKED** — the gate is enforcing |

The two ⚠️ rows exit `0` **even under `fail-on-fail: true`** — read
[the auto-detect false-green](#-the-auto-detect-false-green--test-command-is-load-bearing) before
you trust a green tick from this action.

The **exit code of the test command is authoritative** for the verdict — the parsed pass/fail
counts only enrich the summary table, so an unrecognized runner (or a compile error before any
test ran) degrades to "counts unknown", never to a wrong verdict. The npm-init placeholder
(`"test": "echo \"Error: no test specified\" && exit 1"`) is recognized as **not a real suite** and
treated as "no tests configured" (green), so it can't masquerade as a red gate.

## Stack detection & command resolution

`stack: auto` (default) picks **node** if `package.json` is present, else **php** if
`composer.json` is present, else **none**. Then the command is resolved from what the repo
actually has:

- **Node** — a real `package.json` `"test"` script via the repo's package manager (`pnpm` /
  `yarn` / `bun` / `npm`, chosen from the `packageManager` field or lockfile — `pnpm-lock.yaml`,
  `yarn.lock`, `bun.lock`/`bun.lockb`; degrades to `npm run test` with a visible ℹ️ note if the
  chosen PM isn't on PATH, so a bun repo needs bun installed in a prior step — e.g.
  `oven-sh/setup-bun@v2` — to actually run under bun); else `npx vitest run` when `vitest` is a
  (dev)dependency; else **no tests**.
- **PHP** — a `composer.json` `"test"` script → `composer test`; else `vendor/bin/pest`; else
  `vendor/bin/phpunit`; else **no tests**.

A manifest that exists and does not parse (merge-conflict markers, a truncated file) is a **fault**,
never "no tests configured": `status=error` names the file and the parse error, and it blocks when
`fail-on-fail` (or `isolate-files` with `fail-on-isolation`) does. Before, such a repo read as having
no tests, and an enforcing gate went green having run nothing. A leading UTF-8 BOM in `package.json`
is stripped, as npm does; composer refuses one, so in `composer.json` it is a parse failure. A PHP
repo whose `composer.json` does not parse still runs a vendored pest/phpunit, with a ⚠️ note naming
the parse error. With an explicit `test-command` the manifest is not consulted for the command.

Set `test-command` to override resolution entirely (e.g. `pnpm test:ci`,
`vendor/bin/phpunit --testsuite unit`) — it runs verbatim via the shell.

## ⚠️ The auto-detect false-green — `test-command:` is load-bearing

**Auto-detect only finds suites that look like a framework.** When it finds nothing it reports
`PASS — no stack to test` (or `no tests configured`) and **exits `0` even with
`fail-on-fail: 'true'`** — a green check mark for a job that ran **zero tests**. That is the
"never block a repo without tests" floor working as designed, and it is indistinguishable from a
real green run unless you look. Two shapes hit real callers:

| Repo shape | What auto-detect sees | Result |
|---|---|---|
| Suites are **plain scripts** (`tests/bin/run-suites.sh`, `node tests/js/*.mjs`, a `php tests/*.php` loop) with **no root `package.json` / `composer.json`** | no stack | `PASS — no stack to test`, **nothing ran** |
| WP repo running a **gitignored `phpunit.phar`** (commits `vendor/`, no `composer install` on deploy — so no composer `test` script and no `vendor/bin/phpunit`) | php stack, no config | `PASS — no tests configured`, **nothing ran** |

**Fix: pass `test-command:` explicitly.** It is not an optional nicety for these repos — it is the
only thing that makes the gate real:

```yaml
- uses: creme-ypsilon/ci-actions/test-suite@v1
  with:
    test-command: 'bash tests/bin/run-suites.sh php'   # plain-script suite runner
    # test-command: 'php phpunit.phar'                 # gitignored-phar WP repos (agency.example)
    fail-on-fail: 'true'
```

**How to tell which you got:** the job log's verdict line says it outright —
`status=no-stack — … NOTHING RAN …` vs `status=pass — PASS — suite green · N passed`. Check it
once after wiring a caller, and again after any repo restructure that could move a manifest.

Belt-and-braces: have your runner script **fail loudly when it discovers zero suites**, so a
branch or path where the tests simply aren't present goes red instead of quietly green — the
action can only report on the command it was given.

Both shapes are live in this ecosystem: the phar one in `mvalasis/agency-wp`
(`.github/workflows/test-suite.yml`), the plain-script one in a WP caller that splits js/php into
two jobs, each passing its own `test-command`.

## Use it

```yaml
# .github/workflows/test-suite.yml
name: test-suite
on:
  pull_request:
  push: { branches: [main] }
  workflow_dispatch: {}
permissions: { contents: read }
jobs:
  tests:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      # install deps in a prior step (the action runs the tests, it does not install them):
      - uses: actions/setup-node@v7
        with: { node-version: '22' }
      - run: npm ci                     # or: pnpm i --frozen-lockfile / bun install --frozen-lockfile / composer install
      - uses: creme-ypsilon/ci-actions/test-suite@v1
        with:
          # working-directory: apps/web   # monorepo sub-package
          # stack: node                   # skip auto-detection
          # test-command: pnpm test:ci    # override resolution
          fail-on-fail: 'false'           # report-only first; flip to 'true' once green
```

The action **runs** the suite — it does **not** install dependencies or the runner. Do `npm ci` /
`pnpm i` / `composer install` in a prior step; if the runner isn't on PATH the action says so and
(in report-only) stays green.

### Inputs

| Input | Required | Default | Notes |
|---|---|---|---|
| `working-directory` | no | `.` | Dir to detect the stack in and run tests from. |
| `stack` | no | `auto` | `auto` \| `node` \| `php` \| `none`. Explicit value skips detection. |
| `test-command` | no | `''` | Override the resolved command entirely (run via shell). |
| `fail-on-fail` | no | `false` | `true` = BLOCK on a test failure; `false` = report-only. |
| `isolate-files` | no | `false` | `true` = after a green suite, run each PHPUnit test file alone and name every file that fails ([below](#each-test-file-alone--isolate-files-phpunit)). PHP only. |
| `fail-on-isolation` | no | `false` | `true` = BLOCK when a file fails alone or the files cannot be listed; `false` = report-only. Independent of `fail-on-fail`. |

`fail-on-fail`, `isolate-files` and `fail-on-isolation` take `true` or `false` in any case (`'True'`,
`'TRUE'`). Any other value (`yes`, `1`) reads as `false`, and the job log and the summary say so:
`⚠️ fail-on-fail is "yes", neither true nor false: read as false`. Before, `'True'` read as `false`
without a word.

## Each test file alone — `isolate-files` (PHPUnit)

PHPUnit **loads every test file before it runs any**. A function or class that one file's harness
defines is therefore there for every test in the run, whatever the order: a file that forgot to
require the harness it needs passes in the full suite and fails when run by itself.
`--order-by=random` and `reverse` reorder execution, not loading, so they cannot show it either.
Found 2026-09-28 in `mvalasis/agency-wp`: eight files across two plugins exited non-zero alone and 0
together, behind green enforcing jobs.

With `isolate-files: 'true'`, after a **green** suite the action asks PHPUnit which files the run
loads (`<command> --list-test-files`, the discovery the suite itself used) and runs each one alone
(`<command> <file>`), exit code authoritative. Every file that fails alone is named, with its exit
code and the line PHPUnit printed for its first defect:

```
test-suite: isolate-files — listing with php phpunit.phar --list-test-files, then running each file alone
::group::test files that fail alone — 2 of 22
│ tests/EJActivationSchemaTest.php — exit 2 — Error: Call to undefined function wp_json_encode
│ tests/EJMigrationDdlTest.php — exit 2 — Error: Call to undefined function wp_json_encode
::endgroup::
test-suite: ❌ status=fail — BLOCKED — the suite is green (…) but 2 of 22 test file(s) fail when run alone: tests/EJActivationSchemaTest.php, tests/EJMigrationDdlTest.php
```

- **Its own switch.** `fail-on-isolation` (default `false`, report-only) is independent of
  `fail-on-fail`, so a suite that already blocks can take this check report-mode-first.
- **Only after a green suite.** A red suite is already the verdict, so its files are not run alone;
  the summary says so.
- **A listing that names no file is a fault, never a pass**: `status=error`, blocking under
  `fail-on-isolation`. The runner must have `--list-test-files` (PHPUnit 12 does).
- **The `test-command` must not select tests of its own.** The option and the quoted path are
  appended to it, and PHPUnit runs every path it is given: `php phpunit.phar tests` plus a file
  runs the whole suite again, so every file would "pass alone". Before running any file the action
  lists what one per-file run would load (`<command> <file> --list-test-files`), and anything but
  that one file is a fault (`status=error`) naming the problem. A plain PHPUnit invocation
  (`php phpunit.phar`, `vendor/bin/phpunit`) is what it needs; a resolved `composer test` gets its
  arguments after `--`.
- **The command must run PHPUnit once.** A composer `test` script that is an array of two phpunit
  commands, or `phpunit -c a.xml && phpunit -c b.xml`, lists one run's files where the suite ran two,
  so more than one `Available test files:` header or PHPUnit banner in the listing is a fault
  (`status=error`) like the ones above; before, it said each file passes alone with half of them
  untried. Give each PHPUnit run its own step. `cd sub && php phpunit.phar` is one run and works; a
  `phpunit --version &&` in front prints a second banner, so drop it.
- **PHP stack only** (`stack: php`). On any other stack the check cannot run, which is a fault
  like the two above.
- **A fault blocks when a check you made blocking could not run.** A missing working-directory, a
  missing runner or a crash exits 1 under `fail-on-isolation` as well as under `fail-on-fail`; the
  never-block floors (no stack, no tests configured) still exit 0.
- **The summary stays under GitHub's 1 MiB.** The table has a row per file that fails alone, and
  GitHub drops a step summary over 1 MiB, so a report over 900,000 bytes (some 6,000 such files at
  a typical row, 920 at the longest `safe()` allows) keeps every other line and as many whole rows
  as fit, in the listing's order, then `(truncated — N more rows; the full report is in the run
  log: <run URL>)`. The job log names every file either way, and a fault in that cut costs only the
  summary: one plain log line, the exit code kept (since v1.29.9).
- **Cost:** one PHPUnit start per test file, plus one listing, on top of the suite.

## Where to read the result — job log *and* step summary

The rich table lives in the **step summary** (web UI). Since **v1.7.0** the essentials are also
mirrored to **stdout**, so `gh run view --log` alone answers "did my tests actually run?" — before
that, a green run left the job log empty between the env block and post-job cleanup:

```
test-suite: mode=block-on-fail · working-dir=. · stack=node (npm) · command=npm run test
::group::test output — last 8 line(s)
│  ✓ test/math.test.js 3 tests 4ms
│       Tests  3 passed 3
│    Duration  8ms
::endgroup::
test-suite: ✅ status=pass — PASS — suite green · 3 passed, 3 total · exit 0
```

- One `test-suite: … status=…` line on **every** path — including the early exits, where it reads
  `⚠️ status=no-stack — … NOTHING RAN …`. Grep `test-suite: ` to get command + verdict.
- The output tail is echoed on **success as well as failure** (the summary keeps its
  failure-only `<details>` pane — a green table needs no evidence).
- Captured output is defanged twice: `safe()` (CR/LF + markdown structure) **and** a `│ ` gutter,
  because GitHub treats a log line as a workflow command only when the line *starts* with `::` —
  the gutter stops a hostile test name or file path from forging an `::error::` annotation or
  firing `::stop-commands::`. The action's own `::group::` markers are code-controlled.
- ⚠️ / ✅ in the log line reflect **what was verified**, not the exit code: `no-stack` and
  `no-tests` still exit `0`, and are still marked ⚠️.
- A custom runner whose output doesn't match a known format reads `counts unparsed` — expected,
  not a fault: the **exit code** decides the verdict, counts only enrich the line (see above).

A **local run** (no `GITHUB_STEP_SUMMARY`, or `GITHUB_STEP_SUMMARY=/dev/stdout`) prints the job log
and nothing else, byte for byte what an Actions run logs; the table exists only where there is a
step summary. Before v1.19.3 a local run also appended the summary to `/dev/stdout`, which printed
a FAIL's output tail and verdict a second time. On Linux with a socket stdout (a run spawned from
node) that open fails with ENXIO, and the run crashed with exit 1, report-only included. If the
summary cannot be written, that is a fault in the action, not in your tests: the verdict line is
already in the log, a `status=error — test-suite crashed: …` line names the fault, and the exit
is `fail-on-fail ? 1 : 0`.

## Offline self-test

`scripts/selftest.mjs` is a network-free regression guard with two layers: the **pure core**
(`detect.mjs` — detection, resolution, runner-aware count parsing for vitest/jest/pest/phpunit
plus bun's native runner (`bun test` — bare ` N pass`/` N fail`/` N skip` lines + `Ran N tests
across M files`), exit-code-authoritative verdict, the "no tests = green" floor) **and end-to-end** runs of
`run.mjs` over committed node fixtures whose `test` script is a self-contained Node stub emitting
real vitest-shaped output — so it proves the action **detects RED** (1 pass + 1 fail → reported,
and blocks under `fail-on-fail`), **reports GREEN**, and **passes green on a no-tests repo**. No
real test runner is installed and nothing touches the network.

It also pins the **job-log mirror**: every path emits a `test-suite: … status=…` line, a green run
echoes a real output tail, the two nothing-ran paths say `NOTHING RAN` and name `test-command`,
and a test command that prints `::error::` / `::stop-commands::` / `::set-output` **cannot** get
those to line-start in the log (they stay visible behind the gutter) while the action's own
`::group::` markers survive.

It also runs `run.mjs` the way a local run does, with no step summary and with
`GITHUB_STEP_SUMMARY=/dev/stdout`, and asserts one verdict line, the verdict's exit code, no crash,
and a log byte-identical to the Actions run's. Each case runs with stdout as a socket (what
`spawnSync` hands a child) and as an `O_APPEND` file. The file is the load-bearing one: on Linux a
socket stdout makes the `/dev/stdout` open fail (ENXIO), so if that failure were swallowed, a
socket-only leg would pass on the CI runner against a duplicate print. An unwritable summary (a
directory) is asserted to leave the verdict and the fault in the log and exit under `fail-on-fail`.

`isolate-files` runs end to end over `selftest/php-isolation`, whose `phpunit-stub.mjs` prints
PHPUnit's own shapes for a two-file suite that is green together while `BorrowedHarnessTest.php`
dies alone; like PHPUnit it runs every path it is given. The legs cover:
- unset, with output as before;
- report-only and blocking, each naming the file with its defect line, and blocking with
  `fail-on-fail` off;
- the fix, where every file passes alone;
- a red suite, where no file runs alone;
- faults, in both modes and never a pass: a listing that fails, one that names no file, one that
  names files but exits 1, a `test-command` that already names a path, and a node suite;
- a file that fails with PHPUnit's exit 1, and one whose run is killed, both counted as failing;
- a crash and a missing working-directory, which block under `fail-on-isolation` with
  `fail-on-fail` off;
- a hostile defect line, kept off line-start.

The pure helpers are pinned too, including a path with a quote, `$(…)` and backticks run through a
real `sh`. Seventeen mutants of the new code each turn a leg red: the author's eight, the five an
adversarial review found surviving (a listing's exit ignored, an empty listing, PHPUnit's exit 1
and a killed run read as passing, a crash that ignores `fail-on-isolation`), and four for the probe
and fault rules. The offline legs set the env directly, so CI adds `isolate-files-wiring`, which
calls the action through `action.yml` on that fixture three times. With the inputs on it must fail;
with them unset it must pass; and with them on again after the fixture's file is fixed it must pass,
so the failure is the check and not a crash.

Three later blocks run `run.mjs` end to end over: a manifest that is there and does not parse (a BOM,
conflict markers, composer with and without a vendored runner, an explicit `test-command`); a command
that runs PHPUnit twice, chained and as a composer script array, beside `cd sub && phpunit`, which
must keep working; and the true/false inputs in any case, with any other value reported.

The summary's cut (v1.29.9) is pinned the same way. `fitReport()` is held to a cut built by hand at
every cap from 923 to 1,213 bytes, and `run.mjs` runs end to end over `phpunit-many-stub.sh` (`sh`,
since a thousand node starts take most of a minute), whose files all fail alone with names and
defect lines at `safe()`'s caps in 3-byte characters. 1,200 files take the report past 1 MiB: the
summary is at most 900,000 bytes, its rows the first in the listing, the note counting the rest,
and the log names every file. 975 files and a pad make exactly 900,000 bytes, written whole, and one
byte more is cut; a fault injected into the cut leaves the log as uncut plus one line, no summary
and exit 0. With the cut switched off, 8 of these 15 checks go red, and each of the 15 turns red
under at least one of 14 targeted mutants.

```bash
node test-suite/scripts/selftest.mjs    # exits non-zero on any regression
```

Runs in CI on every `test-suite/**` change (`.github/workflows/test-suite-selftest.yml`), plus a
report-mode self-run smoke against this repo (which has no root manifest → `status=no-stack`,
green — the false-green shape above, deliberately, as a live sample of what it looks like).
