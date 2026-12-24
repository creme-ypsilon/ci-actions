---
paths:
  - "*/scripts/*.mjs"
  - "*/scripts/*.py"
  - "*/scripts/*.sh"
  - "**/action.yml"
---
# Verify-token scoping conventions

Any action that attaches a caller-supplied bearer/verify token (the WAF-bypass header,
`X-Verify-Source`, from `VERIFY_TOKEN`/`VERIFY_HOMEPAGE_TOKEN`) to outbound requests has two
independent leak classes to close. Check both for any new script that sends the token.

## Class 1 — which host receives it

`curl -L`, `fetch`/undici, and Chromium all forward an arbitrary custom `X-*` request header
across a cross-origin redirect — they strip only `Cookie`/`Authorization` on a cross-host hop.
So gating the token by the *start* URL's host is not enough: a page that 3xx-redirects off-host
leaks it.

**Fix pattern:** never pass `-L` / `redirect: follow`. Follow redirects hop-by-hop and attach the
token only when the *current* hop's host is in an allowed-host set, re-evaluated at every hop —
seed the set from the caller's declared host plus every URL host actually being crawled, so a
same-host or subdomain child still gets the token while a cross-host one never does. **The scheme
counts too:** a redirect from https down to `http://` on the same host would send the token in
cleartext, so it rides plain http only where the caller's own URL for that host is http. **Judge the
host the client will open, not the text:** Python reads `[::ffff:203.0.113.9%25.site.example]` as a name
under `.site.example`, and curl drops the zone and connects to the address (released up to v1.33.0), so
a host with a `%` in it is nobody's; `new URL()` refuses one.

Current implementations: `tokenScope()` and `followFetch()` in `net.mjs`, one file restated byte for
byte in `seo-aeo/`, `form-protection/` and `contract-check/scripts/`, each selftest holding its copy to
the others'; `linkcheck/scripts/linkcheck.py` (`_token_args`/`_hop`/`_follow`/`is_internal`) and
`linkcheck/scripts/sitemap-urls.py` (`is_allowed`/`_seed_allowed`). `linkcheck/action.yml` passes
`LINKCHECK_HOST` to the sitemap step too, and both scripts read a host with the same three functions,
which the selftest holds to one text. They differ on `host: www.X` alone: `linkcheck.py` takes www.X,
its subdomains and X itself, `sitemap-urls.py` X and every subdomain of it. `a11y-audit` reads its
sitemap through that same `sitemap-urls.py`, without `LINKCHECK_HOST`, which would widen its hosts.

**A browser is in this class as well.** Chromium replays a custom header on every redirect hop, and
Playwright's `route.continue({ headers })` decides once per request, so
`verify-homepage/scripts/request-scope.mjs` pauses each hop through the DevTools `Fetch` domain and
judges it by its own URL: the header goes to the checked pages' hosts alone.

**`a11y-audit` is a deliberate, narrower exemption from this class** — do not re-plumb its pa11y
redirects into the hop-by-hop pattern above. `pa11y-ci`/`pa11y` apply configured headers via
*first-request-only* Puppeteer request interception (an `interceptionHandled` flag), never
`setExtraHTTPHeaders`, so the header rides only the navigation request to each audited URL — never
a same- or third-party subresource, never a redirect target. This property belongs to the PINNED
`pa11y`/`pa11y-ci` versions, not to this action's own code: re-verify token scope on any
`pa11y-ci` major bump. It is measured, not just read from source — a real-install self-test
(`a11y-audit/scripts/selftest-install.sh` + `selftest-fixtures.mjs`) installs the pinned
`pa11y`/`pa11y-ci`/Chrome for Testing from the committed lock and checks the token against two
live loopback origins on every change to the lock.

## Class 2 — where the token sits on the runner

Host scoping says nothing about exposure on the runner itself: a token in a child process's argv
is readable by `ps` (`/proc/<pid>/cmdline`) from every other process on the runner, and is
recorded verbatim by any argv-logging wrapper on `PATH`; an exported variable reaches every child
(the browser, npm deps); a file written under the default umask is world-readable.

**Rule:** curl gets the header from `-H @file`, the file mode 600 inside a private mode-0700
directory (`mktemp -d`) removed on every exit path, including a crash — inside the crash guard's
own cleanup, not after it; a child process runs with the variable name **not** exported
(`export -n`) so it cannot inherit it. `security-baseline/scripts/argv-secret.mjs` also runs as
one of the entrypoint lint's rules (`.github/scripts/lint-entrypoint-output.mjs`) over this repo's
own action scripts, so a new script that spells a header value from a `TOKEN`/`SECRET`/`KEY`/
`PASS`-named variable straight into argv fails the lint before it fails anything else. **Nor does an
error message carry it:** a value no header can hold (a line break pasted into the secret) makes
`fetch` throw an error that quotes it, so `readToken()` in `net.mjs` names such an input without its
value and sends no token. A name that
only looks secret takes `# lint-allow-argv-secret: <why this is not a secret>` (`//` in `.mjs`) on
the flagged line or the line above.

## Regression guards

Host scoping: an offline self-test stands up two loopback servers on different hostnames and
asserts the token never reaches the external one across a redirect chain (including a redirect
loop and a compressed response). Runner scoping: a self-test puts an argv-logging stub first on
`PATH` over every call the entrypoint makes, and asserts cleanup runs on both the normal and the
crashing exit path.
