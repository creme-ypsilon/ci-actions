#!/usr/bin/env python3
"""Full-site link / image / outbound checker (curl-based, robust).

Reads page URLs (CLI args, or one-per-line on stdin), fetches each with
curl, grades each page's own response, extracts every <a href> and
<img src>, dedupes the targets across all pages, and checks each unique
URL once — a page that is also a link target is graded on its own fetch.

Why curl and not a Rust/Go link checker: lychee 0.24.2 hard-panics on
CF/Kinsta edges when a connection closes without a TLS close_notify
("cannot send response to queue / peer closed connection"). curl tolerates
that — the on-deploy homepage crawls have used it for months without a
single such failure.

Configure via environment:
  LINKCHECK_HOST     the internal host (required) — links to this host and
                     its subdomains are fatal if broken; everything else is
                     treated as outbound.
  LINKCHECK_WORKERS  concurrent curl workers (default 10).
  LINKCHECK_ALLOW    path to a baselined-known-broken URL list (one per
                     line); defaults to linkcheck-allow.txt beside this
                     script. Set it to the caller's own list in CI.
  VERIFY_HOMEPAGE_TOKEN  WAF-bypass token, sent as X-Verify-Source ONLY to
                     the internal host, never to third parties. curl reads
                     it from a mode-600 file, never from its argv or env.

Exit status:
  0  no fatal breakage
  1  one or more fatal broken links/images/pages

Policy (tuned so external rot never cries wolf on a weekly cron):
  * INTERNAL link/image not OK            -> FATAL (our own site must work)
  * EXTERNAL link returning 404 or 410    -> FATAL (clearly dead outbound)
  * EXTERNAL anything else not OK         -> WARN  (timeout / 5xx / no-conn), after
                                             status()'s retries: HEAD then GET, a
                                             re-check, and for "no response at all" one
                                             more GET as a different client
  * ANY response with a WAF fingerprint   -> REVIEW (status untrusted: a block
                                                    or challenge, not a verdict)
  * a SITEMAP PAGE's own response         -> graded exactly as a link to it
                                             would be, reported `on: sitemap`
  OK = 2xx/3xx, or an "alive but blocking" code (401/403/429/503/999).

REVIEW URLs (WAF-fronted, status unknowable from a datacenter IP) are written
to linkcheck-review.txt and are NON-fatal — an out-of-band browser verifier on
a residential IP gives the real verdict.

What the report (stdout — the caller's issue body and step summary) lists, and
what it counts: every FATAL row, in full, first; every REVIEW row on the
internal host (a WAF answering for our OWN page); then ONE line each for the
external WARNs and the external REVIEWs — a count, with the kinds for WARN, and a
pointer. The rows themselves go to stderr (the run log) and to linkcheck-warn.txt
/ linkcheck-review.txt, uploaded as the `linkcheck-review` artifact. Verdicts and
exit status are not touched by any of this.

Excludes (never checked): WP internals (xmlrpc/wp-admin/wp-login/wp-json),
the Cloudflare /cdn-cgi/ email-obfuscation shim, Woo action URLs
(add-to-cart / cart / checkout / logout), and bot-hostile social domains
that 403/429/999 crawlers.
"""
import atexit
import concurrent.futures
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urldefrag, urljoin, urlsplit

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
# The last attempt on a URL that never answered (status()): a DIFFERENT client — another
# browser family, the headers a browser sends, HTTP/1.1 only. Datacenter-IP bot filters and
# flaky HTTP/2 edges drop the first profile's connection and wave the second through.
UA_ALT = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
ALT_ARGS = ["--http1.1", "-H", "Accept: text/html,application/xhtml+xml,*/*;q=0.8",
            "-H", "Accept-Language: en-US,en;q=0.9"]
RETRY_PAUSE = 2.0   # seconds before that attempt (selftest.py sets it to 0)
TOKEN = os.environ.get("VERIFY_HOMEPAGE_TOKEN", "")
INTERNAL = os.environ.get("LINKCHECK_HOST", "")
WORKERS = int(os.environ.get("LINKCHECK_WORKERS", "10"))

# Baselined known-broken URLs (one per line) — treated as OK so legacy cruft
# we deliberately left in place doesn't fail the run. Path is overridable via
# LINKCHECK_ALLOW so a shared script can read the *caller's* per-repo list.
ALLOW = set()
_allow = os.environ.get("LINKCHECK_ALLOW") or os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "linkcheck-allow.txt")
if os.path.exists(_allow):
    with open(_allow, encoding="utf-8") as _f:
        ALLOW = {ln.strip() for ln in _f if ln.strip() and not ln.startswith("#")}

EXCLUDE = re.compile("|".join([
    r"xmlrpc\.php", r"/wp-login\.php", r"/wp-admin", r"/wp-json",
    # Cloudflare email-obfuscation shim injected into scraped HTML, not a real
    # content link — 404s on CF-proxied zones when Scrape Shield is off.
    r"/cdn-cgi/",
    r"add-to-cart=", r"/cart/?(\?|$)", r"/checkout/?(\?|$)", r"\blogout\b",
    # Bot-hostile social domains — they 403/429/999 crawlers; never fatal
    # anyway (they're outbound), so skip them to keep the report quiet.
    r"^https?://([a-z0-9-]+\.)*(linkedin|facebook|fb|instagram|twitter|x|youtube|youtu|tiktok|pinterest)\.(com|be)\b",
]), re.I)
# `\bhref=` / `\bsrc=` also match INSIDE a longer attribute name, because `-` is a
# non-word character and so satisfies `\b`. Every client-side templating dialect in
# the fleet then donates its expressions to the crawl as if they were URLs:
#   WP Interactivity  data-wp-bind--src="state.selectedImage.currentSrc"
#   Alpine/Vue        :href, :src, x-bind:href        htmx  hx-src
# Those values are evaluated in the BROWSER; they are correct markup and there is
# no URL to check. Crawled as relative paths they resolve against the page and 404
# with total confidence, which is the worst kind of red: it looks like a broken
# link on a real page, and the documented remedy (linkcheck-allow.txt) suppresses
# it per state-variable NAME — so renaming the variable re-breaks the gate. That is
# exactly what happened on portal.example: `currentImage` -> `selectedImage` between
# 2026-07-20 and 2026-07-27 turned the weekly red for six consecutive runs, and the
# fix was a second suppression line for the same one bug.
#
# A lookbehind for "no word char, hyphen or colon immediately before" keeps `href=`,
# ` href=`, `"href=` and rejects `-href=`, `data-x--src=` and the `:href` / `x-bind:src`
# shorthand. Deliberately NOT a denylist of known prefixes: the next framework
# invents its own, and this gate is shared by 11 repos.
#
# The colon costs SVG `<a xlink:href>`, which is real markup and would now be
# skipped. Measured before taking it: ZERO occurrences across portal.example,
# www.agency.example, shop.example and www.author.example. It is also the deprecated
# spelling — SVG2 anchors use plain `href`, which still matches. Trading a link
# nobody in this fleet writes for a false FATAL on every page using a modern
# templating dialect is the right side of that trade, and it is stated here so the
# next reader does not have to rediscover the reasoning.
A_RE = re.compile(r'<a\b[^>]*(?<![-\w:])href="([^"]+)"', re.I)
IMG_RE = re.compile(r'<img\b[^>]*(?<![-\w:])src="([^"]+)"', re.I)
SCRIPT_STYLE = re.compile(r"<(script|style)\b[^>]*>.*?</\1>", re.I | re.S)
ACCEPT = {401, 403, 429, 503, 999}  # non-2xx/3xx but the host is alive

# Response-header fingerprint of an anti-bot WAF / CDN edge that served a
# bot-block or JS-challenge instead of the origin's real answer. When present,
# the HTTP status is UNTRUSTWORTHY from CI — a 404 may be a block, a 202/200 a
# challenge masking a dead page — identically for LIVE and DEAD URLs. Such URLs
# are routed to REVIEW (verified out-of-band by a real browser on a residential
# IP), never silently failed or passed. BEHAVIOURAL, not a domain allowlist:
# any WAF-fronted host trips it. Verified 2026-06-22 from a datacenter IP —
# eur-lex.europa.eu (AWS WAF behind CloudFront) returns x-amzn-waf-action +
# `X-Cache: Error from cloudfront`.
WAF_BLOCK_RE = re.compile(
    r"^x-amzn-waf-action:"                       # AWS WAF (challenge/captcha/block)
    r"|^cf-mitigated:|^cf-chl-bypass:"           # Cloudflare challenge
    r"|^x-cache:\s*error from cloudfront",       # CloudFront edge error (WAF/block)
    re.I | re.M,
)


def is_internal(url):
    h = (urlsplit(url).hostname or "").lower()
    return h == INTERNAL or h.endswith("." + INTERNAL)


# Manual redirect following with PER-HOP token re-scoping. `curl -L` re-sends a
# custom -H header to a cross-host redirect target — it strips only Cookie and
# Authorization on a cross-origin hop, never an arbitrary X-* header (verified:
# curl 8.7.1 forwarded X-Verify-Source across a localhost->127.0.0.1 301 while
# dropping Cookie/Authorization). So following with -L would carry the WAF token
# off our origin to whatever an internal page redirects to. Instead we follow
# hop-by-hop and attach the token only when the CURRENT hop is internal — it
# never leaves our host, exactly as the seo-aeo gate scopes it.
MAX_HOPS = 10

# The token on the RUNNER. curl reads the header from a mode-600 file (`-H @file`)
# in a private dir removed at exit, never as `-H "X-Verify-Source: <token>"`: argv
# is world-readable (`ps`, /proc) to every process on the runner, and an
# argv-logging wrapper on PATH records it. Each curl also runs without
# VERIFY_HOMEPAGE_TOKEN in its environment; this process is its only reader.
# Made lazily, once, under a lock: the worker threads race for it, and
# selftest.py calls status()/fetch_html() without going through main().
_HDR_LOCK = threading.Lock()
_HDR_PATH = ""


def _token_header():
    """Path of the mode-600 `X-Verify-Source: <token>` file ('' with no token)."""
    global _HDR_PATH
    if not TOKEN:
        return ""
    with _HDR_LOCK:
        if not _HDR_PATH:
            d = tempfile.mkdtemp(prefix="linkcheck.")   # 0700
            atexit.register(shutil.rmtree, d, True)
            p = os.path.join(d, "token-header")
            with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
                f.write(f"X-Verify-Source: {TOKEN}\n")
            _HDR_PATH = p
    return _HDR_PATH


def _curl_env():
    """The environment each curl runs with: this one, minus the token."""
    return {k: v for k, v in os.environ.items() if k != "VERIFY_HOMEPAGE_TOKEN"}


def _token_args(url):
    """['-H', '@<header file>'] only when url is on our host, else []."""
    return ["-H", "@" + _token_header()] if (TOKEN and is_internal(url)) else []


def _hop(url, method, body_path=None, alt=False):
    """One curl request, redirects NOT followed. Token attached iff `url` is
    internal. `method` is [] (GET) or ["-I"] (HEAD). When `body_path` is set the
    response body is written there (each hop overwrites it, so after the chain it
    holds the FINAL page). Returns (http_code:int, next_url:str, header_text:str);
    http_code 0 = no response. `alt` sends the UA_ALT / ALT_ARGS client profile. `next_url` is curl's resolved absolute redirect
    target (handles relative Location), empty on a non-redirect."""
    out = "/dev/null" if body_path is None else body_path
    cmd = ["curl", "-sS", "-A", UA_ALT if alt else UA, "--max-time", "25", "-o", out, "-D", "-",
           "-w", "\n__LC__%{http_code} %{redirect_url}"]
    if body_path is not None:
        cmd.append("--compressed")   # decode Content-Encoding for the body we keep (fetch_html)
    cmd += (ALT_ARGS if alt else []) + _token_args(url) + method + [url]
    out_s = subprocess.run(cmd, capture_output=True, env=_curl_env()).stdout.decode("utf-8", "ignore")
    m = re.search(r"__LC__(\d{3}) (\S*)\s*$", out_s)
    return (int(m.group(1)) if m else 0), (m.group(2) if (m and m.group(2)) else ""), out_s


def _follow(start_url, method, body_path=None, alt=False):
    """Follow redirects manually, re-scoping the token at each hop. Returns
    (final_http_code, concatenated header text of every hop) — the all-hops
    concat preserves the prior `-L -D -` behaviour the WAF fingerprint keys on.
    Exhausting MAX_HOPS while still on a 3xx (a redirect loop) returns code 0, so
    a loop is treated as no-final-answer exactly like the old `-L --max-redirs`."""
    url, hdrs = start_url, []
    for _ in range(MAX_HOPS):
        code, nxt, out_s = _hop(url, method, body_path, alt)
        hdrs.append(out_s)
        if 300 <= code < 400 and nxt:
            url = nxt
            continue
        return code, "\n".join(hdrs)
    return 0, "\n".join(hdrs)


def fetch_html(url):
    """GET a sitemap page. Returns (code, blocked, html): the page's OWN outcome in
    status()'s terms — final code after the redirect chain (0 = no response) and
    whether any hop carried a WAF fingerprint — plus the final body to extract
    links from ('' with no response).

    Until v1.29.1 this returned the body of ANY response and nothing else, so a
    sitemap page that 404s or 500s was never graded: it failed the run only if
    another page happened to link to it, and a theme's 404 template has working
    nav. The page now gets the verdict a link to it would get, so it also gets
    status()'s one re-check for a transient edge 5xx — a GET, since the body is
    needed anyway."""
    with tempfile.NamedTemporaryFile(suffix=".html") as tf:
        code, hdrs = _follow(url, [], body_path=tf.name)
        if code in (0, 500, 502, 503, 504):
            r_code, r_hdrs = _follow(url, [], body_path=tf.name)
            if r_code:
                code, hdrs = r_code, r_hdrs
        blocked = bool(WAF_BLOCK_RE.search(hdrs))
        if not code:                       # transport failure, no HTTP response
            return 0, blocked, ""
        tf.seek(0)
        return code, blocked, tf.read().decode("utf-8", "ignore")


def extract(page_url, page_html):
    body = SCRIPT_STYLE.sub("", page_html)
    found = set()
    for rx in (A_RE, IMG_RE):
        for m in rx.finditer(body):
            raw = m.group(1).strip()
            if (not raw or " " in raw
                    or raw.startswith(("javascript:", "mailto:", "tel:", "data:", "#"))
                    or "${" in raw):
                continue
            absu = urldefrag(urljoin(page_url, raw))[0]
            host = (urlsplit(absu).hostname or "").lower()
            if (absu.startswith("http") and "." in host
                    and re.fullmatch(r"[a-z0-9.-]+", host)
                    and not EXCLUDE.search(absu)):
                found.add(absu)
    return found


def status(url):
    """(code, blocked) for url. code = final HTTP status after the redirect chain
    (0 = no response); blocked = the response carried an anti-bot WAF fingerprint,
    so the status is untrusted. HEAD first, GET fallback for HEAD-hostile codes.
    Redirects are followed manually (_follow), so the token never rides a cross-
    host hop, and `hdrs` accumulates EVERY hop's headers — the WAF fingerprint
    still fires on a block emitted at any hop, as the old `-L -D -` dump did.

    A URL that STILL gave no response after HEAD, GET, and the re-check of both gets
    one last GET as a different client (UA_ALT, HTTP/1.1, browser headers) after
    RETRY_PAUSE: a transient reset or a bot filter that drops one client profile
    stops being a `conn-fail` WARN row. A real answer, 404 and 410 included, is
    never retried."""
    code, hdrs = _follow(url, ["-I"])
    if code in (0, 403, 405, 500, 501):  # HEAD-hostile (incl. flaky CF 500-on-HEAD) — confirm with GET
        g_code, g_hdrs = _follow(url, [])
        if g_code:
            code, hdrs = g_code, g_hdrs
    if code in (0, 500, 502, 503, 504):  # one re-check for transient 5xx (CF/Kinsta edge)
        r_code, r_hdrs = _follow(url, ["-I"])
        if not r_code:
            r_code, r_hdrs = _follow(url, [])
        if r_code:
            code, hdrs = r_code, r_hdrs
    if code == 0:                          # no response at all, four tries in
        time.sleep(RETRY_PAUSE)
        a_code, a_hdrs = _follow(url, [], alt=True)
        if a_code:
            code, hdrs = a_code, a_hdrs
    return code, bool(WAF_BLOCK_RE.search(hdrs))


def verdict(url, code, blocked):
    if url in ALLOW:
        return "ok"
    # A WAF fingerprint means the status is untrustworthy (a block wearing a 404,
    # or a challenge wearing a 2xx) — for our own host too. Route to REVIEW for
    # out-of-band browser verification rather than guess fatal/ok.
    if blocked:
        return "review"
    if 200 <= code < 400 or code in ACCEPT:
        return "ok"
    if is_internal(url):
        return "fatal"
    return "fatal" if code in (404, 410) else "warn"


def main():
    if not INTERNAL:
        print("error: set LINKCHECK_HOST=<your-domain> (the internal host)", file=sys.stderr)
        sys.exit(2)
    if len(sys.argv) > 1 and sys.argv[1] != "-":
        pages = sys.argv[1:]
    else:
        pages = [ln.strip() for ln in sys.stdin if ln.strip()]
    print(f"Crawling {len(pages)} pages with {WORKERS} workers...", file=sys.stderr)

    targets = {}  # url -> set(source pages)
    results = {}  # url -> (code, blocked): each sitemap page's own fetch, then each link's
    # A sitemap page's own response is graded like a link to it — an EXCLUDE path
    # not at all, as extract() never checks one — so a page that 404s or 500s fails
    # the run even when nothing links to it.
    with concurrent.futures.ThreadPoolExecutor(WORKERS) as ex:
        for page, (code, blocked, html) in zip(pages, ex.map(fetch_html, pages)):
            if not EXCLUDE.search(page):
                results[page] = (code, blocked)
            for u in extract(page, html):
                targets.setdefault(u, set()).add(page)
    graded_pages = set(results)
    # A page that is also a link target already has its answer: one URL, one
    # request, one row in the report.
    links = [u for u in targets if u not in graded_pages]
    print(f"Checking {len(links)} more unique links/images...", file=sys.stderr)

    with concurrent.futures.ThreadPoolExecutor(WORKERS) as ex:
        results.update(zip(links, ex.map(status, links)))

    fatal, warn, review = [], [], []
    for url, (code, blocked) in sorted(results.items()):
        v = verdict(url, code, blocked)
        if v == "fatal":
            fatal.append((url, code))
        elif v == "warn":
            warn.append((url, code))
        elif v == "review":
            review.append((url, code))

    # The report lands inside a ``` fence in the step summary and in the caller's issue body
    # (action.yml). A URL is content from the crawled site (an href rejects spaces and `${`,
    # not a backtick), so one carrying ``` would close that fence and the rest of it would
    # render as markdown in the caller's repository (v1.32.0). `%60` is the same URL,
    # percent-encoded, and leaves nothing a fence can read.
    def shown(url):
        return url.replace("`", "%60")

    def show(title, rows, out=None):
        out = out or sys.stdout
        print(f"\n{title} ({len(rows)})", file=out)
        for url, code in rows:
            srcs = sorted(shown(s) for s in targets.get(url, ()))
            where = ", ".join((["sitemap"] if url in graded_pages else []) + srcs[:1])
            where += f" (+{len(srcs) - 1} more)" if len(srcs) > 1 else ""
            print(f"  [{code or 'conn-fail'}] {shown(url)}\n      on: {where}", file=out)

    # REVIEW queue: URLs whose CI status can't be trusted (WAF-fronted). Written
    # for the out-of-band browser verifier (residential IP); NON-fatal so the
    # weekly cron stays green on WAF noise alone.
    if review:
        with open("linkcheck-review.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(url for url, _ in review) + "\n")
    # The WARN rows, whole, for the same artifact: the report below only counts them.
    if warn:
        with open("linkcheck-warn.txt", "w", encoding="utf-8") as f:
            f.write("".join(f"[{code or 'conn-fail'}] {shown(url)}\n" for url, code in warn))

    # What the report lists and what it only counts. The report is the caller's
    # issue body and step summary, read weekly for the FATAL rows; an external
    # that blocks datacenter IPs (airlines, CDNs, EU portals) is the same 15-30
    # rows every week and buried the real ones (a caller's issue, 2026-12). So the
    # report LISTS every FATAL, and every REVIEW on our OWN host (its WAF answering
    # for our own page is a fault in our bypass, not an airline's bot filter), and
    # COUNTS the rest: every row is in the run log (stderr) and in the artifact.
    own_review = [r for r in review if is_internal(r[0])]
    ext_review = [r for r in review if not is_internal(r[0])]
    if warn:
        show("WARN (external, non-fatal) — full list", warn, sys.stderr)
    if ext_review:
        show("REVIEW (external, WAF status untrusted) — full list", ext_review, sys.stderr)

    print(f"\n=== link check: {len(results)} checked ({len(graded_pages)} sitemap pages + "
          f"{len(links)} other links/images) | "
          f"{len(fatal)} fatal | {len(warn)} warn | {len(review)} review ===")
    if fatal:
        show("FATAL (broken)", fatal)
    if own_review:
        show("REVIEW (our own host, WAF status untrusted — verify in a browser)", own_review)
    if warn:
        kinds = {}
        for _, code in warn:
            k = f"HTTP {code}" if code else "conn-fail"
            kinds[k] = kinds.get(k, 0) + 1
        by = ", ".join(f"{n} {k}" for k, n in sorted(kinds.items(), key=lambda kv: (-kv[1], kv[0])))
        print(f"\nWARN: {len(warn)} external URL(s) not OK after retries ({by}); not failing the run. "
              "Every row: the run log and linkcheck-warn.txt in the linkcheck-review artifact.")
    if ext_review:
        print(f"\nREVIEW: {len(ext_review)} external URL(s) behind a WAF, status untrusted from "
              "CI; not failing the run. Every URL: the run log and linkcheck-review.txt in the "
              "linkcheck-review artifact.")
    if fatal:
        print("\nlink check: FAIL")
        sys.exit(1)
    print(f"\nlink check: PASS{f' — {len(review)} queued for browser review' if review else ''}")


if __name__ == "__main__":
    # ---- crash guard ----
    # A fault in this CRAWLER (a curl invocation that blows up, an encoding error,
    # a worker thread raising) is a fault in the TOOL, not a broken link on the
    # caller's site. linkcheck has no report mode — it is structurally always
    # enforcing — so unlike the JS siblings there is no exit code to soften: a
    # crash still exits non-zero. What the guard fixes is ATTRIBUTION, which is
    # the half that actually bit:
    #
    #   * exit 1 means "I crawled the site and found broken links" — a verdict.
    #   * exit 2 means "I could not produce a verdict" — a tool fault. (2 was
    #     already this file's code for the unset-LINKCHECK_HOST config error,
    #     which is the same class, so the two unify rather than collide.)
    #
    # This split is what lets action.yml stop filing a "Weekly link check: broken
    # links found" issue against the caller's repo when it was OUR scanner that
    # died. Before it, the issue steps keyed on `failure()`, so a crash opened a
    # bug report blaming the site for links that were never checked, with the body
    # "(report unavailable — open the run log)".
    #
    # The report goes to STDOUT as well as stderr on purpose: action.yml pipes
    # stdout through `tee linkcheck-report.txt` and appends that file to the step
    # summary, so stdout is the only path that reaches an operator reading the run
    # summary. stderr carries the full traceback for the raw job log.
    #
    # `except Exception` deliberately does NOT catch SystemExit (it derives from
    # BaseException), so every verdict exit above — sys.exit(0/1/2) — passes
    # through untouched and is never relabelled as a crash. KeyboardInterrupt is
    # left uncaught for the same reason.
    try:
        main()
    except Exception:  # noqa: BLE001 — deliberate catch-all; re-reported, not swallowed
        import traceback
        detail = traceback.format_exc()
        print("\n=== linkcheck CRASHED — the TOOL faulted; this is NOT a link verdict ===")
        print(detail)
        print("link check: CRASH (exit 2 — no verdict; links were not fully checked)")
        sys.stderr.write(detail)
        sys.exit(2)
