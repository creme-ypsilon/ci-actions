#!/usr/bin/env python3
"""Full-site link / image / outbound checker (curl-based, robust).

Reads page URLs (CLI args, or one-per-line on stdin), fetches each with
curl, grades each page's own response, extracts every <a href> and
<img src> as a browser reads them (html.parser: any quoting, references
decoded, comments skipped, <base href> honoured), dedupes the targets
across all pages, and checks each unique URL once — a page that is also a
link target is graded on its own fetch.

Why curl and not a Rust/Go link checker: lychee 0.24.2 hard-panics on
CF/Kinsta edges when a connection closes without a TLS close_notify
("cannot send response to queue / peer closed connection"). curl tolerates
that — the on-deploy homepage crawls have used it for months without a
single such failure.

Configure via environment:
  LINKCHECK_HOST     the internal host (required) — links to this host and
                     its subdomains are fatal if broken; everything else is
                     treated as outbound. Case and a trailing dot make no
                     difference. www.<domain> also means the bare domain, and
                     none of its other subdomains.
  LINKCHECK_SITEMAP_URL  the caller's own configured URL. The token goes over plain
                     http only when this is an http:// URL (unset: never).
  LINKCHECK_WORKERS  concurrent curl workers (default 10; empty = the default).
  LINKCHECK_ALLOW    path to a baselined-known-broken URL list (UTF-8, one per
                     line); defaults to linkcheck-allow.txt beside this
                     script. Set it to the caller's own list in CI. A path
                     that is no file is an empty list.
  VERIFY_HOMEPAGE_TOKEN  WAF-bypass token, sent as X-Verify-Source ONLY to
                     the internal host, never to third parties. curl reads
                     it from a mode-600 file, never from its argv or env.

Exit status:
  0  no fatal breakage
  1  one or more fatal broken links/images/pages
  2  no verdict: a setting this crawl cannot use, or a fault of its own

Policy (tuned so external rot never cries wolf on a weekly cron):
  * INTERNAL link/image not OK            -> FATAL (our own site must work)
  * EXTERNAL link returning 404 or 410    -> FATAL (clearly dead outbound)
  * EXTERNAL anything else not OK         -> WARN  (timeout / 5xx / no-conn), after
                                             status()'s retries: HEAD then GET, a
                                             re-check, and for "no response at all" one
                                             more GET as a different client. A host that
                                             gave no answer to 3 links in a row is not
                                             asked again in that run
  * ANY response with a WAF fingerprint   -> REVIEW (status untrusted: a block
                                                    or challenge, not a verdict)
  * a URL no client can open              -> FATAL, `[bad-url]`, not requested
    (`https://[domain]/page`)
  * redirects that never end              -> as no answer: FATAL on our own site, WARN
                                             elsewhere, `[redirect-loop]`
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
import ipaddress
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from html import unescape
from html.entities import html5
from html.parser import HTMLParser
from urllib.parse import quote, urldefrag, urljoin, urlsplit

UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36")
# The last attempt on a URL that never answered (status()): a DIFFERENT client — another
# browser family, the headers a browser sends, HTTP/1.1 only. Datacenter-IP bot filters and
# flaky HTTP/2 edges drop the first profile's connection and wave the second through.
UA_ALT = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
ALT_ARGS = ["--http1.1", "-H", "Accept: text/html,application/xhtml+xml,*/*;q=0.8",
            "-H", "Accept-Language: en-US,en;q=0.9"]
RETRY_PAUSE = 2.0   # seconds before that attempt (selftest.py sets it to 0)
# A URL is data to curl: no `[1-300]` or `{a,b}` globbing, and http(s) only. curl limits
# redirects to those itself under -L, a limit that following them by hand (_follow) lost.
URL_ARGS = ["-g", "--proto", "=http,https"]
CURL_LIMIT = 40     # seconds before a curl that outlives its own --max-time is killed
# One dead external host must not run the job out of time: at 25 s an attempt a link on one
# took 127 s, and 140 of them 30 minutes. Our own host has neither limit: its rows are FATAL.
CONNECT_TIMEOUT = "10"   # seconds an external host gets to accept a connection
DEAD_AFTER = 3           # links in a row without any answer, and it is not asked again


# These three are the same text in sitemap-urls.py, which selftest.py holds them to. No
# shared module: this file has to run on its own.
def idna_host(host):
    """`host` as DNS has it: NFKC, lower case, a label outside ASCII in punycode."""
    h = (host or "").lower()
    if not h.isascii():
        h = unicodedata.normalize("NFKC", h).lower()
    return ".".join(p if p.isascii() else "xn--" + p.encode("punycode").decode() for p in h.split("."))


def norm_host(host):
    """`host` as it is compared: lower case, in DNS spelling, no trailing dot."""
    return idna_host((host or "").strip()).rstrip(".")


def host_of(url):
    """The normalised host of `url`; '' for one no client can open (`https://[x.test]/`), and
    for one with a `%`: curl drops an IPv6 zone, so it opens `[::1%25.x.test]` at ::1."""
    try:
        p = urlsplit(url)
        h = norm_host(p.hostname)
        return "" if "%" in h or ("[" in p.netloc and ":" not in h) else h
    except ValueError:
        return ""


TOKEN = os.environ.get("VERIFY_HOMEPAGE_TOKEN", "")
TOKEN_OVER_HTTP = os.environ.get("LINKCHECK_SITEMAP_URL", "").strip().lower().startswith("http://")
INTERNAL = norm_host(os.environ.get("LINKCHECK_HOST", ""))
DEFAULT_WORKERS = 10

# Baselined known-broken URLs (one per line) — treated as OK so legacy cruft
# we deliberately left in place doesn't fail the run. main() fills it from
# LINKCHECK_ALLOW, so a shared script can read the *caller's* per-repo list.
ALLOW = set()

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
ACCEPT = {401, 403, 429, 503, 999}  # non-2xx/3xx but the host is alive
BAD_URL = "bad-url"                 # in place of a status, for a URL no client can open
LOOP = "redirect-loop"              # …and for one whose redirects never end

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


# A URL is text off the crawled site, and it is printed. Encoded, it is one line of the log
# and one argument, whatever it holds, and a character nobody can see is spelled out.
_UNPRINTABLE = re.compile("[\x00-\x20\x7f-\xa0\xad\u1680\u2000-\u200f\u2028-\u202f\u205f-\u206f\u3000\ufeff]")
# What a browser strips off both ends of a URL. str.strip() takes a no-break space as well,
# and `/x&nbsp;` passed for `/x`: a browser asks for /x%C2%A0.
C0_AND_SPACE = "".join(map(chr, range(0x21)))


def encoded(url):
    """`url` with its spaces, control and invisible characters percent-encoded."""
    return _UNPRINTABLE.sub(lambda m: quote(m.group()), url)


def shown(url):
    """`url` as the report prints it, each change another spelling of the same URL.

    The report lands inside a ``` fence in the step summary and the caller's issue body, which a
    ``` in a URL would close (v1.32.0). The runner obeys a line that opens with `::error::`,
    which no line here does, and one with `##[error]` anywhere in it."""
    return encoded(url).replace("`", "%60").replace("##[", "##%5B")


def is_internal(url):
    """Whether `url` is on our own host: the one configured, a subdomain of it, or the bare
    domain when it is www.<domain>. help.<domain> is another site then."""
    h = host_of(url)
    return bool(h and INTERNAL) and (h == INTERNAL or h.endswith("." + INTERNAL)
                                     or ("." in h and "www." + h == INTERNAL))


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
    """['-H', '@<header file>'] only when url is on our host, and is https or as plain as the
    URL the caller configured, else []. A page that redirects down to http, or a <loc> an old
    plugin still writes with http://, must not put the token on the wire in clear."""
    if not (TOKEN and is_internal(url)):
        return []
    secure = urlsplit(url).scheme == "https"
    return ["-H", "@" + _token_header()] if secure or TOKEN_OVER_HTTP else []


_SILENT = {}                       # external origin -> links in a row it gave no answer to
_SILENT_LOCK = threading.Lock()


def _origin(url):
    """`scheme://host:port` of an external url, '' for our own host and for no url."""
    try:
        p = urlsplit(url)
    except ValueError:
        return ""
    return "" if is_internal(url) or not p.netloc else f"{p.scheme}://{p.netloc.lower()}"


def _dead(url):
    return _SILENT.get(_origin(url), 0) >= DEAD_AFTER


def _no_answer(url):
    """Count a link that ended without any answer from `url`'s host."""
    origin = _origin(url)
    if not origin:
        return
    with _SILENT_LOCK:
        n = _SILENT[origin] = _SILENT.get(origin, 0) + 1
    if n == DEAD_AFTER:
        print(f"No answer to {n} links in a row from {shown(origin)}: its other links are "
              "conn-fail without a request", file=sys.stderr)


def _hop(url, method, body_path=None, alt=False):
    """One curl request, redirects NOT followed. Token attached iff `url` is
    internal. `method` is [] (GET) or ["-I"] (HEAD). When `body_path` is set the
    response body is written there (each hop overwrites it, so after the chain it
    holds the FINAL page). Returns (http_code:int, next_url:str, header_text:str);
    http_code 0 = no response, a curl that had to be killed included. `alt` sends the
    UA_ALT / ALT_ARGS client profile. `next_url` is curl's resolved absolute redirect
    target (handles relative Location), empty on a non-redirect."""
    out = "/dev/null" if body_path is None else body_path
    cmd = ["curl", "-sS", *URL_ARGS, "-A", UA_ALT if alt else UA, "--max-time", "25",
           "-o", out, "-D", "-", "-w", "\n__LC__%{http_code} %{redirect_url}"]
    if body_path is not None:
        cmd.append("--compressed")   # decode Content-Encoding for the body we keep (fetch_html)
    if not is_internal(url):
        cmd += ["--connect-timeout", CONNECT_TIMEOUT]
    cmd += (ALT_ARGS if alt else []) + _token_args(url) + method + ["--", url]
    try:
        out_s = subprocess.run(cmd, capture_output=True, env=_curl_env(),
                               timeout=CURL_LIMIT).stdout.decode("utf-8", "ignore")
    except subprocess.TimeoutExpired:
        return 0, "", ""
    m = re.search(r"__LC__(\d{3}) (\S*)\s*$", out_s)
    code = int(m.group(1)) if m else 0
    if code:
        with _SILENT_LOCK:
            _SILENT.pop(_origin(url), None)      # it answers: the count starts over
    return code, (m.group(2) if (m and m.group(2)) else ""), out_s


def _follow(start_url, method, body_path=None, alt=False):
    """Follow redirects manually, re-scoping the token at each hop. Returns
    (final_http_code, concatenated header text of every hop, the URL that gave no
    answer, '' when every hop did) — the all-hops concat preserves the prior `-L -D -`
    behaviour the WAF fingerprint keys on. The code is LOOP for a chain that comes back to
    a URL it has asked (no cookie is kept, so the same answer follows) or is still on a 3xx
    after MAX_HOPS. A dead external host is not asked, unless a link of ours led there: that
    row is FATAL, so it is always looked up."""
    url, hdrs, ours, asked = start_url, [], is_internal(start_url), set()
    while url not in asked and len(asked) < MAX_HOPS:
        asked.add(url)
        if not ours and _dead(url):
            return 0, "\n".join(hdrs), url
        code, nxt, out_s = _hop(url, method, body_path, alt)
        hdrs.append(out_s)
        if 300 <= code < 400 and nxt:
            url = nxt
            continue
        return code, "\n".join(hdrs), "" if code else url
    return LOOP, "\n".join(hdrs), ""


def fetch_html(url):
    """GET a sitemap page. Returns (code, blocked, html): the page's OWN outcome in
    status()'s terms — final code after the redirect chain (0 = no response, LOOP) and
    whether any hop carried a WAF fingerprint — plus the final body to extract
    links from ('' with no response).

    Until v1.29.1 this returned the body of ANY response and nothing else, so a
    sitemap page that 404s or 500s was never graded: it failed the run only if
    another page happened to link to it, and a theme's 404 template has working
    nav. The page now gets the verdict a link to it would get, so it also gets
    status()'s one re-check for a transient edge 5xx — a GET, since the body is
    needed anyway."""
    with tempfile.NamedTemporaryFile(suffix=".html") as tf:
        code, hdrs, _ = _follow(url, [], body_path=tf.name)
        if code in (0, LOOP, 500, 502, 503, 504):
            r_code, r_hdrs, _ = _follow(url, [], body_path=tf.name)
            if r_code:
                code, hdrs = r_code, r_hdrs
        blocked = bool(WAF_BLOCK_RE.search(hdrs))
        if code in (0, LOOP):              # no page came back
            return code, blocked, ""
        tf.seek(0)
        return code, blocked, tf.read().decode("utf-8", "ignore")


class _Links(HTMLParser):
    """The raw href of each <a>, the raw src of each <img>, and the first <base href>.

    What opens with `<!` or `<?` is skipped by the rules of HTML itself, the same on every
    Python: older ones raise on `<![foo`, or stop at a comment that never ends."""
    # Text to a browser, never markup. Older Pythons know only the first two.
    CDATA_CONTENT_ELEMENTS = ("script", "style", "xmp", "iframe", "noembed", "noframes",
                              "textarea", "title")
    # Exactly these names: a longer one (data-wp-bind--src, :href, x-bind:href, hx-src) holds a
    # template's expression, which 404s as a path. The cost is SVG 1.1's `<a xlink:href>`: none
    # on the pages measured (2026-09-06).
    _READ = {"a": "href", "img": "src", "base": "href"}

    def __init__(self):
        super().__init__()
        self.raw, self.base = [], None

    def handle_starttag(self, tag, attrs):
        name = self._READ.get(tag)
        value = next((v for k, v in attrs if k == name), None) if name else None
        if value and tag != "base":
            self.raw.append(value)
        elif value and self.base is None:
            self.base = value

    def parse_html_declaration(self, i):     # <!doctype …>, <![if …]>, and any other <!…>
        return self.rawdata.find(">", i) + 1 or len(self.rawdata)

    parse_pi = parse_html_declaration        # <?…>

    def parse_comment(self, i, report=True):
        end = re.compile(r"-?>").match(self.rawdata, i + 4) or re.compile(r"--!?>").search(self.rawdata, i + 4)
        return end.end() if end else len(self.rawdata)


_REFERENCE = re.compile(r"&(#[xX][0-9a-fA-F]+|#[0-9]+|[a-zA-Z][a-zA-Z0-9]*)([;=]?)")


def _decoded(raw):
    """An attribute's character references decoded as HTML does it THERE: `&copy=2` and
    `&lang=el` in a query string stay, `&amp;`, `&#038;` and a lone `&copy` do not."""
    def ref(m):
        name = m.group(1)
        if name[0] == "#":       # html.unescape() raises on a number of thousands of digits
            return unescape(m.group()) if len(name) < 12 else "\ufffd"
        return html5.get(name + ";" if m.group(2) else name, m.group()) if m.group(2) != "=" else m.group()
    return _REFERENCE.sub(ref, raw)


def malformed(url):
    """Whether `url` names a host no client can parse: a bracket that holds no IPv6 address.
    Asked here because urlsplit() raises on `https://[domain]/` only from Python 3.11.4 on."""
    try:
        netloc = urlsplit(url).netloc
        if "[" in netloc or "]" in netloc:
            ipaddress.IPv6Address(re.fullmatch(r"(?:.*@)?\[(.*)\](?::\d*)?", netloc).group(1))
        return False
    except (ValueError, AttributeError):
        return True


def templated(raw):
    """Whether `raw` holds an expression a template or a script was to fill in: there is no URL
    to check yet. `{%22a%22:1}` is encoded JSON; `{%base_url%}` starts like it, but is closed."""
    return ("${" in raw or "{{" in raw or re.search(r"[{<]%(?![0-9a-f]{2})", raw, re.I) is not None
            or ("{%" in raw and "%}" in raw) or ("<%" in raw and "%>" in raw))


def extract(page_url, page_html):
    """The http(s) URLs `page_html` links to or shows as an <img>: {URL: whether the
    allow-list covers it under the spelling the crawler gave it before html.parser}."""
    found = _Links()
    # `&` doubled, so each attribute comes back as the page has it: which references Python
    # decodes in an attribute differs by version. feed() alone, never close(): what is still
    # open at the end of the page is no link, and older Pythons take quadratic time over it.
    found.feed(page_html.replace("&", "&amp;"))

    def url_of(raw):
        return encoded(re.sub(r"[\t\n\r]", "", _decoded(raw).strip(C0_AND_SPACE)))

    def joined(base, raw):                   # a malformed one stands as it is, for main()
        return raw.split("#")[0] if malformed(raw) else urldefrag(urljoin(base, raw))[0]
    base = joined(page_url, url_of(found.base or ""))
    if malformed(base) or urlsplit(base).scheme not in ("http", "https"):
        base = page_url
    urls = {}
    for raw in found.raw:
        url = url_of(raw)
        if not url or url.startswith("#") or templated(raw):
            continue
        url = joined(base, url)
        if malformed(url):
            keep = re.match(r"(?:https?:)?//", url, re.I)
        else:
            p = urlsplit(url)
            host = idna_host(p.hostname)
            keep = p.scheme in ("http", "https") and "." in host and re.fullmatch(r"[a-z0-9._-]+", host)
            if not p.netloc.isascii():
                user, at, _ = p.netloc.rpartition("@")
                port = re.search(r":\d*$", p.netloc)
                url = p._replace(netloc=user + at + host + (port.group() if port else "")).geturl()
        if keep and not EXCLUDE.search(url):
            urls[url] = urls.get(url, False) or (bool(ALLOW) and joined(page_url, raw.strip()) in ALLOW)
    return urls


def status(url):
    """(code, blocked) for url. code = final HTTP status after the redirect chain
    (0 = no response, LOOP = it never ends); blocked = the response carried an anti-bot WAF fingerprint,
    so the status is untrusted. HEAD first, GET fallback for HEAD-hostile codes.
    Redirects are followed manually (_follow), so the token never rides a cross-
    host hop, and `hdrs` accumulates EVERY hop's headers — the WAF fingerprint
    still fires on a block emitted at any hop, as the old `-L -D -` dump did.

    A URL that STILL gave no response after HEAD, GET, and the re-check of both gets
    one last GET as a different client (UA_ALT, HTTP/1.1, browser headers) after
    RETRY_PAUSE: a transient reset or a bot filter that drops one client profile
    stops being a `conn-fail` WARN row. A real answer, 404 and 410 included, is
    never retried. A loop is not re-checked, it answers alike every time, but gets that last
    GET: a bot filter may send one client profile in circles. A link on a host already found
    dead (DEAD_AFTER) is code 0 at once."""
    code, hdrs, silent = _follow(url, ["-I"])
    if code in (0, LOOP, 403, 405, 500, 501):  # HEAD-hostile (incl. flaky CF 500-on-HEAD) — confirm with GET
        g_code, g_hdrs, _ = _follow(url, [])
        if g_code:
            code, hdrs = g_code, g_hdrs
    if code in (0, 500, 502, 503, 504):  # one re-check for transient 5xx (CF/Kinsta edge)
        r_code, r_hdrs, _ = _follow(url, ["-I"])
        if r_code in (0, LOOP):
            r_code, r_hdrs, _ = _follow(url, [])
        if r_code:
            code, hdrs = r_code, r_hdrs
    if code in (0, LOOP) and (is_internal(url) or not _dead(silent)):   # no final answer so far
        time.sleep(RETRY_PAUSE)
        a_code, a_hdrs, silent = _follow(url, [], alt=True)
        if a_code:
            code, hdrs = a_code, a_hdrs
        else:
            _no_answer(silent)
    return code, bool(WAF_BLOCK_RE.search(hdrs))


def verdict(url, code, blocked):
    if url in ALLOW:
        return "ok"
    if code == BAD_URL:
        return "fatal"
    # A WAF fingerprint means the status is untrustworthy (a block wearing a 404,
    # or a challenge wearing a 2xx) — for our own host too. Route to REVIEW for
    # out-of-band browser verification rather than guess fatal/ok.
    if blocked:
        return "review"
    if code != LOOP and (200 <= code < 400 or code in ACCEPT):
        return "ok"
    if is_internal(url):
        return "fatal"
    return "fatal" if code in (404, 410) else "warn"


def label(code):
    """`code` as a row shows it: the HTTP status, or the word that stands for one."""
    return str(code or "conn-fail")


# The settings are read inside main(), under the crash guard. Read at import, a bad
# one raised outside it: exit 1, which action.yml takes for "broken links found".
def _config_fault(why):
    """Exit 2 (no verdict) naming the setting; on stdout too, the way to the step summary."""
    print(f"error: {why}", file=sys.stderr)
    print(f"link check: FAULT (exit 2 — no verdict; no link was checked): {why}")
    sys.exit(2)


def _workers():
    raw = os.environ.get("LINKCHECK_WORKERS", "").strip()
    try:
        n = int(raw or DEFAULT_WORKERS)
    except ValueError:
        n = 0
    if n < 1:
        _config_fault(f"workers is {raw!r}, not a whole number of at least 1")
    return n


def _allowed():
    path = os.environ.get("LINKCHECK_ALLOW") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "linkcheck-allow.txt")
    if not os.path.isfile(path):     # no list; with an empty input the path is a directory
        return set()
    try:
        with open(path, encoding="utf-8") as f:
            return {ln.strip() for ln in f if ln.strip() and not ln.startswith("#")}
    except (OSError, UnicodeDecodeError) as exc:
        _config_fault(f"the allow-file {path} could not be read as UTF-8 text ({exc})")


def main():
    global ALLOW
    if not INTERNAL:
        _config_fault("set LINKCHECK_HOST=<your-domain> (the internal host)")
    workers, ALLOW = _workers(), _allowed()
    if len(sys.argv) > 1 and sys.argv[1] != "-":
        pages = sys.argv[1:]
    else:
        pages = [encoded(ln.strip()) for ln in sys.stdin if ln.strip()]
    print(f"Crawling {len(pages)} pages with {workers} workers...", file=sys.stderr)

    targets = {}  # url -> set(source pages)
    covered = set()   # urls the allow-list names in their old spelling (extract())
    # url -> (code, blocked): each sitemap page's own fetch, then each link's
    results = {p: (BAD_URL, False) for p in pages if malformed(p) and not EXCLUDE.search(p)}
    pages = [p for p in pages if not malformed(p)]
    # A sitemap page's own response is graded like a link to it — an EXCLUDE path
    # not at all, as extract() never checks one — so a page that 404s or 500s fails
    # the run even when nothing links to it.
    with concurrent.futures.ThreadPoolExecutor(workers) as ex:
        for page, (code, blocked, html) in zip(pages, ex.map(fetch_html, pages)):
            if not EXCLUDE.search(page):
                results[page] = (code, blocked)
            for u, old_line in extract(page, html).items():
                targets.setdefault(u, set()).add(page)
                if old_line:
                    covered.add(u)
    graded_pages = set(results)
    # A page that is also a link target already has its answer: one URL, one
    # request, one row in the report.
    links = [u for u in targets if u not in graded_pages]
    print(f"Checking {len(links)} more unique links/images...", file=sys.stderr)

    results.update((u, (BAD_URL, False)) for u in links if malformed(u))
    ask = [u for u in links if u not in results]
    with concurrent.futures.ThreadPoolExecutor(workers) as ex:
        results.update(zip(ask, ex.map(status, ask)))

    fatal, warn, review = [], [], []
    for url, (code, blocked) in sorted(results.items()):
        v = "ok" if url in covered else verdict(url, code, blocked)
        if v == "fatal":
            fatal.append((url, code))
        elif v == "warn":
            warn.append((url, code))
        elif v == "review":
            review.append((url, code))

    def show(title, rows, out=None):
        out = out or sys.stdout
        print(f"\n{title} ({len(rows)})", file=out)
        for url, code in rows:
            srcs = sorted(shown(s) for s in targets.get(url, ()))
            where = ", ".join((["sitemap"] if url in graded_pages else []) + srcs[:1])
            where += f" (+{len(srcs) - 1} more)" if len(srcs) > 1 else ""
            print(f"  [{label(code)}] {shown(url)}\n      on: {where}", file=out)

    # REVIEW queue: URLs whose CI status can't be trusted (WAF-fronted). Written
    # for the out-of-band browser verifier (residential IP); NON-fatal so the
    # weekly cron stays green on WAF noise alone.
    if review:
        with open("linkcheck-review.txt", "w", encoding="utf-8") as f:
            f.write("\n".join(url for url, _ in review) + "\n")
    # The WARN rows, whole, for the same artifact: the report below only counts them.
    if warn:
        with open("linkcheck-warn.txt", "w", encoding="utf-8") as f:
            f.write("".join(f"[{label(code)}] {shown(url)}\n" for url, code in warn))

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
            k = f"HTTP {code}" if label(code).isdigit() else label(code)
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
