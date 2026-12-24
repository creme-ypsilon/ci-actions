#!/usr/bin/env python3
"""Expand a sitemap (index or urlset) into a flat list of page URLs.

Usage:
    sitemap-urls.py <sitemap-url> [<sitemap-url> ...]

Prints one page URL per line (deduped, sorted). Recurses into a
<sitemapindex> to reach every child <urlset>, so a single Rank Math
`sitemap_index.xml` expands to every public post-type URL. Handles
gzipped sitemaps. Sends the X-Verify-Source header (CF Bot-Fight-Mode
bypass) ONLY to the internal host (LINKCHECK_HOST, or the seed sitemap
hosts) and its subdomains, re-scoped per redirect hop — never to a
cross-host child-sitemap <loc> or redirect target, and over plain http
only when a seed sitemap URL is itself http://. curl reads the header
from a mode-600 file, never from its argv or env. Uses a real-browser
UA so the fetch isn't challenged on cloud-runner IPs. A body that
declares a DOCTYPE, or runs past the protocol's 50 MB before or after
gunzip, is refused before it is parsed (see parse()). A final response
that is not 2xx, or that is not XML by its Content-Type or its first element,
is named in its WARN and never parsed (see BadResponse). A <loc> is data: it reaches curl as one
http(s) URL, and the page list and the log as one line (see _loc, _line).

A sitemap that answers 404 or 410 is not there: its WARN names it and the run
goes on. Any other one that cannot be read, after one retry for a 5xx, a 429 or
no answer, leaves the page set INCOMPLETE. It is WARNed too, and written to the
file LINKCHECK_UNREAD names, one line each; the exit status stays 0.

# lint-allow-no-crash-guard: this is a PIPELINE STAGE, not a gate, and it has no
# report-mode input to consult. Its whole output is the URL list the crawl runs
# on, so a fault here means the page set is UNKNOWN — continuing would hand the
# crawler an empty or partial list and produce a false-clean run over pages that
# were never checked, which is strictly worse than stopping. It is also already
# attributed correctly: action.yml asserts `[ "$N" -gt 0 ]` on this script's
# output and fails with `::error::sitemap expansion produced no URLs (sitemap
# down?)`, naming the real cause. Nothing here is laundered into a verdict about
# the caller's links — and misattribution, not the exit code, is what rule 3
# exists to catch. Contrast linkcheck.py, which IS guarded despite equally having
# no report mode, because its wrapper DID misattribute (it filed a false
# "broken links found" issue on a crawler crash).
"""
import atexit
import gzip
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
# semgrep's use-defused-xml flags the stdlib import itself; it cannot see parse(),
# which refuses a DTD before ElementTree reads a byte. defusedxml would be this
# repo's first Python dependency, for one handler.
import xml.etree.ElementTree as ET  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml
from urllib.parse import quote, urlsplit
from xml.parsers import expat  # nosemgrep: python.lang.security.use-defused-xml.use-defused-xml

UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
)


# These three are the same text in linkcheck.py, which selftest.py holds them to.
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
TOKEN_OVER_HTTP = False   # _seed(): whether a seed sitemap URL is itself http://
INTERNAL = norm_host(os.environ.get("LINKCHECK_HOST", ""))
MAX_HOPS = 8
# A URL is data to curl: no `[1-300]` or `{a,b}` globbing, and http(s) only. curl limits
# redirects to those itself under -L, a limit that following them by hand (fetch) lost.
URL_ARGS = ["-g", "--proto", "=http,https"]
CURL_LIMIT = 45   # seconds before a curl that outlives its own --max-time is killed
RETRY_PAUSE = 2.0   # seconds before a sitemap is asked for again (_fetch_retried)
MAX_SITEMAP_BYTES = 52_428_800   # the protocol's own per-file limit (sitemaps.org: 50 MB)

# Hosts allowed to receive the WAF-bypass token. Seeded in main() from
# LINKCHECK_HOST (when the action passes it) plus every seed sitemap URL's host,
# so a child <loc> on the same site or a subdomain still gets the token while a
# cross-host one never does. The token is a secret (VERIFY_HOMEPAGE_TOKEN); curl
# re-sends a custom -H header across a cross-host redirect (it only strips
# Cookie/Authorization), so we gate by host ourselves and follow hops manually.
ALLOWED = set()


def _seed_allowed(host):
    h = norm_host(host)
    if h:       # www.x.test stands for every host of x.test here, www.test for no other .test one
        ALLOWED.add(h[4:] if h.startswith("www.") and "." in h[4:] else h)


def _seed(urls):
    """The token may go to LINKCHECK_HOST and to each seed's host, and over plain http only
    when a seed is http:// itself: never on a redirect or a <loc> that drops https."""
    global TOKEN_OVER_HTTP
    _seed_allowed(INTERNAL)
    for url in urls:
        _seed_allowed(host_of(url))
    TOKEN_OVER_HTTP = any(url.strip().lower().startswith("http://") for url in urls)


def is_allowed(url):
    h = host_of(url)
    return bool(h) and any(h == a or h.endswith("." + a) for a in ALLOWED)


# The token on the RUNNER, as in linkcheck.py: curl reads the header from a
# mode-600 file in a private dir removed at exit, never as an argv string (`ps`
# shows argv to every process on the runner), and runs without
# VERIFY_HOMEPAGE_TOKEN in its environment. Made lazily, once; single-threaded.
_HDR_PATH = ""


def _token_header():
    """Path of the mode-600 `X-Verify-Source: <token>` file ('' with no token)."""
    global _HDR_PATH
    if TOKEN and not _HDR_PATH:
        d = tempfile.mkdtemp(prefix="sitemap-urls.")   # 0700
        atexit.register(shutil.rmtree, d, True)
        p = os.path.join(d, "token-header")
        with os.fdopen(os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
            f.write(f"X-Verify-Source: {TOKEN}\n")
        _HDR_PATH = p
    return _HDR_PATH


# A <loc> can hold any character XML can write, a newline included, and it is printed: into
# the page list, one URL a line, and into the WARNs. The runner obeys a log line that opens
# with `::error::`, or that has `##[error]` anywhere in it.
def _encode(chars, text):
    return re.sub(chars, lambda m: quote(m.group()), text)


def _loc(text):
    """The URL in a <loc>: trimmed, its spaces and control characters percent-encoded."""
    return _encode("[\x00-\x20\x7f-\x9f\u2028\u2029]", (text or "").strip())


def _line(text):
    """`text` as one line that no log and no ``` fence reads as anything but text."""
    text = _encode("[\x00-\x1f\x7f-\x9f\u2028\u2029]", text)
    return text.replace("##[", "##%5B").replace("`", "%60")


def _warn(text):
    print(f"WARN: {_line(text)}", file=sys.stderr)


# A hostile or broken sitemap must not be able to exhaust the machine parsing it.
# The body can come from any host a sitemap index or a redirect names, not only
# from the caller's own site.
#
# ENTITY EXPANSION (billion laughs). ElementTree never resolves an EXTERNAL entity,
# but it leaves internal expansion to whatever libexpat Python links, and only
# expat >= 2.4.1 bounds it. macOS's system Python 3.9 links 2.2.8, where 487 bytes
# expanded to 30 MB in half a second (2026-09-25). An entity can be declared only
# inside a DTD, and a sitemap never has one (the protocol is XML-Schema-defined),
# so parse() refuses any DOCTYPE outright. The refusal runs INSIDE expat, over the
# bytes ElementTree then parses, so a UTF-16 body or a BOM cannot hide the
# declaration from it the way they would from a byte search.
#
# SIZE. The body is capped at the protocol's 50 MB twice: as read back from curl,
# and again as gunzip inflates it, so a small .gz cannot inflate past the cap.
class Refused(ValueError):
    """A body this script will not parse: a DOCTYPE, or over MAX_SITEMAP_BYTES."""


def _refuse_doctype(name, *_):
    # StartDoctypeDeclHandler fires as the DOCTYPE opens, before its internal
    # subset (where every entity would be declared) is read.
    raise Refused(f"refused: it declares <!DOCTYPE {name}>, which a sitemap never "
                  "does (an HTML page, or an entity-expansion payload)")


def _capped(data, what):
    if len(data) > MAX_SITEMAP_BYTES:
        raise Refused(f"refused: {what} is over the sitemap protocol's "
                      f"{MAX_SITEMAP_BYTES:,}-byte cap")
    return data


def parse(data):
    """The ElementTree root of a sitemap body, refusing any DOCTYPE first."""
    guard = expat.ParserCreate()
    guard.StartDoctypeDeclHandler = _refuse_doctype
    guard.Parse(data, True)
    return ET.fromstring(data)


# An index can list a child that is not there: an SEO plugin serves an empty
# post type's sitemap as the theme's 404 page while the index still lists it.
# Parsing that page reported expat's `syntax error: line 1, column 0`, which
# reads as malformed XML (a caller's weekly run, 2026-11-02). The final
# response's status and type are the cause, so fetch() raises them instead.
class BadResponse(ValueError):
    """A final response that is not 2xx, or that holds no XML, or no response
    at all. `code` is its HTTP status, 0 for none."""

    def __init__(self, code, why):
        super().__init__(why)
        self.code = code


# Besides an XML type, what a .gz sitemap is served as (binary/octet-stream is
# S3's default). No Content-Type at all says nothing either way, so it is parsed.
GZIP_OR_BINARY = ("application/gzip", "application/x-gzip",
                  "application/octet-stream", "binary/octet-stream")


def _may_be_sitemap(media):
    return not media or media.endswith("/xml") or media in GZIP_OR_BINARY


def _opens_as_sitemap(data):
    """Whether the first element of `data` is a sitemap's. Some hosts serve .xml as
    text/plain; a site's 404 page answered 200 opens with <html>, after a prolog or not."""
    head = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    while head.startswith((b"<?", b"<!--")):
        head = head.partition(b"?>" if head.startswith(b"<?") else b"-->")[2].lstrip()
    return re.match(rb"<(?:[\w.-]+:)?(?:urlset|sitemapindex)[\s>]", head) is not None


def fetch(url):
    # Shell out to curl rather than urllib: the WP edge can enforce a hardened
    # TLS floor that macOS's bundled LibreSSL-Python fails to negotiate; curl
    # handles modern TLS everywhere (local + CI runner). Redirects are followed
    # MANUALLY (no -L) so the token is re-scoped per hop and never rides a
    # cross-host redirect; %{redirect_url} gives curl's resolved next hop.
    cur, data = url, b""
    for _ in range(MAX_HOPS):
        with tempfile.NamedTemporaryFile() as tf:
            # The Content-Type gets a line of its own: it can hold spaces.
            cmd = ["curl", "-sS", *URL_ARGS, "--compressed", "--max-time", "30", "-A", UA,
                   "-o", tf.name, "-w", "%{http_code} %{redirect_url}\\n%{content_type}"]
            if TOKEN and is_allowed(cur) and (urlsplit(cur).scheme == "https" or TOKEN_OVER_HTTP):
                cmd += ["-H", "@" + _token_header()]
            env = {k: v for k, v in os.environ.items() if k != "VERIFY_HOMEPAGE_TOKEN"}
            try:
                r = subprocess.run(cmd + ["--", cur], capture_output=True, env=env, timeout=CURL_LIMIT)
            except subprocess.TimeoutExpired:
                raise BadResponse(0, f"no response (curl was killed after {CURL_LIMIT} s)") from None
            if r.returncode:
                said = r.stderr.decode("utf-8", "ignore").strip().split("\n")[0]
                raise BadResponse(0, f"no response ({said or f'curl exit {r.returncode}'})")
            out = r.stdout.decode("utf-8", "ignore")
            with open(tf.name, "rb") as f:
                data = _capped(f.read(MAX_SITEMAP_BYTES + 1), "the body")
        head, _, ctype = out.partition("\n")
        wo = head.split()
        code = int(wo[0]) if wo and wo[0].isdigit() else 0
        nxt = wo[1] if len(wo) > 1 else ""
        if 300 <= code < 400 and nxt:
            cur = nxt
            continue
        break
    else:
        raise BadResponse(code, f"HTTP {code} after {MAX_HOPS} redirects")
    media = ctype.split(";", 1)[0].strip().lower()
    if not 200 <= code < 300:
        raise BadResponse(code, f"HTTP {code} {media or '(no Content-Type)'}")
    if not (_may_be_sitemap(media) or data[:2] == b"\x1f\x8b" or _opens_as_sitemap(data)):
        raise BadResponse(code, f"HTTP {code} {media}, not XML")
    # Never by the name: a .gz sent with `Content-Encoding: gzip` is plain once curl is done.
    if data[:2] == b"\x1f\x8b":
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
            data = _capped(gz.read(MAX_SITEMAP_BYTES + 1), "the gunzipped body")
    return data


UNREAD = []   # `<url>: <why>` for each sitemap whose pages this run does not know


def _fetch_retried(url):
    """fetch(), and once more when it met a 5xx, a 429 or no answer: a blip on one child must
    not cost the run its page set. Once one sitemap is lost for good the set is incomplete
    whatever the others say, so from then on each is asked once: a dying site ends soon."""
    try:
        return fetch(url)
    except BadResponse as exc:
        if UNREAD or not (exc.code in (0, 429) or exc.code >= 500):
            raise
    time.sleep(RETRY_PAUSE)
    return fetch(url)


def collect(url, seen_sitemaps, pages, parent=""):
    if url in seen_sitemaps:
        return
    seen_sitemaps.add(url)
    listed = f" (listed in {parent})" if parent else ""   # so the consumer finds what listed it
    try:
        root = parse(_fetch_retried(url))
    except BadResponse as exc:  # the response names the cause; its body was never parsed
        _warn(f"{url}: {exc}{listed}")
        if exc.code not in (404, 410):      # those two say "there is no such sitemap"
            UNREAD.append(f"{url}: {exc}")
        return
    except Exception as exc:  # noqa: BLE001 — one bad child shouldn't abort the run
        _warn(f"failed to fetch/parse {url}: {exc}{listed}")
        UNREAD.append(f"{url}: {exc}")
        return
    # The root's own namespace, whatever it is: some sites misspell it (https://) or leave it
    # out. An <image:loc> is in another one, so it is never taken for a page.
    ns, brace, tag = root.tag.rpartition("}")
    q = ns + brace
    if tag == "sitemapindex":
        for loc in root.iterfind(f".//{q}sitemap/{q}loc"):
            if _loc(loc.text):
                collect(_loc(loc.text), seen_sitemaps, pages, url)
    else:  # urlset
        for loc in root.iterfind(f".//{q}url/{q}loc"):
            if _loc(loc.text):
                pages.add(_loc(loc.text))


def main():
    if len(sys.argv) < 2:
        print("usage: sitemap-urls.py <sitemap-url> [...]", file=sys.stderr)
        sys.exit(2)
    # Seed the token-allowed host set BEFORE crawling: the configured internal
    # host (if the action passed it) + every seed sitemap host, so same-host /
    # subdomain children get the token regardless of recursion order.
    _seed(sys.argv[1:])
    pages, seen = set(), set()
    for arg in sys.argv[1:]:
        collect(arg, seen, pages)
    for url in sorted(pages):
        print(url)
    if UNREAD and os.environ.get("LINKCHECK_UNREAD"):
        with open(os.environ["LINKCHECK_UNREAD"], "w", encoding="utf-8") as f:
            f.writelines(_line(u)[:300] + "\n" for u in UNREAD)


if __name__ == "__main__":
    main()
