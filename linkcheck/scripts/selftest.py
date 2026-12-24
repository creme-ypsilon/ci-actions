#!/usr/bin/env python3
"""Offline self-test for the linkcheck verify-token scoping fix (no network).

Spins up two loopback HTTP servers on DIFFERENT hostnames — `localhost` is the
"internal" host (LINKCHECK_HOST), `127.0.0.1` is an "external" third party — and
drives the REAL linkcheck.py / sitemap-urls.py fetch primitives across cross-host
redirect chains. It asserts the WAF-bypass token (`X-Verify-Source`) is attached
ONLY to internal hops and is NEVER carried to the external host.

This is the regression guard for the cross-origin token leak: `curl -L` re-sends
a custom `-H` header to a cross-host redirect target (it strips only Cookie /
Authorization), so following with `-L` would disclose the secret. The fix follows
redirects manually and re-scopes the token per hop. Mirrors seo-aeo/selftest.mjs.

It also guards where the token may sit on the RUNNER (v1.15.2): an argv-logging
`curl` stands first on PATH for the whole run and records each call's argv, its
environment and the mode of any `-H @file` it is handed.

And that a hostile sitemap cannot exhaust the machine parsing it (v1.16.1): a
DOCTYPE is refused inside expat before ElementTree runs, and the body is capped at
the protocol's 50 MB as read and as gunzipped (hostile_sitemap_checks).

And that a sitemap the site does not serve is named by its final response (v1.30.3):
a child that answers 404, or 200 with a type that is not XML, is never parsed, and
its WARN says `HTTP 404 text/html (listed in <index>)` (bad_response_checks).

And that a sitemap page's OWN response is a verdict (v1.29.1): one that 404s or
500s fails the run named `on: sitemap` even when nothing links to it, graded as a
link to it would be — one re-check for a transient 5xx, a WAF fingerprint to
REVIEW, an excluded path not at all — and counted once when it is also a link
target (page_outcome_checks).

And that the broken-links issue still gets posted when the report is huge
(v1.29.2): a body over 60,000 bytes keeps the summary and as many whole rows as
fit, FATAL first, and says how many it left out; one under that is posted
byte-identical to before (issue_body_checks).

And that the crawl step's summary is still written when the report is huge
(v1.29.3): over 900,000 bytes it gets the issue body's cut, both being
scripts/fit-report.py's, and the cut keeps the verdict line and a collapsed
crawl's notice; under that it is written byte-identical to before
(step_summary_checks).

And, after v1.33.0: that a sitemap nobody could read never ends in `clean`
(pageset_checks); that one dead external host costs three links' time, not all of
them (dead_host_checks); that links are read as a browser reads them (markup_checks,
bad_url_checks); that a URL is one argument to curl and one line of the log
(curl_checks, loc_checks); that both scripts read a host alike, and as curl does
(host_checks, zone_checks), and share the rule for the token over plain http
(scheme_checks); and that a caller's input is data to a run: body, and an unusable one
no verdict (splice_checks, config_checks).

Run: `python3 linkcheck/scripts/selftest.py`  (exit 0 = pass, 1 = a leak/regression)
"""
import atexit
import concurrent.futures
import contextlib
import http.server
import importlib.util
import inspect
import io
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import textwrap
import time
import threading
import types
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = "SELFTEST-SECRET-TOKEN"

INT_PORT = 0   # the "internal" host (localhost) — token-allowed
EXT_PORT = 0   # the "external" host (127.0.0.1) — must NEVER receive the token

RAW_PORT = 0   # a raw TCP listener on loopback: whatever connects is logged in RAW
RAW = []
CURL_CONFIG = ""               # a curl config file only an argument starting -K would read

REC = []                       # [{server, method, path, token}]
REC_LOCK = threading.Lock()
FLAPPED = set()                # /sm/flaky* paths that have served their one transient 502


def _first_hit(path):
    with REC_LOCK:
        first = path not in FLAPPED
        FLAPPED.add(path)
        return first


def _record(server, handler):
    with REC_LOCK:
        REC.append({"server": server, "method": handler.command,
                    "path": urlsplit(handler.path).path, "target": handler.path,
                    "ua": handler.headers.get("User-Agent"),
                    "token": handler.headers.get("X-Verify-Source")})


def _locs(root, item, locs):
    """A sitemap of `locs`, each written as character references so nothing in it is lost."""
    return (f'<?xml version="1.0"?><{root} {SM_NS}>' + "".join(
        f"<{item}><loc>" + "".join(c if c.isalnum() else f"&#{ord(c)};" for c in u)
        + f"</loc></{item}>" for u in locs) + f"</{root}>").encode()


def LOC_CHILDREN():
    return [f"http://localhost:{INT_PORT}/sm-child/none\n::error::INJECTED-1",
            f"http://localhost:{INT_PORT}/sm-child/none?\r::stop-commands::INJECTED-2",
            f"http://localhost:{INT_PORT}/sm-child/none?##[error]INJECTED-3",
            "::error::INJECTED-9",
            f"file://{os.path.abspath(__file__)}",
            f"-K{CURL_CONFIG}",
            f"http://localhost:{INT_PORT}/sitemap.xml"]


def LOC_PAGES():
    return [f"http://localhost:{INT_PORT}/page-a",
            f"\n  http://localhost:{INT_PORT}/page-b\t\n",     # pretty-printed: a plain URL
            f"http://localhost:{INT_PORT}/a b\n::error::INJECTED-4",
            f"http://localhost:{INT_PORT}/f[1-3].pdf"]


def ZONE():
    """The external server's address, with the internal host's name for an IPv6 zone."""
    return f"http://[::ffff:127.0.0.1%25.localhost]:{EXT_PORT}"


def _make_handler(label):
    class H(http.server.BaseHTTPRequestHandler):
        def _redirect(self, location):
            self.send_response(301)
            self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def _ok(self, body, ctype=None):
            # A .xml path is served as XML, as real sitemaps are: since v1.30.3
            # sitemap-urls.py names a text/html answer instead of parsing it.
            if ctype is None:
                ctype = ("application/xml" if urlsplit(self.path).path.endswith(".xml")
                         else "text/html")
            self.send_response(200)
            if ctype:
                self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _status(self, code, body, extra=(), ctype="text/html"):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            for k, v in extra:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _gzip(self, body):
            import gzip as _gz
            gz = _gz.compress(body)
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Length", str(len(gz)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(gz)

        def _sm_child(self, name):
            """A sitemap index whose children answer as real ones do (v1.30.3). The
            three bad children come first, so the good one proves the run carries on."""
            import gzip as _gz

            def urlset(page):
                return (f'<?xml version="1.0" encoding="UTF-8"?><urlset {SM_NS}><url><loc>'
                        f'http://localhost:{INT_PORT}/{page}</loc></url></urlset>').encode()
            theme_404 = b'<!doctype html>\n<html lang="en-US">\n<head><title>Not found</title></head></html>'
            html = "text/html; charset=UTF-8"
            if name == "index.xml":
                self._ok((f'<?xml version="1.0" encoding="UTF-8"?><sitemapindex {SM_NS}>'
                          + "".join(f"<sitemap><loc>http://localhost:{INT_PORT}/sm-child/{c}</loc>"
                                    "</sitemap>" for c in ("404.xml", "soft-404.xml",
                                                           "gone.xml.gz", "rank-math.xml"))
                          + "</sitemapindex>").encode())
            elif name in ("404.xml", "gone.xml.gz"):    # the 2026-11-02 shape: the theme's 404 page
                self._status(404, theme_404, ctype=html)
            elif name == "soft-404.xml":                # the same page, answered 200
                self._status(200, theme_404, ctype=html)
            elif name == "rank-math.xml":               # the type Rank Math and Yoast send
                self._ok(urlset("page-b"), "text/xml; charset=UTF-8")
            elif name == "no-type.xml":                 # no Content-Type at all
                self._ok(urlset("page-c"), "")
            elif name == "octet.xml.gz":                # a .gz sitemap as a bucket serves it
                self._ok(_gz.compress(urlset("page-d")), "application/octet-stream")
            elif name == "encoded.xml.gz":              # curl --compressed hands this one over plain
                self._status(200, _gz.compress(urlset("page-e")), [("Content-Encoding", "gzip")], "application/xml")
            elif name == "plain.xml.gz":
                self._ok(urlset("page-f"), "application/gzip")
            elif name == "zipped.xml":
                self._ok(_gz.compress(urlset("page-g")), "application/xml")
            elif name == "text.xml":                    # a static host with no type for .xml
                self._ok(b"\xef\xbb\xbf" + urlset("page-h").replace(b"?><", b"?>\n<!-- a > b -->\n<"), "text/plain")
            elif name == "text.xml.gz":
                self._ok(_gz.compress(urlset("page-i")), "text/plain")
            elif name in ("no-ns.xml", "https-ns.xml"):   # the namespace left out, or misspelt
                wrong = SM_NS.replace("http:", "https:") if name == "https-ns.xml" else ""
                self._ok((f'<urlset {wrong} xmlns:image="http://www.google.com/schemas/sitemap-image/1.1"><url>'
                          f'<loc>http://localhost:{INT_PORT}/page-j</loc><image:image><image:loc>http://localhost:'
                          f'{INT_PORT}/a.jpg</image:loc></image:image></url></urlset>').encode())
            elif name == "no-ns-index.xml":
                self._ok(f'<sitemapindex><sitemap><loc>http://localhost:{INT_PORT}/sm-child/no-ns.xml'
                         '</loc></sitemap></sitemapindex>'.encode())
            elif name == "xhtml.xml":                   # a soft 404 with an XML prolog
                self._ok(b'<?xml version="1.0"?>\n<!DOCTYPE html>\n<html><body>&lt;urlset&gt; <urlset></body></html>', html)
            else:
                self._status(404, b"<html>no such fixture</html>")

        def _lost(self, name):
            """/lost/index-<child>.xml lists that child, then a good one (page-a). A child is
            a status (`503`), `once-` and a status served one time only, or a body's kind."""
            here = f"http://localhost:{INT_PORT}"
            once = name.startswith("once-") and not _first_hit(self.path)
            kind = name[len("once-"):] if name.startswith("once-") else name
            if name.startswith("index-"):
                self._ok(_locs("sitemapindex", "sitemap", [
                    f"{here}/lost/{name[len('index-'):]}", f"{here}/sitemap.xml"]), "application/xml")
            elif once:
                self._ok(_locs("urlset", "url", [f"{here}/page-late"]), "application/xml")
            elif kind.startswith("drop"):
                self.close_connection = True
            elif kind[:3].isdigit():
                self._status(int(kind[:3]), b"<html>no sitemap here</html>")
            elif kind.startswith("doctype"):
                self._ok(b"<!DOCTYPE urlset><urlset/>", "application/xml")
            else:                                  # cut off half-way through
                self._ok(b"<urlset><url><loc>http://localhost/", "application/xml")

        def _conn(self, name):
            """/conn/drop-chrome answers only a client that is not the first profile
            (UA_ALT) and closes the connection on the first one with no reply at all,
            as a bot filter on a datacenter IP does; /conn/drop never answers;
            /conn/404 answers 404 to anyone."""
            ua = self.headers.get("User-Agent", "")
            if name == "404":
                self._status(404, b"<html>gone</html>")
            elif name == "drop-chrome" and "Firefox" in ua:
                self._ok(b"<html>alive</html>")
            else:
                self.close_connection = True      # no status line: curl reports "empty reply"

        def _serve(self):
            _record(label, self)
            p = urlsplit(self.path).path
            if p.startswith("/conn/"):   # a connection closed with no reply, or a real status (v1.33.0)
                self._conn(p[len("/conn/"):])
            elif p in ("/to-external", "/to-external.xml"):   # 3xx off-host (.xml: a sitemap's)
                self._redirect(f"http://127.0.0.1:{EXT_PORT}/ext-landing"
                               + p[len("/to-external"):])
            elif p in ("/to-zone", "/to-zone.xml"):       # 3xx to EXT, its zone our host's name
                self._redirect(ZONE() + "/ext-landing" + p[len("/to-zone"):])
            elif p == "/gz-html":        # Content-Encoding: gzip — fetch_html must decode it
                self._gzip(b'<html><a href="http://sub.localhost/gz-link">x</a></html>')
            elif p == "/loop":           # our own page that redirects to itself, with a body
                self._status(301, b'<html><a href="/moved">moved</a></html>',
                             [("Location", f"http://localhost:{INT_PORT}/loop")])
            elif p == "/to-internal":    # external page that 3xx-redirects back on-host
                self._redirect(f"http://localhost:{INT_PORT}/int-landing")
            elif p in ("/ext-landing", "/ext-landing.xml"):
                self._ok(b"<html>EXTERNAL-LANDING</html>")
            elif p in ("/int-landing", "/int-landing.xml"):
                self._ok(b"<html>INTERNAL-LANDING</html>")
            elif p == "/to-closed":            # a live host that redirects to one nobody answers on
                self._redirect("http://127.0.0.1:1/")
            elif p == "/ext-loop":             # a live host whose page redirects to itself
                self._redirect(f"http://127.0.0.1:{EXT_PORT}/ext-loop")
            elif p in ("/ring-a", "/ring-b"):  # two pages that redirect to each other
                self._redirect("/ring-b" if p == "/ring-a" else "/ring-a")
            elif p == "/hops":                 # one more redirect every time, never the same URL
                self._redirect(f"/hops?{int(urlsplit(self.path).query) + 1}")
            elif p == "/circles":              # in circles for the first client profile alone
                (self._ok(b"<html>alive</html>") if "Firefox" in self.headers.get("User-Agent", "")
                 else self._redirect("/circles"))
            elif p == "/head-loop":            # in circles for a HEAD alone
                self._redirect(p) if self.command == "HEAD" else self._ok(b"<html>alive</html>")
            elif p == "/greets":               # sends a new visitor round once, then answers
                self._redirect(self.path) if _first_hit(self.path) else self._ok(b"<html>GREETED</html>")
            elif p.startswith("/lost/"):       # a sitemap that could not be read (pageset_checks)
                self._lost(p[len("/lost/"):])
            elif p.startswith("/to-gopher"):   # a redirect that leaves http for a raw TCP port
                self._redirect(f"gopher://127.0.0.1:{RAW_PORT}/_SENT-BY-THE-RUNNER")
            elif p == "/locs-index.xml":  # child <loc>s that are no plain URL (loc_checks)
                self._ok(_locs("sitemapindex", "sitemap", LOC_CHILDREN()))
            elif p == "/locs.xml":        # page <loc>s that are no plain URL (loc_checks)
                self._ok(_locs("urlset", "url", LOC_PAGES()))
            elif p == "/sitemap.xml":    # end to end: one page on the internal host
                self._ok(('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/'
                          'schemas/sitemap/0.9"><url><loc>http://localhost:'
                          f'{INT_PORT}/page-a</loc></url></urlset>').encode())
            elif p == "/page-a":         # end to end: one internal and one external link
                self._ok((f'<html><a href="http://a.localhost:{INT_PORT}/int-landing">i</a>'
                          f'<a href="http://127.0.0.1:{EXT_PORT}/ext-landing">e</a></html>').encode())
            elif p.startswith("/bytes-"):    # n bytes as-is — the body cap
                self._ok(b"x" * int(p[len("/bytes-"):]), "application/xml")
            elif p.startswith("/gz-"):       # n bytes, gzipped, no Content-Encoding — the inflate cap
                import gzip as _gz
                self._ok(_gz.compress(b"\0" * int(p[len("/gz-"):])), "application/gzip")
            elif p.startswith("/sm-child/"):  # what a final response says, named, not parsed (v1.30.3)
                self._sm_child(p[len("/sm-child/"):])
            elif p == "/dtd-index.xml":      # end to end: a DOCTYPE child beside a real one
                self._ok(('<?xml version="1.0"?><sitemapindex xmlns="http://www.sitemaps.org/'
                          f'schemas/sitemap/0.9"><sitemap><loc>http://localhost:{INT_PORT}/'
                          f'dtd-child.xml</loc></sitemap><sitemap><loc>http://localhost:{INT_PORT}'
                          '/sitemap.xml</loc></sitemap></sitemapindex>').encode())
            elif p.startswith("/sm/"):       # sitemap PAGES graded on their own response (v1.29.1)
                # Every body carries the same working nav link, as a theme's 404 or
                # error template does, so only the page's own status can fail it.
                nav = f'<html><a href="http://a.localhost:{INT_PORT}/int-landing">home</a>'
                if p == "/sm/home":
                    self._ok((nav + "</html>").encode())
                elif p == "/sm/links-to-404":   # links to a page the sitemap ALSO lists
                    self._ok((nav + f'<a href="http://a.localhost:{INT_PORT}/sm/linked-404">'
                              'x</a></html>').encode())
                elif p in ("/sm/404", "/sm/linked-404"):
                    self._status(404, (nav + "</html>").encode())
                elif p in ("/sm/500", "/sm/cart/"):   # /cart/ is an EXCLUDE path
                    self._status(500, (nav + "</html>").encode())
                elif p.startswith("/sm/flaky"):  # one transient edge 502 per path, then 200
                    self._status(502 if _first_hit(p) else 200, (nav + "</html>").encode())
                elif p == "/sm/token-only":      # an edge that lets only the token through
                    self._status(200 if self.headers.get("X-Verify-Source") else 403,
                                 (nav + "</html>").encode())
                elif p == "/sm/waf":             # a Cloudflare challenge on our own page
                    self._status(403, b"<html>Just a moment...</html>",
                                 [("cf-mitigated", "challenge")])
                else:
                    self._status(404, b"<html>no such fixture</html>")
            elif p == "/dtd-child.xml":      # a HARMLESS entity: only the refusal keeps its URL out
                self._ok(('<?xml version="1.0"?><!DOCTYPE urlset [<!ENTITY u "http://localhost:'
                          f'{INT_PORT}/from-a-dtd">]><urlset xmlns="http://www.sitemaps.org/'
                          'schemas/sitemap/0.9"><url><loc>&u;</loc></url></urlset>').encode())
            else:
                self._ok(b"<html>DIRECT</html>")

        do_GET = _serve
        do_HEAD = _serve

        def log_message(self, *a):
            pass
    return H


def _start_raw():
    """A TCP listener that logs what each connection sends it. Returns its port."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(8)

    def loop():
        while True:
            conn, _ = s.accept()
            conn.settimeout(2)
            try:
                RAW.append(conn.recv(200))
            except OSError:
                RAW.append(b"")
            conn.close()
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]


def _start(label):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(label))
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, srv.server_address[1]


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _tokens(server):
    return {r["token"] for r in REC if r["server"] == server}


def _page(linkcheck, url):
    """fetch_html()'s (code, blocked, html). Any other shape comes back as
    (None, None, html), so a regression reads as failed checks, not a traceback
    that hides every check after it."""
    r = linkcheck.fetch_html(url)
    if isinstance(r, tuple) and len(r) == 3:
        return r
    return None, None, r if isinstance(r, str) else ""


def _hits(path, method):
    return sum(1 for r in REC if r["path"] == path and r["method"] == method)


SHIM_LOG = ""


def _install_curl_shim():
    """Put an argv-logging `curl` first on PATH, in a dir removed at exit. Each call
    appends ONE line (a single write, so worker threads never interleave): its
    argv, ENV-VAR / ENV-VALUE when the token's variable or value is in its
    environment, and for a `-H @file` the file's mode, its dir's mode and the dir.
    Then it execs the real curl."""
    global SHIM_LOG
    real = shutil.which("curl")
    d = tempfile.mkdtemp(prefix="lc-selftest-shim.")
    atexit.register(shutil.rmtree, d, True)   # on every exit, a crash in a later section too
    SHIM_LOG = os.path.join(d, "curl.log")
    with open(os.path.join(d, "curl"), "w") as f:
        f.write(textwrap.dedent(f"""\
            #!/usr/bin/env bash
            line="argv"
            for a in "$@"; do line="$line [$a]"; done
            case "$(env)" in *VERIFY_HOMEPAGE_TOKEN=*) line="$line ENV-VAR" ;; esac
            case "$(env)" in *{TOKEN}*) line="$line ENV-VALUE" ;; esac
            prev=""
            for a in "$@"; do
              if [ "$prev" = "-H" ]; then
                case "$a" in
                  @*) f="${{a#@}}"; dir=$(dirname "$f")
                      line="$line HDRFILE $(ls -l "$f" | cut -c1-10) $(ls -ld "$dir" | cut -c1-10) $dir" ;;
                esac
              fi
              prev="$a"
            done
            printf '%s\\n' "$line" >> {shlex.quote(SHIM_LOG)}
            exec {shlex.quote(real)} "$@"
            """))
    os.chmod(os.path.join(d, "curl"), 0o755)
    os.environ["PATH"] = d + os.pathsep + os.environ.get("PATH", "")


def _shim_lines():
    try:
        with open(SHIM_LOG, encoding="utf-8") as f:
            return f.read().splitlines()
    except OSError:
        return []


def runner_checks():
    """Where the token sits on the RUNNER, as distinct from which host receives it.

    Before v1.15.2 both scripts handed curl `-H "X-Verify-Source: <token>"`, so the
    token was in the argv of every internal fetch — thousands per run, each one
    readable by `ps` from any process on the runner and recorded verbatim by any
    argv-logging wrapper on PATH — and every curl inherited VERIFY_HOMEPAGE_TOKEN.
    Both halves are asserted over every curl this run makes, the direct calls
    above included. The end-to-end legs go through main(), which the direct calls
    never reach, and prove the private dir is gone once each script exits."""
    print("the token on the runner — curl's argv, its environment, the header file")
    runs = _shim_lines()
    check("curl ran through the argv-logging stand-in", len(runs) > 0)
    check("the token is never in curl's argv (what ps, or a wrapper on PATH, sees)",
          not any(TOKEN in r for r in runs))
    hdr = [r for r in runs if " HDRFILE " in r]
    check("…internal hops were handed the header as a file (-H @…)", len(hdr) > 0)
    check("…mode 600, inside a 0700 dir",
          bool(hdr) and all(" HDRFILE -rw------- drwx------ " in r for r in hdr))
    check("no curl inherits VERIFY_HOMEPAGE_TOKEN, by name or by value",
          not any(" ENV-VAR" in r or " ENV-VALUE" in r for r in runs))

    base = f"http://localhost:{INT_PORT}"
    for label, argv, stdin, want in (
            ("sitemap-urls.py", [sys.executable, os.path.join(HERE, "sitemap-urls.py"),
                                 f"{base}/sitemap.xml"], None, f"{base}/page-a"),
            ("linkcheck.py", [sys.executable, os.path.join(HERE, "linkcheck.py"), "-"],
             f"{base}/page-a\n", "link check: PASS")):
        tmp = tempfile.mkdtemp(prefix="lc-selftest-tmp.")
        before = len(_shim_lines())
        r = subprocess.run(argv, input=stdin, capture_output=True, text=True, cwd=tmp,
                           env=dict(os.environ, TMPDIR=tmp))
        new = _shim_lines()[before:]
        check(f"{label} end to end: ran to its verdict", r.returncode == 0 and want in r.stdout)
        check(f"{label} end to end: the token never reached curl's argv",
              bool(new) and not any(TOKEN in n for n in new))
        check(f"{label} end to end: the header file sat under $TMPDIR",
              any(" HDRFILE " in n and (" " + tmp + os.sep) in n for n in new))
        check(f"{label} end to end: the private dir is gone after exit", os.listdir(tmp) == [])
        shutil.rmtree(tmp, True)


FAILS = []


def check(name, cond):
    print(f"  {'✅' if cond else '❌'} {name}")
    if not cond:
        FAILS.append(name)


def extraction_checks(linkcheck):
    """A templating DIRECTIVE is not a link.

    `\\bhref=` / `\\bsrc=` also match INSIDE a longer attribute name, because `-`
    satisfies `\\b`. Every client-side dialect then donated its expressions to the
    crawl. Live instance: portal.example emits

        <img data-wp-bind--src="state.selectedImage.currentSrc">

    from WordPress core's block lightbox. Crawled as a relative path it 404s with
    total confidence — the worst kind of red, because it looks like a real broken
    link on a real page. Six consecutive weekly runs went red on it, and the
    documented remedy suppresses it per state-variable NAME, so renaming the
    variable (`currentImage` -> `selectedImage`) re-broke the gate and earned a
    SECOND suppression line for the same one bug.

    Both directions are asserted, and the positive half is the one that matters:
    an extractor that found nothing at all would satisfy every "must not extract"
    case below.
    """
    print("linkcheck.py — attribute extraction: directives are not URLs")
    LIVE = ('<img data-wp-bind--src="state.selectedImage.currentSrc" '
            'src="/wp-content/uploads/real.jpg" alt="">')

    def a_of(html):
        """What extract() finds on http://www.localhost/p, that site's own URLs by their path."""
        return [re.sub(r"^http://www\.localhost(?=/)", "", u)
                for u in linkcheck.extract("http://www.localhost/p", html)]
    i_of = a_of
    check("img: the real src is still extracted", i_of(LIVE) == ["/wp-content/uploads/real.jpg"])
    check("img: WP Interactivity data-wp-bind--src is NOT extracted",
          not any("state.selectedImage.currentSrc" in u for u in i_of(LIVE)))
    check("img: a directive-only tag yields nothing",
          i_of('<img data-wp-bind--src="state.x">') == [])
    check("a: a plain href is still extracted",
          a_of('<a href="/plain/">x</a>') == ["/plain/"])
    check("a: a data- attribute BEFORE href does not shadow it",
          a_of('<a data-astro-prefetch href="/ok/">x</a>') == ["/ok/"])
    check("a: Alpine/Vue x-bind:href is NOT extracted",
          a_of('<a x-bind:href="u">x</a>') == [])
    check("a: the :href shorthand is NOT extracted", a_of('<a :href="u">x</a>') == [])
    check("img: htmx hx-src is NOT extracted", i_of('<img hx-src="u">') == [])
    check("img: srcset does not shadow the real src",
          i_of('<img srcset="a.png 1x" src="/b.png">') == ["/b.png"])
    check("img: a directive alongside a real src yields ONLY the real one",
          i_of('<img :src="u" src="/z.png">') == ["/z.png"])

    # --- THE ACCEPTED COST, pinned so it stays a decision ---------------------
    # Only an attribute named exactly `href` counts, which is what kills `x-bind:href`
    # and the `:href` shorthand above. It also rejects SVG 1.1's
    # `<a xlink:href="…">`, which IS a real link. Naming it here rather than
    # leaving it to be rediscovered as a hole: an exemption nothing pins decays
    # into "we never checked those".
    #
    # MEASURED before accepting, 2026-09-06 — every `xlink:href` across nine
    # caller repos plus two live rendered pages is a FRAGMENT reference
    # (`#SVGID_1_`, `#icon-badResponse`, `#_Image1`) on `<use>`/`<image>`/
    # `<linearGradient>`. Not one is a URL and not one is on an `<a>`. Fragment
    # refs are dropped by the `#` filter in extract() regardless, so the live
    # exposure is zero.
    #
    # And the mitigation is in the markup itself: SVG2 deprecated `xlink:href`
    # for plain `href`, which has no preceding colon and IS extracted — asserted
    # below, because a limitation without its escape route reads worse than it is.
    check("a: SVG1.1 xlink:href is NOT extracted — the accepted cost of the "
          "exact attribute name (fleet exposure measured at zero)",
          a_of('<a xlink:href="https://example.com/svg-link">x</a>') == [])
    check("a: …but SVG2's plain href inside an <svg> IS extracted, which is the "
          "escape route for anything that actually needs crawling",
          a_of('<svg><a href="https://example.com/svg2-link">x</a></svg>')
          == ["https://example.com/svg2-link"])
    check("use: a fragment xlink:href was never crawlable anyway (the `#` filter), "
          "which is why the measured exposure is zero",
          a_of('<use xlink:href="#icon-badResponse"/>') == [])


# {what: (a page at http://www.localhost/p, the links a browser finds on it)}
MARKUP = {
    # Links the two regexes this parser replaced never saw, so a dead one PASSED.
    "a single-quoted href": ("<a href='/x/'>", ["/x/"]),
    "an unquoted href": ("<a href=/x/>x</a><a href=/y class=z>", ["/x/", "/y"]),
    "a `>` in an earlier attribute (Tailwind)": ('<a class="[&>svg]:size-4" href="/x/">', ["/x/"]),
    "a `>` in a title, single quotes": ("<a title='a > b' href='/x/'>", ["/x/"]),
    "a single-quoted src after a `>` in alt": ("<img alt='x > y' src='/x.png'>", ["/x.png"]),
    "a space around the equals sign": ('<a href = "/x/">', ["/x/"]),
    "a space inside the URL": ('<a href="/my file.pdf">', ["/my%20file.pdf"]),
    "a tab and a newline inside the URL, which a browser drops": ('<a href=" /a\n\tb/ ">', ["/ab/"]),
    "control characters around it, which a browser strips": ('<a href="\x0b/x/\x1f \n">', ["/x/"]),
    "a no-break space at its end, which a browser keeps": (
        '<a href="/x&nbsp;"><a href="/y\xa0">', ["/x%C2%A0", "/y%C2%A0"]),
    "an IDN host": ('<a href="https://βόλος.example.test/λίμνη/">',
                    ["https://xn--nxasmm1c.example.test/λίμνη/"]),
    "…in capitals, with a port": ('<a href="https://ΠΑΡΆΔΕΙΓΜΑ.example.test:8443/">',
                                  ["https://xn--hxajbheg2az3al.example.test:8443/"]),
    "a host with an underscore": ('<a href="https://my_shop.example.test/">', ["https://my_shop.example.test/"]),
    "a scheme in capitals": ('<a href="HTTPS://www.example.test/x">', ["HTTPS://www.example.test/x"]),
    # What is on the page but is no link, or is another link: graded, each was a false FATAL.
    "&amp; in a URL": ('<a href="/Q&amp;A.pdf">', ["/Q&A.pdf"]),
    "&#038; in a URL (WordPress)": ('<a href="/?a=1&#038;b=2&#x26;c=3">', ["/?a=1&b=2&c=3"]),
    "&amp;amp; is decoded once": ('<a href="/?a&amp;amp;b">', ["/?a&amp;b"]),
    "a bare & before a name HTML knows": ('<a href="/?a=1&copy=2&reg=3&notit;&lang=el">',
                                          ["/?a=1&copy=2&reg=3&notit;&lang=el"]),
    "…and the ones a browser does decode there": ('<a href="/?a&copy&eacute;">', ["/?a©é"]),
    "a reference with 5,000 digits": (f'<a href="/x&#{"9" * 5000};">', ["/x\ufffd"]),
    "a link in a comment": ('<!-- <a href="/old/"> --><a href="/x/">', ["/x/"]),
    "…in one closed by --!>": ('<!-- <a href="/old/"> --!><a href="/x/">', ["/x/"]),
    "after an empty comment": ('<!--><a href="/x/"><!---><a href="/y/">', ["/x/", "/y/"]),
    "in a comment that never ends": ('<a href="/x/"><!-- <a href="/old/">', ["/x/"]),
    "in a conditional comment": ('<!--[if lt IE 9]><a href="/ie/"><![endif]--><![if !IE]><a href="/x/"><![endif]>',
                                 ["/x/"]),
    "<base href>": ('<base target="_top"><a href="x"><base href="/sub/"><base href="/no/"><a href="/y">',
                    ["/sub/x", "/y"]),
    "…on another host": ('<base href="https://cdn.example.test/r/"><img src="i.png">',
                         ["https://cdn.example.test/r/i.png"]),
    "…in a comment, or no http(s) URL": ('<!--<base href="/no/">--><base href="data:,x"><a href="x">', ["/x"]),
    "the first of two href attributes": ('<a href="/x/" href="/y/">', ["/x/"]),
    # Text to a browser, never markup.
    "script and style": ("<script>'<a href=\"/js/\">'</script><style><a href=/css/></style><a href=/x/>", ["/x/"]),
    "textarea, title, iframe, xmp, noembed, noframes": (
        "".join(f"<{e}><a href='/{e}/'></{e}>" for e in
                ("textarea", "title", "iframe", "xmp", "noembed", "noframes")) + "<a href='/x/'>", ["/x/"]),
    "…but noscript's fallback image is a link, as before": ('<noscript><img src="/x.png"></noscript>', ["/x.png"]),
    # Never a request.
    "an expression some template fills in": (
        '<a href="${u}"><a href="/p/${id}/"><a href="{{ u }}"><a href="{{u}}"><a href="{% url \'x\' %}">'
        '<a href="<%= u %>"><a href="{%base_url%}/x"><a href="<%base_url%>/x">', []),
    "…also one whose own quotes end the attribute early": (
        '<a href="{% url "home" %}"><a href="<%= link "home" %>"><a href="{{ url "home" }}">', []),
    "…but {%22 and <%22 are an encoded quote": ('<a href="/s?f={%22a%22:1}"><a href="/s?q=<%22a%22>">',
                                                ["/s?f={%22a%22:1}", "/s?q=<%22a%22>"]),
    "…but a lone brace before a space is part of the URL": ('<a href="/x{ y}">', ["/x{%20y}"]),
    "another scheme, a fragment, nothing": (
        '<a href="mailto:a@b.test"><a href="MAILTO: a@b.test"><a href="tel: +30 210"><a href="javascript: void(0)">'
        '<img src="data:image/gif;base64,R0"><a href="#top"><a href=""><a href><a href=" "><a>'
        '<a href="&#109;&#97;&#105;&#108;&#116;&#111;&#58;a@b.test">', []),
    "a host with no dot, an IPv6 literal": ('<a href="http://intranet/x"><a href="http://[::1]:80/">', []),
    # A URL no browser can open is a broken link (outcome_checks).
    "a placeholder in brackets for a host": ('<a href="https://[domain]/page#a"><a href="//[domain]/y">',
                                             ["https://[domain]/page", "//[domain]/y"]),
    "a bracket that never closes": ('<a href="http://[::1/x"><a href="/y">', ["http://[::1/x", "/y"]),
}

# Malformed markup with a link after it that a browser still finds.
MALFORMED = ("<![foo", "<![CDATA[", "<!doctype html [<!ENTITY x 'y'>", "<!foo", "<!", "<?php echo 1 ?>", "<?", "</ x",
             "</>", "</", "<>", "< a", "<1>", "<a<b>", "<a\x00>", "<a =>", "<a ==x>", "<a '>'>", "<a / / >", "<br/ x=/>",
             "<p title=a\"b'c>", "&", "&#", "&#x", "&#99999999999;", "&#xD800;", "&" * 40, "\x00\ufffd\u2028", "<" * 50,
             "<p " + "a=1 " * 300 + ">", "<svg><style/>", "<script></script >", "<!--->", "<!---->", "]]>")


def markup_checks(linkcheck):
    """The links on a page are the ones a browser finds there.

    Two regexes read `<a … href="…">` and `<img … src="…">` and missed four dead links on one
    page (single quotes, no quotes, a `>` earlier in the tag, a space): PASS. They also graded
    what no browser asks for: `&amp;` left undecoded, a link in a comment, a page's <base>
    ignored. One malformed host, `https://[domain]/page`, crashed the whole crawl.
    """
    print("linkcheck.py — a page's links are the ones a browser finds (html.parser)")
    page = "http://www.localhost/p"
    for what, (html, want) in MARKUP.items():
        try:
            got = [re.sub(r"^http://www\.localhost(?=/)", "", u) for u in linkcheck.extract(page, html)]
        except Exception as e:  # noqa: BLE001
            got = [f"raised {e!r}"]
        check(what + ("" if sorted(got) == sorted(want) else f" (got {str(got)[:200]})"),
              sorted(got) == sorted(want))
    lost = []
    for junk in MALFORMED:
        try:
            ok = f"{page}/live/" in linkcheck.extract(page + "/", junk + "><a href='live/'>")
        except Exception as e:  # noqa: BLE001
            ok = False
            junk = f"{junk[:40]!r} raised {type(e).__name__}"
        if not ok:
            lost.append(junk[:60])
    check(f"malformed markup: nothing raises, and the link after it is still found "
          f"({len(MALFORMED)} shapes)" + (f" (lost: {lost})" if lost else ""), not lost)

    # Time: a 5 MB page, then 1 MB of each shape some HTMLParser is quadratic on. In a child
    # process, so that a quadratic one is a failed check and not a self-test that hangs.
    child = textwrap.dedent("""\
        import importlib.util, sys, time
        spec = importlib.util.spec_from_file_location("lc", sys.argv[1])
        lc = importlib.util.module_from_spec(spec); spec.loader.exec_module(lc)
        row = ('<div class="card [&>svg]:size-4"><a class="b" href="/p/{0}/?a=1&amp;b=2">T &amp; {0}</a>'
               '<img loading="lazy" src="/i/{0}.jpg" alt="x &gt; y"><p>Lorem ipsum dolor {0}</p></div>\\n')
        print(2 * (5_000_000 // len(row)), flush=True)
        pages = [(5, "".join(row.format(i) for i in range(5_000_000 // len(row))))]
        for s in ("<!--", "<a ", "<a/", "<a =", "</", "</a ", "<?", "<![", "<!", "&#", "&", "<", "<a href='",
                  '<a b="c" ', "<script>", "<textarea></", "<!--><a", "<a\\t", "[", "<p '"):
            pages += [(1, s * (1_000_000 // len(s))), (1, s * (1_000_000 // len(s)) + ">")]
        for mb, html in pages:
            t = time.time(); n = len(lc.extract("http://www.localhost/p", html))
            print(mb, len(html), n, round(time.time() - t, 2), repr(html[:12]), flush=True)
        """)
    try:
        r = subprocess.run([sys.executable, "-c", child, os.path.join(HERE, "linkcheck.py")],
                           capture_output=True, text=True, timeout=120)
        timings = [ln.split(" ", 4) for ln in r.stdout.splitlines()]
    except subprocess.TimeoutExpired as e:
        timings = [ln.split(" ", 4) for ln in (e.stdout or b"").decode().splitlines()]
    want = timings[0][0] if timings else "none"
    big, shapes = (timings[1:2] or [["", "0", "0", "999", ""]])[0], timings[2:]
    check(f"a 5 MB page: every link found, in seconds ({big[2]} links, {big[3]} s)",
          big[2] == want and float(big[3]) < 20)
    slow = [f"{x[4]} {x[3]} s" for x in shapes if float(x[3]) > 10]
    check(f"1 MB of any one malformed shape: under 10 s ({len(shapes)} of 40 shapes timed"
          + (f"; slow: {', '.join(slow)}" if slow else "") + ")", len(shapes) == 40 and not slow)


def bad_url_checks(linkcheck):
    """A URL no client can open is a broken link on that page, and the crawl goes on.

    `https://[domain]/page`, a placeholder somebody forgot, raises ValueError out of urlsplit()
    from Python 3.11.4 on: every week the crawl of that site CRASHED before its first verdict.
    """
    print("linkcheck.py — a malformed URL is one broken link, not a crash")
    hub, bad, live = "http://www.localhost/hub", "https://[domain]/page", "http://www.localhost/live"
    asked = []

    def link_of(url):
        asked.append(url)
        return 200, False
    try:
        out, _, _, rc = _run_main(linkcheck, [hub], lambda u: (200, False, _html([bad, live])), link_of)
    except Exception as e:  # noqa: BLE001
        out, rc = f"raised {e!r}", None
    check("a link with a placeholder for a host is a FATAL row naming its page, and the run goes on",
          rc == 1 and f"FATAL (broken) (1)\n  [bad-url] {bad}\n      on: {hub}\n" in out)
    check("…without a request for it, while the page's other link is checked", asked == [live])
    try:
        out, _, _, rc = _run_main(linkcheck, [bad, hub], lambda u: (200, False, _html([live])), link_of)
    except Exception as e:  # noqa: BLE001
        out, rc = f"raised {e!r}", None
    check("a malformed page URL in the sitemap: the same row, `on: sitemap`",
          rc == 1 and f"  [bad-url] {bad}\n      on: sitemap\n" in out)
    allow = os.path.join(tempfile.mkdtemp(prefix="lc-selftest-tmp."), "allow.txt")
    atexit.register(shutil.rmtree, os.path.dirname(allow), True)

    def allowed(lines, links, base=""):
        """main()'s exit code on a page of dead links with `lines` in the allow-file."""
        with open(allow, "w", encoding="utf-8") as f:
            f.write("".join(ln + "\n" for ln in lines))
        os.environ["LINKCHECK_ALLOW"] = allow
        try:
            return _run_main(linkcheck, [hub], lambda u: (200, False, base + _html(links)),
                             lambda u: (404, False))[3]
        except Exception as e:  # noqa: BLE001
            return repr(e)
        finally:
            del os.environ["LINKCHECK_ALLOW"]
    check("the allow-list covers one, as any other URL", allowed([bad], [bad]) == 0)

    # The allow-lists out there hold URLs as the old crawler printed them: undecoded, cut at
    # the `#` of `&#038;`, a <base> ignored. Those lines keep working.
    link = "http://www.localhost/?a=1&amp;b=2"
    check("an allow-list line that says &amp; still covers its link, and so does the decoded URL",
          (allowed([link], [link]), allowed([link.replace("&amp;", "&")], [link])) == (0, 0))
    check("…one cut at the # of &#038;", allowed(["http://www.localhost/?a=1&"], ["http://www.localhost/?a=1&#038;b=2"]) == 0)
    check("…and one from before <base> counted", allowed(["http://www.localhost/x"], ["x"], '<base href="/sub/">') == 0)
    check("control: another line covers none of them", allowed(["http://www.localhost/?a=1"], [link]) == 1)


def page_outcome_checks(linkcheck):
    """A sitemap page's OWN response is a verdict (v1.29.1).

    main() fetched each sitemap page with fetch_html(), which returned the body of
    ANY response, a 404 or 500 page included, and graded only the links extracted
    from that body. The page itself was never graded: a sitemap page that 404s or
    500s failed the run only if some other crawled page happened to link to it,
    and a theme's 404 template has working nav, so the dead page came back clean.

    It is graded the way status() grades a link to it, so one URL gets one answer
    whichever way the crawl reached it: one re-check for a transient edge 5xx, a
    WAF fingerprint routed to REVIEW, an EXCLUDE path not graded, and a page that
    is also a link target fetched and counted once.
    """
    print("linkcheck.py — a sitemap page's own response is graded like a link to it")
    base = f"http://a.localhost:{INT_PORT}"

    # --- fetch_html() returns the page's own outcome --------------------------
    REC.clear()
    code, blocked, html = _page(linkcheck, base + "/sm/404")
    check("fetch_html 404 page: the page's own code comes back (404), not blocked",
          code == 404 and blocked is False)
    check("…and so does its body, so a 404 template's links are still crawled",
          "int-landing" in html)
    code, _, _ = _page(linkcheck, base + "/sm/500")
    check("fetch_html 500 page: the page's own code comes back (500)", code == 500)
    check("…after exactly one re-check, as status() gives a link (2 GETs)",
          _hits("/sm/500", "GET") == 2)
    code, _, _ = _page(linkcheck, base + "/sm/flaky-unit")
    check("fetch_html: a transient edge 502 is re-checked, and the re-check's 200 stands",
          code == 200)
    _, blocked, _ = _page(linkcheck, base + "/sm/waf")
    check("fetch_html: a WAF fingerprint on a page marks its status untrusted", blocked is True)
    for path in ("/sm/404", "/sm/500", "/sm/waf"):
        url = base + path
        code, blocked, _ = _page(linkcheck, url)
        check(f"{path}: the page's verdict is the one a link to it gets",
              code is not None
              and linkcheck.verdict(url, code, blocked) == linkcheck.verdict(url, *linkcheck.status(url)))

    # --- end to end, through main() --------------------------------------------
    def crawl(paths):
        tmp = tempfile.mkdtemp(prefix="lc-selftest-tmp.")
        REC.clear()
        r = subprocess.run([sys.executable, os.path.join(HERE, "linkcheck.py"), "-"],
                           input="".join(base + p + "\n" for p in paths), capture_output=True,
                           text=True, cwd=tmp, env=dict(os.environ, TMPDIR=tmp))
        rq = os.path.join(tmp, "linkcheck-review.txt")
        review = open(rq, encoding="utf-8").read() if os.path.exists(rq) else ""
        shutil.rmtree(tmp, True)
        summary = next((ln for ln in r.stdout.splitlines() if ln.startswith("=== link check:")), "")
        fatal = (re.split(r"\n\n(?=\S)", r.stdout.split("FATAL (broken)")[1])[0]
                 if "FATAL (broken)" in r.stdout else "")
        return r, summary, fatal, review

    def listed(section, code, path, on):
        return re.search(rf"^  \[{code}\] {re.escape(base + path)}\n +on: {re.escape(on)}$",
                         section, re.M) is not None

    # THE BUG: two dead pages nothing links to, beside a healthy one. Before
    # v1.29.1 this run PASSED, because no link on any of the bodies is broken.
    r, summary, fatal, _ = crawl(["/sm/home", "/sm/404", "/sm/500", "/sm/cart/"])
    check("THE BUG: a crawl whose only defect is two dead sitemap pages FAILS (exit 1)",
          r.returncode == 1 and "link check: FAIL" in r.stdout)
    check("…the page that 404s is FATAL, named `on: sitemap`", listed(fatal, 404, "/sm/404", "sitemap"))
    check("…the page that 500s is FATAL, named `on: sitemap`", listed(fatal, 500, "/sm/500", "sitemap"))
    check("…both are counted: 4 checked (3 graded pages + 1 link), 2 fatal",
          "link check: 4 checked " in summary and "| 2 fatal |" in summary)
    check("…a page on an EXCLUDE path (/cart/) is fetched for its links but never graded, "
          "as a link to it would not be", _hits("/sm/cart/", "GET") >= 1 and "/sm/cart/" not in r.stdout)

    # ONE URL, ONE ANSWER: a dead page that is also linked to, a page that 502s
    # once, and a page behind a WAF challenge.
    r, summary, fatal, review = crawl(["/sm/links-to-404", "/sm/linked-404", "/sm/flaky-e2e", "/sm/waf"])
    check("a dead page that is ALSO a link target is listed once, naming the sitemap and the "
          "page linking to it", r.stdout.count(f"] {base}/sm/linked-404\n") == 1
          and listed(fatal, 404, "/sm/linked-404", f"sitemap, {base}/sm/links-to-404"))
    check("…and fetched once, as a page: no second request as a link (HEAD)",
          _hits("/sm/linked-404", "HEAD") == 0)
    check("a page that 502s once is re-checked (2 GETs) and is not FATAL",
          _hits("/sm/flaky-e2e", "GET") == 2 and f"{base}/sm/flaky-e2e" not in fatal)
    check("a WAF-challenged page goes to REVIEW (linkcheck-review.txt), not FATAL",
          f"{base}/sm/waf" in review.split() and f"{base}/sm/waf" not in fatal)
    check("…each counted once: 5 checked (4 graded pages + 1 link), 1 fatal, 1 review",
          "link check: 5 checked " in summary and "| 1 fatal |" in summary
          and "| 1 review ===" in summary)
    check("…and the one dead page still fails the run (exit 1)", r.returncode == 1)


def retry_checks(linkcheck):
    """A URL that gave no response is retried as another client before it is graded (v1.33.0).

    A `conn-fail` WARN is a datacenter-IP bot filter or a flaky edge as often as a dead
    host, and the caller's weekly issue carried ~17 of them, the same ones every week.
    status() already tried HEAD, then GET, then both again; a URL with STILL no answer
    now gets one last GET as another client (UA_ALT: another browser, HTTP/1.1, browser
    headers). Pinned over real sockets: a server that drops the first profile's
    connection and answers the second, one that never answers, and one that answers 404,
    which is a verdict and never retried: a dead external stays FATAL."""
    print("linkcheck.py — a URL with no response is retried as another client (v1.33.0)")
    ext = f"http://127.0.0.1:{EXT_PORT}"

    def go(base, path):
        REC.clear()
        url = base + path
        code, blocked = linkcheck.status(url)
        mine = [r for r in REC if r["path"] == path]
        return url, code, linkcheck.verdict(url, code, blocked), mine

    url, code, v, mine = go(ext, "/conn/drop-chrome")
    check("a connection dropped for the first profile and answered for UA_ALT: 200, graded ok, "
          "no WARN", code == 200 and v == "ok")
    check("…it took HEAD, GET, the re-check's HEAD and GET, then ONE GET as UA_ALT",
          [r["method"] for r in mine] == ["HEAD", "GET", "HEAD", "GET", "GET"]
          and [r["ua"] for r in mine] == [linkcheck.UA] * 4 + [linkcheck.UA_ALT])

    url, code, v, mine = go(ext, "/conn/drop")
    check("a URL that never answers is still a conn-fail WARN after the retry: code 0, warn, "
          "never fatal", code == 0 and v == "warn")
    check("…and the retry is ONE attempt, not a loop: 5 requests (2 HEAD, 3 GET)",
          len(mine) == 5 and sum(r["method"] == "HEAD" for r in mine) == 2)

    url, code, v, mine = go(ext, "/conn/404")
    check("an external that answers 404 stays FATAL (a carrier's page that is gone for good)",
          code == 404 and v == "fatal")
    check("…and a real answer is not retried: one HEAD, nothing else", [r["method"] for r in mine] == ["HEAD"])

    url, code, v, _ = go(f"http://localhost:{INT_PORT}", "/conn/drop")
    check("our own host that never answers is still FATAL after the retry", code == 0 and v == "fatal")
    url, code, v, _ = go(f"http://localhost:{INT_PORT}", "/conn/drop-chrome")
    check("…and one the retry reaches is ok (the retry also saves a false FATAL)", code == 200 and v == "ok")


def loop_checks(linkcheck):
    """A redirect loop ends where it closes, and is no `conn-fail` (v1.34.0).

    It was walked to MAX_HOPS and taken for "no response", so all five attempts did it again:
    50 requests, and 543 s for one link whose host asks for a cookie and redirects back
    (a caller's library catalogue, 2026-12-24), out of a 30-minute job."""
    print("linkcheck.py — a redirect loop is asked once round per attempt, and named (v1.34.0)")
    ext, own = f"http://127.0.0.1:{EXT_PORT}", f"http://localhost:{INT_PORT}"

    def go(url):
        REC.clear()
        slept, was = [], linkcheck.time
        linkcheck.time = types.SimpleNamespace(sleep=slept.append)
        try:
            code, blocked = linkcheck.status(url)
        finally:
            linkcheck.time = was
        return code, linkcheck.verdict(url, code, blocked), [r["method"] for r in REC]
    check("an external page that redirects to itself: redirect-loop, WARN, 3 requests (it was 50)",
          go(f"{ext}/ext-loop") == ("redirect-loop", "warn", ["HEAD", "GET", "GET"]))
    check("…two that redirect to each other: 2 a round", go(f"{ext}/ring-a")
          == ("redirect-loop", "warn", ["HEAD"] * 2 + ["GET"] * 4))
    check("…on our own host it is FATAL, as before", go(f"{own}/loop")[:2] == ("redirect-loop", "fatal"))
    REC.clear()
    endless = linkcheck._follow(f"{ext}/hops?1", [])[0]
    check("redirects that lead on and on stop after MAX_HOPS",
          endless == "redirect-loop" and len(REC) == linkcheck.MAX_HOPS)
    check("in circles for a HEAD alone: the GET answers", go(f"{ext}/head-loop") == (200, "ok", ["HEAD", "GET"]))
    check("…for the first client profile alone: the last GET answers",
          go(f"{ext}/circles") == (200, "ok", ["HEAD", "GET", "GET"]))
    check("a page of ours that sends a new visitor round once is read on its re-check",
          linkcheck.fetch_html(f"{own}/greets?page") == (200, False, "<html>GREETED</html>"))
    page = "http://www.localhost/hub/"
    out, err, files, rc = _run_main(
        linkcheck, [page], lambda u: (200, False, _html([f"{ext}/ring-a", f"{page}loop"])),
        lambda u: ("redirect-loop", False))
    check("the report says redirect-loop: the row, the count, the run log and the artifact",
          rc == 1 and f"[redirect-loop] {page}loop\n" in out and "after retries (1 redirect-loop);" in out
          and f"[redirect-loop] {ext}/ring-a\n" in err and files["linkcheck-warn.txt"]
          == f"[redirect-loop] {ext}/ring-a\n")


# What a log line must hold to be a workflow command: `::` first on it (leading space
# aside), or the older `##[` anywhere in it.
COMMAND = re.compile(r"^\s*::|##\[", re.M)


# One site, however its host is written. {LINKCHECK_HOST: (its hosts, those that only
# sitemap-urls.py takes for its own, hosts of somebody else)}
HOSTS = {
    "example.test": (("example.test", "www.example.test", "a.b.example.test", "EXAMPLE.Test",
                      "example.test.", "example.test:8443", "user:pw@example.test"), (),
                     ("notexample.test", "example.test.evil.test", "example.test@evil.test", "[::1]",
                      "[example.test]", "[::ffff:203.0.113.9%25.example.test]", "evil.test%2f.example.test", "")),
    "Βόλος.example.test": (("xn--nxasmm1c.example.test", "www.βόλος.example.test"), (),
                           ("xn--nxasmq6b.example.test",)),        # that one is βόλοσ
    " WWW.Example.TEST. ": (("example.test", "www.example.test", "a.www.example.test"),
                            ("help.example.test", "a.b.example.test"),
                            ("evil.test", "wwwexample.test", "example.test.evil.test")),
    "www.test": (("www.test", "a.www.test"), (), ("test", "evil.test", "a.evil.test")),
    "": ((), (), ("example.test", "", "localhost")),
}


def host_checks():
    """What is our own host: the one the caller names, its subdomains, and for `www.x` also x.

    linkcheck.py compared the text as it came, so a `host:` written `Example.test` crawled the
    whole site without the token, and graded a 500 on a page of its own as a flaky external.
    Under `www.example.test` the bare domain is the same site, and help.example.test another
    one: no token, and its 500 is a WARN. sitemap-urls.py goes on taking every subdomain of the
    bare domain, as it always has. A link urlsplit() refuses is nobody's host.
    """
    print("both scripts — our own host: case, a trailing dot, a leading www.")
    lc, sm = _load("linkcheck_h", "linkcheck.py"), _load("sitemap_h", "sitemap-urls.py")
    check("the three functions that read a host are the same text in both", all(
        inspect.getsource(getattr(lc, f)) == inspect.getsource(getattr(sm, f))
        for f in ("idna_host", "norm_host", "host_of")))
    was = os.environ["LINKCHECK_HOST"]
    try:
        for host, (own, listed, other) in HOSTS.items():
            os.environ["LINKCHECK_HOST"] = host
            lc, sm = _load("linkcheck_h", "linkcheck.py"), _load("sitemap_h", "sitemap-urls.py")
            sm._seed_allowed(sm.INTERNAL)

            def says(fn, h):
                try:
                    return fn(f"https://{h}/x")
                except ValueError as e:
                    return repr(e)
            for hosts, want in ((own, (True, True)), (listed, (False, True)), (other, (False, False))):
                for h in hosts:
                    got = says(lc.is_internal, h), says(sm.is_allowed, h)
                    check(f"host {host!r}: https://{h}/x is ours to linkcheck.py: {want[0]}, to "
                          f"sitemap-urls.py: {want[1]}" + ("" if got == want else f" (got {got})"), got == want)
            if listed:
                check("…so a 500 on the bare domain is FATAL, and it gets the token",
                      lc.verdict("https://example.test/x", 500, False) == "fatal"
                      and bool(lc._token_args("https://example.test/x")))
                check("…while one on another subdomain is that site's own: WARN, and no token",
                      lc.verdict("https://help.example.test/x", 500, False) == "warn"
                      and not lc._token_args("https://help.example.test/x"))
    finally:
        os.environ["LINKCHECK_HOST"] = was


def zone_checks(linkcheck, sitemap):
    """A host that curl reads otherwise than Python does is nobody's host.

    `https://[::ffff:203.0.113.9%25.example.test]/` is a name under .example.test to Python,
    and it got the token. curl drops the zone and connects to 203.0.113.9. A redirect, a page
    <loc> and a child sitemap can each hold one. Read off curl's argv, so that a machine with
    no IPv6 checks it too; where there is one, the external server says what arrived.
    """
    print("both scripts — an IPv6 zone that spells our own host is not our own host")
    ours, fetch = f"http://localhost:{INT_PORT}", _sitemap_fetch(sitemap)
    for what, go in (("linkcheck.py, a redirect of ours to one", lambda: linkcheck.status(ours + "/to-zone")),
                     ("linkcheck.py, a page <loc>", lambda: linkcheck.fetch_html(ZONE() + "/int-landing")),
                     ("sitemap-urls.py, a redirect of ours to one", lambda: fetch(ours + "/to-zone.xml")),
                     ("sitemap-urls.py, a child sitemap", lambda: fetch(ZONE() + "/int-landing.xml"))):
        REC.clear()
        before = len(_shim_lines())
        go()
        asked = [ln for ln in _shim_lines()[before:] if f"[{ZONE()}/" in ln]
        check(f"{what}: asked for, and never with the token ({sum(r['server'] == 'EXT' for r in REC)} "
              "requests arrived)", bool(asked) and not any(" HDRFILE " in ln for ln in asked)
              and TOKEN not in _tokens("EXT"))


def scheme_checks(linkcheck, sitemap, ay=None):
    """Over plain http the token goes only where the caller's own URL already is http.

    The host gate alone sent it to any http:// hop on our host: a page that redirects from
    https down to http, or a <loc> an old plugin still writes with http://, put the secret
    on the wire in clear for a site whose configured sitemap is https.
    """
    print("both scripts — the token never goes over http: unless the configured URL is http:")
    if ay is None:
        ay = open(os.path.join(HERE, "..", "action.yml"), encoding="utf-8").read()
    base = f"http://localhost:{INT_PORT}"

    def sent(go):
        REC.clear()
        go()
        return _tokens("INT")
    for flag, want in ((False, {None}), (True, {TOKEN})):
        for m in (linkcheck, sitemap):
            m.TOKEN_OVER_HTTP = flag
        name = "http" if flag else "https"
        check(f"linkcheck.py, configured URL {name}: an http page of ours is fetched "
              f"{'with' if flag else 'without'} it", sent(lambda: linkcheck.status(base + "/page-a")) == want)
        check(f"sitemap-urls.py, configured URL {name}: an http child sitemap of ours "
              f"{'with' if flag else 'without'} it", sent(lambda: sitemap.fetch(base + "/sitemap.xml")) == want)
        check(f"…configured URL {name}: an https hop of ours always gets it, another host never",
              bool(linkcheck._token_args("https://localhost/")) and bool(linkcheck._token_args("HTTPS://localhost/"))
              and not linkcheck._token_args("https://127.0.0.1/"))

    # A page the edge answers 403 only because it came without the token.
    linkcheck.TOKEN_OVER_HTTP = False
    url = base + "/sm/token-only"
    code, blocked, _ = _page(linkcheck, url)
    check("a page that answers 403 without the token is alive but blocking: ok, never FATAL",
          (code, blocked) == (403, False) and linkcheck.verdict(url, code, blocked) == "ok")
    linkcheck.TOKEN_OVER_HTTP = True

    # End to end, through the step's own env: block.
    for scheme, want in (("https", {None}), ("http", {TOKEN})):
        ctx = _crawl_ctx(inputs_sitemap_url=f"{scheme}://localhost/sitemap.xml", inputs_verify_token=TOKEN)
        REC.clear()
        r = _run_step(ay, CRAWL, ctx, files={"pages.txt": base + "/page-a\n"})
        check(f"the crawl step, sitemap-url {scheme}://…: http pages are fetched "
              f"{'with' if want == {TOKEN} else 'without'} the token, and the run is clean",
              r.rc == 0 and _tokens("INT") == want)
    for seeds, want in ((["https://localhost/s.xml"], False), ([" HTTP://localhost/s.xml"], True)):
        sitemap._seed(seeds)
        check(f"sitemap-urls.py takes it from its seed: {seeds[0]!r} → {want}",
              sitemap.TOKEN_OVER_HTTP is want)


SITEMAP = "Expand sitemap → page list"


def pageset_checks(ay=None):
    """A sitemap that could not be read leaves the page set unknown: never a clean verdict.

    One 502 on one child sitemap dropped every page in it with a WARN in the log. The rest of
    the site was crawled, found clean, and the broken-links issue was closed. A child that
    answers 404 or 410 is another thing, a sitemap that is not there, and the run carries on.

    The real sitemap and crawl steps are run one after the other, the second on what the first
    published; the crawler is a stub that finds nothing broken, or something.
    """
    print("\n# a sitemap that could not be read: one retry, then no `clean` verdict")
    if ay is None:
        ay = open(os.path.join(HERE, "..", "action.yml"), encoding="utf-8").read()
    quick = open(os.path.join(HERE, "sitemap-urls.py"), encoding="utf-8").read()
    quick = re.sub(r"^RETRY_PAUSE = .*$", "RETRY_PAUSE = 0", quick, flags=re.M)

    def expand(child, files=()):
        REC.clear()
        r = _run_step(ay, SITEMAP, {
            "inputs.verify-token": "", "inputs.host": "localhost",
            "inputs.sitemap-url": f"http://localhost:{INT_PORT}/lost/index-{child}"},
            files=files, scripts={"sitemap-urls.py": quick})
        return r, sum(q["path"] == f"/lost/{child}" for q in REC)

    def crawl(sm, finds=0, decision=""):
        """The crawl step after `sm`, its crawler finding `finds` broken links."""
        said = "\\n=== link check: 1 checked | {0} fatal ===\\n\\nlink check: {1}".format(
            finds, "FAIL" if finds else "PASS")
        published = dict(ln.split("=", 1) for ln in sm.outputs.splitlines())
        ctx = dict(_crawl_ctx(steps_floor_outputs_decision=decision),
                   **{f"steps.sitemap.outputs.{k}": v for k, v in {"pageset": "", **published}.items()})
        r = _run_step(ay, CRAWL, ctx, files=sm.files, scripts={
            "linkcheck.py": f"import sys\nprint('{said}')\nsys.exit({1 if finds else 0})\n"})
        return r, r.files.get("linkcheck-verdict.txt", "").strip()

    # Carries on: there is no such sitemap.
    for child in ("404", "410"):
        sm, asked = expand(child)
        r, verdict = crawl(sm)
        check(f"a child that answers {child}: asked once, its sibling's page listed, verdict clean",
              (sm.rc, asked, sm.files.get("pages.txt")) == (0, 1, f"http://localhost:{INT_PORT}/page-a\n")
              and (r.rc, verdict) == (0, "clean") and "PAGE SET" not in r.summary)
    # A blip: the retry reads it, and nothing is lost.
    for child in ("once-502", "once-503", "once-429", "once-drop"):
        sm, asked = expand(child)
        r, verdict = crawl(sm)
        check(f"a child that answers {child[5:]} once and then its pages: two requests, both sitemaps' "
              "pages, verdict clean", asked == 2 and "/page-late\n" in sm.files.get("pages.txt", "")
              and (r.rc, verdict) == (0, "clean"))
    # Could not look: the page set is unknown.
    for child, times in (("500", 2), ("503", 2), ("429", 2), ("drop", 2), ("403", 1), ("200-soft-404", 1),
                         ("doctype", 1), ("truncated", 1)):
        sm, asked = expand(child)
        r, verdict = crawl(sm)
        check(f"a child that answers {child}: {'retried once' if times == 2 else 'not retried'}, and a crawl "
              "that finds nothing broken is a fault (exit 2), never clean",
              asked == times and sm.rc == 0 and (r.rc, verdict) == (2, "fault")
              and "verdict=clean" not in r.outputs and "rc=2\n" in r.outputs)
        check("…and the report says so and names the sitemap, under the verdict it voids",
              re.search(r"\nlink check: PASS\n\n=== PAGE SET INCOMPLETE.*/lost/" + re.escape(child) + r"\b",
                        r.summary, re.S) is not None)
    r, verdict = crawl(sm, finds=3)
    check("a link found broken is broken all the same: verdict broken, exit 1, the notice under it",
          (r.rc, verdict) == (1, "broken") and "PAGE SET INCOMPLETE" in r.files["linkcheck-report.txt"])
    r, verdict = crawl(sm, decision="collapsed")
    check("…and with a collapsed crawl on top: fault, both notices",
          (r.rc, verdict) == (2, "fault") and "CRAWL SIZE COLLAPSED" in r.summary
          and "PAGE SET INCOMPLETE" in r.summary)

    # The notice is bounded and inert, whatever the sitemap's author wrote.
    many = ["::error::INJECTED-9"] + [
        f"http://localhost:{INT_PORT}/lost/500?{i:02d}`{'x' * 3000}##[error]\n::error::y" for i in range(29)]
    tmp = tempfile.mkdtemp(prefix="lc-selftest-tmp.")
    atexit.register(shutil.rmtree, tmp, True)
    seed = os.path.join(tmp, "seed.py")
    with open(seed, "w", encoding="utf-8") as f:      # the script itself, on an index of those
        f.write(quick.replace('if __name__ == "__main__":\n', f"""_get = fetch


def fetch(url):
    return {_locs('sitemapindex', 'sitemap', [*many, f'http://localhost:{INT_PORT}/sitemap.xml'])!r} if url == 'seed' else _get(url)


if __name__ == "__main__":
"""))
    sm = _run_step(ay, SITEMAP, {"inputs.verify-token": "", "inputs.host": "localhost", "inputs.sitemap-url": "seed"},
                   scripts={"sitemap-urls.py": open(seed, encoding="utf-8").read()})
    r, verdict = crawl(sm)
    notice = r.summary.partition("=== PAGE SET INCOMPLETE")[2]
    check(f"30 of them with 3,000-character names: the notice is under 5,000 bytes ({len(notice.encode())}), "
          "counts all 30, and holds no backtick", verdict == "fault" and 0 < len(notice.encode()) < 5000
          and "30 " in notice and "`" not in notice.replace("```", ""))
    check("…and no line of it is a workflow command, not even for <loc>::error::x</loc>",
          "INJECTED-9" in notice and not COMMAND.search(sm.out + r.out))

    # The fixture the live job can use, with the real crawler: one clean page, and in the
    # second index a child that is no sitemap.
    srv, site = _fixture_site()
    try:
        for name, want in (("clean", (0, "clean")), ("unread", (2, "fault"))):
            url = f"{site}/sitemap_index_{name}.xml"
            sm = _run_step(ay, SITEMAP, {"inputs.verify-token": "", "inputs.host": "127.0.0.1",
                                         "inputs.sitemap-url": url})
            pageset = dict(ln.split("=", 1) for ln in sm.outputs.splitlines()).get("pageset", "")
            r = _run_step(ay, CRAWL, _crawl_ctx(inputs_host="127.0.0.1", inputs_sitemap_url=url,
                                                steps_sitemap_outputs_pageset=pageset), files=sm.files)
            check(f"fixture sitemap_index_{name}.xml: clean.html is crawled, nothing is broken, and the "
                  f"verdict is {want[1]}", sm.files.get("pages.txt") == f"{site}/clean.html\n"
                  and "| 0 fatal" in r.summary and "\nlink check: PASS\n" in r.summary
                  and (r.rc, r.files.get("linkcheck-verdict.txt", "").strip()) == want
                  and (f"{site}/ok.html: HTTP 200 text/html" in r.summary) == (name == "unread"))
    finally:
        srv.shutdown()

    # A leftover from an earlier linkcheck step in the same job says nothing about this one.
    sm, _ = expand("404", files={"linkcheck-unread.txt": "http://localhost/old.xml: HTTP 500\n"})
    check("an earlier run's list of unread sitemaps is cleared first", crawl(sm)[1] == "clean")

    record, save = (ay.split(f"- name: {n}")[1].split("- name:")[0] for n in (
        "Record this crawl's size in the baseline", "Save the crawl-size baseline"))
    check("an incomplete page set is never recorded as this site's size",
          all("steps.sitemap.outputs.pageset != 'incomplete'" in s for s in (record, save)))
    check("…nor is the output compared to a number (an unset one would equal 0)",
          not re.search(r"pageset [!=]= '\d", ay))


def curl_checks(linkcheck, sitemap):
    """A URL is data to curl: one request, http or https, and an end to it.

    curl expands `[1-300]` and `{a,b}` in a URL, reads an argument that starts with `-` as an
    option, and speaks gopher and file; `-L` limits redirects to http(s), and following them
    by hand (v1.12.1) lost that limit. subprocess.run() had no timeout of its own.
    """
    global CURL_CONFIG
    print("both scripts — a URL is data to curl: no globbing, no option, http(s) only, a time limit")
    base = f"http://localhost:{INT_PORT}"
    sitemap_code = _sitemap_fetch(sitemap)
    for path in ("/f[1].pdf", "/list?filter[color]=red", "/item[1-300]", "/{a,b}"):
        REC.clear()
        code, _ = linkcheck.status(base + path)
        check(f"linkcheck.py: {path} is one request for that very URL, and its answer counts",
              code == 200 and [(r["method"], r["target"]) for r in REC] == [("HEAD", path)])
    REC.clear()
    sitemap_code(base + "/item[1-300]")
    check("sitemap-urls.py: /item[1-300] is one request, not 300",
          [r["target"] for r in REC] == ["/item[1-300]"])

    # A redirect (or a <loc>) that is not http(s): nothing is opened, nothing is sent.
    for label, go in (("linkcheck.py", linkcheck.status), ("sitemap-urls.py", sitemap_code)):
        RAW.clear()
        code = go(f"{base}/to-gopher")
        time.sleep(0.1)
        check(f"{label}: a redirect to gopher:// sends that port nothing and is no response",
              RAW == [] and (code[0] if isinstance(code, tuple) else code) == 0)
    with tempfile.NamedTemporaryFile() as tf:
        linkcheck._hop("file://" + os.path.abspath(__file__), [], body_path=tf.name)
        check("linkcheck.py: file:// is not opened", os.path.getsize(tf.name) == 0)

    # An argument that starts with `-` is a URL that does not resolve, not an option.
    fd, CURL_CONFIG = tempfile.mkstemp(prefix="lc-selftest-curlrc.")
    os.close(fd)
    atexit.register(os.unlink, CURL_CONFIG)
    with open(CURL_CONFIG, "w") as f:
        f.write(f'url = "{base}/asked-for-by-an-option"\n')
    for label, go in (("linkcheck.py", linkcheck.status), ("sitemap-urls.py", sitemap_code)):
        REC.clear()
        go(f"-K{CURL_CONFIG}")
        check(f"{label}: a URL that starts with - is never an option to curl", REC == [])

    # curl's own --max-time is not the only limit: a curl that never returns is no response.
    stub = tempfile.mkdtemp(prefix="lc-selftest-hang.")
    with open(os.path.join(stub, "curl"), "w") as f:
        f.write("#!/bin/sh\nexec sleep 6\n")
    os.chmod(os.path.join(stub, "curl"), 0o755)
    path, os.environ["PATH"] = os.environ["PATH"], stub + os.pathsep + os.environ["PATH"]
    limits = [(m, m.CURL_LIMIT) for m in (linkcheck, sitemap) if hasattr(m, "CURL_LIMIT")]
    try:
        for m, _ in limits:
            m.CURL_LIMIT = 0.5
        for label, go in (("linkcheck.py", lambda u: linkcheck._hop(u, [])[0]),
                          ("sitemap-urls.py", sitemap_code)):
            t0 = time.time()
            code = go(base + "/page-a")
            check(f"{label}: a curl that hangs is killed and counts as no response",
                  code == 0 and time.time() - t0 < 4)
    finally:
        os.environ["PATH"] = path
        for m, was in limits:
            m.CURL_LIMIT = was
        shutil.rmtree(stub, True)
    check("…and each limit is above curl's own --max-time (25 s and 30 s)",
          [was > n for (_, was), n in zip(limits, (25, 30))] == [True, True])


def _sitemap_fetch(sitemap):
    """sitemap.fetch() as a status: 200, or the code its failure names (0: no response)."""
    def go(url):
        try:
            sitemap.fetch(url)
            return 200
        except Exception as e:  # noqa: BLE001
            return getattr(e, "code", 0)
    return go


def loc_checks(linkcheck):
    """No text out of a sitemap or a page starts a line of the run log as a command.

    The runner obeys a log line that opens with `::error`, `::stop-commands::` or
    `::add-mask::`. A <loc> can hold a newline, and it was printed as it came: the WARN for a
    child that is not there became two lines, the second the sitemap author's own.
    """
    print("both scripts — a <loc> or an href is one line of the log, and never a workflow command")
    base = f"http://localhost:{INT_PORT}"

    def run(script, *argv, stdin=None):
        tmp = tempfile.mkdtemp(prefix="lc-selftest-tmp.")
        r = subprocess.run([sys.executable, os.path.join(HERE, script), *argv], input=stdin,
                           capture_output=True, text=True, cwd=tmp, env=dict(os.environ, TMPDIR=tmp))
        shutil.rmtree(tmp, True)
        return r
    REC.clear()
    r = run("sitemap-urls.py", f"{base}/locs-index.xml")
    check("sitemap-urls.py: six bad children, each WARNed on one line that names it",
          len(r.stderr.splitlines()) == 6 == r.stderr.count("WARN: ")
          and all(f"INJECTED-{i}" in r.stderr for i in (1, 2, 3, 9)))
    check("…no line of it is a workflow command", not COMMAND.search(r.stderr))
    check("…none was an option to curl, and the good child after them is still read",
          r.stdout.split() == [f"{base}/page-a"]
          and not any(q["path"] == "/asked-for-by-an-option" for q in REC))

    r = run("sitemap-urls.py", f"{base}/locs.xml")
    pages = r.stdout.splitlines()
    check("a page <loc> is one line of the list, its whitespace and control characters encoded",
          sorted(pages) == sorted([f"{base}/page-a", f"{base}/page-b", f"{base}/f[1-3].pdf",
                                   f"{base}/a%20b%0A::error::INJECTED-4"]))
    REC.clear()
    crawl = run("linkcheck.py", "-", stdin="\n".join([*pages, f"{base}/sm/404?##[error]INJECTED-5",
                                                     f"{base}/sm/404?::error::INJECTED-6",
                                                     "::error::INJECTED-10"]) + "\n")
    check("linkcheck.py: a page <loc> with a space or a [1-3] in it is fetched as that one URL",
          {"/a%20b%0A::error::INJECTED-4", "/f[1-3].pdf"} <= {q["target"] for q in REC}
          and not any(q["target"] in ("/f1.pdf", "/f2.pdf") for q in REC))
    check("…the report names the two dead ones, the log the one that is no URL, and no line of "
          "either is a workflow command", crawl.returncode == 1 and "INJECTED-10" in crawl.stderr
          and all(f"INJECTED-{i}" in crawl.stdout for i in (5, 6))
          and not COMMAND.search(crawl.stdout + crawl.stderr))
    out, err, _, _ = _run_main(
        linkcheck, ["http://www.localhost/hub"],
        lambda u: (200, False, _html(["http://www.localhost/x\n::error::INJECTED-7",
                                      "https://ext.example.net/x\n::error::INJECTED-8"])),
        lambda u: (500, False))
    check("…nor of an href, in the report or in the run log's list",
          "INJECTED-7" in out and "INJECTED-8" in err and not COMMAND.search(out + err))


def dead_host_checks(linkcheck):
    """One dead external host costs a bounded time, however many links point at it.

    v1.33.0's fifth attempt made a link to a host that drops packets cost 127 s, so some 140
    of them, one dead partner site in a footer archive, ran a caller's 30-minute job out: no
    verdict at all, every week. After three links in a row without any answer the host is not
    asked again in that run, and a connection gets 10 s, not 25. Counted on a real server:
    /conn/drop closes the connection without a reply.
    """
    print("linkcheck.py — a dead external host is asked about three links, not about all of them")
    ext, own = f"http://127.0.0.1:{EXT_PORT}", f"http://localhost:{INT_PORT}"
    forget = getattr(linkcheck, "_SILENT", {}).clear

    def ask(*urls):
        """(each url's code, the requests it took, the run log's lines)"""
        REC.clear()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            codes = [linkcheck.status(u)[0] for u in urls]
        return codes, len(REC), err.getvalue().splitlines()
    drop = [f"{ext}/conn/drop?{i}" for i in range(60)]
    slept, was = [], linkcheck.time
    linkcheck.time = types.SimpleNamespace(sleep=slept.append)
    forget()
    codes, asked, said = ask(*drop[:20])
    linkcheck.time = was
    check(f"20 links on a host that never answers: 15 requests, five for each of the first three ({asked}), "
          f"and three pauses ({len(slept)})", codes == [0] * 20 and asked == 15 and len(slept) == 3)
    check("…every one is still a conn-fail WARN, and the run log says once that the rest were not asked",
          {linkcheck.verdict(u, 0, False) for u in drop} == {"warn"}
          and len(said) == 1 and ext in said[0])
    code, asked, _ = ask(f"{own}/to-external")
    check("a link of ours that redirects to that host is still looked up: it would be a false FATAL",
          code == [200] and asked == 2)
    forget()
    REC.clear()
    err = io.StringIO()
    with contextlib.redirect_stderr(err), concurrent.futures.ThreadPoolExecutor(10) as ex:
        codes = [c for c, _ in ex.map(linkcheck.status, drop)]
    # 12 links at most are under way or done when the third one ends, five requests each.
    check(f"60 of them on the crawl's 10 threads: at most 60 requests, not 300 ({len(REC)}), and one line",
          codes == [0] * 60 and len(REC) <= 60 and len(err.getvalue().splitlines()) == 1)
    forget()
    codes, asked, _ = ask(*drop[:2], f"{ext}/ext-landing", *drop[2:4], f"{ext}/conn/404")
    check("an answer starts the count over: after two silent links, a live one and two more, the 404 "
          "is still asked for, and still FATAL", codes == [0, 0, 200, 0, 0, 404]
          and linkcheck.verdict(f"{ext}/conn/404", codes[-1], False) == "fatal")
    forget()
    codes, asked, said = ask(*[f"{own}/conn/drop?{i}" for i in range(5)])
    check("our own host is asked about every link: its rows are FATAL and must be true (25 requests)",
          codes == [0] * 5 and asked == 25 and not said)
    forget()
    codes, _, said = ask(*[f"{ext}/to-closed?{i}" for i in range(4)], f"{ext}/conn/404")
    check("a live host that redirects to a dead one is not itself dead: the log names the dead one, and "
          "the live one's next link is asked for, FATAL at 404", codes == [0, 0, 0, 0, 404]
          and len(said) == 1 and " http://127.0.0.1:1: " in said[0])
    blamed = [linkcheck._follow(ext + p, [])[2:] for p in ("/conn/drop", "/to-closed", "/ext-loop", "/conn/404")]
    check("who gave no answer: the host itself, the one it redirects to, and nobody in a redirect loop or a 404",
          blamed == [(f"{ext}/conn/drop",), ("http://127.0.0.1:1/",), ("",), ("",)])
    forget()
    before = len(_shim_lines())
    ask(f"{ext}/ext-landing", f"{own}/page-a")
    flags = {u: "[--connect-timeout] [10]" in ln for ln in _shim_lines()[before:] for u in (ext, own) if f"[{u}/" in ln}
    check("10 s to connect for an external host, curl's own limit for ours", flags == {ext: True, own: False})
    forget()


def noise_checks(linkcheck):
    """The report lists the FATAL rows and only COUNTS the external WARN and REVIEW ones (v1.33.0).

    A caller's weekly issue listed 6 FATAL rows among ~17 `conn-fail` WARN rows and ~13
    REVIEW rows (airlines, CDNs, an EU portal answering 202 behind a WAF): the same ones
    every week, from a datacenter IP, burying the six. Driven through the REAL main()
    with its fetches replaced, shaped like that issue."""
    print("\n# the report: FATAL listed first, external WARN and REVIEW counted (v1.33.0)")
    page = "http://www.localhost/hub/"
    dead = [f"http://www.localhost/gone-{i}/" for i in range(4)] + [
        "https://carrier.example.net/", "https://old.example.org/page"]
    warn = [f"https://airline-{i:02d}.example.com/booking/" for i in range(17)]
    waf = [f"https://cdn-{i:02d}.example.com/policy" for i in range(13)]
    links = dead + warn + waf
    verdicts = {u: (404, False) for u in dead[:5]}
    verdicts[dead[5]] = (410, False)
    verdicts.update({u: (0, False) for u in warn})
    verdicts.update({u: (202 if i % 2 else 403, True) for i, u in enumerate(waf)})
    out, err, files, rc = _run_main(linkcheck, [page], lambda u: (200, False, _html(links)),
                                    lambda u: verdicts[u])
    check("the weekly-issue shape: 6 fatal, 17 warn, 13 review: the run FAILS (exit 1)",
          rc == 1 and "| 6 fatal | 17 warn | 13 review ===" in out and "link check: FAIL" in out)
    check("…every FATAL row is listed in full, with its `on:` page (an external 404 and a 410 too)",
          all(f"] {u}\n      on: {page}" in out for u in dead) and "FATAL (broken) (6)" in out)
    check("…no external WARN or REVIEW URL is a row of the report, and no `conn-fail` row",
          not any(u in out for u in warn + waf) and "[conn-fail]" not in out)
    check("…each is ONE line with its count, the kinds, and where the rows are",
          "\nWARN: 17 external URL(s) not OK after retries (17 conn-fail); not failing the run. "
          "Every row: the run log and linkcheck-warn.txt in the linkcheck-review artifact.\n" in out
          and "\nREVIEW: 13 external URL(s) behind a WAF, status untrusted from CI; not failing "
          "the run." in out)
    check("…FATAL comes first: before both notes, and they before the verdict line",
          out.index("FATAL (broken)") < out.index("\nWARN: ") < out.index("\nREVIEW: ")
          < out.index("\nlink check: FAIL"))
    check("…the run log (stderr) holds every one of the 30 rows",
          all(f"] {u}\n" in err for u in warn + waf) and err.count("[conn-fail]") == 17)
    check("…and the artifact files hold them: linkcheck-warn.txt 17 rows, linkcheck-review.txt 13 URLs",
          sorted(files.get("linkcheck-warn.txt", "").split("\n")[:-1])
          == sorted(f"[conn-fail] {u}" for u in warn)
          and sorted(files.get("linkcheck-review.txt", "").split()) == sorted(waf))

    # The kinds are told apart in the count, and a warning never fails the run.
    mixed = {warn[0]: (0, False), warn[1]: (0, False), warn[2]: (500, False), warn[3]: (503, False),
             warn[4]: (500, False)}
    out, _, _, rc = _run_main(linkcheck, [page], lambda u: (200, False, _html(list(mixed))),
                              lambda u: mixed[u])
    check("only WARN and REVIEW: exit 0, PASS, and the kinds are counted "
          "(503 is an accepted code, so it is no WARN)",
          rc == 0 and "link check: PASS" in out and "FATAL" not in out
          and "WARN: 4 external URL(s) not OK after retries (2 HTTP 500, 2 conn-fail);" in out)

    # Our own host answering with a WAF challenge is not an airline's bot filter.
    own = "http://www.localhost/behind-the-waf/"
    out, _, files, rc = _run_main(linkcheck, [page], lambda u: (200, False, _html([own, waf[0]])),
                                  lambda u: (403, True))
    check("a REVIEW on our OWN host is listed by name, an external one is counted",
          "REVIEW (our own host, WAF status untrusted — verify in a browser) (1)\n"
          f"  [403] {own}\n      on: {page}" in out and waf[0] not in out
          and "\nREVIEW: 1 external URL(s)" in out and rc == 0)
    check("…both are in linkcheck-review.txt for the verifier",
          sorted(files.get("linkcheck-review.txt", "").split()) == sorted([own, waf[0]]))

    # A quiet run says nothing and leaves no files.
    out, err, files, rc = _run_main(linkcheck, [page], lambda u: (200, False, _html([waf[0]])),
                                    lambda u: (200, False))
    check("a clean run: no WARN or REVIEW line, no side file, nothing on stderr's list",
          rc == 0 and "WARN" not in out.replace("0 warn", "") and "REVIEW" not in out.replace("0 review", "")
          and files == {} and "full list" not in err)


SM_NS = 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"'
SM_LOC = ".//{http://www.sitemaps.org/schemas/sitemap/0.9}loc"


def _refusal(sitemap, data):
    """parse()'s own refusal message for `data`, or '' — an error from expat does
    not count, since that is expat's limit (or a syntax error), not the guard."""
    try:
        sitemap.parse(data)
    except sitemap.Refused as e:
        return str(e)
    except Exception:  # noqa: BLE001
        return ""
    return ""


def _parsed(sitemap, data):
    """parse()'s root for `data`, or None however it failed."""
    try:
        return sitemap.parse(data)
    except Exception:  # noqa: BLE001
        return None


def hostile_sitemap_checks(sitemap):
    """A hostile sitemap cannot exhaust the machine that parses it (v1.16.1).

    The security-baseline self-scan (run 36124011254) flagged the stdlib XML
    parse as use-defused-xml. ElementTree leaves entity expansion to the libexpat
    Python links, and only expat >= 2.4.1 bounds it: on macOS's system Python 3.9
    (expat 2.2.8) 487 bytes expanded to 30 MB in half a second. parse() now
    refuses any DOCTYPE inside expat before ElementTree runs, and fetch() caps
    the body at the protocol's 50 MB as read and again as gunzipped.

    The positive controls come first, because a guard that refused everything
    would pass every refusal below. The HARMLESS-entity case is the one a missing
    guard fails on every expat. The bomb alone proves nothing on a Linux runner,
    whose expat refuses it by its own limit, and on the Mac it would expand ~3 GB
    before failing at all — so it runs only once the guard is proven present.
    """
    print("sitemap-urls.py — a DOCTYPE is refused before any entity expands; bodies are capped")
    print(f"  (this Python links {sitemap.expat.EXPAT_VERSION}; expansion is bounded by expat "
          "itself only from 2.4.1)")

    # --- still parses what real generators emit --------------------------------
    wp = _parsed(sitemap, (
        '﻿<?xml version="1.0" encoding="UTF-8"?>'
        '<?xml-stylesheet type="text/xsl" href="//example.com/main-sitemap.xsl"?>'
        f'<urlset {SM_NS}><url><loc>https://example.com/a/</loc></url></urlset>').encode())
    check("a WordPress-shaped urlset (BOM, XML declaration, xml-stylesheet PI) still parses",
          wp is not None and [e.text for e in wp.iterfind(SM_LOC)]
          == ["https://example.com/a/"])
    idx = _parsed(sitemap, (f'<sitemapindex {SM_NS}><sitemap><loc>https://example.com/s.xml'
                            '</loc></sitemap></sitemapindex>').encode())
    check("a sitemapindex still parses", idx is not None and idx.tag.endswith("sitemapindex"))
    u16 = _parsed(sitemap, (
        '<?xml version="1.0" encoding="UTF-16"?>'
        f'<urlset {SM_NS}><url><loc>https://example.com/b/</loc></url></urlset>').encode("utf-16"))
    check("a UTF-16 sitemap still parses", u16 is not None
          and [e.text for e in u16.iterfind(SM_LOC)] == ["https://example.com/b/"])

    # --- the refusals ------------------------------------------------------------
    benign = ('<?xml version="1.0"?><!DOCTYPE urlset [<!ENTITY x "https://example.com/c/">]>'
              f'<urlset {SM_NS}><url><loc>&x;</loc></url></urlset>').encode()
    guarded = "<!DOCTYPE urlset>" in _refusal(sitemap, benign)
    check("a DOCTYPE is refused even when its entity is harmless (so it is the guard, "
          "not an expat limit, that refuses)", guarded)
    if guarded:
        ents = ['<!ENTITY l0 "lol">'] + [f'<!ENTITY l{i} "{("&l%d;" % (i - 1)) * 10}">'
                                         for i in range(1, 10)]
        bomb = (f'<?xml version="1.0"?><!DOCTYPE urlset [{"".join(ents)}]>'
                f'<urlset {SM_NS}><url><loc>&l9;</loc></url></urlset>').encode()
        check("the billion-laughs payload (~3 GB once expanded) is refused, by the guard",
              "<!DOCTYPE urlset>" in _refusal(sitemap, bomb))
    else:
        check("the billion-laughs payload — NOT run: with no guard it expands ~3 GB on "
              "expat < 2.4.1", False)
    check("…in UTF-16 too, where a byte search for '<!DOCTYPE' finds nothing",
          "<!DOCTYPE urlset>" in _refusal(sitemap, benign.decode().replace(
              '<?xml version="1.0"?>', '<?xml version="1.0" encoding="UTF-16"?>').encode("utf-16")))
    check("an external-DTD DOCTYPE is refused too — the policy is 'no DTD', not 'no entity'",
          "<!DOCTYPE urlset>" in _refusal(sitemap, (
              '<?xml version="1.0"?><!DOCTYPE urlset SYSTEM "file:///etc/passwd">'
              f'<urlset {SM_NS}/>').encode()))
    check("an HTML page (a WAF challenge, an error page) is refused BY NAME, so the WARN "
          "says what came back", "<!DOCTYPE html>" in _refusal(
              sitemap, b'<!DOCTYPE html><html><body>Just a moment...</body></html>'))

    # --- the size cap, as read and as inflated -----------------------------------
    check("the cap is the protocol's own: 50 MB = 52,428,800 bytes (sitemaps.org)",
          sitemap.MAX_SITEMAP_BYTES == 52_428_800)
    base = f"http://localhost:{INT_PORT}"

    def fetched(path):
        try:
            return len(sitemap.fetch(base + path))
        except sitemap.Refused:
            return "refused"
        except Exception as exc:  # noqa: BLE001
            return f"raised {exc!r}"

    real_cap, sitemap.MAX_SITEMAP_BYTES = sitemap.MAX_SITEMAP_BYTES, 4096
    try:
        check("a body AT the cap is fetched", fetched("/bytes-4096") == 4096)
        check("a body one byte over it is refused", fetched("/bytes-4097") == "refused")
        check("a gzip body inflating to the cap is fetched", fetched("/gz-4096") == 4096)
        check("a small gzip inflating one byte past it is refused (a gzip bomb)",
              fetched("/gz-4097") == "refused")
    finally:
        sitemap.MAX_SITEMAP_BYTES = real_cap

    # --- end to end: main() keeps the real child and drops the DOCTYPE one -------
    tmp = tempfile.mkdtemp(prefix="lc-selftest-tmp.")
    r = subprocess.run([sys.executable, os.path.join(HERE, "sitemap-urls.py"),
                        f"{base}/dtd-index.xml"], capture_output=True, text=True, cwd=tmp,
                       env=dict(os.environ, TMPDIR=tmp))
    shutil.rmtree(tmp, True)
    check("end to end: the real child's page is still listed, and the run exits 0",
          r.returncode == 0 and f"{base}/page-a" in r.stdout.split())
    check("end to end: nothing from the DOCTYPE child reaches the page list",
          "from-a-dtd" not in r.stdout)
    check("end to end: the refused child is WARNed by URL, with the reason",
          f"WARN: failed to fetch/parse {base}/dtd-child.xml: refused: it declares "
          "<!DOCTYPE urlset>" in r.stderr)


def _fixture_site():
    """linkcheck/fixtures/site served as the issue-lifecycle job serves it (`python3 -m
    http.server`, whose own 404 page answers for a missing file), from a copy whose
    URLs name this server's port instead of 8099. Returns (server, base URL)."""
    import functools
    tmp = tempfile.mkdtemp(prefix="lc-selftest-site.")
    atexit.register(shutil.rmtree, tmp, True)

    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Quiet, directory=tmp))
    srv.daemon_threads = True
    site = f"http://127.0.0.1:{srv.server_address[1]}"
    src = os.path.join(HERE, "..", "fixtures", "site")
    for name in os.listdir(src):
        with open(os.path.join(src, name), "rb") as f:
            body = f.read().replace(b"http://127.0.0.1:8099", site.encode())
        with open(os.path.join(tmp, name), "wb") as f:
            f.write(body)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, site


def bad_response_checks(sitemap):
    """A final response that is not 2xx, or not XML, is named and never parsed (v1.30.3).

    A caller's weekly run (2026-11-02) printed `WARN: failed to fetch/parse <url>:
    syntax error: line 1, column 0` for a child its sitemap index still listed and the
    site answered with its theme's 404 page. That reads as malformed XML; the cause was
    the 404. fetch() now raises the final status and Content-Type instead of handing
    the body to parse(), and collect() names the index that listed the child.

    The positive controls come first: a rule that refused every answer would pass every
    refusal below.
    """
    print("sitemap-urls.py — a child that is not there is named by its response, not parsed")
    base = f"http://localhost:{INT_PORT}/sm-child/"

    def fetched(url):
        """fetch()'s body, or `<exception class>: <message>` — so a regression reads as
        failed checks, not a traceback that hides every check after it."""
        try:
            return sitemap.fetch(url if "://" in url else base + url)
        except Exception as e:  # noqa: BLE001
            return f"{type(e).__name__}: {e}"

    # --- still fetched: what real sitemaps are served as ------------------------------
    # (application/xml: every other sitemap in this test; application/gzip: /gz-N above)
    for name, page, what in (("rank-math.xml", "page-b", "text/xml; charset=UTF-8 (Rank Math, Yoast)"),
                             ("no-type.xml", "page-c", "no Content-Type at all"),
                             ("octet.xml.gz", "page-d", "a .gz served as application/octet-stream"),
                             ("encoded.xml.gz", "page-e", "a .gz sent with Content-Encoding: gzip, plain by "
                                                          "the time curl hands it over"),
                             ("plain.xml.gz", "page-f", "plain XML under a .gz name"),
                             ("zipped.xml", "page-g", "gzip bytes under a .xml name"),
                             ("text.xml", "page-h", "text/plain, known by its first element after a BOM, a prolog and a comment"),
                             ("text.xml.gz", "page-i", "a .gz served as text/plain")):
        got = fetched(name)
        check(f"still fetched: {what}", isinstance(got, bytes) and f"/{page}<".encode() in got)

    # --- named, never parsed ---------------------------------------------------------
    try:
        sitemap.parse(b'<!doctype html>\n<html lang="en-US">\n<head></head></html>')
        premise = ""
    except Exception as e:  # noqa: BLE001
        premise = str(e)
    check("premise: the theme's 404 page, parsed, is expat's `syntax error: line 1, column 0` "
          "(the WARN the 2026-11-02 run printed)", premise == "syntax error: line 1, column 0")
    check("a 404 is named by its status and type",
          fetched("404.xml") == "BadResponse: HTTP 404 text/html")
    check("…a 200 that is not XML (a soft 404) by its type",
          fetched("soft-404.xml") == "BadResponse: HTTP 200 text/html, not XML")
    check("…a soft 404 that opens with an XML prolog too: what follows it is no sitemap",
          fetched("xhtml.xml") == "BadResponse: HTTP 200 text/html, not XML")
    t0 = time.monotonic()
    check("…and a body of 2 million bare prologs is refused at once",
          not sitemap._opens_as_sitemap(b"<??>" * 2_000_000) and time.monotonic() - t0 < 1)
    check("…a .gz that 404s by its status, never gunzipped into `Not a gzipped file`",
          fetched("gone.xml.gz") == "BadResponse: HTTP 404 text/html")
    check("…a redirect loop by its last hop",
          fetched(f"http://localhost:{INT_PORT}/loop")
          == f"BadResponse: HTTP 301 after {sitemap.MAX_HOPS} redirects")

    # --- end to end: main() names each bad child and the index that listed it ---------
    def run(url):
        tmp = tempfile.mkdtemp(prefix="lc-selftest-tmp.")
        r = subprocess.run([sys.executable, os.path.join(HERE, "sitemap-urls.py"), url],
                           capture_output=True, text=True, cwd=tmp,
                           env=dict(os.environ, TMPDIR=tmp))
        shutil.rmtree(tmp, True)
        return r

    r = run(base + "index.xml")
    warns = r.stderr.splitlines()
    listed = f" (listed in {base}index.xml)"
    check("end to end: the good child after three bad ones is still listed, and the run exits 0",
          r.returncode == 0 and r.stdout.split() == [f"http://localhost:{INT_PORT}/page-b"])
    check("end to end: the 404 child is WARNed as `HTTP 404 text/html (listed in <index>)`",
          f"WARN: {base}404.xml: HTTP 404 text/html{listed}" in warns)
    check("end to end: the soft-404 child as `HTTP 200 text/html, not XML (listed in <index>)`",
          f"WARN: {base}soft-404.xml: HTTP 200 text/html, not XML{listed}" in warns)
    check("end to end: the .gz child that 404s as `HTTP 404 text/html (listed in <index>)`",
          f"WARN: {base}gone.xml.gz: HTTP 404 text/html{listed}" in warns)
    check("end to end: no WARN reads as malformed XML or a bad gzip",
          len(warns) == 3 and "syntax error" not in r.stderr and "gzipped" not in r.stderr)
    for name, what in (("no-ns.xml", "no namespace"), ("https-ns.xml", "the namespace spelt https://"),
                       ("no-ns-index.xml", "an index with no namespace")):
        r = run(base + name)
        check(f"end to end: a sitemap with {what} lists its page, never its image",
              r.returncode == 0 and r.stdout.split() == [f"http://localhost:{INT_PORT}/page-j"] and r.stderr == "")
    r = run(base + "404.xml")
    check("end to end: a seed sitemap that 404s is named alone, with no `listed in`",
          r.returncode == 0 and r.stdout == ""
          and r.stderr.splitlines() == [f"WARN: {base}404.xml: HTTP 404 text/html"])

    # --- the fixture: an index listing a child the fixture site does not have ---------
    srv, site = _fixture_site()
    try:
        r = run(f"{site}/sitemap_index_dangling.xml")
    finally:
        srv.shutdown()
    check("fixture sitemap_index_dangling.xml: the live child it lists second is still listed",
          r.returncode == 0 and r.stdout.split() == [f"{site}/clean.html"])
    check("fixture: the missing child, http.server's own 404 page, is named with its index",
          f"WARN: {site}/sitemap-gone.xml: HTTP 404 text/html (listed in "
          f"{site}/sitemap_index_dangling.xml)" in r.stderr.splitlines())


def main():
    global INT_PORT, EXT_PORT, RAW_PORT
    int_srv, INT_PORT = _start("INT")
    ext_srv, EXT_PORT = _start("EXT")
    RAW_PORT = _start_raw()

    _install_curl_shim()   # before any curl runs, so runner_checks sees every call

    # Env must be set BEFORE importing the scripts — they read it at module load.
    os.environ["LINKCHECK_HOST"] = "localhost"
    os.environ["VERIFY_HOMEPAGE_TOKEN"] = TOKEN
    os.environ["LINKCHECK_WORKERS"] = "2"
    os.environ["LINKCHECK_SITEMAP_URL"] = "http://localhost/sitemap.xml"   # these servers are http
    linkcheck = _load("linkcheck", "linkcheck.py")
    linkcheck.RETRY_PAUSE = 0              # the pause before the last attempt, not under test
    sitemap = _load("sitemap_urls", "sitemap-urls.py")

    extraction_checks(linkcheck)
    markup_checks(linkcheck)
    bad_url_checks(linkcheck)

    print("linkcheck.py — status() / fetch_html() per-hop token scoping")

    # 1) internal → external redirect (HEAD path): token on internal hop, NOT external.
    REC.clear()
    code, _ = linkcheck.status(f"http://localhost:{INT_PORT}/to-external")
    check("status int→ext: final code is 200", code == 200)
    check("status int→ext: internal hop carried the token", TOKEN in _tokens("INT"))
    check("status int→ext: external host was reached", bool(_tokens("EXT")))
    check("status int→ext: external host did NOT get the token", TOKEN not in _tokens("EXT"))

    # 2) external → internal redirect: external start hop has NO token; the internal
    #    hop RE-attaches it (per-hop re-scoping, not gate-by-start-host).
    REC.clear()
    code, _ = linkcheck.status(f"http://127.0.0.1:{EXT_PORT}/to-internal")
    check("status ext→int: final code is 200", code == 200)
    check("status ext→int: external hop did NOT get the token", TOKEN not in _tokens("EXT"))
    check("status ext→int: internal hop re-attached the token", TOKEN in _tokens("INT"))

    # 3) fetch_html follows the chain, returns the FINAL (external) body, no leak.
    REC.clear()
    code, _, html = _page(linkcheck, f"http://localhost:{INT_PORT}/to-external")
    check("fetch_html int→ext: returned the final external body", "EXTERNAL-LANDING" in html)
    check("fetch_html int→ext: …and the final hop's code (200)", code == 200)
    check("fetch_html int→ext: external host did NOT get the token", TOKEN not in _tokens("EXT"))
    check("fetch_html int→ext: internal hop carried the token", TOKEN in _tokens("INT"))

    # 4) direct external fetch never carries the token.
    REC.clear()
    linkcheck.status(f"http://127.0.0.1:{EXT_PORT}/int-landing")
    check("status direct-external: token never sent", TOKEN not in _tokens("EXT"))

    # 4b) fetch_html transparently decompresses a Content-Encoding: gzip body
    #     (guards the --compressed flag) so extract() still sees the links.
    _, _, html_gz = _page(linkcheck, f"http://localhost:{INT_PORT}/gz-html")
    check("fetch_html gzip: body was decompressed", "sub.localhost/gz-link" in html_gz)
    check("fetch_html gzip: extract() recovered the link",
          any("sub.localhost/gz-link" in u for u in
              linkcheck.extract(f"http://localhost:{INT_PORT}/gz-html", html_gz)))

    # 4c) a redirect loop is not a 3xx scored "ok": a looping page of ours is caught as broken.
    check("fetch_html redirect-loop: its name for a code, and not the body of the redirect",
          _page(linkcheck, f"http://localhost:{INT_PORT}/loop") == ("redirect-loop", False, ""))

    # 5) host predicate: subdomains internal, look-alikes external.
    check("is_internal(localhost)", linkcheck.is_internal("http://localhost/x"))
    check("is_internal(sub.localhost)", linkcheck.is_internal("http://a.localhost/x"))
    check("is_internal(127.0.0.1) is False", not linkcheck.is_internal("http://127.0.0.1/x"))
    check("is_internal(localhost.evil.com) is False",
          not linkcheck.is_internal("http://localhost.evil.com/x"))

    page_outcome_checks(linkcheck)
    retry_checks(linkcheck)
    loop_checks(linkcheck)
    dead_host_checks(linkcheck)

    print("sitemap-urls.py — fetch() host-gated, per-hop token scoping")
    sitemap._seed_allowed("localhost")
    sitemap.TOKEN_OVER_HTTP = True         # as main() sets it for a seed that is http://

    # 6) sitemap fetch across an internal→external redirect: external gets no token.
    #    The .xml routes answer as XML: a text/html answer is named, never returned.
    REC.clear()
    data = sitemap.fetch(f"http://localhost:{INT_PORT}/to-external.xml")
    check("sitemap int→ext: returned the final external body", b"EXTERNAL-LANDING" in data)
    check("sitemap int→ext: external host did NOT get the token", TOKEN not in _tokens("EXT"))
    check("sitemap int→ext: internal hop carried the token", TOKEN in _tokens("INT"))

    # 7) sitemap fetch of an off-host child never carries the token (the old bug:
    #    it sent X-Verify-Source unconditionally to every URL).
    REC.clear()
    sitemap.fetch(f"http://127.0.0.1:{EXT_PORT}/int-landing.xml")
    check("sitemap direct-external: token never sent", TOKEN not in _tokens("EXT"))

    check("is_allowed(localhost)", sitemap.is_allowed("http://localhost/"))
    check("is_allowed(a.localhost)", sitemap.is_allowed("http://a.localhost/"))
    check("is_allowed(127.0.0.1) is False", not sitemap.is_allowed("http://127.0.0.1/"))
    check("is_allowed(localhost.evil.com) is False",
          not sitemap.is_allowed("http://localhost.evil.com/"))

    hostile_sitemap_checks(sitemap)
    bad_response_checks(sitemap)
    host_checks()
    zone_checks(linkcheck, sitemap)
    scheme_checks(linkcheck, sitemap)
    curl_checks(linkcheck, sitemap)
    loc_checks(linkcheck)
    runner_checks()
    pageset_checks()

    int_srv.shutdown()
    ext_srv.shutdown()

    crash_guard_checks()
    config_checks()
    splice_checks()
    crawl_floor_checks()
    noise_checks(linkcheck)
    fence_checks(linkcheck)
    issue_body_checks(linkcheck)
    step_summary_checks(linkcheck)

    print()
    if FAILS:
        print(f"FAIL — {len(FAILS)} check(s) failed: {', '.join(FAILS)}")
        raise SystemExit(1)
    print("PASS — token scoping by host and scheme, links read as a browser reads them, "
          "a URL as plain data to curl and the log, sitemap pages graded on their own "
          "response, the hostile-sitemap refusals, a missing sitemap named by its "
          "response, an unread one never `clean`, crash-guard attribution, the inputs, "
          "the crawl-size floor and its reset, the report's FATAL-first noise cut, the "
          "retry before a conn-fail and its bound on a dead host, the issue-body cap "
          "and the step-summary cap hold.")


def fence_checks(linkcheck):
    """No backtick reaches the report (v1.32.0).

    The report is pasted inside a ``` fence in the step summary and the broken-links
    issue. The href regex refuses spaces and `${` but not a backtick, so a link planted
    on the crawled site — a review, a comment — whose URL carries ``` closes the fence
    and the rest of the URL renders as markdown in the caller's own issue. Both places
    a crawled URL is printed, the row and its `on:` source, are driven through the REAL
    main() here. (`www.localhost`, as the suite's other fixtures: extract() keeps a link
    only when its host has a dot, so a bare `localhost` link is never crawled.)
    """
    print("\n# the report: a crawled URL carries no backtick (v1.32.0)")
    hub = "http://www.localhost/hub`page"
    dead = "http://www.localhost/dead`link"
    report = _report_of(linkcheck, [hub], lambda u: (200, False, _html([dead])), lambda u: (404, False))
    check("fixture: the backticked link was crawled and is the FATAL row", "FATAL (broken) (1)" in report
          and "/dead%60link" in report)
    check("the row prints the URL with %60, and no backtick anywhere in the report", "`" not in report)
    check("its `on:` source page is encoded the same way", "on: http://www.localhost/hub%60page" in report)
    plain = _report_of(linkcheck, ["http://www.localhost/hub"],
                       lambda u: (200, False, _html(["http://www.localhost/dead"])), lambda u: (404, False))
    check("a URL with no backtick is printed as it is",
          "[404] http://www.localhost/dead\n      on: http://www.localhost/hub" in plain)


def crash_guard_checks():
    """Crash guard — asserted BEHAVIOURALLY, by crashing the real crawler.

    Never by grepping linkcheck.py for `except`: a textual assertion cannot tell a
    live handler from a dead one, and goes vacuous the moment the file is
    restructured. So we mutate a COPY of the real entrypoint, run it, and read the
    exit code and the output an operator would actually see.

    linkcheck has no report mode — it is structurally always-enforcing — so unlike
    the JS siblings there is no exit code to soften. What is pinned here is
    ATTRIBUTION, the half that bit: exit 1 means "I checked, links are broken",
    exit 2 means "I could not check". That distinction is what lets action.yml
    stop filing a false broken-links issue when it was our own scanner that died.
    """
    import subprocess
    import sys
    import tempfile

    print("\n# crash guard (real linkcheck.py, injected fault)")
    src = open(os.path.join(HERE, "linkcheck.py"), encoding="utf-8").read()
    anchor = "def main():"

    # Fail CLOSED: a missing anchor makes the mutation a silent no-op, and every
    # assertion below would then pass against a crawler that never crashed.
    check(f"fault-injection anchor {anchor!r} still present", anchor in src)
    if anchor not in src:
        return

    def run(source, env_extra=None, stdin=""):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "lc.py")
            with open(p, "w", encoding="utf-8") as f:
                f.write(source)
            env = {"PATH": os.environ.get("PATH", ""), "LINKCHECK_HOST": "localhost"}
            env.update(env_extra or {})
            r = subprocess.run([sys.executable, p, "-"], input=stdin,
                               capture_output=True, text=True, env=env)
            return r

    crashed = run(src.replace(anchor, anchor + "\n    raise RuntimeError('injected crawler fault')"))

    # (1) exit 2 = "no verdict", distinct from 1 = "real broken links". This is the
    #     single assertion the action.yml issue gating depends on.
    check("a crawler fault exits 2 (tool fault), NOT 1 (a link verdict)", crashed.returncode == 2)

    # (2) the crash must reach STDOUT, because action.yml pipes stdout through
    #     `tee linkcheck-report.txt` and appends that file to the step summary —
    #     stdout is the only path to an operator reading the run summary. A guard
    #     that reported to stderr alone would be invisible where it matters.
    check("the crash is reported on stdout (the path to the step summary)",
          "linkcheck CRASHED" in crashed.stdout)
    check("the crash names itself a TOOL fault, not a link verdict",
          "NOT a link verdict" in crashed.stdout)
    check("the injected reason is carried through", "injected crawler fault" in crashed.stdout)
    check("the full traceback reaches stderr for the raw job log",
          "injected crawler fault" in crashed.stderr and "Traceback" in crashed.stderr)

    # (3) a crash must NEVER be mistaken for a clean run — the failure mode that
    #     would silently close the tracking issue and declare a broken site healthy.
    check("a crash never prints the PASS verdict", "link check: PASS" not in crashed.stdout)

    # (4) SystemExit passes through untouched: `except Exception` does not catch it
    #     (it derives from BaseException), so every deliberate verdict exit keeps its
    #     own code and is never relabelled a crash. Asserted on the real config-error
    #     path — no LINKCHECK_HOST — which already exits 2 for a genuine reason.
    cfg = run(src, env_extra={"LINKCHECK_HOST": ""})
    check("a deliberate config-error exit is not relabelled as a crash",
          cfg.returncode == 2 and "CRASHED" not in cfg.stdout)

    # (5) the clean path is untouched by the guard: zero pages in, PASS out, exit 0.
    ok = run(src)
    check("an empty clean run still exits 0 with PASS",
          ok.returncode == 0 and "link check: PASS" in ok.stdout)

    # (6) action.yml wiring. The exit-code split above is only worth anything if the
    #     issue steps actually key on it. There is no runtime to exercise a GitHub
    #     `if:` expression, so this is textual by necessity — but it is pinned to the
    #     SEMANTIC claim (rc-keyed, and specifically NOT failure()-keyed), which is
    #     the thing that regressed, rather than to formatting.
    ay = open(os.path.join(HERE, "..", "action.yml"), encoding="utf-8").read()
    open_step = ay.split("- name: Open / update the broken-links issue")[1].split("- name:")[0]
    close_step = ay.split("- name: Close the broken-links issue when clean")[1].split("- name:")[0]
    check("the crawl step publishes a verdict as a step output",
          'echo "verdict=$verdict"' in ay)
    check("open-issue keys on verdict == 'broken' (a real link verdict)",
          "steps.crawl.outputs.verdict == 'broken'" in open_step)
    check("open-issue no longer keys on failure() — the false-issue bug",
          "failure()" not in open_step)
    check("close-issue keys on verdict == 'clean', not success()",
          "steps.crawl.outputs.verdict == 'clean'" in close_step and "success()" not in close_step)

    # (6b) THE CLASS, not the instance (2026-09-04). An UNSET step output is not inert
    #      in a GitHub `if:`: comparing null against a numeric-looking string coerces
    #      both to numbers, so `outputs.rc == '0'` is TRUE when rc was never written.
    #      That is how this action closed its own broken-links issue on every run that
    #      FOUND broken links — "we got no verdict" read as "verified clean".
    #      No issue-lifecycle condition may compare an output to a numeric literal
    #      again, whatever it is named.
    numeric_cmp = re.compile(r"steps\.\w+\.outputs\.\w+\s*==\s*'\d+'")
    check("no issue-lifecycle `if:` compares a step output to a NUMERIC literal",
          not numeric_cmp.search(open_step) and not numeric_cmp.search(close_step))

    # (7) THE BEHAVIOURAL ANCHOR the textual checks above structurally cannot give,
    #     and the reason this bug shipped: assertions (6) pinned that the wiring
    #     EXISTED, never that the crawl step could reach it. `shell: bash` runs
    #     `bash -eo pipefail`, so a crawler exiting non-zero aborted the step BEFORE
    #     the output was written. Extract the real `run:` body out of action.yml and
    #     execute it under the same flags GitHub uses, with a stub crawler.
    crawl_body = ay.split("      run: |\n        set -o pipefail\n")[1].split("\n    - name:")[0]
    crawl_body = textwrap.dedent("        set -o pipefail\n" + crawl_body)
    check("the crawl step's run: body was extracted for execution",
          "verdict=" in crawl_body and "PIPESTATUS" in crawl_body)

    for rc_want, verdict_want in ((0, "clean"), (1, "broken"), (2, "fault")):
        with tempfile.TemporaryDirectory() as td:
            stub = os.path.join(td, "linkcheck.py")
            with open(stub, "w", encoding="utf-8") as f:
                f.write(f"import sys\nprint('stub crawler')\nsys.exit({rc_want})\n")
            body = crawl_body.replace(
                '"${{ github.action_path }}/scripts/linkcheck.py"', f'"{stub}"')
            out_file = os.path.join(td, "gh_out")
            sum_file = os.path.join(td, "gh_sum")
            open(os.path.join(td, "pages.txt"), "w").close()
            r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", body],
                               cwd=td, capture_output=True, text=True,
                               env={"PATH": os.environ.get("PATH", ""),
                                    "GITHUB_OUTPUT": out_file,
                                    "GITHUB_STEP_SUMMARY": sum_file})
            written = open(out_file, encoding="utf-8").read() if os.path.exists(out_file) else ""
            check(f"crawler rc={rc_want}: the step still PUBLISHES its verdict "
                  f"(this is what -e used to prevent)",
                  f"verdict={verdict_want}" in written and f"rc={rc_want}" in written)
            check(f"crawler rc={rc_want}: the step's own exit code is preserved ({rc_want})",
                  r.returncode == rc_want)


CRAWL = "Crawl + check every link & image"


def _crawl_ctx(**over):
    """What the crawl step's ${{ }} read, at the action.yml defaults unless `over` says
    otherwise (a key's `-` and `.` are `_` there)."""
    ctx = {"inputs.host": "localhost", "inputs.workers": "10", "inputs.verify-token": "",
           "inputs.allow-file": "scripts/linkcheck-allow.txt", "steps.floor.outputs.decision": "",
           "inputs.sitemap-url": "http://localhost/sitemap.xml", "steps.sitemap.outputs.pageset": "",
           "github.repository": "example-org/example-site", "github.server_url": "https://github.com",
           "github.run_id": "1"}
    for k in ctx:
        ctx[k] = over.pop(re.sub(r"[-.]", "_", k), ctx[k])
    assert not over, over
    return ctx


def config_checks(ay=None):
    """A setting the crawl cannot use is a fault, never "broken links found".

    LINKCHECK_WORKERS and the allow-file were read at import, outside the crash guard: a
    ValueError there exits 1, which is this script's code for "I found broken links", so
    action.yml opened an issue blaming the site for a crawl that never started. Run through
    the REAL crawl step on an empty page list, so the only thing under test is the setting.
    """
    print("\n# a bad workers or allow-file input: exit 2 and no verdict, never `broken`")
    if ay is None:
        ay = open(os.path.join(HERE, "..", "action.yml"), encoding="utf-8").read()
    allow = {"scripts/linkcheck-allow.txt": "# baseline\nhttps://www.example.test/old/\n"}

    def crawl(files=(), **inputs):
        r = _run_step(ay, CRAWL, _crawl_ctx(**inputs), files=dict({"pages.txt": ""}, **dict(files)))
        return r.rc, r.files.get("linkcheck-verdict.txt", "").strip(), r.summary, r

    rc, verdict, _, r = crawl(allow)
    check("control: the defaults and a readable allow-file: clean, exit 0", (rc, verdict) == (0, "clean"))
    check("…and every ${{ }} the step reads is one this leg stands in for", not r.unknown)
    for label, inputs, files in (
            ("workers: '' (an unset variable passed on)", {"inputs_workers": ""}, ()),
            ("allow-file: '' (the workspace itself, a directory)", {"inputs_allow_file": ""}, ()),
            ("allow-file: a file that is not there", {"inputs_allow_file": "none.txt"}, ())):
        rc, verdict, _, _ = crawl(files, **inputs)
        check(f"{label}: runs on the default, clean, exit 0", (rc, verdict) == (0, "clean"))
    for value in ("ten", "0", "-4", "2.5"):
        rc, verdict, summary, _ = crawl(inputs_workers=value)
        check(f"workers: {value!r}: exit 2, verdict fault, and the summary names the input",
              (rc, verdict) == (2, "fault") and "workers" in summary and "CRASHED" not in summary)
    rc, verdict, summary, _ = crawl({"allow.txt": b"https://www.example.test/\xe1\xe2\n"},
                                    inputs_allow_file="allow.txt")
    check("an allow-file that is not UTF-8: exit 2, verdict fault, and the summary names the file",
          (rc, verdict) == (2, "fault") and "allow.txt" in summary and "CRASHED" not in summary)


def splice_checks(ay=None):
    """No caller's value is spliced into a run: body.

    GitHub pastes `${{ inputs.x }}` into the script's TEXT before bash reads it, so a quote
    in the value ends the string and the rest of it runs. The sitemap, floor and record steps
    did that with sitemap-url, both crawl-floor inputs and a step output; every value now
    arrives through `env:`, where it is data. The first check reads every body (the class);
    the others run the two steps on a value that breaks out of a double-quoted string.
    """
    print("\n# action.yml: no value is spliced into a run: body")
    if ay is None:
        ay = open(os.path.join(HERE, "..", "action.yml"), encoding="utf-8").read()
    bodies = _bodies(ay)
    check(f"every run: body was found ({len(bodies)} steps)", len(bodies) == ay.count("\n      run: |\n") > 4)
    for step, body in bodies.items():
        spliced = sorted(set(re.findall(r"\$\{\{\s*(.*?)\s*\}\}", body)) - {"github.action_path"})
        check(f"`{step}`: its body splices nothing but github.action_path"
              + (f" (found {', '.join(spliced)})" if spliced else ""), not spliced)

    evil = 'x"; touch PWNED; echo "'
    argv = "import sys\nopen('argv.txt', 'w').write('\\n'.join(sys.argv[1:]))\nprint('{}')\n"
    r = _run_step(ay, "Expand sitemap → page list", {
        "inputs.verify-token": "", "inputs.host": "localhost", "inputs.sitemap-url": evil},
        scripts={"sitemap-urls.py": argv.format("http://localhost/")})
    check("a sitemap-url with a quote and a command in it: the command does not run, and the script "
          "gets the value whole", "PWNED" not in r.files and r.files.get("argv.txt") == evil and r.rc == 0)
    r = _run_step(ay, "Judge the crawl size against this site's own history", {
        "steps.sitemap.outputs.pages": "18", "inputs.crawl-floor-fraction": evil,
        "inputs.crawl-floor-min-history": evil}, scripts={"crawl-floor.py": argv.format("ok")})
    check("the same in both crawl-floor inputs", "PWNED" not in r.files
          and r.files.get("argv.txt", "").count(evil) == 2 and r.rc == 0)


def crawl_floor_checks(ay=None):
    """The collapsed-crawl floor — the 2026-09-06 shop-astro class.

    Scheduled run 33382684973 reported `48 checked | 10 fatal` -> FAIL and named
    ten `/katigoria/…` URLs as broken. Every one returns 200; the next full run
    crawled 1824 pages / 5113 links with 0 fatal. The tell was one line above the
    verdict: `Collected 18 page URLs across the sitemap` against 1824. The page
    set had collapsed ~100x, `[ "$N" -gt 0 ]` was satisfied, and the action
    published a verdict about a site it had seen 1% of.

    Two layers are graded here, and the second is the one that matters:
      * the DECISION is pure and unit-testable (below);
      * the OVERRIDE is executed, by running the real crawl `run:` body out of
        action.yml under the same bash flags GitHub uses. A static check proves a
        condition exists, never that it fires — which is exactly how the
        2026-09-04 numeric-coercion bug shipped past a selftest that had pinned
        the buggy condition verbatim.
    """
    import json
    import subprocess
    import sys
    import tempfile

    print("\n# crawl-size floor (collapsed page set => fault, not a verdict)")
    floor_py = os.path.join(HERE, "crawl-floor.py")
    check("crawl-floor.py ships next to the crawler", os.path.exists(floor_py))
    if not os.path.exists(floor_py):
        return

    def decide(pages, baseline_content, extra=None):
        with tempfile.TemporaryDirectory() as td:
            bp = os.path.join(td, "b.json")
            if baseline_content is not None:
                with open(bp, "w", encoding="utf-8") as f:
                    f.write(baseline_content)
            r = subprocess.run(
                [sys.executable, floor_py, "decide", "--pages", str(pages),
                 "--baseline", bp] + (extra or []),
                capture_output=True, text=True)
            return r.stdout.strip(), r.stderr, r.returncode

    # --- the incident, reproduced exactly -----------------------------------
    good = json.dumps([1824, 1820, 1830])
    d, err, rc = decide(18, good)
    check("THE INCIDENT: 18 pages against a 1824 median is `collapsed`", d == "collapsed")
    check("…and the explanation names both numbers, not just a verdict",
          "18" in err and "1824" in err)
    check("…and deciding never fails the run itself (exit 0)", rc == 0)

    # --- and the healthy run right next to it, or the above proves nothing ---
    check("a full crawl against the same baseline is `ok`", decide(1800, good)[0] == "ok")

    # --- boundary, both sides ------------------------------------------------
    check("exactly at the floor is NOT collapsed (0.5 x 1824 = 912)",
          decide(912, good)[0] == "ok")
    check("one page below the floor IS collapsed", decide(911, good)[0] == "collapsed")

    # --- COULD-NOT-LOOK is its own state, three ways -------------------------
    #     Each must be distinguishable in the report; none may fault the run. A
    #     floor that red-lights every new caller is a floor that gets switched off.
    d, err, _ = decide(18, None)
    check("no baseline at all => `no-baseline`, never `collapsed`", d == "no-baseline")
    check("…and it says the size was NOT judged", "NOT judged" in err)
    d, err, _ = decide(18, "{not json at all")
    check("a corrupt baseline => `unreadable`, never `collapsed`", d == "unreadable")
    check("…and `unreadable` is distinguishable from `no-baseline` in the report",
          "not a list of positive integers" in err)
    check("a list with a non-int member is `unreadable`, not silently filtered",
          decide(18, json.dumps([1824, "1820", 1830]))[0] == "unreadable")
    check("too little history => `no-baseline` (the floor is not armed yet)",
          decide(18, json.dumps([1824, 1820]))[0] == "no-baseline")
    check("…and the third good run arms it", decide(18, json.dumps([1824, 1820, 1830]))[0] == "collapsed")

    # --- the knobs actually move the answer ----------------------------------
    check("--fraction 0.9 makes a 20% drop collapsed",
          decide(1400, good, ["--fraction", "0.9"])[0] == "collapsed")
    check("--fraction 0.001 makes even 18 pages ok (0 disables at the action level)",
          decide(18, good, ["--fraction", "0.001"])[0] == "ok")
    check("--min-history 5 disarms a 3-run baseline",
          decide(18, good, ["--min-history", "5"])[0] == "no-baseline")

    # --- a crash degrades to `unreadable`, never to `ok` ---------------------
    #     Asserted by mutating a COPY of the real file, not by grepping for
    #     `except`: a textual check cannot tell a live handler from a dead one.
    src = open(floor_py, encoding="utf-8").read()
    anchor = "def main():"
    check("floor fault-injection anchor still present", anchor in src)
    if anchor in src:
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "cf.py")
            with open(p, "w", encoding="utf-8") as f:
                f.write(src.replace(anchor, anchor + "\n    raise RuntimeError('injected floor fault')"))
            bp = os.path.join(td, "b.json")
            with open(bp, "w", encoding="utf-8") as f:
                f.write(good)
            r = subprocess.run([sys.executable, p, "decide", "--pages", "18", "--baseline", bp],
                               capture_output=True, text=True)
            check("a crashed floor script prints `unreadable`, never `ok`",
                  r.stdout.strip() == "unreadable")
            check("…exits 0, so a broken GUARD cannot take a working gate down",
                  r.returncode == 0)
            check("…and the traceback still reaches stderr", "injected floor fault" in r.stderr)

    # --- record: only trustworthy runs extend the history --------------------
    with tempfile.TemporaryDirectory() as td:
        bp = os.path.join(td, "b.json")
        for n in (100, 200, 300):
            subprocess.run([sys.executable, floor_py, "record", "--pages", str(n),
                            "--baseline", bp], capture_output=True, text=True)
        check("record appends in order", json.load(open(bp)) == [100, 200, 300])
        subprocess.run([sys.executable, floor_py, "record", "--pages", "400",
                        "--baseline", bp, "--keep", "2"], capture_output=True, text=True)
        check("record keeps only the last --keep samples", json.load(open(bp)) == [300, 400])
        with open(bp, "w", encoding="utf-8") as f:
            f.write("garbage")
        subprocess.run([sys.executable, floor_py, "record", "--pages", "500",
                        "--baseline", bp], capture_output=True, text=True)
        check("record recovers from a corrupt baseline instead of wedging it forever",
              json.load(open(bp)) == [500])

    # ===== THE FLOOR STEP, EXECUTED (v1.29.3) ================================
    # Its summary line was `_crawl-floor: $d_`. Bash reads `$d_` as the unset
    # variable d_, so from v1.13.0 the summary never named the decision; only a
    # run of the real `run:` body could see it. Run on the real crawl-floor.py,
    # and on a stub that prints no token at all.
    if ay is None:
        ay = open(os.path.join(HERE, "..", "action.yml"), encoding="utf-8").read()
    floor_step = "Judge the crawl size against this site's own history"

    def run_floor(pages, baseline_content, floor_src=src, **inputs):
        """Run the floor step, its inputs at their action.yml defaults unless given (`_` for
        `-`). Returns its exit code, outputs, summary, and the ${{ }} expressions this leg
        has no value for."""
        r = _run_step(ay, floor_step, {
            "steps.sitemap.outputs.pages": str(pages),
            "inputs.crawl-floor-fraction": inputs.get("fraction", "0.5"),
            "inputs.crawl-floor-min-history": inputs.get("min_history", "3")},
            files={} if baseline_content is None else {".linkcheck-baseline.json": baseline_content},
            scripts={"crawl-floor.py": floor_src})
        return r.rc, r.outputs, r.summary, r.unknown

    check("the floor step's run: body was extracted, and every ${{ }} in it is one this leg "
          "stands in for", "crawl-floor.py" in _bodies(ay)[floor_step] and not run_floor(1800, good)[3])
    for d, pages, baseline, said in (("collapsed", 18, good, "1824"), ("ok", 1800, good, "1824"),
                                     ("no-baseline", 18, None, "NOT judged"),
                                     ("unreadable", 18, "{not json", "not a list")):
        rc, outputs, summary, _ = run_floor(pages, baseline)
        check(f"floor step, {d}: the summary opens `_crawl-floor: {d}_`, the reason under it "
              "(v1.29.3)", rc == 0 and f"decision={d}\n" in outputs
              and summary.startswith(f"_crawl-floor: {d}_\n") and said in summary)
    rc, outputs, summary, _ = run_floor(18, good, floor_src="import sys\nsys.exit(0)\n")
    check("floor step, no token printed: the summary says `_crawl-floor: unreadable_`, never `ok`",
          rc == 0 and "decision=unreadable\n" in outputs and summary == "_crawl-floor: unreadable_\n")

    # ===== THE INPUTS ========================================================
    # `nan`, a negative fraction and a min-history over the 13 runs kept switched the floor
    # off, and '' or text killed its step. Each now counts as the default, or as 13, and says
    # so. The good history here is 13 runs, the bad crawl 18 pages.
    full = json.dumps([1824] * 13)
    for label, given, said in (
            ("fraction ''", {"fraction": ""}, "using 0.5"), ("fraction 'half'", {"fraction": "half"}, "using 0.5"),
            ("fraction 'nan'", {"fraction": "nan"}, "using 0.5"), ("fraction '-1'", {"fraction": "-1"}, "using 0.5"),
            ("fraction '50' (a percentage)", {"fraction": "50"}, "using 0.5"),
            ("min-history ''", {"min_history": ""}, "using 3"), ("min-history 'three'", {"min_history": "three"}, "using 3"),
            ("min-history '52'", {"min_history": "52"}, "using 13")):
        rc, outputs, summary, _ = run_floor(18, full, **given)
        check(f"crawl-floor-{label}: a collapsed crawl is still caught, and the summary says what was used",
              rc == 0 and "decision=collapsed\n" in outputs and said in summary)
        rc, outputs, _, _ = run_floor(1800, full, **given)
        check("…and a full crawl still passes", rc == 0 and "decision=ok\n" in outputs)
    rc, outputs, summary, _ = run_floor(18, full, fraction="0.005", min_history="13")
    check("values that are fine are used as they are, and nothing is said",
          rc == 0 and "decision=ok\n" in outputs and "using" not in summary)
    rc, outputs, summary, _ = run_floor(18, "[1824]", min_history="0")
    check("…min-history 0 too: armed by the first good run",
          rc == 0 and "decision=collapsed\n" in outputs and "using" not in summary)
    rc, outputs, summary, _ = run_floor(18, full, floor_src="import sys\nsys.exit(2)\n")
    check("a floor script that exits 2 does not kill the step: `unreadable`, and the crawl goes on",
          rc == 0 and "decision=unreadable\n" in outputs)

    # ===== THE RESET =========================================================
    # A site that legitimately halves stayed `collapsed` for ever: such a run is not recorded,
    # so the median never moves. One run at fraction 0 starts the history over from its size.
    record_name, save_name = "Record this crawl's size in the baseline", "Save the crawl-size baseline"

    def run_record(pages, baseline, fraction="0.5"):
        r = _run_step(ay, record_name, {"steps.sitemap.outputs.pages": str(pages),
                                        "inputs.crawl-floor-fraction": fraction},
                      files={".linkcheck-baseline.json": json.dumps(baseline)})
        return None if r.rc or r.unknown else json.loads(r.files[".linkcheck-baseline.json"])

    def guard(name):
        """The step's `if:`, its lines joined."""
        return " ".join(ay.split(f"- name: {name}\n")[1].split("if: ${{", 1)[1].split("}}")[0].split())
    hist = [1824] * 13
    check("THE TRAP: after a real shrink to 700 pages every run is `collapsed`, and none is recorded",
          run_floor(700, json.dumps(hist))[1] == "decision=collapsed\n"
          and "steps.floor.outputs.decision != 'collapsed'" in guard(record_name))
    check("neither the record step nor the save step is skipped at fraction 0",
          "crawl-floor-fraction" not in guard(record_name) + guard(save_name))
    for zero in ("0", "0.0"):
        check(f"one run at fraction {zero}: the history starts over from its size",
              run_record(700, hist, zero) == [700])
    hist = run_record(700, hist, "0")
    seen = []
    for _ in range(3):
        seen.append(run_floor(700, json.dumps(hist))[1])
        hist = run_record(700, hist)
    check("…then back at 0.5: two runs unjudged while the floor re-arms, the third judged and `ok`",
          seen == ["decision=no-baseline\n"] * 2 + ["decision=ok\n"] and hist == [700] * 4)
    check("…and it catches a collapse of the smaller site", run_floor(18, json.dumps(hist))[1] == "decision=collapsed\n")
    check("any other fraction appends, a bad one included",
          [run_record(700, [1824], f) for f in ("0.5", "", "nan", "-1")] == [[1824, 700]] * 4)

    # ===== THE OVERRIDE, EXECUTED ===========================================
    # Everything above grades a pure function. This grades action.yml: extract the
    # real crawl `run:` body and run it under `bash --noprofile --norc -eo
    # pipefail` with a stub crawler, exactly as GitHub would.
    body = ay.split("      run: |\n        set -o pipefail\n")[1].split("\n    - name:")[0]
    body = textwrap.dedent("        set -o pipefail\n" + body)
    check("the crawl body was extracted and carries the floor override",
          "LINKCHECK_FLOOR_DECISION" in body)

    def run_body(rc, decision):
        with tempfile.TemporaryDirectory() as td:
            stub = os.path.join(td, "linkcheck.py")
            with open(stub, "w", encoding="utf-8") as f:
                f.write(f"import sys\nprint('stub crawler')\nsys.exit({rc})\n")
            b = body.replace('"${{ github.action_path }}/scripts/linkcheck.py"', f'"{stub}"')
            out_file, sum_file = os.path.join(td, "gh_out"), os.path.join(td, "gh_sum")
            open(os.path.join(td, "pages.txt"), "w").close()
            env = {"PATH": os.environ.get("PATH", ""),
                   "GITHUB_OUTPUT": out_file, "GITHUB_STEP_SUMMARY": sum_file}
            if decision is not None:
                env["LINKCHECK_FLOOR_DECISION"] = decision
            r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", b],
                               cwd=td, capture_output=True, text=True, env=env)
            written = open(out_file, encoding="utf-8").read() if os.path.exists(out_file) else ""
            vfile = os.path.join(td, "linkcheck-verdict.txt")
            verdict_file = open(vfile, encoding="utf-8").read().strip() if os.path.exists(vfile) else ""
            summary = open(sum_file, encoding="utf-8").read() if os.path.exists(sum_file) else ""
            return r, written, verdict_file, summary

    # (1) THE DANGEROUS DIRECTION. A collapsed crawl that happened to find no
    #     broken links would report `clean` — which CLOSES the tracking issue,
    #     declaring a site verified when 99% of it was never fetched. Harder to
    #     notice than the red one and strictly worse.
    r, written, vfile, summary = run_body(0, "collapsed")
    check("collapsed + rc=0: the CLEAN verdict is downgraded to `fault`",
          "verdict=fault" in written and vfile == "fault")
    check("collapsed + rc=0: `clean` is nowhere in the published output "
          "(it would close the issue)", "verdict=clean" not in written)
    check("collapsed + rc=0: the step goes RED — a green gate would report a run "
          "that verified nothing", r.returncode != 0)
    check("collapsed + rc=0: rc is republished as 2, matching the fault verdict",
          "rc=2" in written)
    check("collapsed + rc=0: the step summary explains the collapse, not the links",
          "CRAWL SIZE COLLAPSED" in summary and "NOT a link verdict" in summary)

    # (2) …and the red direction, which is the shape actually observed.
    r, written, vfile, _ = run_body(1, "collapsed")
    check("collapsed + rc=1: the BROKEN verdict is downgraded to `fault`",
          "verdict=fault" in written and vfile == "fault")
    check("collapsed + rc=1: `broken` is nowhere in the published output "
          "(it would file a false report)", "verdict=broken" not in written)

    # (3) THE ASYMMETRY. Without these, (1) and (2) pass just as well against a
    #     step that faults unconditionally — a gate that can never say anything.
    for decision in ("ok", "no-baseline", "unreadable", None):
        label = decision if decision is not None else "unset (floor step skipped)"
        _, written, _, _ = run_body(1, decision)
        check(f"decision={label}: a real BROKEN verdict still reports broken",
              "verdict=broken" in written)
        _, written, _, _ = run_body(0, decision)
        check(f"decision={label}: a real CLEAN verdict still reports clean",
              "verdict=clean" in written)

    # (4) a genuine crawler FAULT is not relabelled by the floor either way.
    _, written, _, _ = run_body(2, "ok")
    check("decision=ok + rc=2: a crawler fault is still `fault`", "verdict=fault" in written)

    # --- action.yml wiring: the pieces the executed body cannot reach --------
    check("the floor step publishes a decision the crawl step consumes",
          'echo "decision=$d" >> "$GITHUB_OUTPUT"' in ay
          and "LINKCHECK_FLOOR_DECISION: ${{ steps.floor.outputs.decision }}" in ay)
    check("an empty decision token defaults to `unreadable`, never `ok` "
          "(a guard that never ran must not read as healthy)",
          "*) d=unreadable" in ay)
    record_step = ay.split("- name: Record this crawl's size in the baseline")[1].split("- name:")[0]
    check("a COLLAPSED run never extends the baseline it is judged against "
          "(the guard would train itself to accept the collapse)",
          "steps.floor.outputs.decision != 'collapsed'" in record_step)
    check("only a real verdict extends the baseline",
          "outputs.verdict == 'clean'" in record_step and "outputs.verdict == 'broken'" in record_step)


# ---- the report cut: the issue body's (v1.29.2) and the step summary's (v1.29.3) ----
# Both legs execute a step out of action.yml on reports from the REAL linkcheck.main(),
# and grade the cut with the same checks: both steps run scripts/fit-report.py.

# Bytes and characters part ways on a Greek URL, which is the point of using one.
_page_url = "http://www.localhost/κατηγορία/ηλεκτρολογικό-υλικό/προϊόν-{:04d}/".format
_ext_url = "https://ext-{0:03d}.example.org/σελίδα-{0:04d}/".format


def _html(links):
    return "<html>" + "".join(f'<a href="{u}">x</a>' for u in links) + "</html>"


def _run_main(linkcheck, pages, page_of, link_of=lambda url: (200, False)):
    """The REAL linkcheck.main() on `pages`, its fetches replaced: page_of(url) ->
    (code, blocked, html), link_of(url) -> (code, blocked). Returns (stdout, stderr,
    the side files it wrote {name: text}, its exit status)."""
    saved = linkcheck.fetch_html, linkcheck.status, sys.argv, os.getcwd()
    tmp, out, err, rc, files = tempfile.mkdtemp(prefix="lc-selftest-tmp."), io.StringIO(), io.StringIO(), 0, {}
    try:
        linkcheck.fetch_html, linkcheck.status = page_of, link_of
        sys.argv = ["linkcheck.py", *pages]
        os.chdir(tmp)                      # main() writes linkcheck-review.txt here
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                linkcheck.main()
            except SystemExit as e:
                rc = e.code or 0
        files = {n: open(n, encoding="utf-8").read() for n in os.listdir(tmp)}
    finally:
        linkcheck.fetch_html, linkcheck.status, sys.argv = saved[:3]
        os.chdir(saved[3])
        shutil.rmtree(tmp, True)
    return out.getvalue(), err.getvalue(), files, rc


def _report_of(linkcheck, pages, page_of, link_of=lambda url: (200, False)):
    """The REAL linkcheck.main()'s report (stdout) for `pages`; see _run_main."""
    return _run_main(linkcheck, pages, page_of, link_of)[0]


def _at_the_cap(linkcheck, wrap, cap):
    """(n, a report whose wrap() is exactly `cap` bytes, the same report one byte
    longer): n dead pages and one WARN row, the last dead page's URL padded to the
    byte. One byte over costs the last row in posting order, the WARN one."""
    hub = _page_url(9999)

    def sized(n, pad):
        pages = [_page_url(i) for i in range(n)] + [hub]
        pages[-2] += "x" * pad
        return _report_of(linkcheck, pages, lambda u: (200, False, _html([_ext_url(0)])) if u == hub
                          else (404, False, ""), lambda u: (500, False))

    n = (cap - len(wrap(sized(1, 0)))) // (len(wrap(sized(2, 0))) - len(wrap(sized(1, 0))))
    while n > 1 and len(wrap(sized(n, 0))) > cap:
        n -= 1
    short = len(wrap(sized(n, 0)))
    return n, sized(n, cap - short), sized(n, cap + 1 - short)


def _fenced(report):
    """What the issue step fences, and both steps cut: from the `=== link check` line
    on, as awk and $( ) cut it."""
    m = re.search(r"^=== link check", report or "", re.M)
    return report[m.start():].rstrip("\n") if m else "(report unavailable — open the run log)"


def _rows(text):
    """[(section title, row)] in order. A row is its `  [code] url` line and the
    `      on: …` line under it; a line of either kind without its partner
    comes back as (section, None)."""
    found, section, lines, i = [], None, text.split("\n"), 0
    while i < len(lines):
        ln = lines[i]
        if ln.startswith("  [") and i + 1 < len(lines) and lines[i + 1].startswith("      on: "):
            found.append((section, ln + "\n" + lines[i + 1]))
            i += 2
            continue
        if ln.startswith(" "):
            found.append((section, None))
        elif ln:
            section = ln
        i += 1
    return found


def _rank(section):
    return {"FATAL": 0, "REVIEW": 1, "WARN": 2}.get((section or "").split(" ")[0], 3)


def _evaluate(text, ctx):
    """`text` with each ${{ expr }} in it read from `ctx`. Returns (that text, the
    expressions `ctx` has no value for)."""
    unknown = []

    def value(m):
        if m.group(1) not in ctx:
            unknown.append(m.group(1))
        return ctx.get(m.group(1), "")
    return re.sub(r"\$\{\{\s*([\w.-]+)\s*\}\}", value, text), unknown


def _step_env(ay, step, ctx):
    """The env the step named `step` hands its run: body, from its own `env:` block,
    each ${{ expr }} in it read from `ctx`: a mapping missing from action.yml is
    missing here too. Returns (env, the expressions `ctx` has no value for)."""
    block = ay.split(f"- name: {step}\n")[1].split("\n      run: |")[0]
    env, unknown = {}, []
    for name, raw in re.findall(r"^        ([A-Z][A-Z0-9_]*): (.*)$", block, re.M):
        env[name], missing = _evaluate(raw, ctx)
        unknown += missing
    return env, unknown


def _bodies(ay):
    """{step name: its run: body, dedented} for every step of action.yml that has one."""
    steps = [st.split("\n", 1) for st in ay.split("\n    - name: ")[1:]]
    return {name: textwrap.dedent(rest.split("\n      run: |\n", 1)[1])
            for name, rest in steps if "\n      run: |\n" in "\n" + rest}


def _run_step(ay, step, ctx, files=(), scripts=()):
    """Run the step named `step` as GitHub does: its `env:` block and its run: body, each
    ${{ expr }} in them replaced by the text `ctx` has for it, under `bash --noprofile
    --norc -eo pipefail` in a workspace holding `files` {name: text}. `scripts` {name:
    source} stand in for scripts of the action. Returns rc, out (stdout, then stderr),
    outputs, summary, files (what the workspace holds after it) and unknown (the
    expressions `ctx` has no value for)."""
    with tempfile.TemporaryDirectory() as td:
        ws, action, bin_ = (os.path.join(td, d) for d in ("workspace", "action", "bin"))
        shutil.copytree(HERE, os.path.join(action, "scripts"),
                        ignore=shutil.ignore_patterns("__pycache__", "selftest.py"))
        os.mkdir(ws)
        os.mkdir(bin_)
        stub = {os.path.join(bin_, "python3"):      # the Python that runs this self-test
                f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n'}
        stub.update({os.path.join(action, "scripts", n): t for n, t in dict(scripts).items()})
        stub.update({os.path.join(ws, n): t for n, t in dict(files).items()})
        for path, text in stub.items():
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(text if isinstance(text, bytes) else text.encode())
        os.chmod(os.path.join(bin_, "python3"), 0o755)
        ctx = dict({"github.action_path": action, "github.workspace": ws}, **ctx)
        env, unknown = _step_env(ay, step, ctx)
        body, more = _evaluate(_bodies(ay)[step], ctx)
        out_file, sum_file = os.path.join(td, "gh_out"), os.path.join(td, "gh_sum")
        r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", body],
                           cwd=ws, capture_output=True, text=True,
                           env=dict(env, PATH=bin_ + os.pathsep + os.environ.get("PATH", ""),
                                    TMPDIR=td, GITHUB_OUTPUT=out_file, GITHUB_STEP_SUMMARY=sum_file))

        def read(path):
            return open(path, encoding="utf-8", errors="replace").read() if os.path.isfile(path) else ""
        return types.SimpleNamespace(
            rc=r.returncode, out=r.stdout + r.stderr, outputs=read(out_file), summary=read(sum_file),
            files={n: read(os.path.join(ws, n)) for n in os.listdir(ws)}, unknown=unknown + more)


def _cut_checks(label, report, cut, left_out, size, cap):
    """What every cut owes, whatever it was cut for. `cut` is what the step fenced,
    `left_out` the count in the note under it, `size` the bytes of the whole post.
    Returns the rows it kept."""
    whole = _fenced(report)
    lines, want, got = cut.split("\n"), _rows(whole), _rows(cut)
    heads = {ln for ln in whole.split("\n") if ln and not ln.startswith(" ")}
    sections = {s for s, _ in want}
    check(f"{label}: …the fence opens with the report's summary line",
          lines[0] == whole.split("\n")[0])
    check(f"{label}: …only WHOLE rows, each one of the report's, none twice",
          all(r is not None for _, r in got) and set(got) <= set(want)
          and len(set(got)) == len(got))
    check(f"{label}: …no line the report does not have", all(
        not ln or ln.startswith(" ") or ln in heads for ln in lines))
    check(f"{label}: …no section title without its first row", all(
        i + 1 < len(lines) and lines[i + 1].startswith("  [")
        for i, ln in enumerate(lines) if ln in sections))
    check(f"{label}: …the rows kept are the report's first ones, FATAL then REVIEW then WARN",
          got == sorted(want, key=lambda sr: _rank(sr[0]))[:len(got)])
    check(f"{label}: …kept + left out = every row ({len(got)} + {left_out} = {len(want)})",
          len(got) + left_out == len(want))
    verdict = whole.find("\nlink check: ")
    check(f"{label}: …it ends as the report does, from the verdict line on (v1.29.3)",
          verdict > 0 and cut.endswith("\n" + whole[verdict:]))
    check(f"{label}: …and it fills the room: within 600 bytes of {cap:,} (a summary-only "
          "body would pass every check above)", cap - size < 600)
    return got


def issue_body_checks(linkcheck, ay=None, action_path=None):
    """The broken-links issue is still posted when the report is huge (v1.29.2).

    GitHub refuses an issue or comment body over 65,536 characters, and past
    128 KiB Linux will not even start `gh` with it (one argument is capped there).
    The step is continue-on-error, so a report that long opened and commented
    NOTHING. Since v1.29.1 every dead sitemap page is a row of its own, so a site
    that goes down mid-crawl lists one row per page: the issue went missing exactly
    when the breakage was largest.

    The REAL `run:` body is executed, out of action.yml (or `ay`, the text a
    mutation run feeds in), under GitHub's bash flags with `gh` and `date` stubbed,
    and with the env the step's own `env:` block declares. `action_path` stands in
    for ${{ github.action_path }}: a mutation run points it at a broken
    fit-report.py. Every report comes from the REAL linkcheck.main() with only its
    two fetches replaced, so a change to the report's format meets the trimmer here,
    not as a caller's missing issue.
    """
    print("\n# the issue body: under GitHub's limit, whole rows, FATAL first (v1.29.2)")
    action_path = action_path or os.path.dirname(HERE)
    if ay is None:
        ay = open(os.path.join(action_path, "action.yml"), encoding="utf-8").read()
    step = ay.split("- name: Open / update the broken-links issue\n")[1].split("\n    - name:")[0]
    src = textwrap.dedent(step.split("      run: |\n", 1)[1])
    check("the issue step's run: body was extracted, and runs as written (no ${{ }} in it)",
          "gh issue create" in src and "${{" not in src)

    repo, run_id, day = "example-org/example-site", "33911783576", "2026-10-12"
    run_url = f"https://github.com/{repo}/actions/runs/{run_id}"
    env, unknown = _step_env(ay, "Open / update the broken-links issue", {
        "github.token": "x", "github.repository": repo, "github.server_url": "https://github.com",
        "github.run_id": run_id, "github.action_path": action_path})
    check("the issue step's env: block evaluates: each ${{ }} in it is one this leg stands in for",
          bool(env) and not unknown)
    stubs = tempfile.mkdtemp(prefix="lc-selftest-gh.")
    atexit.register(shutil.rmtree, stubs, True)
    with open(os.path.join(stubs, "gh"), "w", encoding="utf-8") as f:
        f.write(textwrap.dedent("""\
            #!/usr/bin/env bash
            # The calls the step makes. `issue list` answers $STUB_OPEN_ISSUE; create
            # and comment record their verb and their exact --title and --body.
            case "$1 $2" in
              "issue list") [ -z "$STUB_OPEN_ISSUE" ] || printf '%s\\n' "$STUB_OPEN_ISSUE" ;;
              "issue create"|"issue comment")
                verb="$1 $2"; [ "$2" = comment ] && verb="$verb $3"
                printf '%s' "$verb" > "$STUB_OUT/verb"
                while [ $# -gt 0 ]; do
                  case "$1" in
                    --title) printf '%s' "$2" > "$STUB_OUT/title"; shift ;;
                    --body) printf '%s' "$2" > "$STUB_OUT/body"; shift ;;
                  esac
                  shift
                done ;;
              *) echo "gh stub: unexpected call: $*" >&2; exit 1 ;;
            esac
            """))
    with open(os.path.join(stubs, "date"), "w", encoding="utf-8") as f:
        f.write(f"#!/bin/sh\necho {day}\n")     # the step's one `date -u +%Y-%m-%d`
    for name in ("gh", "date"):
        os.chmod(os.path.join(stubs, name), 0o755)

    def post(report, open_issue=""):
        """Run the step on `report`. Returns the gh verb, --title and --body it
        posted, as bytes; None for a call never made."""
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "linkcheck-report.txt"), "w", encoding="utf-8") as f:
                f.write(report)
            out = os.path.join(td, "gh-calls")
            os.mkdir(out)
            subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", src],
                           cwd=td, capture_output=True,
                           env=dict(env, PATH=stubs + os.pathsep + os.environ.get("PATH", ""),
                                    # the runner's locale, where `wc -m` counts characters
                                    LANG="C.UTF-8",
                                    STUB_OUT=out, STUB_OPEN_ISSUE=open_issue))
            return tuple(open(os.path.join(out, n), "rb").read()
                         if os.path.exists(os.path.join(out, n)) else None
                         for n in ("verb", "title", "body"))

    head = (f"The weekly full-site check found broken links on **{day}**.\n\nRun: {run_url}\n\n"
            "This issue auto-closes when the next run is clean.\n\n```\n")

    def v1290(report):
        """v1.29.0's body for `report`: what any body under the cap must still be, to the byte."""
        return (head + _fenced(report) + "\n```").encode()

    shape = re.compile(re.escape(head) + r"(.*)\n```\n\n\(truncated — (\d+) more rows; the full "
                       r"report is in the run log: " + re.escape(run_url) + r"\)", re.S)

    def capped(label, report, body):
        """What every cut body owes, whatever the report. Returns the rows it kept."""
        text = body.decode("utf-8", "replace") if body is not None else ""
        check(f"{label}: an issue body was posted", body is not None)
        check(f"{label}: …at most 60,000 bytes, so under GitHub's 65,536 characters",
              body is not None and len(body) <= 60000 and len(text) <= 65536)
        m = shape.fullmatch(text)
        check(f"{label}: …the v1.29.0 wrapper and fence, then a note of how many rows it left "
              "out and the run URL", m is not None)
        if m is None:
            return []
        return _cut_checks(label, report, m.group(1), int(m.group(2)), len(body), 60000)

    # (1) THE BUG: the site goes down mid-crawl. One row per dead sitemap page,
    #     ~180 KB of report, which v1.29.1 posted whole and GitHub refused.
    pages = [_page_url(i) for i in range(1500)]
    live = {p: [_ext_url(2 * i), _ext_url(2 * i + 1)] for i, p in enumerate(pages[:12])}
    down = {p: (404, 502, 0)[i % 3] for i, p in enumerate(pages)}     # 0: no response
    report = _report_of(linkcheck, pages, lambda u: (200, False, _html(live[u])) if u in live
                        else (down[u], False, ""), lambda u: (502, False))
    check("site down mid-crawl, 1,488 dead pages: the whole report is over GitHub's 65,536 "
          "characters (v1.29.1 posted no issue at all)", len(v1290(report).decode()) > 65536)
    verb, title, body = post(report)
    check("site down: it OPENS the issue, titled as before",
          verb == b"issue create" and title == b"Weekly link check: broken links found")
    got = capped("site down", report, body)
    check("site down: the dead pages come first; the 24 WARN rows printed above them wait",
          bool(got) and all(s.startswith("FATAL") for s, _ in got))
    verb, _, comment = post(report, open_issue="17")
    check("site down, an issue already open: it COMMENTS, with the same capped body",
          verb == b"issue comment 17" and comment == body)

    # (2) The report prints FATAL first (v1.33.0). A flood of rows that are not
    #     broken links must not crowd out the ones that are: the external WARN and
    #     REVIEW rows are only counted, and a flood of REVIEW rows on our OWN host,
    #     which are listed, is what the cut drops first.
    dead = [_page_url(i) for i in range(100)]
    hubs = {_page_url(100 + k): [_page_url(1000 + j) for j in range(k, 630, 10)] for k in range(10)}
    report = _report_of(linkcheck, dead + list(hubs),
                        lambda u: (200, False, _html(hubs[u])) if u in hubs else (404, False, ""),
                        lambda u: (403, True))
    want = _rows(_fenced(report))
    review = [r for s, r in want if s.startswith("REVIEW")]
    check("REVIEW flood: 100 FATAL rows, then 630 REVIEW rows of our own host, over 60,000 "
          "bytes on their own",
          [len([r for s, r in want if _rank(s) == k]) for k in range(3)] == [100, 630, 0]
          and _rank(want[0][0]) == 0 and len("\n".join(review).encode()) > 60000)
    got = capped("REVIEW flood", report, post(report)[2])
    kept = [len([r for s, r in got if _rank(s) == k]) for k in range(3)]
    check(f"REVIEW flood: every FATAL row is kept, the cut falls inside REVIEW (kept {kept})",
          kept[0] == 100 and 0 < kept[1] < 630)

    # (2b) The weekly-issue flood: the same 100 dead pages, 600 external WARN rows and
    #      30 external REVIEW rows. None of them is a row of the report, so it is far
    #      under the cap and posts whole: FATAL in full, two count lines.
    hubs = {_page_url(100 + k): [_ext_url(j) for j in range(k, 630, 10)] for k in range(10)}
    waf = {_ext_url(j) for j in range(30)}
    report = _report_of(linkcheck, dead + list(hubs),
                        lambda u: (200, False, _html(hubs[u])) if u in hubs else (404, False, ""),
                        lambda u: (403, True) if u in waf else (500, False))
    want = _rows(_fenced(report))
    check("external flood: 100 FATAL rows and not one WARN or REVIEW row, though 630 external "
          "URLs were not OK", [_rank(s) for s, _ in want] == [0] * 100
          and "| 100 fatal | 600 warn | 30 review ===" in report)
    verb, _, body = post(report)
    check("external flood: the issue body is the whole report, byte for byte, FATAL rows and "
          "the two count lines, far under 60,000 bytes",
          verb == b"issue create" and body == v1290(report) and len(body) < 60000
          and "\nWARN: 600 external URL(s) not OK after retries (600 HTTP 500)" in report
          and "\nREVIEW: 30 external URL(s) behind a WAF" in report)

    # (3) The cap counts BYTES, as the trimmer does: a Greek report GitHub would
    #     count as under 60,000 characters is cut too, whatever the locale says.
    report = _report_of(linkcheck, [_page_url(i) for i in range(560)], lambda u: (404, False, ""))
    size = v1290(report)
    check("Greek report: under 60,000 characters, over 60,000 bytes",
          len(size.decode()) < 60000 < len(size))
    capped("Greek report", report, post(report)[2])

    # (4) A report that fits is posted exactly as v1.29.0 posted it, on both paths.
    report = _report_of(linkcheck, [_page_url(7), _page_url(8)],
                        lambda u: (404, False, "") if u == _page_url(7)
                        else (200, False, _html([_ext_url(1)])), lambda u: (500, False))
    check("small report: a FATAL row and a one-line WARN count, Greek URLs",
          [_rank(s) for s, _ in _rows(_fenced(report))] == [0]
          and "\nWARN: 1 external URL(s) not OK after retries (1 HTTP 500)" in report)
    verb, _, body = post(report)
    check("small report: the new issue's body is v1.29.0's, byte for byte",
          verb == b"issue create" and body == v1290(report))
    verb, _, body = post(report, open_issue="17")
    check("small report, an issue already open: the comment is v1.29.0's, byte for byte",
          verb == b"issue comment 17" and body == v1290(report))
    verb, _, body = post("")
    check("a report with no summary line: v1.29.0's '(report unavailable — open the run "
          "log)' body", verb == b"issue create" and body == v1290(""))

    # (5) The boundary, both sides: n dead pages and one WARN row, a page's URL
    #     padded until the v1.29.0 body is exactly 60,000 bytes, then one byte more.
    #     One byte over costs the last row in posting order, the WARN one, and its
    #     section title must go with it.
    n, report, over = _at_the_cap(linkcheck, v1290, 60000)
    check("boundary: a real report built to a v1.29.0 body of exactly 60,000 bytes",
          len(v1290(report)) == 60000)
    check("boundary: exactly 60,000 bytes is posted whole, byte for byte",
          post(report)[2] == v1290(report))
    check("boundary: the same report one byte longer (60,001)", len(v1290(over)) == 60001)
    got = capped("60,001 bytes", over, post(over)[2])
    check(f"60,001 bytes: only the WARN row goes, its title with it; all {n} FATAL rows stay",
          len(got) == n and all(_rank(s) == 0 for s, _ in got))


def step_summary_checks(linkcheck, ay=None, action_path=None):
    """The crawl step's summary is still written when the report is huge (v1.29.3).

    GitHub refuses a step summary over 1 MiB: the upload is aborted with an error
    annotation, and the run shows no summary at all. Since v1.29.1 every dead
    sitemap page is a row of its own, so a site that went down mid-crawl lost its
    summary exactly when it had the most to say: v1.29.2's issue-body bug, one size
    up. Over 900,000 bytes the summary now gets the issue body's cut.

    The REAL crawl `run:` body is executed, out of action.yml (or `ay`), under
    GitHub's bash flags, with the env the step's own `env:` block declares and a
    stub crawler that prints a report the REAL linkcheck.main() wrote and exits as
    it would. `action_path` stands in for ${{ github.action_path }}: a mutation run
    points it at a broken fit-report.py.
    """
    print("\n# the step summary: under GitHub's 1 MiB, the issue body's cut (v1.29.3)")
    action_path = action_path or os.path.dirname(HERE)
    if ay is None:
        ay = open(os.path.join(action_path, "action.yml"), encoding="utf-8").read()
    fitter = os.path.join(action_path, "scripts", "fit-report.py")
    check("fit-report.py ships next to the crawler", os.path.exists(fitter))
    crawler = '"${{ github.action_path }}/scripts/linkcheck.py"'
    body = ay.split("      run: |\n        set -o pipefail\n")[1].split("\n    - name:")[0]
    body = textwrap.dedent("        set -o pipefail\n" + body)
    check("the crawl step's run: body was extracted, and runs as written once the crawler is "
          "stubbed (no other ${{ }} in it)", crawler in body and "${{" not in body.replace(crawler, ""))

    repo, run_id = "example-org/example-site", "33911783576"
    run_url = f"https://github.com/{repo}/actions/runs/{run_id}"

    def step_env(decision, workspace):
        return _step_env(ay, "Crawl + check every link & image", {
            "inputs.host": "localhost", "inputs.workers": "2", "inputs.verify-token": "",
            "inputs.allow-file": "scripts/linkcheck-allow.txt", "github.workspace": workspace,
            "inputs.sitemap-url": "https://www.example.test/sitemap_index.xml",
            "steps.sitemap.outputs.pageset": "complete",
            "steps.floor.outputs.decision": decision, "github.action_path": action_path,
            "github.repository": repo, "github.server_url": "https://github.com",
            "github.run_id": run_id})

    declared, unknown = step_env("", HERE)
    check("the crawl step's env: block evaluates: each ${{ }} in it is one this leg stands in for",
          bool(declared) and not unknown)

    def crawl(report, decision="", fit=None):
        """Run the step on a stub crawler that prints `report` and exits as the real
        one does after printing it. Returns its exit code, then as bytes its stdout,
        its outputs, its summary (None if it wrote none) and linkcheck-report.txt."""
        with tempfile.TemporaryDirectory() as td:
            printed = os.path.join(td, "stub-report.txt")
            with open(printed, "w", encoding="utf-8") as f:
                f.write(report)
            rc = 1 if "\nlink check: FAIL" in report else 2 if "\nlink check: CRASH" in report else 0
            stub = os.path.join(td, "stub-linkcheck.py")
            with open(stub, "w", encoding="utf-8") as f:
                f.write(f"import sys\nsys.stdout.buffer.write(open({printed!r}, 'rb').read())\n"
                        f"sys.exit({rc})\n")
            open(os.path.join(td, "pages.txt"), "w").close()
            env = dict(step_env(decision, td)[0], PATH=os.environ.get("PATH", ""),
                       LANG="C.UTF-8",   # the runner's locale, where `wc -m` counts characters
                       GITHUB_OUTPUT=os.path.join(td, "gh_out"),
                       GITHUB_STEP_SUMMARY=os.path.join(td, "gh_sum"))
            if fit is not None:
                env["FIT_REPORT"] = fit
            r = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c",
                                body.replace(crawler, f'"{stub}"')],
                               cwd=td, capture_output=True, env=env)

            def read(name):
                p = os.path.join(td, name)
                return open(p, "rb").read() if os.path.exists(p) else None
            return (r.returncode, r.stdout, read("gh_out") or b"", read("gh_sum"),
                    read("linkcheck-report.txt"))

    head = "## Weekly full-site link & image check\n\n```\n"

    def v1292(report):
        """v1.29.2's summary of `report`: what any summary under the cap must still be,
        to the byte."""
        return (head + report + "```\n").encode()

    shape = re.compile(re.escape(head) + r"(.*)\n```\n\n\(truncated — (\d+) more rows; the full "
                       r"report is in the run log: " + re.escape(run_url) + r"\)\n", re.S)

    def summarized(label, report, summary):
        """What every cut summary owes, whatever the report. Returns the rows it kept."""
        text = summary.decode("utf-8", "replace") if summary is not None else ""
        check(f"{label}: a step summary was written", bool(summary))
        check(f"{label}: …at most 900,000 bytes, so under GitHub's 1 MiB",
              summary is not None and len(summary) <= 900000)
        m = shape.fullmatch(text)
        check(f"{label}: …the v1.29.2 heading and fence, then a note of how many rows it left "
              "out and the run URL", m is not None)
        if m is None:
            return []
        return _cut_checks(label, report, m.group(1), int(m.group(2)), len(summary), 900000)

    # (1) THE BUG: the site goes down mid-crawl, one row per dead sitemap page, over
    #     1 MiB of summary, which v1.29.2 wrote whole and GitHub refused.
    pages = [_page_url(i) for i in range(9000)]
    live = {p: [_ext_url(2 * i), _ext_url(2 * i + 1)] for i, p in enumerate(pages[:12])}
    down = {p: (404, 502, 0)[i % 3] for i, p in enumerate(pages)}     # 0: no response
    down_report = _report_of(linkcheck, pages, lambda u: (200, False, _html(live[u])) if u in live
                             else (down[u], False, ""), lambda u: (502, False))
    check("site down mid-crawl, 8,988 dead pages: the v1.29.2 summary is over GitHub's 1 MiB "
          "(the run showed no summary at all)", len(v1292(down_report)) > 1048576)
    rc, _, outputs, summary, left = crawl(down_report)
    check("site down: the step still publishes `broken` and exits 1",
          rc == 1 and b"rc=1\nverdict=broken\n" in outputs)
    got = summarized("site down", down_report, summary)
    check("site down: the dead pages come first; the 24 WARN rows printed above them wait",
          bool(got) and all(s.startswith("FATAL") for s, _ in got))
    check("site down: linkcheck-report.txt is left whole, for the issue step",
          left == down_report.encode())

    # (2) The report prints FATAL first (v1.33.0). The external WARN and REVIEW rows
    #     are only counted; what can still flood it past the cap besides dead pages
    #     is REVIEW rows on our OWN host, listed, and those are cut before a FATAL row.
    dead = [_page_url(i) for i in range(100)]
    hubs = {_page_url(100 + k): [_page_url(10000 + j) for j in range(k, 6030, 10)] for k in range(10)}
    report = _report_of(linkcheck, dead + list(hubs),
                        lambda u: (200, False, _html(hubs[u])) if u in hubs else (404, False, ""),
                        lambda u: (403, True))
    want = _rows(_fenced(report))
    review = [r for s, r in want if s.startswith("REVIEW")]
    check("REVIEW flood: 100 FATAL rows, then 6,030 REVIEW rows of our own host, over 900,000 "
          "bytes on their own",
          [len([r for s, r in want if _rank(s) == k]) for k in range(3)] == [100, 6030, 0]
          and _rank(want[0][0]) == 0 and len("\n".join(review).encode()) > 900000)
    got = summarized("REVIEW flood", report, crawl(report)[3])
    kept = [len([r for s, r in got if _rank(s) == k]) for k in range(3)]
    check(f"REVIEW flood: every FATAL row is kept, the cut falls inside REVIEW (kept {kept})",
          kept[0] == 100 and 0 < kept[1] < 6030)

    # (3) A clean run can be over the cap too: nothing broken, 6,030 REVIEW rows of our own host.
    clean = _report_of(linkcheck, list(hubs), lambda u: (200, False, _html(hubs[u])),
                       lambda u: (403, True))
    check("clean but oversized: 6,030 REVIEW rows and no FATAL, so PASS, over 900,000 bytes",
          "\nlink check: PASS" in clean and len(v1292(clean)) > 900000)
    rc, _, outputs, summary, _ = crawl(clean)
    check("clean but oversized: the step publishes `clean` and exits 0",
          rc == 0 and b"rc=0\nverdict=clean\n" in outputs)
    summarized("clean but oversized", clean, summary)

    # (4) The cut is a formatter, not a gate: if it faults, the step keeps its own
    #     exit code. Asserted by crashing a COPY of the real fit-report.py.
    src = open(fitter, encoding="utf-8").read() if os.path.exists(fitter) else ""
    anchor = "def main():"
    check(f"fitter fault-injection anchor {anchor!r} still present", anchor in src)
    with tempfile.TemporaryDirectory() as td:
        broken = os.path.join(td, "fit-report.py")
        with open(broken, "w", encoding="utf-8") as f:
            f.write(src.replace(anchor, anchor + "\n    raise RuntimeError('injected fitter fault')"))
        rc, out, outputs, summary, _ = crawl(clean, fit=broken)
    check("the cut faults on a clean run: the step still exits 0 and publishes `clean` "
          "(a summary must never cost the step its exit code)",
          rc == 0 and b"rc=0\nverdict=clean\n" in outputs)
    check("…it says so in a ::warning::, and the run log above it holds every row",
          b"::warning::linkcheck: the report is over the step summary's limit" in out
          and clean.encode() in out)
    check("…and it writes no summary rather than one GitHub would refuse", not summary)

    # (5) A collapsed crawl's notice says the verdict above it is void. The report
    #     ends with it, so cut from the end it would be the first thing to go.
    rc, _, outputs, summary, left = crawl(down_report, decision="collapsed")
    check("collapsed and oversized: the step publishes `fault` and exits 2",
          rc == 2 and b"rc=2\nverdict=fault\n" in outputs)
    summarized("collapsed and oversized", (left or b"").decode(), summary)
    check("collapsed and oversized: the CRAWL SIZE COLLAPSED notice survives the cut, right "
          "under the verdict it voids", summary is not None and re.search(
              rb"\nlink check: FAIL\n\n=== CRAWL SIZE COLLAPSED", summary) is not None)

    # (6) The cap counts BYTES, as GitHub's limit does: a Greek report under 900,000
    #     characters is cut too, whatever the locale says.
    report = _report_of(linkcheck, [_page_url(i) for i in range(7500)], lambda u: (404, False, ""))
    check("Greek report: under 900,000 characters, over 900,000 bytes",
          len(v1292(report).decode()) < 900000 < len(v1292(report)))
    summarized("Greek report", report, crawl(report)[3])

    # (7) A summary that fits is written exactly as v1.29.2 wrote it, whatever it is.
    report = _report_of(linkcheck, [_page_url(7), _page_url(8)],
                        lambda u: (404, False, "") if u == _page_url(7)
                        else (200, False, _html([_ext_url(1)])), lambda u: (500, False))
    check("small report: a FATAL row and a one-line WARN count, Greek URLs",
          [_rank(s) for s, _ in _rows(_fenced(report))] == [0]
          and "\nWARN: 1 external URL(s) not OK after retries (1 HTTP 500)" in report)
    rc, _, _, summary, _ = crawl(report)
    check("small report: the summary is v1.29.2's, byte for byte",
          rc == 1 and summary == v1292(report))
    rc, _, _, summary, left = crawl(report, decision="collapsed")
    check("small report, a collapsed crawl: v1.29.2's summary, the notice in it, byte for byte",
          rc == 2 and left is not None and summary == v1292(left.decode())
          and b"CRAWL SIZE COLLAPSED" in summary)
    with tempfile.TemporaryDirectory() as td:     # what the real crawler prints when it faults
        faulty = os.path.join(td, "linkcheck.py")
        with open(faulty, "w", encoding="utf-8") as f:
            f.write(open(os.path.join(HERE, "linkcheck.py"), encoding="utf-8").read().replace(
                "def main():", "def main():\n    raise RuntimeError('injected crawler fault')", 1))
        crashed = subprocess.run([sys.executable, faulty, "-"], input="", capture_output=True,
                                 text=True, env={"PATH": os.environ.get("PATH", ""),
                                                 "LINKCHECK_HOST": "localhost"}).stdout
    rc, _, _, summary, _ = crawl(crashed)
    check("a crashed crawler's output, no summary line in it: v1.29.2's summary, byte for byte",
          "linkcheck CRASHED" in crashed and rc == 2 and summary == v1292(crashed))

    # (8) The boundary, both sides: n dead pages and one WARN row, a page's URL
    #     padded until the v1.29.2 summary is exactly 900,000 bytes, then one byte
    #     more. One byte over costs the WARN row, and its section title with it.
    n, report, over = _at_the_cap(linkcheck, v1292, 900000)
    check("boundary: a real report built to a v1.29.2 summary of exactly 900,000 bytes",
          len(v1292(report)) == 900000)
    check("boundary: exactly 900,000 bytes is written whole, byte for byte",
          crawl(report)[3] == v1292(report))
    check("boundary: the same report one byte longer (900,001)", len(v1292(over)) == 900001)
    got = summarized("900,001 bytes", over, crawl(over)[3])
    check(f"900,001 bytes: only the WARN row goes, its title with it; all {n} FATAL rows stay",
          len(got) == n and all(_rank(s) == 0 for s, _ in got))


if __name__ == "__main__":
    main()
