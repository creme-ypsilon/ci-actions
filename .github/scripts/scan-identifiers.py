#!/usr/bin/env python3
"""Client-identifier leak scan for this PUBLIC repository.

ci-actions is world-readable, so a client name, client domain, host name or team member's
name that lands here is published the moment it is pushed. This scan blocks that without
publishing the list it scans for: the denylist holds only SHA-256 digests.

How it matches
  Every tracked text file (or staged blob, or commit message) is case-folded, accents are
  stripped, and each line is split into words on anything that is not a letter or digit
  (so `Example-Corp`, `example.com` and `EXAMPLE_CORP_KEY` all yield `example`). Every 1-word
  and 2-word shingle of a line is hashed as
      sha256("ci-actions/identifier-v1\\0" + shingle)
  and compared against the digests in `.identifier-denylist.sha256` (committed) and the
  plaintext terms in `.identifier-denylist.local` (gitignored, hashed at load). A shingle never
  spans a line break. A term of three or more words cannot match and is refused.
  A tracked or staged file's own path is scanned as a line of its own, whatever the file holds, and a
  symlink's target is its content: both are published. UTF-16 and UTF-32 text is decoded; other files
  holding a NUL byte are binary, and only their names are read.

  `--hash TERM...` prints the digest line for each term, so the committed file is edited
  without the term ever being written into the repository.

  The salt is domain separation, not secrecy: anyone holding a guess can test it against the
  public file. The list hides WHICH names are on it from someone without a guess; it does not
  make a guess unconfirmable.

Known debt
  `.identifier-baseline` lists hits that predate this scan as `<sha256(path \\0 line)>  <path>`.
  A hit on a baselined line passes; editing that line makes it a new hit. A baselined line that
  is gone is reported as stale and the run fails until `--prune-baseline` removes it, so the
  baseline only ever shrinks. `--write-baseline` re-records every current hit: run it only on
  a decision to accept the hits it adds, never to get a red run green.

Modes (exactly one; default is the whole tracked tree)
  (none)              every file `git ls-files` lists
  --staged            the staged blobs (pre-commit hook)
  --commit-msg FILE   a commit message as git will keep it: comment lines, and what follows the
                      scissors line, are dropped only where git drops them (commit_msg)
  --log RANGE         the messages of every commit in a `git log` RANGE (CI, pushed commits)
  PATH...             these files, which must exist

Exit codes: 0 clean · 1 identifier found (or stale baseline) · 2 the scan could not run
(no denylist, a malformed entry, an unknown flag, a path or blob that could not be read, a git
failure, a crash). A scan that could not look is never a pass.
"""
import codecs
import hashlib
import os
import re
import subprocess
import sys
import unicodedata

SALT = b"ci-actions/identifier-v1\0"
DENYLIST = ".identifier-denylist.sha256"
LOCAL = ".identifier-denylist.local"
BASELINE = ".identifier-baseline"
OWN_FILES = {DENYLIST, BASELINE}  # hex digests only; scanning them is noise
WORD_RE = re.compile(r"[^\W_]+")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
SNIFF = 8192
NAME = " (its name)"  # the label a file's path is scanned under
BOMS = ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"),
        (codecs.BOM_UTF16_LE, "utf-16"), (codecs.BOM_UTF16_BE, "utf-16"))


class Fault(Exception):
    """The scan could not look. Always exit 2."""


def words(line):
    folded = unicodedata.normalize("NFKD", line.casefold())
    folded = "".join(c for c in folded if not unicodedata.combining(c))
    return WORD_RE.findall(folded)


def shingles(line):
    w = words(line)
    for i, x in enumerate(w):
        yield x
        if i + 1 < len(w):
            yield x + " " + w[i + 1]


def digest(shingle):
    return hashlib.sha256(SALT + shingle.encode("utf-8")).hexdigest()


def term_digest(term, where):
    w = words(term)
    if not w:
        return None
    if len(w) > 2:
        raise Fault(f"{where}: a term of {len(w)} words can never match (the scan hashes 1- and 2-word shingles); split it")
    return digest(" ".join(w))


def load_denylist(root):
    hashes = set()
    path = os.path.join(root, DENYLIST)
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            for n, raw in enumerate(fh, 1):
                line = raw.strip().lower()
                if not line or line.startswith("#"):
                    continue
                if not HEX64.match(line):
                    raise Fault(f"{DENYLIST}:{n}: not a bare SHA-256 hex digest (no inline comments)")
                hashes.add(line)
    local = os.path.join(root, LOCAL)
    if os.path.exists(local):
        with open(local, encoding="utf-8") as fh:
            for n, raw in enumerate(fh, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                d = term_digest(line, f"{LOCAL}:{n}")
                if d:
                    hashes.add(d)
    if not hashes:
        raise Fault(f"no denylist entries: {DENYLIST} is missing or empty and there is no {LOCAL}; an empty list would pass everything")
    return hashes


def fingerprint(path, line):
    return hashlib.sha256(path.encode("utf-8", "surrogateescape") + b"\0" + line.rstrip("\r\n").encode("utf-8")).hexdigest()


def load_baseline(root):
    entries = {}
    path = os.path.join(root, BASELINE)
    if not os.path.exists(path):
        return entries
    with open(path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            fp, sep, p = line.partition("  ")
            if not sep or not HEX64.match(fp) or not p:
                raise Fault(f"{BASELINE}:{n}: expected '<sha256>  <path>'")
            entries[fp] = p
    return entries


def git(root, *args, text=False):
    r = subprocess.run(["git", "-C", root, *args], capture_output=True)
    if r.returncode != 0:
        raise Fault(f"git {' '.join(args)} failed ({r.returncode}): {r.stderr.decode('utf-8', 'replace').strip()}")
    return r.stdout.decode("utf-8", "replace") if text else r.stdout


def config(root, key):
    r = subprocess.run(["git", "-C", root, "config", "--get", key], capture_output=True)
    return r.stdout.decode("utf-8", "replace").strip()


def decode(data):
    for bom, encoding in BOMS:
        if data.startswith(bom):
            return data.decode(encoding, "replace")
    head = data[:SNIFF]
    if b"\0" in head:
        # UTF-16 with no BOM: in mostly Latin text one byte of every pair is NUL and the other never is
        for high, low, encoding in ((head[1::2], head[::2], "utf-16-le"), (head[::2], head[1::2], "utf-16-be")):
            if high.count(0) > 0.8 * len(high) and low.count(0) == 0:
                return data.decode(encoding, "replace")
        return None  # binary: nothing a reader would see as a name
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")  # never drop a text file: every byte maps


def tracked(root):
    for p in git(root, "ls-files", "-z").split(b"\0"):
        if not p:
            continue
        p = p.decode("utf-8", "surrogateescape")
        full = os.path.join(root, p)
        if p in OWN_FILES or not os.path.lexists(full):
            continue  # deleted in the working tree, not yet staged: nothing to publish from here
        yield p + NAME, p.encode("utf-8", "surrogateescape")
        if os.path.islink(full):
            yield p, os.fsencode(os.readlink(full))
            continue
        try:
            with open(full, "rb") as fh:
                yield p, fh.read()
        except OSError as e:
            raise Fault(f"{p}: could not be read ({e.strerror})")


def staged(root):
    out = git(root, "diff", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames", "--diff-filter=ACMT")
    parts = out.split(b"\0")
    i = 0
    while i + 1 < len(parts):
        meta, p = parts[i].decode(), parts[i + 1].decode("utf-8", "surrogateescape")
        i += 2
        fields = meta.lstrip(":").split()
        if len(fields) < 5:
            raise Fault(f"unexpected git diff --raw record: {meta!r}")
        mode, oid = fields[1], fields[3]
        if p in OWN_FILES:
            continue
        yield p + NAME, p.encode("utf-8", "surrogateescape")
        if mode != "160000":  # a submodule has no content here; a symlink's blob is its target
            yield p, git(root, "cat-file", "blob", oid)


def commit_msg(root, path):
    # `git commit -m` and `-F` keep `#` lines and whatever follows a scissors line. git drops them when it
    # opened an editor (or commit.cleanup says strip), and tells its hooks that it opened none by
    # GIT_EDITOR=: (githooks(5)). Dropped here on any other ground, a name was committed unscanned.
    edited = os.environ.get("GIT_EDITOR") != ":"
    cleanup = config(root, "commit.cleanup") or "default"
    mark = config(root, "core.commentString") or config(root, "core.commentChar") or "#"
    mark = "#" if mark == "auto" else mark
    comments = cleanup == "strip" or (cleanup == "default" and edited)
    scissors = re.compile(rf"{re.escape(mark)} -+ >8 -+$")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as e:
        raise Fault(f"{path}: could not be read ({e.strerror})")
    kept = []
    for line in text.splitlines():
        if edited and scissors.match(line):
            break
        kept.append("" if comments and line.startswith(mark) else line)
    yield "commit message", "\n".join(kept).encode("utf-8")


def log(root, rng):
    out = git(root, "log", "-z", "--format=%H%n%B", rng)
    for rec in out.split(b"\0"):
        if rec.strip():
            sha, _, body = rec.partition(b"\n")
            yield f"commit {sha.decode()[:12]}", body


def explicit(paths):
    for p in paths:
        try:
            with open(p, "rb") as fh:
                yield p, fh.read()
        except OSError as e:
            raise Fault(f"{p}: could not be read ({e.strerror})")


def scan(sources, hashes, baseline):
    hits, used, files, skipped = [], set(), 0, 0
    for label, data in sources:
        text = decode(data)
        if text is None:
            skipped += 1
            continue
        files += not label.endswith(NAME)
        for n, line in enumerate(text.splitlines(), 1):
            matched = sorted({d for d in map(digest, shingles(line)) if d in hashes})
            if not matched:
                continue
            fp = fingerprint(label, line)
            if fp in baseline:
                used.add(fp)
                continue
            hits.append((label, n, matched, fp))
    return hits, used, files, skipped


def usage(msg):
    raise Fault(f"{msg}\nusage: scan-identifiers.py [--staged | --commit-msg FILE | --log RANGE | PATH... | --hash TERM... | --write-baseline | --prune-baseline]")


def main(argv):
    root = os.environ.get("SCAN_IDENTIFIERS_ROOT") or git(".", "rev-parse", "--show-toplevel", text=True).strip()
    if argv[:1] == ["--hash"]:
        if len(argv) < 2:
            usage("--hash needs at least one term")
        for t in argv[1:]:
            d = term_digest(t, "--hash")
            if not d:
                raise Fault(f"--hash: {t!r} has no letters or digits")
            print(d)
        return 0

    mode, rest = (argv[0], argv[1:]) if argv and argv[0].startswith("--") else (None, argv)
    for a in rest:
        if a.startswith("--"):
            usage(f"unknown or misplaced flag: {a}")
    known = {None, "--staged", "--commit-msg", "--log", "--write-baseline", "--prune-baseline"}
    if mode not in known:
        usage(f"unknown flag: {mode}")
    if mode in ("--staged", "--write-baseline", "--prune-baseline") and rest:
        usage(f"{mode} takes no arguments")
    if mode in ("--commit-msg", "--log") and len(rest) != 1:
        usage(f"{mode} takes exactly one argument")

    hashes = load_denylist(root)
    baseline = {} if mode == "--write-baseline" else load_baseline(root)

    if mode == "--staged":
        sources = staged(root)
    elif mode == "--commit-msg":
        sources = commit_msg(root, rest[0])
    elif mode == "--log":
        sources = log(root, rest[0])
    elif rest:
        sources = explicit(rest)
    else:
        sources = tracked(root)

    hits, used, files, skipped = scan(sources, hashes, baseline)
    whole_tree = mode in (None, "--write-baseline", "--prune-baseline") and not rest

    if mode in ("--write-baseline", "--prune-baseline"):
        keep = sorted({(fp, label) for label, _, _, fp in hits} if mode == "--write-baseline"
                      else {(fp, baseline[fp]) for fp in used}, key=lambda e: (e[1], e[0]))
        with open(os.path.join(root, BASELINE), "w", encoding="utf-8") as fh:
            fh.write("# Client-identifier hits that predate the scan (.github/scripts/scan-identifiers.py).\n"
                     "# <sha256(path NUL line)>  <path> -- shrink only: --prune-baseline drops lines that are gone.\n")
            for fp, label in keep:
                fh.write(f"{fp}  {label}\n")
        dropped = len(baseline) - len(keep) if mode == "--prune-baseline" else 0
        print(f"{BASELINE}: {len(keep)} entr(ies) written" + (f", {dropped} stale dropped" if mode == "--prune-baseline" else ""))
        if mode == "--prune-baseline" and hits:
            print(f"{len(hits)} hit(s) are not baselined and were NOT added; remove them from the text")
            return 1
        return 0

    gha = bool(os.environ.get("GITHUB_ACTIONS"))
    for label, n, matched, _ in hits:
        ids = ",".join(d[:12] for d in matched)
        msg = f"{label}:{n}: client identifier (denylist entry {ids}). This repository is public: name no client, client domain, host or team member here."
        if gha and not label.startswith(("commit", "commit message")):
            print(f"::error file={label.removesuffix(NAME)},line={n}::{msg}")
        else:
            print(("::error::" if gha else "ERROR ") + msg)

    stale = [baseline[fp] for fp in baseline if fp not in used] if whole_tree else []
    for p in sorted(set(stale)):
        n = stale.count(p)
        print(("::error::" if gha else "ERROR ") + f"{BASELINE}: {n} entr(ies) for {p} match no current line; run --prune-baseline and commit the smaller file")

    print(f"scanned {files} file(s) ({skipped} binary skipped), {len(hits)} new hit(s), "
          f"{len(used)} baselined, {len(stale)} stale baseline entr(ies), {len(hashes)} denylist entr(ies)")
    return 1 if hits or stale else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Fault as e:
        print(f"scan-identifiers: could not scan: {e}", file=sys.stderr)
        sys.exit(2)
    except Exception as e:  # a bug in the scanner is a fault, never a pass
        print(f"scan-identifiers: crashed: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(2)
