#!/usr/bin/env python3
"""Behavioural self-test for scan-identifiers.py: every case runs the real script in a
throwaway git repository with made-up terms (never a real client name)."""
import os
import shutil
import subprocess
import sys
import tempfile

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "scan-identifiers.py")
FAILS = []


def run(root, *args):
    env = {**os.environ, "SCAN_IDENTIFIERS_ROOT": root}
    env.pop("GITHUB_ACTIONS", None)
    r = subprocess.run([sys.executable, SCRIPT, *args], cwd=root, env=env, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def git(root, *args):
    subprocess.run(["git", "-C", root, "-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.hooksPath=/dev/null",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


def write(root, path, text, mode="w"):
    full = os.path.join(root, path)
    os.makedirs(os.path.dirname(full) or root, exist_ok=True)
    with open(full, mode) as fh:
        fh.write(text)


def check(name, cond, detail=""):
    if not cond:
        FAILS.append(f"{name}: {detail}")
    print(("ok   " if cond else "FAIL ") + name)


def repo(local="acmecorp\nglobex corp\nακμη\n", hashed=()):
    root = tempfile.mkdtemp(prefix="scanid-")
    git(root, "init", "-q", "-b", "main")
    if local is not None:
        write(root, ".identifier-denylist.local", local)
    if hashed:
        write(root, ".identifier-denylist.sha256", "# digests\n" + "".join(h + "\n" for h in hashed))
    write(root, ".gitignore", ".identifier-denylist.local\n")
    write(root, "README.md", "a clean file about widgets\n")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")
    return root


def main():
    roots = []
    try:
        # clean tree
        r = repo(); roots.append(r)
        rc, out = run(r)
        check("clean tree passes", rc == 0, out)

        # every spelling of a one-word term, plaintext never printed
        for i, spelling in enumerate(["see www.AcmeCorp.com/x", "ACMECORP_API_KEY=", "Àcmecorp's site", "acmecorp"]):
            write(r, f"f{i}.txt", f"line one\n{spelling}\n")
        git(r, "add", "-A")
        rc, out = run(r)
        check("hostname/underscore/accent/case spellings all hit", rc == 1 and out.count("client identifier") == 4, out)
        check("hit names file and line", "f0.txt:2:" in out, out)
        check("plaintext term never printed", "acmecorp" not in out.lower(), out)
        git(r, "rm", "-qf", "f0.txt", "f1.txt", "f2.txt", "f3.txt")

        # two-word term: hyphen joins it, a line break does not, one word alone does not
        write(r, "two.md", "Globex-Corp ships\n")
        write(r, "split.md", "globex\ncorp\nglobex inc\n")
        git(r, "add", "-A")
        rc, out = run(r)
        check("two-word term matches across punctuation", "two.md:1:" in out, out)
        check("two-word term never spans a line break", "split.md" not in out, out)
        git(r, "rm", "-qf", "two.md", "split.md")

        # Greek term (accents stripped) in a Greek-named file (non-ASCII path through ls-files -z)
        write(r, "σελίδα.md", "η Ακμή εδώ\n")
        git(r, "add", "-A")
        rc, out = run(r)
        check("Greek term in Greek-named path hits", rc == 1 and "σελίδα.md:1:" in out, out)
        git(r, "rm", "-qf", "σελίδα.md")

        # binary file is skipped, not crashed on
        write(r, "img.bin", b"\x00\x01acmecorp".decode("latin-1"), "w")
        git(r, "add", "-A")
        rc, out = run(r)
        check("binary file skipped", rc == 0 and "1 binary skipped" in out, out)
        git(r, "rm", "-qf", "img.bin")
        git(r, "commit", "-qm", "cleanup", "--allow-empty")

        # --staged scans the staged blob, not the working tree
        write(r, "s.txt", "acmecorp\n")
        git(r, "add", "s.txt")
        write(r, "s.txt", "clean now\n")
        rc, out = run(r, "--staged")
        check("--staged reads the staged blob", rc == 1 and "s.txt:1:" in out, out)
        git(r, "add", "s.txt")
        write(r, "s.txt", "acmecorp unstaged\n")
        rc, out = run(r, "--staged")
        check("--staged ignores unstaged edits", rc == 0, out)
        git(r, "checkout", "--", "s.txt")
        git(r, "commit", "-qm", "s")

        # --commit-msg drops # lines and everything below the scissors
        write(r, "msg", "fix: widgets\n\n# acmecorp in a comment\n# ------------------------ >8 ------------------------\n+acmecorp in diff\n")
        rc, out = run(r, "--commit-msg", "msg")
        check("--commit-msg ignores comments and the scissors tail", rc == 0, out)
        write(r, "msg", "fix: acmecorp checkout\n")
        rc, out = run(r, "--commit-msg", "msg")
        check("--commit-msg catches the subject", rc == 1 and "commit message:1:" in out, out)
        os.remove(os.path.join(r, "msg"))

        # --log scans messages in a range, not before it
        base = subprocess.run(["git", "-C", r, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
        git(r, "commit", "-q", "--allow-empty", "-m", "chore: for Globex Corp")
        rc, out = run(r, "--log", f"{base}..HEAD")
        check("--log catches a pushed commit message", rc == 1 and "commit " in out, out)
        rc, out = run(r, "--log", f"{base}..{base}")
        check("--log empty range passes", rc == 0, out)

        # baseline: known hits pass, an edited line is new, a removed line is stale, prune shrinks
        write(r, "old.md", "legacy acmecorp note\nother acmecorp note\n")
        git(r, "add", "-A")
        rc, out = run(r, "--write-baseline")
        git(r, "add", "-A")
        rc, out = run(r)
        check("baselined hits pass", rc == 0 and "2 baselined" in out, out)
        write(r, "old.md", "legacy acmecorp note EDITED\nother acmecorp note\n")
        rc, out = run(r)
        check("editing a baselined line makes it a new hit", rc == 1 and "old.md:1:" in out, out)
        write(r, "old.md", "other acmecorp note\n")
        rc, out = run(r)
        check("a removed baselined line is stale and fails", rc == 1 and "match no current line" in out, out)
        rc, out = run(r, "--prune-baseline")
        rc2, out2 = run(r)
        with open(os.path.join(r, ".identifier-baseline")) as fh:
            n = sum(1 for l in fh if l.strip() and not l.startswith("#"))
        check("--prune-baseline shrinks it and the tree passes", rc == 0 and rc2 == 0 and n == 1, out + out2)
        write(r, "new.md", "acmecorp\n")
        git(r, "add", "-A")
        rc, out = run(r, "--prune-baseline")
        check("--prune-baseline never adds a new hit", rc == 1 and "NOT added" in out, out)

        # hashed-only denylist works, and --hash produces what the scan matches
        h = subprocess.run([sys.executable, SCRIPT, "--hash", "Initech-Labs"], cwd=r, capture_output=True, text=True,
                           env={**os.environ, "SCAN_IDENTIFIERS_ROOT": r}).stdout.strip()
        r2 = repo(local=None, hashed=[h]); roots.append(r2)
        write(r2, "a.txt", "initech labs\n")
        git(r2, "add", "-A")
        rc, out = run(r2)
        check("--hash digest matches the scan (hashed-only list)", rc == 1 and "a.txt:1:" in out, out)

        # fail closed: every could-not-look case exits 2
        r3 = repo(local=None); roots.append(r3)
        rc, out = run(r3)
        check("missing denylist exits 2", rc == 2 and "no denylist entries" in out, out)
        write(r3, ".identifier-denylist.sha256", "# only a comment\n\n")
        rc, out = run(r3)
        check("comment-only denylist exits 2", rc == 2, out)
        write(r3, ".identifier-denylist.sha256", h + "  # inline note\n")
        rc, out = run(r3)
        check("malformed digest line exits 2", rc == 2 and ":1:" in out, out)
        write(r3, ".identifier-denylist.sha256", "")
        write(r3, ".identifier-denylist.local", "one two three\n")
        rc, out = run(r3)
        check("three-word local term exits 2", rc == 2, out)
        rc, out = run(r, "--stagedd")
        check("unknown flag exits 2", rc == 2, out)
        rc, out = run(r, "no-such-file.txt")
        check("missing explicit path exits 2", rc == 2, out)
        rc, out = run(r, "--log", "nonexistent-ref..HEAD")
        check("bad --log range exits 2", rc == 2, out)
        rc, out = run(r, "--hash", "a b c")
        check("--hash of a three-word term exits 2", rc == 2, out)
        write(r, ".identifier-baseline", "not a baseline line\n")
        rc, out = run(r)
        check("malformed baseline exits 2", rc == 2, out)
    finally:
        for d in roots:
            shutil.rmtree(d, ignore_errors=True)

    if FAILS:
        print(f"\n{len(FAILS)} case(s) failed:\n" + "\n".join(FAILS))
        return 1
    print("\nall scan-identifiers cases pass")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:
        print(f"selftest crashed: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(2)
