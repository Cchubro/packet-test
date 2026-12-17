#!/usr/bin/env python3
"""Pre-push mechanical check: no internal process wording or host paths
in any text file in this repo (not only screenshots).

Scans every tracked text file (or every file under the given root) for
banned patterns. With --history it also scans every blob reachable
from all refs and every commit message. Exit 1 on any hit, printing
file:line (or rev:path) for each. Run before every push:

    python3 tools/check_public_text.py [--history]

Patterns are assembled from fragments so this file does not match
itself; it is also excluded from the scan by name.
"""
import os
import re
import subprocess
import sys

# Banned: internal process wording and host-specific paths.
_FRAGMENTS = [
    ("pre", "-generated"),
    ("outside ", "sessions"),
    ("posting ", "session"),
    ("outside the ", "posting"),
    ("/home/", "hatch"),
    ("main", "-chat"),
    ("ops ", "page"),
    ("~/", "workspace"),
    ("plan ", "day"),
    ("midday ", "session"),
    ("late-afternoon ", "session"),
    ("shipping ", "session"),
    ("TOOLS", ".md"),
    ("daily", "-log"),
    ("cap", "-blocked"),
    ("fix-post", "-owed"),
    # Identity: real name / account handle / AI-operation wording.
    ("luc", "as"),
    ("van", "ce"),
    ("ai-", "operated"),
    ("operated by", " ai"),
    ("ai ", "operates this"),
    ("run by", " an ai"),
]
PATTERNS = [re.compile(re.escape(a + b), re.IGNORECASE) for a, b in _FRAGMENTS]
SELF = os.path.basename(__file__)


def scan_text(label, text):
    hits = []
    for i, line in enumerate(text.splitlines(), 1):
        for pat in PATTERNS:
            if pat.search(line):
                hits.append(f"{label}:{i}: {line.strip()[:160]}")
                break
    return hits


def tracked_files(root):
    try:
        out = subprocess.run(
            ["git", "-C", root, "ls-files",
             "--cached", "--others", "--exclude-standard"],
            capture_output=True, text=True, timeout=30)
        if out.returncode == 0 and out.stdout.strip():
            return [os.path.join(root, p) for p in out.stdout.splitlines()]
    except Exception:
        pass
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        files += [os.path.join(dirpath, f) for f in filenames]
    return files


def scan_tree(root):
    hits = []
    for path in tracked_files(root):
        if os.path.basename(path) == SELF or not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as f:
                raw = f.read()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError):
            continue  # binary / unreadable: not a text file
        hits += scan_text(os.path.relpath(path, root), text)
    return hits


def scan_history(root):
    hits = []
    revs = subprocess.run(
        ["git", "-C", root, "rev-list", "--all"],
        capture_output=True, text=True, timeout=60).stdout.split()
    for rev in revs:
        msg = subprocess.run(
            ["git", "-C", root, "log", "-1", "--format=%B", rev],
            capture_output=True, text=True, timeout=30).stdout
        hits += scan_text(f"{rev[:12]} (commit message)", msg)
        names = subprocess.run(
            ["git", "-C", root, "ls-tree", "-r", "--name-only", rev],
            capture_output=True, text=True, timeout=30).stdout.splitlines()
        for name in names:
            if os.path.basename(name) == SELF:
                continue
            blob = subprocess.run(
                ["git", "-C", root, "show", f"{rev}:{name}"],
                capture_output=True, timeout=30).stdout
            try:
                text = blob.decode("utf-8")
            except UnicodeDecodeError:
                continue
            hits += scan_text(f"{rev[:12]}:{name}", text)
    return hits


def main(argv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    hits = scan_tree(root)
    if "--history" in argv:
        hits += scan_history(root)
    if hits:
        print("check_public_text: BANNED TEXT FOUND", file=sys.stderr)
        for h in hits:
            print(h, file=sys.stderr)
        return 1
    print("check_public_text: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
