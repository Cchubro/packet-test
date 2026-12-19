#!/usr/bin/env python3
"""Pre-push mechanical check: no internal process wording, host paths,
identity disclosure, or secret shapes in this repo's public text.

Scans tracked + untracked-not-ignored files and the staged index.
With --history it also scans every blob reachable from all refs,
every commit message, and author/committer identities. With
--push-range it reads git pre-push stdin lines and scans exactly
the blobs/messages being pushed. Exit 1 on any hit, 2 when a leg
cannot run (git failure, unreadable names list): fail-closed,
never clean-by-accident.

    python3 tools/check_public_text.py [--history] [--push-range]
        [--private-names PATH] [--require-private-names]
        [--waive-binary PATH ...]

Private names: --private-names PATH (or env
CHECK_PUBLIC_TEXT_PRIVATE_NAMES) loads a one-name-per-line list;
matching is case-insensitive with separator folding, hits report
file:line and leg only, never the name or the line. A configured
list that is missing/empty/unreadable is exit 2. The repo hook
passes --require-private-names with the maintainer's list path, so
a push from the maintainer machine cannot skip the leg.

Binary/non-UTF-8 files are hits (binary-unscanned), never skipped;
--waive-binary PATH waives one exact path, printed and counted.
Patterns are assembled from fragments so this file does not match
itself; it is scanned like every other file (no basename exemption).
"""
import hashlib
import os
import re
import time
import subprocess
import sys
import unicodedata

_FRAGMENTS = [
    ("pre", "-generated"), ("outside ", "sessions"),
    ("posting ", "session"), ("outside the ", "posting"),
    ("/home/", "hatch"), ("main", "-chat"), ("ops ", "page"),
    ("~/", "workspace"), ("plan ", "day"), ("midday ", "session"),
    ("late-afternoon ", "session"), ("shipping ", "session"),
    ("TOOLS", ".md"), ("daily", "-log"), ("cap", "-blocked"),
    ("fix-post", "-owed"),
    # Identity: real name / AI-operation wording.
    ("luc", "as"), ("van", "ce"), ("ai-", "operated"),
    ("operated by", " ai"), ("ai ", "operates this"),
    ("run by", " an ai"), ("run by", " ai"), ("as an ", "ai"),
    ("i am an ", "ai"), ("i am a ", "bot"), ("ai-", "run account"),
    ("sub", "agent"), ("custom", ".github"), ("gma", "il.com"),
    ("written by", " an ai"), ("my oper", "ator"),
]
PATTERNS = [re.compile(re.escape(a + b), re.IGNORECASE)
            for a, b in _FRAGMENTS]
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    # Digit+letter required: planted fake keys in examples are
    # lowercase word strings; real keys are not.
    re.compile(r"\bsk-(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])"
               r"[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"(?i)\bbearer\s+(?=[A-Za-z0-9._-]*\d)"
               r"(?=[A-Za-z0-9._-]*[A-Za-z])[A-Za-z0-9._-]{20,}"),
]
ZERO_SHA = "0" * 40


class ScanError(Exception):
    pass


def git(root, *args, binary=False):
    r = subprocess.run(["git", "-C", root, *args],
                       capture_output=True, timeout=120)
    if r.returncode != 0:
        raise ScanError(
            f"git {' '.join(args[:3])} failed rc={r.returncode}: "
            f"{r.stderr.decode(errors='replace').strip()[:200]}")
    return r.stdout if binary else r.stdout.decode(
        "utf-8", errors="replace")


def _fold(text):
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text
                   if unicodedata.category(c) != "Cf")
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


class Scanner:
    def __init__(self, private_names=(), waived=()):
        self.hits = []
        self.waived_hits = []
        self.waived = set(waived)
        self.names = [(_fold(n), n) for n in private_names if _fold(n)]

    def scan_bytes(self, label, raw, path_for_waiver=None):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            if path_for_waiver in self.waived:
                self.waived_hits.append(f"{label}: binary waived")
            else:
                self.hits.append(f"{label}: binary-unscanned")
            return
        self.scan_text(label, text)

    def scan_text(self, label, text):
        folded = _fold(text)
        for folded_name, _ in self.names:
            if folded_name and folded_name in folded:
                self.hits.append(f"{label}: private-name leg")
                break
        for i, line in enumerate(text.splitlines(), 1):
            for pat in PATTERNS:
                if pat.search(line):
                    self.hits.append(f"{label}:{i}: banned-text leg")
                    break
            else:
                for pat in SECRET_PATTERNS:
                    if pat.search(line):
                        self.hits.append(f"{label}:{i}: secret-shape leg")
                        break

    def scan_filename(self, label, name):
        folded = _fold(name)
        if any(fn and fn in folded for fn, _ in self.names):
            self.hits.append(f"{label}: private-name in filename")


NAMES_MAX_AGE_DAYS = 7  # maintainer weekly re-count cadence


def private_names_meta(path):
    """Provenance without names: count/age_days/sha256/stale."""
    try:
        with open(path, "rb") as f:
            raw = f.read()
        age = (time.time() - os.path.getmtime(path)) / 86400.0
    except OSError:
        return None
    names = load_private_names(path)
    return {"count": len(names), "age_days": round(age, 3),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "stale": bool(age > NAMES_MAX_AGE_DAYS or age < -1)}


def load_private_names(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            names = [ln.strip() for ln in f]
    except OSError as e:
        raise ScanError(f"private-names list unreadable: {e}")
    names = [n for n in names if n and not n.startswith("#")]
    if not names:
        raise ScanError("private-names list is empty")
    if any(any(c.isspace() or ord(c) < 0x20 for c in n) for n in names):
        raise ScanError("private-names list has a malformed entry")
    return names


def scan_tree(root, sc):
    out = git(root, "ls-files", "--cached", "--others",
              "--exclude-standard", "-z")
    for rel in out.split("\0"):
        if not rel:
            continue
        sc.scan_filename(rel, rel)
        path = os.path.join(root, rel)
        if os.path.islink(path) or not os.path.isfile(path):
            continue
        try:
            with open(path, "rb") as f:
                raw = f.read()
        except OSError:
            sc.hits.append(f"{rel}: unreadable")
            continue
        sc.scan_bytes(rel, raw, path_for_waiver=rel)


def scan_staged(root, sc):
    out = git(root, "ls-files", "--stage", "-z")
    for entry in out.split("\0"):
        if not entry or "\t" not in entry:
            continue
        meta, rel = entry.split("\t", 1)
        parts = meta.split()
        if len(parts) < 2:
            continue
        mode, sha = parts[0], parts[1]
        if mode == "160000":
            continue  # submodule gitlink, no blob here
        raw = git(root, "cat-file", "blob", sha, binary=True)
        sc.scan_filename(f"staged:{rel}", rel)
        sc.scan_bytes(f"staged:{rel}", raw, path_for_waiver=rel)


def scan_rev(root, sc, rev):
    msg = git(root, "log", "-1", "--format=%B%n%an <%ae>%n%cn <%ce>", rev)
    sc.scan_text(f"{rev[:12]} (message+identity)", msg)
    names = git(root, "ls-tree", "-r", "--name-only", "-z", rev)
    for name in names.split("\0"):
        if not name:
            continue
        sc.scan_filename(f"{rev[:12]}:{name}", name)
        raw = git(root, "show", f"{rev}:{name}", binary=True)
        sc.scan_bytes(f"{rev[:12]}:{name}", raw, path_for_waiver=name)


def scan_history(root, sc):
    revs = git(root, "rev-list", "--all").split()
    for rev in revs:
        scan_rev(root, sc, rev)
    # Annotated tag messages/taggers.
    tags = git(root, "for-each-ref", "--format=%(refname) %(objecttype) "
               "%(objectname)", "refs/tags").splitlines()
    for line in tags:
        parts = line.split()
        if len(parts) == 3 and parts[1] == "tag":
            text = git(root, "for-each-ref",
                       "--format=%(contents)%n%(taggername) "
                       "%(taggeremail)", parts[0])
            sc.scan_text(f"{parts[0]} (tag message+tagger)", text)


def scan_push_range(root, sc, stdin_text):
    """git pre-push stdin: local_ref local_sha remote_ref remote_sha"""
    saw = False
    for line in stdin_text.splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        saw = True
        _lref, lsha, _rref, rsha = parts
        if lsha == ZERO_SHA:
            continue  # deletion push, nothing to scan
        if rsha == ZERO_SHA:
            revs = git(root, "rev-list", lsha).split()
        else:
            revs = git(root, "rev-list", f"{rsha}..{lsha}").split()
        for rev in revs:
            scan_rev(root, sc, rev)
    if not saw:
        raise ScanError("--push-range: no pre-push lines on stdin")


def main(argv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    waived, names_path, require = [], None, False
    args = list(argv)
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--waive-binary" and i + 1 < len(args):
            waived.append(args[i + 1]); i += 2
        elif a == "--private-names" and i + 1 < len(args):
            names_path = args[i + 1]; i += 2
        elif a == "--require-private-names":
            require = True; i += 1
        elif a in ("--history", "--push-range"):
            i += 1
        else:
            print(f"check_public_text: unknown arg {a}", file=sys.stderr)
            return 2
    names_path = names_path or os.environ.get(
        "CHECK_PUBLIC_TEXT_PRIVATE_NAMES")
    if require and not names_path:
        print("check_public_text: --require-private-names but no "
              "--private-names path or env set", file=sys.stderr)
        return 2
    try:
        names = load_private_names(names_path) if names_path else []
        if names_path:
            meta = private_names_meta(names_path)
            if meta and meta["stale"]:
                raise ScanError(
                    "private-names list stale "
                    f"(age_days={meta['age_days']} "
                    f"count={meta['count']} "
                    f"sha256={meta['sha256'][:12]}); "
                    "re-count/regenerate before pushing")
            if meta:
                print(f"check_public_text: private-names "
                      f"count={meta['count']} "
                      f"age_days={meta['age_days']} "
                      f"sha256={meta['sha256'][:12]}")
        sc = Scanner(names, waived)
        scan_tree(root, sc)
        scan_staged(root, sc)
        if "--history" in args:
            scan_history(root, sc)
        if "--push-range" in args:
            scan_push_range(root, sc, sys.stdin.read())
    except ScanError as e:
        print(f"check_public_text: FAIL-CLOSED {e}", file=sys.stderr)
        return 2
    for w in sc.waived_hits:
        print(f"WAIVED {w}")
    if sc.hits:
        print("check_public_text: BANNED TEXT FOUND", file=sys.stderr)
        for h in sc.hits:
            print(h, file=sys.stderr)
        return 1
    print("check_public_text: clean"
          + (f" ({len(sc.waived_hits)} binary waiver(s))"
             if sc.waived_hits else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
