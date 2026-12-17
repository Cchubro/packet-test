#!/usr/bin/env python3
"""Diff checker — Day 3-4 of belong.

Checks a diff against the scanner's knowledge layer (the ledger) and
emits ONE proof bundle (belong/proof-bundle/v1, kind=check): every flag
is claim -> evidence -> verdict, with evidence on both sides — the diff
hunk (file:line in the post-image) and the ledger (file:line / commit
in the existing project). No evidence, no flag: candidates below the
bar are suppressed and only counted, exactly as the scanner does.
Silence is a valid, complete output: "nothing proven wrong, N claims
proven".

Flags (mechanical only, precision over coverage):
- invented_function: an added call/import of a symbol that does not
  exist in the ledger, is not defined or bound in the changed file,
  and is not a builtin. Module-qualified form: `mod.func()` /
  `from mod import func` where mod is an internal module and func is
  not defined in it (duplicate names across modules are resolved
  per-module, never name-only).
- missing_import: an added bare call to a symbol that exists in the
  ledger in another module but is neither defined nor imported in the
  changed file — it will NameError; the ledger entry is the proof.
- bypassed_wrapper: (a) an added definition re-implementing a proven
  shared utility (same name, different file, utility has source
  callers); (b) an added direct call to a primitive (subprocess/os/
  shutil/...) in a file that already imports a proven utility wrapping
  that exact primitive.
- naming_break: an added def/class/module assignment violating a
  proven naming convention whose share is >= 90% (weaker conventions
  are suppressed, not flagged).
- layering_break: an added import that closes a mutual import cycle
  that did not exist without it; an added test file in a tests/ dir
  when sibling-of-source dominates at >= 90%.
- idiom_break: an added bare `except:` when specific-except dominates
  at >= 90%.

Boundary claims (boundary.py, Day 5-7) are a section of the same
bundle: changed functions are probed at empty/None/zero/negative/large
and at off-by-one edges from comparisons in the hunk, executed in
isolation. Proven boundary claims count toward completeness; unproven
ones (cannot run, or a generic boundary crash with no guard stating
intent) become must-confirm points and are never flags. Only an
explicit guard contradicted by execution is a boundary_violation flag.

Risk score derives from bundle completeness only:
    completeness = proven / (proven + flags + unproven)
    risk = 1 - completeness
No separate model. Must-confirm points (<= 5) are the unproven items:
changed files this checker cannot mechanically verify (non-Python,
unparseable post-image, dynamic dispatch). They are not flags.

With --packet, the bundle is sealed into a proof packet
(belong/proof-packet/v1, packet.py): the exact diff text, head ref,
and ledger used are embedded and digest-sealed, so a reviewer can
re-run the whole check from the packet alone (`belong verify
packet.json <repo>`) instead of trusting this output. A bare bundle
is flags + evidence; the packet is the proof.

Usage:
    belong check <repo-path> <diff-or-ref-range> [--knowledge k.json]
                 [--out bundle.json] [--md bundle.md] [--packet packet.json]
    diff-or-ref-range: a .diff/.patch file, '-' for stdin, a git ref
    (that commit vs its parent), A..B / A...B, WORKTREE (git diff
    HEAD), or STAGED. Exit 0 = silence, 1 = proven flags, 2 = usage.

Stdlib only. Read-only on the repo.
"""
import argparse
import ast
import builtins
import collections
import json
import re
import subprocess
import sys
import time
from pathlib import Path

from ..gitutil import run_git, valid_ref
from . import boundary, packet, scanner

VERSION = "0.2.0"
FLAG_SHARE_BAR = 0.90
PRIMITIVE_ROOTS = ("subprocess", "os", "shutil", "urllib", "requests")
BUILTINS = set(dir(builtins))


# ---------- diff acquisition / parsing ----------

def git(repo, *args, check=True):
    # Hardened: the repo's own .git/config/.gitattributes are
    # agent-writable and must not execute on the host (gitutil).
    r = run_git(repo, *args, timeout=120)
    if check and r.returncode != 0:
        raise SystemExit(f"git {' '.join(args)} failed: {r.stderr.strip()[:300]}")
    return r


def repo_prefix(repo):
    """Path of repo relative to its git toplevel ('' if toplevel/no git)."""
    r = git(repo, "rev-parse", "--show-toplevel", check=False)
    if r.returncode != 0:
        return None, ""
    top = Path(r.stdout.strip())
    try:
        rel = str(Path(repo).resolve().relative_to(top.resolve()))
    except ValueError:
        return top, ""
    return top, ("" if rel == "." else rel)


MAX_DIFF_BYTES = 16 * 1024 * 1024
MAX_UNTRACKED_BYTES = 2_000_000


def _untracked_diff(top, prefix):
    """Synthesize a new-file diff for every untracked (not ignored)
    file under the repo subtree. `git diff HEAD` never shows
    untracked files, so without this a brand-new file -- the exact
    shape of an agent adding a module -- is invisible to the claim
    leg. Binary/oversize/non-regular files get a header plus one
    marker line so they land in must-confirm instead of vanishing."""
    path_args = ["--", prefix] if prefix else ["--", "."]
    r = git(top, "ls-files", "--others", "--exclude-standard", "-z",
            *path_args, check=False)
    if r.returncode != 0:
        return ""
    chunks = []
    for rel_top in r.stdout.split("\0"):
        if not rel_top:
            continue
        rel = rel_top[len(prefix) + 1:] if prefix and \
            rel_top.startswith(prefix + "/") else rel_top
        full = Path(top) / rel_top
        # Marker line (ignored by parse_diff) so the checker -- and a
        # packet re-run from embedded diff text -- knows this file is
        # untracked and records it must-confirm deterministically.
        header = (f"# packet-test-untracked: {rel}\n"
                  f"diff --git a/{rel} b/{rel}\n"
                  f"--- /dev/null\n+++ b/{rel}\n")
        try:
            st = full.lstat()
        except OSError:
            continue
        import stat as _stat
        if not _stat.S_ISREG(st.st_mode) or st.st_size > MAX_UNTRACKED_BYTES:
            chunks.append(header + "@@ -0,0 +1 @@\n"
                          "+<untracked file not mechanically checked>\n")
            continue
        try:
            text = full.read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError):
            chunks.append(header + "@@ -0,0 +1 @@\n"
                          "+<untracked binary file not mechanically checked>\n")
            continue
        lines = text.splitlines()
        chunks.append(header + f"@@ -0,0 +1,{len(lines)} @@\n"
                      + "".join(f"+{line}\n" for line in lines))
    return "".join(chunks)


def acquire_diff(repo, spec):
    """Return (diff_text, head_ref_or_None, description)."""
    if spec == "-":
        text = sys.stdin.read(MAX_DIFF_BYTES + 1)
        if len(text) > MAX_DIFF_BYTES:
            raise SystemExit("stdin diff over 16MB cap")
        return text, None, "stdin diff"
    p = Path(spec).expanduser()
    if p.is_file() and not p.is_symlink():
        if p.stat().st_size > MAX_DIFF_BYTES:
            raise SystemExit(f"diff file {spec} over 16MB cap")
        return p.read_text(errors="replace"), None, f"diff file {spec}"
    top, prefix = repo_prefix(repo)
    if top is None:
        raise SystemExit(f"{spec!r} is not a diff file and {repo} is not in a git tree")
    path_args = ["--", prefix] if prefix else ["--", "."]
    if spec == "WORKTREE":
        diff = git(top, "diff", "HEAD", *path_args).stdout
        diff += _untracked_diff(top, prefix)
        return diff, None, "working tree vs HEAD (untracked included)"
    if spec == "STAGED":
        return git(top, "diff", "--cached", *path_args).stdout, None, "staged vs HEAD"
    if ".." in spec:
        parts = spec.split("...") if "..." in spec else spec.split("..")
        if len(parts) != 2 or not all(
                valid_ref(x) for x in parts if x):
            raise SystemExit(f"invalid ref range {spec!r}")
        head = parts[-1] or "HEAD"
        return git(top, "diff", "--end-of-options", spec,
                   *path_args).stdout, head, f"ref range {spec}"
    if not valid_ref(spec):
        raise SystemExit(f"invalid git ref {spec!r}")
    # single ref: that commit against its first parent
    return (git(top, "show", "--format=", "--end-of-options", spec,
                *path_args).stdout,
            spec, f"commit {spec} vs parent")


class FileDiff:
    def __init__(self, old, new):
        self.old, self.new = old, new
        self.added = {}      # new-file line no -> text
        self.removed = 0
        self.is_new = old == "/dev/null"
        self.is_deleted = new == "/dev/null"

    @property
    def path(self):
        return self.new if not self.is_deleted else self.old


def parse_diff(text, prefix=""):
    files, cur, new_line = [], None, None
    for raw in text.splitlines():
        if raw.startswith("diff --git "):
            cur, new_line = None, None
            continue
        if raw.startswith("--- "):
            old = raw[4:].strip().split("\t")[0]
            cur = FileDiff(old[2:] if old.startswith("a/") else old, None)
            continue
        if raw.startswith("+++ ") and cur is not None:
            new = raw[4:].strip().split("\t")[0]
            cur.new = new[2:] if new.startswith("b/") else new
            files.append(cur)
            continue
        m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@", raw)
        if m and cur is not None:
            new_line = int(m.group(1))
            continue
        if cur is None or new_line is None:
            continue
        if raw.startswith("+") and not raw.startswith("+++"):
            cur.added[new_line] = raw[1:]
            new_line += 1
        elif raw.startswith("-") and not raw.startswith("---"):
            cur.removed += 1
        elif raw.startswith("\\"):
            pass
        else:
            new_line += 1
    # normalize to repo-relative paths
    out = []
    for f in files:
        for attr in ("old", "new"):
            v = getattr(f, attr)
            if v and v != "/dev/null" and prefix and v.startswith(prefix + "/"):
                setattr(f, attr, v[len(prefix) + 1:])
        if prefix and f.path != "/dev/null" and not (
                f.path.startswith(prefix + "/") or "/" not in f.path):
            # path outside the repo subtree (shouldn't happen: diff was
            # pathspec-limited); keep it, it will count as unproven.
            pass
        out.append(f)
    return out


def post_image(repo, fd, head_ref):
    """Post-image text of a changed file, or None."""
    if fd.is_deleted:
        return None
    if head_ref and valid_ref(head_ref):
        top, prefix = repo_prefix(repo)
        if top is not None and ".." not in Path(fd.path).parts \
                and not Path(fd.path).is_absolute():
            full = f"{prefix}/{fd.path}" if prefix else fd.path
            r = git(top, "show", "--end-of-options",
                    f"{head_ref}:{full}", check=False)
            if r.returncode == 0:
                return r.stdout
    root = Path(repo).resolve()
    p = (root / fd.path).resolve()
    if p != root and root not in p.parents:
        return None  # citation escapes the repo: not read on the host
    raw = Path(repo) / fd.path
    if raw.is_symlink() or not p.is_file():
        return None
    if p.stat().st_size > scanner.MAX_FILE_BYTES:
        return None
    return p.read_text(errors="replace")


# ---------- ledger ----------

class Ledger:
    def __init__(self, knowledge):
        self.k = knowledge
        self.symbols = knowledge["index"]["symbols"]
        self.by_name = collections.defaultdict(list)
        self.module_defs = collections.defaultdict(dict)  # stem -> name -> symbol
        self.module_files = collections.defaultdict(set)  # stem -> files
        for s in self.symbols:
            self.by_name[s["name"]].append(s)
            if s["scope"] == "module" and s["file_kind"] == "source":
                stem = Path(s["evidence"]["file"]).stem
                self.module_defs[stem][s["name"]] = s
                self.module_files[stem].add(s["evidence"]["file"])
        self.utilities = {}  # name -> claim (proven shared utilities)
        for c in knowledge["claims"]:
            if c["kind"] == "shared_utility":
                self.utilities[c["id"][len("utility-"):]] = c
        self.naming = {}     # subject -> claim
        for c in knowledge["claims"]:
            if c["kind"] == "naming_convention":
                m = re.match(r"(.+?) use (\S+) \(", c["claim"])
                if m:
                    self.naming[m.group(1)] = (m.group(2), c)
        self.claims = {c["id"]: c for c in knowledge["claims"]}


def ev(rel, line, text, expect, role):
    return {"file": rel, "line": line, "text": text.strip()[:160],
            "expect": expect, "role": role}


def ledger_ev(claim, limit=2):
    return [{**e, "role": "ledger"} for e in claim["evidence"][:limit]]


# ---------- per-file analysis ----------

def bound_names(tree):
    bound = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            bound.add(node.name)
        elif isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bound.add(node.id)
        elif isinstance(node, ast.Import):
            for a in node.names:
                bound.add(a.asname or a.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            for a in node.names:
                bound.add(a.asname or a.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
    return bound


_ns_cache = {}
def module_namespace(repo, ledger, stem):
    """Names reachable as stem.<name>: definitions plus names the module
    itself imports (re-exports). Absence from definitions alone is not
    proof of invention."""
    key = (str(repo), stem)
    if key not in _ns_cache:
        names = set(ledger.module_defs.get(stem, ()))
        root = Path(repo).resolve()
        for rel in ledger.module_files.get(stem, ()):
            p = (root / rel).resolve()
            if root not in p.parents or (Path(repo) / rel).is_symlink():
                continue
            if p.is_file() and p.stat().st_size <= scanner.MAX_FILE_BYTES:
                try:
                    names |= bound_names(ast.parse(p.read_text(errors="replace")))
                except SyntaxError:
                    pass
        _ns_cache[key] = names
    return _ns_cache[key]


def import_graph(repo):
    """Current-tree internal import graph file -> {files}, plus per-file
    import-statement counts per target (for cycle pre-existence)."""
    root = Path(repo).resolve()
    files, _ = scanner.walk_repo(root)
    py = [scanner.PyFile(root, p) for p in files if p.suffix == ".py"]
    internal = {pf.module for pf in py if pf.kind != "fixture"}
    module_to_file = {}
    for pf in py:
        if pf.kind != "fixture":
            module_to_file.setdefault(pf.module, pf.rel)
    graph = collections.defaultdict(set)
    counts = collections.Counter()
    for pf in py:
        if pf.kind == "fixture":
            continue
        for imp in scanner.imports_of(pf, internal):
            if imp["kind"] == "internal":
                target = module_to_file.get(imp["module"].split(".")[0])
                if target and target != pf.rel:
                    graph[pf.rel].add(target)
                    counts[(pf.rel, target)] += 1
    return graph, counts, module_to_file


def reaches(graph, src, dst, banned_edge=None):
    seen, stack = set(), [src]
    while stack:
        cur = stack.pop()
        if cur == dst:
            return True
        if cur in seen:
            continue
        seen.add(cur)
        for nxt in graph.get(cur, ()):
            if banned_edge and (cur, nxt) == banned_edge:
                continue
            stack.append(nxt)
    return False


# ---------- the check ----------

def check(repo, spec, knowledge=None, run_boundary=True, _diff=None):
    """Check a diff against the ledger; returns the proof bundle.
    _diff=(diff_text, head_ref, desc) injects an already-acquired
    diff — the proof-packet re-run path, where the diff comes from
    the packet's embedded inputs, not from the repo."""
    bundle, _, _, _ = _check(repo, spec, knowledge, run_boundary, _diff)
    return bundle


def check_packet(repo, spec, knowledge=None, run_boundary=True):
    """Check, then seal bundle + exact inputs into a proof packet."""
    bundle, diff_text, head_ref, knowledge = _check(
        repo, spec, knowledge, run_boundary, None)
    import hashlib
    inputs = {
        "kind": "check",
        "diff_spec": spec,
        "diff_text": diff_text,
        "diff_sha256": hashlib.sha256(diff_text.encode()).hexdigest(),
        "head_ref": head_ref,
        "boundary": run_boundary,
        "knowledge": knowledge,
    }
    return packet.build_packet(bundle, inputs)


def _check(repo, spec, knowledge, run_boundary, _diff):
    t0 = time.perf_counter()
    repo = Path(repo).expanduser().resolve()
    supplied = knowledge is not None
    if knowledge is None:
        knowledge = scanner.scan(repo)
    ledger = Ledger(knowledge)
    _, prefix = repo_prefix(repo)
    if _diff is not None:
        diff_text, head_ref, desc = _diff
    else:
        diff_text, head_ref, desc = acquire_diff(repo, spec)
    fds = parse_diff(diff_text, prefix)
    _graph_cache = []
    def graph_parts():
        if not _graph_cache:
            _graph_cache.append(import_graph(repo))
        return _graph_cache[0]

    flags, suppressed = [], collections.Counter()
    boundary_files = []
    proven = 0
    unproven = []  # must-confirm candidates (mechanical, not flags)

    def flag(kind, claim, evidence, basis, ledger_entries=None):
        flags.append({
            "id": f"{kind}-{len(flags) + 1}", "kind": kind, "claim": claim,
            "evidence": evidence,
            "verdict": {"status": "proven_violation", "basis": basis},
            "ledger": ledger_entries or [],
        })

    for fd in fds:
        rel = fd.path
        if fd.is_deleted:
            continue
        if not rel.endswith(".py") or scanner.classify(Path(rel).parts, Path(rel).name) == "fixture":
            if fd.added:
                unproven.append(f"{rel}: changed file is not Python source "
                                f"({len(fd.added)} added lines) — not mechanically checked")
            continue
        if any(line.startswith("<untracked ")
               and line.endswith("not mechanically checked>")
               for line in fd.added.values()):
            unproven.append(f"{rel}: untracked file is binary, oversize, "
                            "or non-regular — not mechanically checked")
            continue
        text = post_image(repo, fd, head_ref)
        if text is None:
            unproven.append(f"{rel}: post-image unavailable — not checked")
            continue
        lines = text.splitlines()
        try:
            tree = ast.parse(text)
        except SyntaxError as e:
            unproven.append(f"{rel}: post-image does not parse ({e.msg} line {e.lineno})")
            continue
        added = set(fd.added)
        if scanner.classify(Path(rel).parts, Path(rel).name) == "source":
            boundary_files.append((rel, text, added))
        top_level_ids = {id(n) for n in tree.body}
        bound = bound_names(tree)
        bindings = {}  # local name -> (module_stem, original or None)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    bindings[a.asname or a.name.split(".")[0]] = (a.name.split(".")[0], None)
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    bindings[a.asname or a.name] = (node.module.split(".")[0], a.name)

        def dev(line, expect):
            return ev(rel, line, lines[line - 1] if 1 <= line <= len(lines) else "",
                      expect, "diff")

        # test-layout break: new test file in tests/ vs sibling dominance
        kind = scanner.classify(Path(rel).parts, Path(rel).name)
        if fd.is_new and kind == "test" and "tests" in Path(rel).parts[:-1]:
            c = ledger.claims.get("test-layout")
            share = c["verdict"].get("share", 0) if c else 0
            if c and share >= FLAG_SHARE_BAR and "sibling_of_source" in c["claim"]:
                flag("layering_break",
                     f"new test file {rel} sits in a tests/ directory; the ledger "
                     f"says: {c['claim']}",
                     [dev(1, "")] + ledger_ev(c),
                     f"test-layout convention share {share:.0%} >= {FLAG_SHARE_BAR:.0%} flag bar",
                     c.get("ledger", []))
            else:
                suppressed["test_layout_below_flag_bar"] += 1

        for node in ast.walk(tree):
            # ---- added definitions: naming + reimplementation ----
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) \
                    and node.lineno in added:
                is_class = isinstance(node, ast.ClassDef)
                subject = "classes" if is_class else "functions"
                pat_name, claim = ledger.naming.get(subject, (None, None))
                pattern = scanner.PASCAL if is_class else scanner.SNAKE
                dunder = node.name.startswith("__") and node.name.endswith("__")
                if claim and not dunder and kind == "source":
                    if pattern.match(node.name):
                        proven += 1
                    elif claim["verdict"].get("share", 0) >= FLAG_SHARE_BAR:
                        flag("naming_break",
                             f"{subject[:-1]} {node.name} ({rel}:{node.lineno}) breaks "
                             f"the proven convention: {claim['claim']}",
                             [dev(node.lineno, node.name)] + ledger_ev(claim),
                             f"convention share {claim['verdict']['share']:.0%} >= "
                             f"{FLAG_SHARE_BAR:.0%} flag bar; name does not match {pat_name}",
                             claim.get("ledger", []))
                    else:
                        suppressed["naming_below_flag_bar"] += 1
                # reimplementation of a proven shared utility
                util = ledger.utilities.get(node.name)
                if util is not None and not is_class:
                    def_file = util["evidence"][0]["file"]
                    if def_file != rel:
                        sym = next((x for x in ledger.by_name[node.name]
                                    if x["evidence"]["file"] == def_file
                                    and x["scope"] == "module"), None)
                        new_args = [a.arg for a in node.args.args]
                        old_args = sym["args"] if sym else []
                        same_sig = new_args == old_args
                        flag("bypassed_wrapper",
                             f"{node.name} ({rel}:{node.lineno}) "
                             + ("re-implements" if same_sig else
                                "duplicates the name of")
                             + f" a proven shared utility: {util['claim']} "
                             f"Signatures: new ({', '.join(new_args)}) vs ledger "
                             f"({', '.join(old_args)}).",
                             [dev(node.lineno, node.name)] + ledger_ev(util),
                             "same name as a utility with import-resolved source "
                             "callers, defined in a different file"
                             + ("" if same_sig else
                                "; signatures differ, so this is a name collision "
                                "shadowing the utility, not proven reimplementation"),
                             util.get("ledger", []))
                    else:
                        proven += 1
                elif not is_class and node.name in ledger.by_name and \
                        any(s["scope"] == "module" and s["evidence"]["file"] != rel
                            for s in ledger.by_name[node.name]):
                    suppressed["duplicate_def_not_proven_utility"] += 1

            # ---- added module assignments: naming ----
            elif isinstance(node, ast.Assign) and node.lineno in added and \
                    id(node) in top_level_ids:
                pat_name, claim = ledger.naming.get("module-level assignments", (None, None))
                for t in node.targets:
                    if isinstance(t, ast.Name) and claim and kind == "source":
                        if scanner.UPPER.match(t.id):
                            proven += 1
                        elif claim["verdict"].get("share", 0) >= FLAG_SHARE_BAR:
                            flag("naming_break",
                                 f"module assignment {t.id} ({rel}:{node.lineno}) breaks "
                                 f"the proven convention: {claim['claim']}",
                                 [dev(node.lineno, t.id)] + ledger_ev(claim),
                                 f"convention share {claim['verdict']['share']:.0%} >= "
                                 f"{FLAG_SHARE_BAR:.0%} flag bar",
                                 claim.get("ledger", []))
                        else:
                            suppressed["naming_below_flag_bar"] += 1

            # ---- added imports: invented import + new cycle ----
            elif isinstance(node, (ast.Import, ast.ImportFrom)) and node.lineno in added:
                if isinstance(node, ast.ImportFrom) and node.module:
                    stem = node.module.split(".")[0]
                    if stem in ledger.module_defs:
                        for a in node.names:
                            if a.name == "*":
                                suppressed["star_import_unresolvable"] += 1
                            elif a.name in module_namespace(repo, ledger, stem):
                                proven += 1
                            elif a.name in ledger.module_files or \
                                    any(Path(f).stem == a.name
                                        for f in ledger.module_files.get(stem, ())):
                                proven += 1  # submodule import
                            else:
                                flag("invented_function",
                                     f"from {node.module} import {a.name} "
                                     f"({rel}:{node.lineno}): {a.name} is not defined in "
                                     f"internal module {stem} "
                                     f"({', '.join(sorted(ledger.module_files[stem]))})",
                                     [dev(node.lineno, a.name)] +
                                     [ev(sorted(ledger.module_files[stem])[0], 1, "", "", "ledger")],
                                     f"module-qualified lookup: {a.name} is neither defined "
                                     f"nor imported (re-exported) in {stem}")
                # cycle: added edge rel -> target closing a loop
                mods = []
                if isinstance(node, ast.Import):
                    mods = [a.name.split(".")[0] for a in node.names]
                elif node.module:
                    mods = [node.module.split(".")[0]]
                graph, edge_counts, module_to_file = graph_parts()
                for stem in mods:
                    target = module_to_file.get(stem)
                    if not target or target == rel:
                        continue
                    if edge_counts.get((rel, target), 0) > 1:
                        suppressed["cycle_edge_preexisting"] += 1
                    elif reaches(graph, target, rel, banned_edge=(rel, target)):
                        cyc = ledger.claims.get("layering-cycle")
                        flag("layering_break",
                             f"import of {stem} ({rel}:{node.lineno}"
                             + ("" if id(node) in top_level_ids else ", function-local")
                             + f") closes a mutual import cycle: "
                             f"{rel} -> {target} -> ... -> {rel}",
                             [dev(node.lineno, stem)],
                             "reverse path exists in the current import graph "
                             "without this edge; this import is the closing edge",
                             cyc.get("ledger", []) if cyc else [])
                    else:
                        proven += 1

            # ---- added bare except ----
            elif isinstance(node, ast.ExceptHandler) and node.type is None \
                    and node.lineno in added:
                c = ledger.claims.get("idiom-error-handling")
                share = c["verdict"].get("share", 0) if c else 0
                if c and share >= FLAG_SHARE_BAR and "except_specific" in c["claim"]:
                    flag("idiom_break",
                         f"bare except ({rel}:{node.lineno}) breaks the proven idiom: "
                         f"{c['claim']}",
                         [dev(node.lineno, "except")] + ledger_ev(c),
                         f"specific-except share {share:.0%} >= {FLAG_SHARE_BAR:.0%} flag bar",
                         c.get("ledger", []))
                else:
                    suppressed["bare_except_below_flag_bar"] += 1

            # ---- added calls ----
            elif isinstance(node, ast.Call) and node.lineno in added:
                name = scanner.dotted(node.func)
                if name is None:
                    if isinstance(node.func, ast.Name) and node.func.id in ("getattr", "eval", "exec"):
                        unproven.append(f"{rel}:{node.lineno}: dynamic dispatch "
                                        f"({node.func.id}) — target not mechanically resolvable")
                    continue
                parts = name.split(".")
                if len(parts) == 1:
                    leaf = parts[0]
                    if leaf in BUILTINS or leaf in bound:
                        proven += 1
                    elif leaf in ledger.by_name:
                        sym = next((s for s in ledger.by_name[leaf]
                                    if s["scope"] == "module"
                                    and s["file_kind"] == "source"), None)
                        if sym is not None:
                            flag("missing_import",
                                 f"{leaf}() called at {rel}:{node.lineno} is not defined "
                                 f"or imported in {rel}; it exists in the ledger at "
                                 f"{sym['evidence']['file']}:{sym['evidence']['line']}",
                                 [dev(node.lineno, leaf),
                                  {**sym["evidence"], "role": "ledger"}],
                                 "bare name is unbound in the changed file (no def, "
                                 "import, assignment, or parameter) and resolves in "
                                 "the ledger to another module")
                        else:
                            suppressed["call_resolves_only_to_nested_or_test_symbol"] += 1
                    else:
                        flag("invented_function",
                             f"{leaf}() called at {rel}:{node.lineno} does not exist: "
                             f"not defined or imported in {rel}, not a builtin, and "
                             f"absent from the ledger's {len(ledger.symbols)} indexed symbols",
                             [dev(node.lineno, leaf)],
                             "absence from the symbol index is the signal; the call "
                             "site is the evidence")
                else:
                    root, leaf = parts[0], parts[-1]
                    # internal module attribute call: mod.func() (possibly via alias)
                    stem = None
                    if root in bindings and bindings[root][1] is None:
                        stem = bindings[root][0]
                    elif root in ledger.module_defs:
                        stem = root
                    if stem is not None and stem in ledger.module_defs and len(parts) == 2:
                        if leaf in module_namespace(repo, ledger, stem):
                            proven += 1
                        else:
                            flag("invented_function",
                                 f"{name}() called at {rel}:{node.lineno}: {leaf} is not "
                                 f"defined in internal module {stem} "
                                 f"({', '.join(sorted(ledger.module_files[stem]))})",
                                 [dev(node.lineno, leaf)] +
                                 [ev(sorted(ledger.module_files[stem])[0], 1, "", "", "ledger")],
                                 f"module-qualified lookup: {leaf} is neither defined "
                                 f"nor imported (re-exported) in {stem}")
                        continue
                    # direct primitive call bypassing an imported wrapper
                    if root in PRIMITIVE_ROOTS:
                        wrapper = None
                        for local, (mod, orig) in bindings.items():
                            if orig and orig in ledger.utilities:
                                claim = ledger.utilities[orig]
                                if f"wraps" in claim["claim"] and name in claim["claim"]:
                                    wrapper = (orig, claim)
                                    break
                        if wrapper:
                            orig, claim = wrapper
                            flag("bypassed_wrapper",
                                 f"{name}() called directly at {rel}:{node.lineno} while "
                                 f"{rel} already imports {orig}, the proven utility "
                                 f"wrapping it: {claim['claim']}",
                                 [dev(node.lineno, leaf)] + ledger_ev(claim),
                                 "the file already depends on the wrapper; the direct "
                                 "primitive call bypasses it",
                                 claim.get("ledger", []))
                        else:
                            suppressed["primitive_call_no_imported_wrapper"] += 1
                    else:
                        suppressed["attribute_call_unresolved_module"] += 1

    for line in diff_text.splitlines():
        if line.startswith("# packet-test-untracked: "):
            rel = line.split(": ", 1)[1]
            if not any(u.startswith(f"{rel}:") for u in unproven):
                unproven.append(
                    f"{rel}: untracked file — read by the claim leg, "
                    "but the ledger has no history for it; stage or "
                    "commit it for a holding packet")
    if run_boundary:
        bnd = boundary.analyze(boundary_files)
    else:
        bnd = {"version": boundary.VERSION, "summary": "boundary probing disabled",
               "functions": [], "proven_claims": 0, "unproven_claims": 0,
               "flags": [], "must_confirm": [],
               "suppressed": {"count": 0, "by_gate": {}}, "seconds": 0,
               "method": "disabled by --no-boundary"}
    flags.extend(bnd["flags"])
    proven += bnd["proven_claims"]
    suppressed.update(bnd["suppressed"]["by_gate"])
    unproven_claims = len(unproven) + bnd["unproven_claims"]
    unproven = unproven + bnd["must_confirm"]

    elapsed = time.perf_counter() - t0
    unproven_n = unproven_claims
    denom = proven + len(flags) + unproven_n
    completeness = proven / denom if (proven + len(flags)) else None
    summary = (f"nothing proven wrong, {proven} claims proven"
               if not flags else
               f"{len(flags)} proven violation(s), {proven} claims proven")
    import hashlib
    bundle = {
        "schema": "belong/proof-bundle/v1",
        "kind": "check",
        "checker_version": VERSION,
        "root": ".",  # repo-relative: bundles are shared, host paths are not
        "diff": desc,
        "inputs": {"diff_spec": spec,
                   "diff_sha256": hashlib.sha256(
                       diff_text.encode()).hexdigest(),
                   "head_ref": head_ref,
                   "boundary": run_boundary,
                   "note": "the proof packet (--packet) embeds the "
                           "diff text and ledger themselves; this "
                           "bundle records only their identity"},
        "summary": summary,
        "claims": flags,
        "proven_claims": proven,
        "unproven_claims": unproven_n,
        "suppressed": {"count": sum(suppressed.values()),
                       "by_gate": dict(suppressed),
                       "note": "candidates below the evidence bar are not emitted; "
                               "the count is the feature (silence is scarcity)"},
        "risk": {"score": round(1 - completeness, 3) if completeness is not None else None,
                 "completeness": round(completeness, 3) if completeness is not None else None,
                 "formula": "risk = 1 - proven/(proven + flags + unproven); "
                            "derived from bundle completeness, no separate model"
                            + ("" if completeness is not None else
                               "; undefined here: no mechanically checkable claims in diff")},
        "boundary": {k: v for k, v in bnd.items()
                     if k not in ("flags", "must_confirm")},
        "must_confirm": unproven[:5],
        "must_confirm_total": len(unproven),
        "ledger_basis": f"{len(ledger.claims)} proven claims, {len(ledger.symbols)} "
                        f"indexed symbols from the current tree scan"
                        + (" (supplied knowledge file)" if supplied else ""),
        "check_seconds": round(elapsed, 3),
    }
    return bundle, diff_text, head_ref, knowledge


def render_md(b):
    L = [f"# Proof bundle (check) — {b['root']}", "",
         f"belong checker v{b['checker_version']} · schema {b['schema']} · "
         f"diff: {b['diff']} · claim → evidence → verdict.", "",
         f"## {b['summary']}",
         f"- Suppressed below the evidence bar: {b['suppressed']['count']} "
         f"{b['suppressed']['by_gate']}",
         f"- Risk {b['risk']['score']} (completeness {b['risk']['completeness']}; "
         f"{b['risk']['formula']})",
         f"- Ledger: {b['ledger_basis']} · checked in {b['check_seconds']}s", ""]
    for c in b["claims"]:
        L.append(f"### [{c['kind']}] {c['claim']}")
        for e in c["evidence"]:
            L.append(f"- {e.get('role', 'evidence')} `{e['file']}:{e['line']}` — {e['text']}")
        for ent in c["ledger"]:
            L.append(f"- ledger commit `{ent['commit']}` {ent['date']} {ent['subject']} ({ent['file']})")
        L.append(f"- verdict: **{c['verdict']['status']}** — {c['verdict']['basis']}")
        L.append("")
    bnd = b.get("boundary")
    if bnd:
        L.append("## Boundary claims (changed functions, executed)")
        L.append(f"- {bnd['summary']} · {bnd['seconds']}s · {bnd['method']}")
        for fn in bnd["functions"]:
            L.append(f"### {fn['function']}() — {fn['file']}:{fn['line']} "
                     f"({fn['proven']} proven, {fn['unproven']} unproven)")
            if "baseline" in fn:
                L.append(f"- baseline `{fn['baseline']['call']}` "
                         f"{fn['baseline']['outcome']}")
            for c in fn["claims"]:
                L.append(f"- [{c['verdict']['status']}] {c['claim']}")
                L.append(f"  - basis: {c['verdict']['basis']}")
        L.append("")
    if b["must_confirm"]:
        L.append(f"## Must-confirm (unproven, {b['must_confirm_total']} total, showing "
                 f"{len(b['must_confirm'])})")
        for m in b["must_confirm"]:
            L.append(f"- {m}")
    return "\n".join(L) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description="belong check — diff vs ledger")
    ap.add_argument("repo")
    ap.add_argument("diff", help="diff file, '-', git ref, A..B, WORKTREE, or STAGED")
    ap.add_argument("--knowledge", help="reuse a scanner knowledge JSON instead of scanning")
    ap.add_argument("--out", help="write bundle JSON here")
    ap.add_argument("--md", help="write markdown view here")
    ap.add_argument("--no-boundary", action="store_true",
                    help="skip boundary-test generation for changed hunks")
    ap.add_argument("--packet", help="write the proof packet here: bundle "
                    "+ embedded diff/ledger, digest-sealed, re-runnable "
                    "with `packet-test belong verify <packet> <repo>`")
    args = ap.parse_args(argv)
    knowledge = None
    if args.knowledge:
        if Path(args.knowledge).stat().st_size > 64 * 1024 * 1024:
            print("belong check: knowledge file over 64MB cap",
                  file=sys.stderr)
            return 2
        knowledge = json.loads(Path(args.knowledge).read_text())
    if args.packet:
        p = check_packet(args.repo, args.diff, knowledge,
                         run_boundary=not args.no_boundary)
        b = p["bundle"]
        Path(args.packet).write_text(
            json.dumps(p, indent=1, ensure_ascii=False))
        print(f"wrote {args.packet} (proof packet, digest "
              f"{p['digest'][:16]}…; verify with: packet-test belong verify "
              f"{args.packet} {args.repo})")
    else:
        b = check(args.repo, args.diff, knowledge,
                  run_boundary=not args.no_boundary)
    if args.out:
        Path(args.out).write_text(json.dumps(b, indent=1, ensure_ascii=False))
        print(f"wrote {args.out}")
    if args.md:
        Path(args.md).write_text(render_md(b))
        print(f"wrote {args.md}")
    if not args.out and not args.md and not args.packet:
        print(render_md(b))
    else:
        print(f"{b['summary']} · suppressed={b['suppressed']['count']} "
              f"{b['suppressed']['by_gate']} · risk={b['risk']['score']} · "
              f"must_confirm={b['must_confirm_total']} · {b['check_seconds']}s")
        for c in b["claims"]:
            print(f"  FLAG [{c['kind']}] {c['claim']}")
    return 1 if b["claims"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
