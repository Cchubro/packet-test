#!/usr/bin/env python3
"""Repo scanner — Day 1-2 of the AI code verification tool.

Extracts a project's conventions into a queryable knowledge layer.
Rule (SPEC.md): evidence, not opinions. Every emitted convention,
utility, and idiom carries file:line citations a human can open and
confirm in seconds. A claim with no citation is not emitted.

Usage:
    python3 scanner.py scan <repo-path> [--out knowledge.json] [--md knowledge.md]
                                        [--packet packet.json]
    python3 scanner.py exists <knowledge.json> <symbol> [symbol...]
    python3 scanner.py check <repo-path> <diff-or-ref-range> [--packet packet.json]
    python3 scanner.py verify <packet-or-bundle-or-knowledge.json> <repo-path>
                              [--sample N] [--no-rerun]

Output is a proof bundle (protocol, changes rarely): every emitted
item is claim -> evidence -> verdict. With --packet the bundle is
sealed with its exact inputs into a proof packet (packet.py) that a
reviewer re-runs to verify — digest, every citation, consistency,
and full re-execution from the embedded inputs — instead of trusting
the output. JSON is the bundle; markdown renders the same bundle for
humans. Silence is scarcity: candidates below the evidence bar are
NOT emitted; only their count is reported.

Stdlib only. Python files get deep AST analysis; other languages are
inventoried (counted) but not convention-mined in v0 — stated in output.
"""
import argparse
import ast
import collections
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from ..gitutil import run_git

VERSION = "0.3.0"
SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", "target", "dist", "build",
    ".venv", "venv", ".tox", ".mypy_cache", ".pytest_cache", "vendor",
    ".next", "coverage", "htmlcov", ".idea", ".vscode",
}
FIXTURE_DIRS = {"fixtures", "fixture", "testdata", "test_data", "snapshots"}
MAX_FILE_BYTES = 2_000_000
DECISION_WORDS = re.compile(
    r"\b(decid|decision|because|instead|revert|migrat|deprecat|convention|"
    r"policy|ban|forbid|require|must|never|always|rule)\b", re.I)
SNAKE = re.compile(r"^_?[a-z][a-z0-9_]*$")
PASCAL = re.compile(r"^_?[A-Z][A-Za-z0-9]*$")
UPPER = re.compile(r"^_?[A-Z][A-Z0-9_]*$")


def evidence(rel, line_no, lines, expect):
    text = lines[line_no - 1].strip()[:160] if 1 <= line_no <= len(lines) else ""
    return {"file": rel, "line": line_no, "text": text, "expect": expect}


def classify(rel_parts, name):
    if any(p in FIXTURE_DIRS for p in rel_parts[:-1]):
        return "fixture"
    if name.startswith("test_") or name.endswith("_test.py") or "tests" in rel_parts[:-1] or "test" in rel_parts[:-1]:
        return "test"
    return "source"


def walk_repo(root):
    """Return (files, excluded_nested_repos). Nested git repos are other
    people's code (clones/submodules) — mining them would attribute their
    conventions to this project, so they are excluded and reported."""
    files, excluded = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        dp = Path(dirpath)
        rel = dp.relative_to(root)
        keep = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            if (dp / d).is_symlink():
                continue  # never follow a link out of the tree
            if (dp / d / ".git").exists():
                excluded.append(str(rel / d) if str(rel) != "." else d)
                continue
            keep.append(d)
        dirnames[:] = keep
        for f in sorted(filenames):
            p = dp / f
            # Only regular files are read; a symlink, FIFO, or device
            # is inventoried by the snapshot layer, never opened here.
            try:
                if p.is_symlink() or not p.is_file():
                    continue
            except OSError:
                continue
            files.append(p)
    return files, excluded


class PyFile:
    def __init__(self, root, path):
        self.path = path
        self.rel = str(path.relative_to(root))
        self.kind = classify(Path(self.rel).parts, path.name)
        self.module = path.stem
        self.lines = []
        self.tree = None
        self.parse_error = None
        try:
            size = path.lstat().st_size
            if size > MAX_FILE_BYTES:
                self.parse_error = f"skipped: {size} bytes > cap"
                return
            raw = path.read_bytes()
            text = raw.decode("utf-8", errors="replace")
            self.lines = text.splitlines()
            self.tree = ast.parse(text)
        except SyntaxError as e:
            self.parse_error = f"SyntaxError line {e.lineno}: {e.msg}"
        except OSError as e:
            self.parse_error = f"OSError: {e}"

    def ev(self, line_no, expect):
        return evidence(self.rel, line_no, self.lines, expect)


def dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def analyse_py(pf, symbols, calls, idioms):
    """Collect symbols, call sites, idiom occurrences from one file."""
    if pf.tree is None:
        return

    def visit(node, scope):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            kind = "async_function" if isinstance(node, ast.AsyncFunctionDef) else "function"
            wraps = sorted({dotted(n.func) for n in ast.walk(node)
                            if isinstance(n, ast.Call) and dotted(n.func)
                            and dotted(n.func).split(".")[0] in
                            ("subprocess", "os", "shutil", "urllib", "requests")})
            symbols.append({
                "name": node.name, "kind": kind, "file_kind": pf.kind,
                "scope": scope, "args": [a.arg for a in node.args.args],
                "wraps": wraps, "evidence": pf.ev(node.lineno, node.name),
            })
            scope = node.name
        elif isinstance(node, ast.ClassDef):
            symbols.append({
                "name": node.name, "kind": "class", "file_kind": pf.kind,
                "scope": scope, "args": [], "wraps": [],
                "evidence": pf.ev(node.lineno, node.name),
            })
            scope = node.name
        elif isinstance(node, ast.Call):
            name = dotted(node.func)
            if name:
                calls.append({"name": name, "file": pf.rel, "file_kind": pf.kind,
                              "evidence": pf.ev(node.lineno, name.split(".")[-1])})
        elif isinstance(node, ast.ExceptHandler):
            if node.type is None:
                idioms["bare_except"].append(pf.ev(node.lineno, "except"))
            else:
                t = dotted(node.type) or ""
                key = "except_exception" if t in ("Exception", "BaseException") else "except_specific"
                idioms[key].append(pf.ev(node.lineno, "except"))
        for child in ast.iter_child_nodes(node):
            visit(child, scope)

    visit(pf.tree, "module")
    # module-level assignments (ALL of them, so the constant-naming
    # convention is measured, not tautological) + entry points
    for node in pf.tree.body:
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    symbols.append({"name": t.id, "kind": "module_assign",
                                    "file_kind": pf.kind, "scope": "module",
                                    "args": [], "wraps": [],
                                    "evidence": pf.ev(node.lineno, t.id)})
        if isinstance(node, ast.If) and "__main__" in ast.dump(node.test):
            idioms["main_guard"].append(pf.ev(node.lineno, "__main__"))


def import_bindings(pf):
    """local name -> (module_stem, original_name or None for module alias)"""
    out = {}
    if pf.tree is None:
        return out
    for node in ast.walk(pf.tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                out[a.asname or a.name.split(".")[0]] = (a.name.split(".")[0], None)
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                out[a.asname or a.name] = (node.module.split(".")[0], a.name)
    return out


def imports_of(pf, internal_modules):
    out = []
    if pf.tree is None:
        return out
    stdlib = sys.stdlib_module_names
    for node in ast.walk(pf.tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                top = a.name.split(".")[0]
                kind = "internal" if top in internal_modules else ("stdlib" if top in stdlib else "third_party")
                out.append({"module": a.name, "kind": kind, "from_file": pf.rel,
                            "evidence": pf.ev(node.lineno, top)})
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            top = mod.split(".")[0] if mod else ""
            if node.level > 0 or top in internal_modules:
                kind = "internal"
            elif top in stdlib:
                kind = "stdlib"
            else:
                kind = "third_party"
            out.append({"module": mod or "(relative)", "kind": kind, "from_file": pf.rel,
                        "names": [a.name for a in node.names],
                        "evidence": pf.ev(node.lineno, top or "import")})
    return out


def naming_convention(label, names_with_ev, pattern, pattern_name):
    """Emit a convention only with enough support; otherwise report the
    absence of a dominant convention (silence beats a weak claim)."""
    total = len(names_with_ev)
    if total == 0:
        return None
    good = [(n, e) for n, e in names_with_ev if pattern.match(n)]
    bad = [(n, e) for n, e in names_with_ev if not pattern.match(n)]
    share = len(good) / total
    base = {"subject": label, "pattern": pattern_name, "support": len(good),
            "total": total, "share": round(share, 3),
            "evidence": [e for _, e in good[:5]],
            "counterexamples": [e for _, e in bad[:5]]}
    if len(good) >= 3 and share >= 0.6:
        base["claim"] = f"{label} use {pattern_name} ({len(good)}/{total}, {share:.0%})"
        return base
    return None  # below evidence bar: silence. Caller counts suppression.


def git_history(root, ref=None):
    def run(*args):
        try:
            r = run_git(root, *args, timeout=30)
            return r.stdout.strip() if r.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None
    top = run("rev-parse", "--show-toplevel")
    if top is None:
        return {"is_git": False, "note": "not a git work tree; no history evidence"}
    log = run("log", "--format=%H%x09%ad%x09%s", "--date=short", "-n", "500",
              *([ref] if ref else []), "--", ".") or ""
    commits = []
    for line in log.splitlines():
        parts = line.split("\t", 2)
        if len(parts) == 3:
            commits.append({"sha": parts[0][:12], "date": parts[1], "subject": parts[2]})
    decisions = [c for c in commits if DECISION_WORDS.search(c["subject"])]
    snapshots = [c for c in commits if re.search(r"snapshot|checkpoint|backup", c["subject"], re.I)]
    return {
        "is_git": True, "commits_scanned": len(commits),
        "snapshot_commits": len(snapshots),
        "decision_commits": decisions[:20],
        "note": ("decision commits are keyword-matched subjects, not verified "
                 "decisions; a human confirms before citing one as authority"),
    }

def git_file_ledger(root, ref=None):
    """Map repo-relative file -> ledger entries (commits touching it).
    Project history is the ledger: a convention claim cites the commit
    where its evidence first appears, and any decision commit touching
    it. Snapshot subjects are labelled as such, never dressed up as
    recorded decisions."""
    def run(*args):
        try:
            r = run_git(root, *args, timeout=60)
            return r.stdout if r.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired):
            return None
    top = run("rev-parse", "--show-toplevel")
    if not top:
        return {}
    top = Path(top.strip())
    try:
        prefix = str(Path(root).resolve().relative_to(top.resolve()))
    except ValueError:
        return {}
    if prefix == ".":
        prefix = ""
    log = run("log", "--format=%x01%H%x09%ad%x09%s", "--date=short",
              "--name-only", "-n", "500", *([ref] if ref else []),
              "--", ".")
    if not log:
        return {}
    per_file = {}
    for block in log.split("\x01"):
        lines = [l for l in block.splitlines() if l.strip()]
        if not lines or "\t" not in lines[0]:
            continue
        sha, date, subject = lines[0].split("\t", 2)
        entry = {"commit": sha[:12], "date": date, "subject": subject,
                 "snapshot": bool(re.search(r"snapshot|checkpoint|backup", subject, re.I)),
                 "decision": bool(DECISION_WORDS.search(subject))}
        for path in lines[1:]:
            rel = path[len(prefix) + 1:] if prefix and path.startswith(prefix + "/") else path
            per_file.setdefault(rel, []).append(entry)  # newest first
    return per_file


def ledger_for(evidence_list, per_file):
    """Ledger entries for a claim: decision commits touching its evidence
    files if any exist; otherwise first appearance of its evidence."""
    decisions, firsts = [], []
    seen = set()
    for e in evidence_list:
        entries = per_file.get(e["file"], [])
        for ent in entries:
            if ent["decision"] and ent["commit"] not in seen:
                seen.add(ent["commit"])
                decisions.append({**ent, "kind": "decision", "file": e["file"]})
        if entries:
            ent = entries[-1]
            if ent["commit"] not in seen:
                seen.add(ent["commit"])
                firsts.append({**ent, "kind": "first_appearance", "file": e["file"]})
    if decisions:
        return decisions[:3]
    return firsts[:2]


def make_claim(cid, kind, claim, evidence_list, verdict_basis, per_file,
               support=None, total=None):
    verdict = {"status": "proven", "basis": verdict_basis}
    if support is not None and total:
        verdict.update({"support": support, "total": total,
                        "share": round(support / total, 3)})
    return {"id": cid, "kind": kind, "claim": claim,
            "evidence": evidence_list, "verdict": verdict,
            "ledger": ledger_for(evidence_list, per_file)}


def scan(root, history_root=None, history_ref=None):
    root = Path(root).expanduser().resolve()
    if not root.is_dir():
        raise SystemExit(f"not a directory: {root}")
    files, excluded = walk_repo(root)
    ext_counts = collections.Counter(p.suffix or "(none)" for p in files)
    py_files = [PyFile(root, p) for p in files if p.suffix == ".py"]
    by_kind = collections.Counter(pf.kind for pf in py_files)
    internal_modules = {pf.module for pf in py_files if pf.kind != "fixture"}

    symbols, calls = [], []
    idioms = collections.defaultdict(list)
    imports = []
    for pf in py_files:
        if pf.kind == "fixture":
            continue  # planted test data must not define conventions
        analyse_py(pf, symbols, calls, idioms)
        imports.extend(imports_of(pf, internal_modules))
        if pf.tree is not None:
            for node in ast.walk(pf.tree):
                if isinstance(node, ast.Call):
                    name = dotted(node.func) or ""
                    if name == "print":
                        kw = {k.arg for k in node.keywords}
                        key = "print_to_stderr" if "file" in kw else "print_stdout"
                        idioms[key].append(pf.ev(node.lineno, "print"))
                    elif name.startswith("logging.") or name.split(".")[0] in ("logger", "log"):
                        idioms["logging_call"].append(pf.ev(node.lineno, name.split(".")[-1]))
                    elif name in ("sys.exit", "exit", "quit"):
                        idioms["sys_exit"].append(pf.ev(node.lineno, name.split(".")[-1]))
                    elif name.startswith("subprocess."):
                        idioms["subprocess_call"].append(pf.ev(node.lineno, "subprocess"))
                    elif name == "sys.path.insert":
                        idioms["sys_path_insert"].append(pf.ev(node.lineno, "sys.path"))
                    elif name == "argparse.ArgumentParser":
                        idioms["argparse"].append(pf.ev(node.lineno, "argparse"))
                elif isinstance(node, ast.Raise) and node.exc is not None:
                    exc = dotted(node.exc.func) if isinstance(node.exc, ast.Call) else dotted(node.exc)
                    if exc == "SystemExit":
                        idioms["raise_systemexit"].append(pf.ev(node.lineno, "SystemExit"))

    src_symbols = [s for s in symbols if s["file_kind"] == "source"]
    suppressed = collections.Counter()  # silence is scarcity: count, never list
    conventions = []
    for label, kind, pat, pname in [
        ("functions", "function", SNAKE, "snake_case"),
        ("async functions", "async_function", SNAKE, "snake_case"),
        ("classes", "class", PASCAL, "PascalCase"),
        ("module-level assignments", "module_assign", UPPER, "UPPER_SNAKE"),
    ]:
        items = [(s["name"], s["evidence"]) for s in src_symbols
                 if s["kind"] == kind and not (s["name"].startswith("__") and s["name"].endswith("__"))]
        c = naming_convention(label, items, pat, pname)
        if c:
            conventions.append(c)
        elif items:
            suppressed["naming_below_bar"] += 1
    # file naming (source .py files)
    src_files = [pf for pf in py_files if pf.kind == "source"]
    items = [(pf.module, evidence(pf.rel, 1, pf.lines, pf.lines[0].strip()[:40] if pf.lines else ""))
             for pf in src_files if pf.lines]
    # file-name evidence: line 1 may not contain the module name; expect=""
    # marks it as location-only, excluded from verify sampling.
    for _, e in items:
        e["expect"] = ""
    c = naming_convention("source module files", items, SNAKE, "snake_case")
    if c:
        conventions.append(c)
    elif items:
        suppressed["naming_below_bar"] += 1

    # Utilities: import-resolved cross-file calls only. Name-only matching
    # is noise (every .strip()/.get()/.main() in the tree "calls" the one
    # local def with that name) — a call counts only if the caller's import
    # bindings resolve it to the defining module, or the attribute chain
    # names the module (self.readers.carrier_rows).
    bindings = {pf.rel: import_bindings(pf) for pf in py_files if pf.kind != "fixture"}
    module_files = {}
    for pf in py_files:
        if pf.kind == "source":
            module_files.setdefault(pf.module, []).append(pf.rel)
    defined_in_file = {}
    for s_ in src_symbols:
        if s_["kind"] in ("function", "async_function", "class") and s_["scope"] == "module":
            defined_in_file.setdefault((s_["evidence"]["file"], s_["name"]), s_)
    util_calls = collections.defaultdict(list)  # (def_file, name) -> calls
    for call in calls:
        parts = call["name"].split(".")
        leaf = parts[-1]
        bind = bindings.get(call["file"], {})
        target_modules = set()
        if len(parts) == 1 and leaf in bind and bind[leaf][1] == leaf:
            target_modules.add(bind[leaf][0])
        if len(parts) >= 2:
            if parts[0] in bind and bind[parts[0]][1] is None:
                target_modules.add(bind[parts[0]][0])
            for seg in parts[:-1]:
                if seg in module_files:
                    target_modules.add(seg)
        for mod in target_modules:
            for def_file in module_files.get(mod, []):
                if def_file != call["file"] and (def_file, leaf) in defined_in_file:
                    util_calls[(def_file, leaf)].append(call)
    utilities = []
    for (def_file, name), cs in sorted(
            util_calls.items(),
            key=lambda kv: (-len({c["file"] for c in kv[1] if c["file_kind"] == "source"}),
                            -len({c["file"] for c in kv[1]}))):
        caller_files = sorted({c["file"] for c in cs})
        source_callers = sorted({c["file"] for c in cs if c["file_kind"] == "source"})
        sym = defined_in_file[(def_file, name)]
        utilities.append({
            "name": name,
            "defined_in": [sym["evidence"]],
            "wraps": sym.get("wraps", []),
            "caller_files": caller_files,
            "source_caller_files": source_callers,
            "call_count": len(cs),
            "call_evidence": [c["evidence"] for c in cs[:5]],
            "claim": f"{name} ({def_file}) is a shared utility: "
                     f"{len(cs)} import-resolved call site(s) in "
                     f"{len(caller_files)} other file(s)"
                     + (f"; wraps {', '.join(sym['wraps'])}" if sym.get("wraps") else ""),
        })

    # Layering: internal import graph, cross-directory edges, cycles.
    module_to_file = {}
    for pf in py_files:
        if pf.kind != "fixture":
            module_to_file.setdefault(pf.module, pf.rel)
    edges = []
    for imp in imports:
        if imp["kind"] == "internal":
            target = module_to_file.get(imp["module"].split(".")[0])
            if target and target != imp["from_file"]:
                edges.append({"from": imp["from_file"], "to": target,
                              "evidence": imp["evidence"]})
    cross_dir = [e for e in edges
                 if str(Path(e["from"]).parent) != str(Path(e["to"]).parent)]
    graph = collections.defaultdict(set)
    for e in edges:
        graph[e["from"]].add(e["to"])
    cycles = []
    for a in graph:
        for b in graph[a]:
            if a in graph.get(b, set()) and a < b:
                cycles.append([a, b])

    # Test layout
    test_files = [pf for pf in py_files if pf.kind == "test"]
    sibling = [pf for pf in test_files if "tests" not in Path(pf.rel).parts[:-1]]
    framework = collections.Counter()
    for imp in imports:
        if imp["module"].split(".")[0] in ("unittest", "pytest"):
            framework[imp["module"].split(".")[0]] += 1
    test_layout = {
        "test_files": len(test_files),
        "sibling_of_source": len(sibling),
        "in_tests_dir": len(test_files) - len(sibling),
        "framework_imports": dict(framework),
        "evidence": [evidence(pf.rel, 1, pf.lines, "") for pf in test_files[:5]],
        "claim": (f"{len(test_files)} test files, {len(sibling)} sibling-of-source, "
                  f"{len(test_files) - len(sibling)} in a tests/ dir; "
                  f"framework imports {dict(framework) or 'none'}"),
    }

    import_kinds = collections.Counter(i["kind"] for i in imports)
    third_party = collections.Counter(i["module"].split(".")[0] for i in imports
                                      if i["kind"] == "third_party")
    git = git_history(history_root or root, history_ref)
    per_file_ledger = git_file_ledger(history_root or root,
                                      history_ref)

    # ---- Proof bundle assembly: claim -> evidence -> verdict ----
    # Silence is scarcity: anything below its evidence bar is suppressed
    # (counted, never listed). No low-confidence section exists.
    claims = []
    for i, c in enumerate(conventions, 1):
        claims.append(make_claim(
            f"naming-{i}", "naming_convention", c["claim"],
            c["evidence"], f"{c['support']}/{c['total']} instances match "
            f"{c['pattern']}; counterexamples: {len(c['counterexamples'])} shown in index",
            per_file_ledger, c["support"], c["total"]))
        claims[-1]["counterexamples"] = c["counterexamples"]
    for u in utilities:
        if not u["source_caller_files"]:
            suppressed["utility_no_source_caller"] += 1
            continue
        ev = u["defined_in"] + u["call_evidence"]
        claims.append(make_claim(
            f"utility-{u['name']}", "shared_utility", u["claim"], ev,
            f"definition + {u['call_count']} import-resolved call site(s); "
            f"source callers: {', '.join(u['source_caller_files'])}",
            per_file_ledger))
    if edges:
        claims.append(make_claim(
            "layering-edges", "layering",
            f"{len(edges)} internal import edges, {len(cross_dir)} cross-directory",
            [e["evidence"] for e in edges[:8]],
            "each edge is an import statement resolving to a scanned module",
            per_file_ledger))
    for a, b in cycles:
        ev = [e["evidence"] for e in edges
              if (e["from"], e["to"]) in ((a, b), (b, a))]
        claims.append(make_claim(
            "layering-cycle", "layering",
            f"mutual import cycle: {a} <-> {b}", ev,
            "import statements in both directions", per_file_ledger))

    def dominance(cid, kind, label, counts, evidence_by_key):
        """Emit a dominance claim only at >=60% share and >=3 instances."""
        total = sum(counts.values())
        if total == 0:
            return
        top, n = max(counts.items(), key=lambda kv: kv[1])
        if n >= 3 and n / total >= 0.6:
            claims.append(make_claim(
                cid, kind, f"{label}: {top} dominates ({n}/{total}, {n/total:.0%}; "
                f"all: {dict(counts)})",
                evidence_by_key.get(top, [])[:5],
                f"{n}/{total} observed instances", per_file_ledger, n, total))
        else:
            suppressed[f"{kind}_no_dominant"] += 1

    idiom_counts = {k: len(v) for k, v in idioms.items()}
    dominance("idiom-error-handling", "idiom", "error handling",
              {k: idiom_counts.get(k, 0) for k in
               ("except_specific", "except_exception", "bare_except")}, idioms)
    dominance("idiom-output", "idiom", "output",
              {"print": idiom_counts.get("print_stdout", 0) + idiom_counts.get("print_to_stderr", 0),
               "logging": idiom_counts.get("logging_call", 0)},
              {"print": idioms.get("print_stdout", []) + idioms.get("print_to_stderr", []),
               "logging": idioms.get("logging_call", [])})
    dominance("idiom-exit", "idiom", "process exit",
              {k: idiom_counts.get(k, 0) for k in ("sys_exit", "raise_systemexit")}, idioms)
    dominance("imports-kind", "imports", "imports",
              dict(import_kinds),
              {k: [i["evidence"] for i in imports if i["kind"] == k][:5]
               for k in import_kinds})
    if test_files:
        dominance("test-layout", "test_layout", "test layout",
                  {"sibling_of_source": len(sibling),
                   "in_tests_dir": len(test_files) - len(sibling)},
                  {"sibling_of_source": [evidence(pf.rel, 1, pf.lines, "") for pf in sibling[:5]],
                   "in_tests_dir": []})
        if framework:
            top, n = framework.most_common(1)[0]
            claims.append(make_claim(
                "test-framework", "test_layout",
                f"test framework imports: {dict(framework)}",
                [i["evidence"] for i in imports
                 if i["module"].split(".")[0] == top][:5],
                f"{n} import(s) of {top}", per_file_ledger))
    for key, label in (("sys_path_insert", "sibling-tool import via sys.path.insert"),
                       ("argparse", "argparse CLI"), ("subprocess_call", "subprocess calls"),
                       ("main_guard", "__main__ entry guard")):
        n = idiom_counts.get(key, 0)
        if n >= 3:
            claims.append(make_claim(
                f"idiom-{key}", "idiom", f"{label}: {n} occurrence(s)",
                idioms[key][:5], f"{n} observed occurrence(s)", per_file_ledger))
        elif n:
            suppressed["idiom_below_bar"] += 1
    if git.get("is_git") and not git.get("decision_commits"):
        # History does not establish conventions here; claiming otherwise
        # would be unproven. Suppress the ledger-decision claim.
        suppressed["ledger_no_decision_commits"] += 1

    return {
        "schema": "belong/proof-bundle/v1",
        "kind": "scan",
        "scanner_version": VERSION,
        "root": ".",  # repo-relative: bundles are shared, host paths are not
        "claims": claims,
        "suppressed": {"count": sum(suppressed.values()),
                       "by_gate": dict(suppressed),
                       "note": "candidates below the evidence bar are not emitted; "
                               "the count is the feature (silence is scarcity)"},
        "index": {"symbols": symbols,
                  "note": "symbol index for exists/invented-function queries; "
                          "absence from this index is the signal"},
        "inventory": {
            "files_total": len(files),
            "by_extension": dict(ext_counts.most_common(15)),
            "python_files": dict(by_kind),
            "excluded_nested_repos": excluded,
            "parse_errors": [{"file": pf.rel, "error": pf.parse_error}
                             for pf in py_files if pf.parse_error],
            "third_party_modules": dict(third_party.most_common(20)),
            "note": "Python deep-analysed via AST; other languages inventoried only in v0. "
                    "Fixture files excluded from claims/symbols.",
        },
        "ledger": git,
    }


def knowledge_fingerprint(k):
    """Deterministic identity of a ledger scan, for fresh-scan
    comparison on verify: claims, symbol index, inventory shape.
    A forged embedded ledger does not reproduce this from the repo."""
    import hashlib
    body = {
        "claims": sorted((c.get("id"), c.get("kind"), c.get("claim"))
                         for c in k.get("claims", [])),
        "symbols": sorted(
            (s.get("name"), s.get("kind"), s.get("scope"),
             (s.get("evidence") or {}).get("file"),
             (s.get("evidence") or {}).get("line"))
            for s in (k.get("index") or {}).get("symbols", [])),
        "inventory": {
            "files_total": (k.get("inventory") or {}).get("files_total"),
            "python_files": (k.get("inventory") or {}).get("python_files"),
        },
        "ledger_commits": (k.get("ledger") or {}).get("commits_scanned"),
    }
    return hashlib.sha256(json.dumps(
        body, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def render_md(k):
    L = [f"# Proof bundle — {k['root']}", "",
         f"belong scanner v{k['scanner_version']} · schema {k['schema']} · "
         "claim → evidence → verdict. Re-verify with `belong verify`.", ""]
    inv = k["inventory"]
    L += ["## Inventory",
          f"- Files: {inv['files_total']} · extensions: {inv['by_extension']}",
          f"- Python: {inv['python_files']} (source/test/fixture)",
          f"- Excluded nested repos (other people's code): {inv['excluded_nested_repos'] or 'none'}",
          f"- Parse errors: {len(inv['parse_errors'])}",
          f"- {inv['note']}", "",
          f"## Claims ({len(k['claims'])} proven, {k['suppressed']['count']} suppressed below the evidence bar)",
          f"- Suppressed by gate: {k['suppressed']['by_gate']} — {k['suppressed']['note']}", ""]
    for c in k["claims"]:
        v = c["verdict"]
        L.append(f"### [{c['kind']}] {c['claim']}")
        for e in c["evidence"][:4]:
            L.append(f"- evidence `{e['file']}:{e['line']}` — {e['text']}")
        for e in c.get("counterexamples", [])[:2]:
            L.append(f"- counterexample `{e['file']}:{e['line']}` — {e['text']}")
        if not c["ledger"]:
            L.append("- ledger: no entry — evidence files are not in git history yet")
        for ent in c["ledger"]:
            label = ("decision commit" if ent["kind"] == "decision"
                     else "first appearance in ledger"
                     + (" (snapshot subject, not a recorded decision)" if ent["snapshot"] else ""))
            L.append(f"- ledger: {label} `{ent['commit']}` {ent['date']} {ent['subject']} ({ent['file']})")
        L.append(f"- verdict: **{v['status']}** — {v['basis']}")
        L.append("")
    g = k["ledger"]
    L += ["## Ledger (git history)"]
    if g["is_git"]:
        L.append(f"- {g['commits_scanned']} commits scanned, {g['snapshot_commits']} snapshot-style, "
                 f"{len(g['decision_commits'])} decision-keyword subjects")
        for c in g["decision_commits"][:10]:
            L.append(f"  - `{c['sha']}` {c['date']} {c['subject']}")
        L.append(f"- {g['note']}")
    else:
        L.append(f"- {g['note']}")
    L += ["", f"Symbols indexed: {len(k['index']['symbols'])} "
              "(query with `belong exists`; absence is the invented-function signal)"]
    return "\n".join(L) + "\n"


def cmd_exists(knowledge_path, names):
    if Path(knowledge_path).stat().st_size > 64 * 1024 * 1024:
        print("belong exists: knowledge file over 64MB cap")
        return 2
    k = json.loads(Path(knowledge_path).read_text())
    index = collections.defaultdict(list)
    for s in k["index"]["symbols"]:
        index[s["name"]].append(s)
    rc = 0
    for name in names:
        hits = index.get(name, [])
        if hits:
            for s in hits:
                e = s["evidence"]
                print(f"EXISTS {name} ({s['kind']}, {s['file_kind']}) at {e['file']}:{e['line']} — {e['text']}")
        else:
            print(f"NOT FOUND {name} — no definition in {len(k['index']['symbols'])} indexed symbols "
                  f"under {k['root']} (fixtures excluded)")
            rc = 1
    return rc


def collect_evidence(k):
    evs = []
    for c in k["claims"]:
        evs += c["evidence"] + c.get("counterexamples", [])
    for s_ in k["index"]["symbols"]:
        evs.append(s_["evidence"])
    seen, out = set(), []
    for e in evs:
        key = (e["file"], e["line"], e["expect"])
        if e["expect"] and key not in seen:
            seen.add(key)
            out.append(e)
    return out


def cmd_verify(knowledge_path, repo, sample):
    """Self-check: open cited lines firsthand; a citation hits iff the
    expected token is on the cited line. Deterministic stride sample
    across all evidence, so categories are all represented."""
    k = json.loads(Path(knowledge_path).read_text())
    root = Path(repo).expanduser().resolve()
    evs = sorted(collect_evidence(k), key=lambda e: (e["file"], e["line"]))
    if sample and len(evs) > sample:
        stride = len(evs) / sample
        evs = [evs[int(i * stride)] for i in range(sample)]
    t0 = time.perf_counter()
    hits, misses = 0, []
    cache = {}
    for e in evs:
        if e["file"] not in cache:
            p = (root / e["file"]).resolve()
            inside = p == root or root in p.parents
            cache[e["file"]] = (p.read_text(errors="replace").splitlines()
                                if inside and p.is_file()
                                and not (root / e["file"]).is_symlink()
                                and p.stat().st_size <= MAX_FILE_BYTES
                                else [])
        lines = cache[e["file"]]
        line = lines[e["line"] - 1] if 1 <= e["line"] <= len(lines) else ""
        if e["expect"] in line:
            hits += 1
        else:
            misses.append({**e, "actual_line": line.strip()[:160]})
    elapsed = time.perf_counter() - t0
    print(f"SELF-CHECK sample={len(evs)} hits={hits} misses={len(misses)} "
          f"hit_rate={hits / len(evs):.1%} verify_seconds={elapsed:.3f}"
          if evs else "SELF-CHECK no evidence")
    for m in misses:
        print(f"  MISS {m['file']}:{m['line']} expect={m['expect']!r} actual={m['actual_line']!r}")
    return 0 if not misses else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("repo")
    s.add_argument("--out", help="write knowledge JSON here (default: stdout summary only)")
    s.add_argument("--md", help="write markdown view here")
    s.add_argument("--packet", help="write the proof packet here (bundle "
                   "sealed with its inputs, re-runnable with belong verify)")
    e = sub.add_parser("exists")
    e.add_argument("knowledge")
    e.add_argument("symbols", nargs="+")
    c = sub.add_parser("check", help="check a diff against the ledger (checker.py)")
    c.add_argument("repo")
    c.add_argument("diff")
    c.add_argument("--knowledge")
    c.add_argument("--out")
    c.add_argument("--md")
    c.add_argument("--packet")
    c.add_argument("--no-boundary", action="store_true")
    v = sub.add_parser("verify", help="verify a proof packet (digest + "
                       "every citation + consistency + re-run), a bare "
                       "check bundle, or a scan knowledge file")
    v.add_argument("knowledge")
    v.add_argument("repo")
    v.add_argument("--sample", type=int, default=60,
                   help="scan knowledge only: citation sample size "
                        "(packets and bundles always check every citation)")
    v.add_argument("--no-rerun", action="store_true",
                   help="packet only: skip re-execution from embedded inputs")
    args = ap.parse_args(argv)
    if args.cmd == "scan":
        k = scan(args.repo)
        if args.out:
            Path(args.out).write_text(json.dumps(k, indent=1, ensure_ascii=False))
            print(f"wrote {args.out}")
        if args.md:
            Path(args.md).write_text(render_md(k))
            print(f"wrote {args.md}")
        if args.packet:
            from . import packet
            p = packet.build_packet(k, {"kind": "scan"})
            Path(args.packet).write_text(
                json.dumps(p, indent=1, ensure_ascii=False))
            print(f"wrote {args.packet} (proof packet, digest "
                  f"{p['digest'][:16]}…; verify with: packet-test belong verify "
                  f"{args.packet} {args.repo})")
        if not args.out and not args.md and not args.packet:
            print(render_md(k))
        else:
            print(f"files={k['inventory']['files_total']} python={k['inventory']['python_files']} "
                  f"symbols={len(k['index']['symbols'])} claims={len(k['claims'])} "
                  f"suppressed={k['suppressed']['count']} {k['suppressed']['by_gate']} "
                  f"excluded={k['inventory']['excluded_nested_repos']}")
        return 0
    if args.cmd == "check":
        from . import checker
        argv = [args.repo, args.diff]
        for opt in ("knowledge", "out", "md", "packet"):
            if getattr(args, opt):
                argv += [f"--{opt}", getattr(args, opt)]
        if args.no_boundary:
            argv.append("--no-boundary")
        return checker.main(argv)
    if args.cmd == "exists":
        return cmd_exists(args.knowledge, args.symbols)
    if args.cmd == "verify":
        try:
            if Path(args.knowledge).stat().st_size > 64 * 1024 * 1024:
                print("belong verify: input over 64MB cap", file=sys.stderr)
                return 2
            obj = json.loads(Path(args.knowledge).read_text())
        except (OSError, json.JSONDecodeError) as exc:
            print(f"belong verify: unreadable input: {exc}",
                  file=sys.stderr)
            return 2
        if not isinstance(obj, dict):
            print("belong verify: unreadable input: not a JSON object",
                  file=sys.stderr)
            return 2
        from . import packet
        if packet.is_packet(obj):
            ok, lines = packet.verify_packet(
                obj, args.repo, rerun=not args.no_rerun)
            print("\n".join(lines))
            return 0 if ok else 1
        if obj.get("kind") == "check":
            ok, lines = packet.verify_bundle(obj, args.repo)
            print("\n".join(lines))
            return 0 if ok else 1
        return cmd_verify(args.knowledge, args.repo, args.sample)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
