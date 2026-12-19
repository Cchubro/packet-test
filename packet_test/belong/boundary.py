#!/usr/bin/env python3
"""Boundary-test generation — Day 5-7 of belong.

For changed hunks only: find the module-level functions a diff touches,
generate targeted boundary probes for their parameters (empty / None /
zero / negative / large, plus off-by-one edges from comparisons in the
hunk), run them, and report proven vs unproven claims inside the same
proof bundle (claim -> evidence -> verdict).

Precision rules (silence is scarcity):
- A probe that cannot run is UNPROVEN, never a flag. Cannot-run covers:
  impure function (I/O, subprocess, network, dynamic dispatch), unknown
  free names, unconstructable baseline arguments, baseline call itself
  failing, timeout. Each such function contributes one must-confirm
  entry, not a pile.
- A generic boundary crash is unproven, not a flag: a function may
  legitimately require non-empty input. Only an explicit guard in the
  code (`if x is None: return ...`, `if n < 0: raise ValueError`)
  states an intent mechanically; if execution contradicts that stated
  intent while the baseline call succeeds, that is a proven violation
  and the only boundary flag kind (`boundary_violation`).
- Execution is extraction, not import: the changed function (plus pure
  same-file helpers, literal module constants, and safe stdlib imports)
  is lifted from the post-image and run inside the bubblewrap sandbox
  (packet_test.sandbox), never on the host: if the sandbox cannot run,
  probes are cannot_run (unproven), with no host fallback. The repo is
  never imported, so module-level
  side effects in the checked code cannot run. Read-only on the repo.
- Caps keep the bundle scarce: at most MAX_FUNCTIONS changed functions
  and MAX_PROBES_PER_FUNCTION probes per function are executed; the
  remainder is counted and reported as one unproven entry, never
  silently dropped.

Stdlib only. Mutation testing is v1+, out of scope.
"""
import ast
import builtins
import collections
import json
import os
import re
import subprocess
import sys
import tempfile
import time

VERSION = "0.1.0"
MAX_FUNCTIONS = 25
MAX_PROBES_PER_FUNCTION = 8
PROBE_TIMEOUT_S = 1.0
SAFE_MODULES = {
    "re", "math", "json", "collections", "itertools", "datetime",
    "statistics", "string", "textwrap", "unicodedata", "decimal",
    "fractions", "heapq", "bisect", "functools", "operator",
}
UNSAFE_ROOTS = {
    "os", "sys", "subprocess", "shutil", "pathlib", "urllib", "requests",
    "socket", "io", "open", "eval", "exec", "compile", "__import__",
    "input", "breakpoint", "globals", "locals", "vars", "getattr",
    "setattr", "delattr",
}
BUILTINS = set(dir(builtins))
# Exceptions that usually mean deliberate validation, not an accident.
DELIBERATE_RAISES = {"ValueError"}

STR_METHODS = {"strip", "lstrip", "rstrip", "split", "rsplit", "startswith",
               "endswith", "lower", "upper", "title", "replace", "join",
               "find", "format", "encode", "isdigit", "isalpha", "zfill"}
DICT_METHODS = {"get", "keys", "values", "items", "setdefault", "pop"}
LIST_METHODS = {"append", "extend", "insert", "sort", "reverse"}


def _literal(node):
    try:
        return True, ast.literal_eval(node)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return False, None


def _type_of_value(v):
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, int):
        return "int"
    if isinstance(v, float):
        return "float"
    if isinstance(v, str):
        return "str"
    if isinstance(v, list):
        return "list"
    if isinstance(v, dict):
        return "dict"
    return None


def _annotation_type(node):
    """Mechanical annotation -> probe type, or None."""
    if node is None:
        return None
    if isinstance(node, ast.Name):
        return node.id if node.id in ("int", "float", "str", "list",
                                      "dict", "bool", "tuple", "set") else None
    if isinstance(node, ast.Subscript):
        base = _annotation_type(node.value)
        if base in ("list", "dict", "tuple", "set"):
            inner = _annotation_type(node.slice)
            if base == "list" and inner == "str":
                return "list_str"
            return base
        if isinstance(node.value, ast.Name) and node.value.id == "Optional":
            return _annotation_type(node.slice)
        return base
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _annotation_type(node.left) or _annotation_type(node.right)
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        m = re.match(r"(int|float|str|list|dict|bool)\b", node.value)
        return m.group(1) if m else None
    return None


def _params(fn):
    """[(name, annotation_node, default_node_or_None, kind)] kind: pos|kw"""
    out = []
    pos = list(fn.args.posonlyargs) + list(fn.args.args)
    defaults = [None] * (len(pos) - len(fn.args.defaults)) + list(fn.args.defaults)
    for a, d in zip(pos, defaults):
        out.append((a.arg, a.annotation, d, "pos"))
    for a, d in zip(fn.args.kwonlyargs, fn.args.kw_defaults):
        out.append((a.arg, a.annotation, d, "kw"))
    return out


def _infer_types(fn, params):
    """param -> (type, source). Evidence in the body beats name hints;
    a param with no evidence and no hint stays unknown (suppressed,
    never probed with a guessed type)."""
    names = {p[0] for p in params}
    evidence = {}

    def note(name, typ, source):
        if name not in names or not typ:
            return
        cur = evidence.get(name)
        # a specific type beats the weak 'sized' signal regardless of
        # walk order; otherwise first evidence wins
        if cur is None or (cur[0] == "sized" and typ != "sized"):
            evidence[name] = (typ, source)

    for name, ann, default, _ in params:
        t = _annotation_type(ann)
        if t:
            note(name, t, "annotation")
        if default is not None:
            ok, v = _literal(default)
            if ok and v is not None:
                note(name, _type_of_value(v), "default value")

    for node in ast.walk(fn):
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, op, right = node.left, node.ops[0], node.comparators[0]
            for subj, other in ((left, right), (right, left)):
                ok, v = _literal(other)
                if isinstance(subj, ast.Name) and ok and v is not None:
                    note(subj.id, _type_of_value(v), "comparison in body")
                if (isinstance(subj, ast.Call) and isinstance(subj.func, ast.Name)
                        and subj.func.id == "len" and subj.args
                        and isinstance(subj.args[0], ast.Name)):
                    note(subj.args[0].id, "sized", "len() in body")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                p, m = func.value.id, func.attr
                if m in STR_METHODS:
                    note(p, "str", f".{m}() in body")
                elif m in DICT_METHODS:
                    note(p, "dict", f".{m}() in body")
                elif m in LIST_METHODS:
                    note(p, "list", f".{m}() in body")
            if isinstance(func, ast.Name) and func.id in ("len", "sorted",
                                                          "reversed", "iter"):
                if node.args and isinstance(node.args[0], ast.Name):
                    note(node.args[0].id, "sized", f"{func.id}() in body")
            if (isinstance(func, ast.Attribute) and func.attr == "join"
                    and node.args and isinstance(node.args[0], ast.Name)):
                note(node.args[0].id, "list_str", ".join() argument in body")
        elif isinstance(node, ast.BinOp) and isinstance(
                node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv,
                          ast.Mod)):
            for subj, other in ((node.left, node.right), (node.right, node.left)):
                ok, v = _literal(other)
                if isinstance(subj, ast.Name) and ok:
                    note(subj.id, _type_of_value(v), "arithmetic in body")
        elif isinstance(node, (ast.For, ast.comprehension)):
            it = node.iter
            if isinstance(it, ast.Name):
                note(it.id, "list", "iterated in body")
        elif isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name):
            note(node.value.id, "sized", "subscripted in body")

    hints = [
        (r"^(is|has|should|can)_|^(flag|enabled|verbose|strict)$", "bool"),
        (r"(count|num|limit|max|min|size|index|offset|page|threshold|"
         r"total|days|seconds|width|height|depth|level)$|^n$", "int"),
        (r"(score|rate|ratio|amount|price|weight|factor)$", "float"),
        (r"(rows|items|entries|values|names|lines|words|results|records|"
         r"parts|chunks|tokens|claims|flags)$", "list"),
        (r"(config|meta|mapping|options|settings)$", "dict"),
        (r"(text|name|title|path|url|line|word|label|key|slug|query|"
         r"message|content|body|draft|post|reply|subject|prefix|suffix|"
         r"pattern|source|target)$", "str"),
    ]
    for name in names:
        if name not in evidence:
            for pat, typ in hints:
                if re.search(pat, name):
                    evidence[name] = (typ, "name hint")
                    break
    # 'sized' resolves to list unless other evidence said str (first wins,
    # so str evidence recorded earlier is kept).
    for name, (typ, src) in list(evidence.items()):
        if typ == "sized":
            evidence[name] = ("list", src)
    return evidence


BASELINES = {
    "int": 2, "float": 2.5, "str": "sample text", "list": [1, 2, 3],
    "list_str": ["alpha", "beta"], "dict": {"a": 1}, "bool": True,
    "set": {"__set__": ["alpha", "beta"]}, "tuple": {"__tuple__": [1, 2]},
}
BASELINE_VARIANTS = [
    {"int": 100, "float": 100.0, "str": "alpha beta gamma delta",
     "list": [1, 2, 3, 4, 5], "list_str": ["a", "b", "c"],
     "dict": {"a": 1, "b": 2}, "bool": False,
     "set": {"__set__": ["a", "b", "c"]}, "tuple": {"__tuple__": [1, 2, 3]}},
    {"int": 1, "float": 1.0, "str": "x", "list": [0],
     "list_str": ["x"], "dict": {}, "bool": True,
     "set": {"__set__": ["x"]}, "tuple": {"__tuple__": [0]}},
]


def _empty_value(typ):
    return {"str": "", "list": [], "list_str": [], "dict": {},
            "int": 0, "float": 0.0, "bool": False,
            "set": {"__set__": []}, "tuple": {"__tuple__": []}}.get(typ)


def _sized_value(typ, n):
    n = max(n, 0)
    if typ == "str":
        return "x" * n
    if typ == "list_str":
        return ["x"] * n
    if typ == "dict":
        return {str(i): i for i in range(n)}
    return list(range(n))


def _generic_values(typ):
    return {
        "int": [0, -1, 1000000, None],
        "float": [0.0, -1.0, 1e9, None],
        "str": ["", " ", "x" * 1000, None],
        "list": [[], [0], list(range(100)), None],
        "list_str": [[], [""], ["x"] * 100, None],
        "dict": [{}, None],
        "bool": [False, None],
        "set": [{"__set__": []}, None],
        "tuple": [{"__tuple__": []}, None],
    }.get(typ, [])


def _guard_outcome(if_node):
    """('return', None) | ('raise', exc_name) | None if the branch does
    not mechanically state an outcome."""
    if not if_node.body:
        return None
    first = if_node.body[0]
    if isinstance(first, ast.Return):
        return ("return", None)
    if isinstance(first, ast.Raise) and first.exc is not None:
        exc = first.exc
        if isinstance(exc, ast.Call):
            exc = exc.func
        if isinstance(exc, ast.Name):
            return ("raise", exc.id)
        if isinstance(exc, ast.Attribute):
            return ("raise", exc.attr)
    return None


def _boundary_value(test, types):
    """Simple guard test -> (param, value, description) or None."""
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not) \
            and isinstance(test.operand, ast.Name):
        p = test.operand.id
        if p in types:
            return p, _empty_value(types[p][0]), f"not {p}"
        return None
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1):
        return None
    left, op, right = test.left, test.ops[0], test.comparators[0]

    def len_param(node):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "len" and len(node.args) == 1
                and isinstance(node.args[0], ast.Name)):
            return node.args[0].id
        return None

    # param is/is not None, param == literal
    if isinstance(left, ast.Name) and left.id in types:
        p, typ = left.id, types[left.id][0]
        ok, v = _literal(right)
        if isinstance(op, ast.Is) and v is None and ok:
            return p, None, f"{p} is None"
        if ok and isinstance(op, ast.Eq):
            return p, v, f"{p} == {v!r}"
        if ok and isinstance(v, (int, float)) and not isinstance(v, bool):
            if isinstance(op, ast.Lt):
                return p, v - 1, f"{p} < {v}"
            if isinstance(op, ast.LtE):
                return p, v, f"{p} <= {v}"
            if isinstance(op, ast.Gt):
                return p, v + 1, f"{p} > {v}"
            if isinstance(op, ast.GtE):
                return p, v, f"{p} >= {v}"
    # len(param) vs int
    p = len_param(left)
    if p and p in types:
        ok, v = _literal(right)
        if ok and isinstance(v, int):
            typ = types[p][0]
            if isinstance(op, ast.Eq):
                return p, _sized_value(typ, v), f"len({p}) == {v}"
            if isinstance(op, ast.Lt):
                return p, _sized_value(typ, v - 1), f"len({p}) < {v}"
            if isinstance(op, ast.LtE):
                return p, _sized_value(typ, v), f"len({p}) <= {v}"
            if isinstance(op, ast.Gt):
                return p, _sized_value(typ, v + 1), f"len({p}) > {v}"
            if isinstance(op, ast.GtE):
                return p, _sized_value(typ, v), f"len({p}) >= {v}"
    return None


def _edge_values(fn, types, added):
    """Off-by-one edges from comparisons in the hunk:
    [(param, value, description, line)]"""
    out = []
    for node in ast.walk(fn):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        if node.lineno not in added:
            continue
        left, right = node.left, node.comparators[0]
        ok, v = _literal(right)
        if not ok or not isinstance(v, (int, float)) or isinstance(v, bool):
            continue
        if isinstance(left, ast.Name) and left.id in types \
                and types[left.id][0] in ("int", "float"):
            for d in (-1, 0, 1):
                out.append((left.id, v + d,
                            f"{left.id} at comparison edge {v}{d:+d}",
                            node.lineno))
        elif (isinstance(left, ast.Call) and isinstance(left.func, ast.Name)
              and left.func.id == "len" and left.args
              and isinstance(left.args[0], ast.Name)
              and left.args[0].id in types and isinstance(v, int)):
            p = left.args[0].id
            for d in (-1, 0, 1):
                out.append((p, _sized_value(types[p][0], v + d),
                            f"len({p}) at comparison edge {v}{d:+d}",
                            node.lineno))
    return out


# ---------- extraction + isolated execution ----------

class CannotRun(Exception):
    pass


SAFE_BUILTIN_CALLS = {"len", "set", "frozenset", "list", "tuple", "dict",
                      "sorted", "str", "int", "float", "bool", "min",
                      "max", "sum", "any", "all", "range"}


def _safe_const_expr(node, constants, imports, locals_=frozenset()):
    """Module-level constant value that is safe to lift: literals,
    re.compile(...) of safe patterns, comprehensions over safe
    constants, "|".join(CONST), concatenations, safe builtin calls.
    Anything else (calls into the project, I/O, environment) is not a
    liftable constant, and the function stays unproven."""
    ok, _ = _literal(node)
    if ok:
        return True
    if isinstance(node, ast.Name):
        return node.id in constants or node.id in locals_
    if isinstance(node, (ast.BinOp, ast.BoolOp)):
        vals = [node.left, node.right] if isinstance(node, ast.BinOp) \
            else node.values
        return all(_safe_const_expr(v, constants, imports, locals_)
                   for v in vals)
    if isinstance(node, ast.UnaryOp):
        return _safe_const_expr(node.operand, constants, imports, locals_)
    if isinstance(node, ast.Compare):
        return all(_safe_const_expr(v, constants, imports, locals_)
                   for v in [node.left] + node.comparators)
    if isinstance(node, ast.IfExp):
        return all(_safe_const_expr(v, constants, imports, locals_)
                   for v in (node.test, node.body, node.orelse))
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_safe_const_expr(e, constants, imports, locals_)
                   for e in node.elts)
    if isinstance(node, ast.Dict):
        return all(k is not None
                   and _safe_const_expr(k, constants, imports, locals_)
                   and _safe_const_expr(v, constants, imports, locals_)
                   for k, v in zip(node.keys, node.values))
    if isinstance(node, ast.Subscript):
        return (_safe_const_expr(node.value, constants, imports, locals_)
                and _safe_const_expr(node.slice, constants, imports, locals_))
    if isinstance(node, ast.Slice):
        return all(v is None or _safe_const_expr(v, constants, imports,
                                                 locals_)
                   for v in (node.lower, node.upper, node.step))
    if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp,
                         ast.DictComp)):
        inner = set(locals_)
        for gen in node.generators:
            if gen.is_async:
                return False
            if not _safe_const_expr(gen.iter, constants, imports, inner):
                return False
            for n in ast.walk(gen.target):
                if isinstance(n, ast.Name):
                    inner.add(n.id)
            if not all(_safe_const_expr(c, constants, imports, inner)
                       for c in gen.ifs):
                return False
        if isinstance(node, ast.DictComp):
            return (_safe_const_expr(node.key, constants, imports, inner)
                    and _safe_const_expr(node.value, constants, imports,
                                         inner))
        return _safe_const_expr(node.elt, constants, imports, inner)
    if isinstance(node, ast.JoinedStr):
        return all(isinstance(v, ast.Constant)
                   or (isinstance(v, ast.FormattedValue)
                       and _safe_const_expr(v.value, constants, imports,
                                            locals_))
                   for v in node.values)
    if isinstance(node, ast.Call) and not node.keywords:
        if not all(_safe_const_expr(a, constants, imports, locals_)
                   or (isinstance(a, ast.Attribute)
                       and isinstance(a.value, ast.Name)
                       and imports.get(a.value.id, "").startswith("import re"))
                   for a in node.args):
            return False
        func = node.func
        if isinstance(func, ast.Name):
            return func.id in SAFE_BUILTIN_CALLS
        if isinstance(func, ast.Attribute):
            if func.attr == "compile" and isinstance(func.value, ast.Name) \
                    and imports.get(func.value.id, "").startswith("import re"):
                return True
            if func.attr in ("join", "split", "rsplit", "strip", "lower",
                             "upper", "replace"):
                return _safe_const_expr(func.value, constants, imports,
                                        locals_)
    return False


def _module_context(tree, text):
    """Safe imports, liftable constants, top-level functions of a file.
    Two passes: imports first, then constants in file order so a
    constant may build on earlier constants."""
    imports, constants, functions = {}, {}, {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            functions[node.name] = node
    for node in tree.body:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in SAFE_MODULES:
                    seg = ast.get_source_segment(text, node)
                    imports[a.asname or a.name.split(".")[0]] = seg
        elif isinstance(node, ast.ImportFrom) and node.module \
                and node.module.split(".")[0] in SAFE_MODULES and node.level == 0:
            seg = ast.get_source_segment(text, node)
            for a in node.names:
                imports[a.asname or a.name] = seg
    for node in tree.body:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if node.value is not None and _safe_const_expr(
                    node.value, constants, imports):
                seg = ast.get_source_segment(text, node)
                for t in targets:
                    if isinstance(t, ast.Name):
                        constants[t.id] = seg
    return imports, constants, functions


def _check_pure(fn, label):
    if fn.decorator_list:
        raise CannotRun(f"{label} has decorators")
    for node in ast.walk(fn):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            raise CannotRun(f"{label} imports inside the function")
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            raise CannotRun(f"{label} uses global/nonlocal")
        if isinstance(node, (ast.Yield, ast.YieldFrom, ast.Await)):
            raise CannotRun(f"{label} is a generator/async")
        if isinstance(node, ast.Name) and node.id in UNSAFE_ROOTS:
            raise CannotRun(f"{label} references {node.id}")
        # Dunder access is the escape hatch from the pure subset
        # (().__class__.__subclasses__() reaches os/sys): a function
        # that needs it is cannot_run (unproven), never probed.
        if isinstance(node, ast.Attribute) and \
                node.attr.startswith("__") and node.attr.endswith("__"):
            raise CannotRun(f"{label} accesses dunder {node.attr}")
        if isinstance(node, ast.Name) and node.id.startswith("__") \
                and node.id != "__name__":
            raise CannotRun(f"{label} references {node.id}")
        if isinstance(node, ast.Attribute):
            root = node
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in UNSAFE_ROOTS:
                raise CannotRun(f"{label} touches {root.id}.*")


def _free_names(fn):
    bound = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.arg):
            bound.add(node.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            bound.add(node.id)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                               ast.ClassDef)) and node is not fn:
            bound.add(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            bound.add(node.name)
    loaded = {n.id for n in ast.walk(fn)
              if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load)}
    return loaded - bound - BUILTINS - {fn.name}


def _extract(fn, tree, text):
    """Source for an isolated runner, or raise CannotRun."""
    imports, constants, functions = _module_context(tree, text)
    needed, queue, seen = [], [fn], set()
    used_imports, used_constants = set(), set()
    while queue:
        cur = queue.pop()
        if cur.name in seen:
            continue
        seen.add(cur.name)
        _check_pure(cur, cur.name)
        for name, _ann, default, _k in _params(cur):
            if default is not None:
                if not _safe_const_expr(default, constants, imports):
                    raise CannotRun(
                        f"{cur.name} default for {name} is not a safe constant")
                for n in ast.walk(default):
                    if isinstance(n, ast.Name) and n.id in constants:
                        used_constants.add(n.id)
                    elif isinstance(n, ast.Name) and n.id in imports:
                        used_imports.add(n.id)
        for free in sorted(_free_names(cur)):
            if free in functions and free != cur.name:
                queue.append(functions[free])
            elif free in constants:
                used_constants.add(free)
            elif free in imports:
                used_imports.add(free)
            elif free == "__name__":
                pass
            else:
                raise CannotRun(f"{cur.name} references unknown name {free}")
        needed.append(cur)
    # constants may build on other constants / safe imports: close over
    # their dependencies, in dependency order
    ordered, visiting = [], set()
    def visit_const(name):
        if name in visiting or name not in constants:
            return
        visiting.add(name)
        try:
            seg_tree = ast.parse(constants[name])
        except SyntaxError:
            return
        for n in ast.walk(seg_tree):
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                if n.id in constants and n.id != name:
                    visit_const(n.id)
                elif n.id in imports:
                    used_imports.add(n.id)
        ordered.append(name)
    for name in sorted(used_constants):
        visit_const(name)
    parts = ['__name__ = "belong_boundary_probe"']
    parts += sorted({imports[n] for n in used_imports})
    parts += [constants[n] for n in ordered]
    for cur in reversed(needed):  # helpers before callers
        seg = ast.get_source_segment(text, cur)
        if seg is None:
            raise CannotRun(f"cannot extract {cur.name}")
        parts.append(seg)
    return "\n\n".join(parts) + "\n"


# Probe execution (audit 2026-12-19): the extracted function used to
# run in the runner process and outcomes were parsed from its
# stdout, so a function could print a fake outcome JSON and forge
# "proven" verdicts (and poison builtins for later probes). Now the
# in-sandbox runner spawns one child per probe: the child's
# stdout/stderr are discarded, and the outcome travels on a pipe fd
# only the child harness writes, carrying a host-generated token
# and the call index, both validated host-side. A printing (or
# builtin-poisoning) function cannot reach the outcome channel.
_CHILD = r"""
import json as _json, os as _os, signal as _signal, sys as _sys
class _ProbeTimeout(Exception):
    pass
def _alarm(_sig, _frm):
    raise _ProbeTimeout()
_signal.signal(_signal.SIGALRM, _alarm)
_req = _json.loads(_sys.stdin.read())
def _dec(_v):
    if isinstance(_v, dict) and set(_v) == {"__set__"}:
        return set(_dec(_x) for _x in _v["__set__"])
    if isinstance(_v, dict) and set(_v) == {"__tuple__"}:
        return tuple(_dec(_x) for _x in _v["__tuple__"])
    if isinstance(_v, list):
        return [_dec(_x) for _x in _v]
    if isinstance(_v, dict):
        return {_k: _dec(_x) for _k, _x in _v.items()}
    return _v
def _emit(_outcome):
    _os.write(_req["fd"], (_json.dumps(
        {"i": _req["i"], "token": _req["token"],
         "outcome": _outcome}) + "\n").encode())
_g = {"__name__": "belong_boundary_probe"}
try:
    exec(compile(_req["source"], "<belong-boundary>", "exec"), _g)
    _signal.setitimer(_signal.ITIMER_REAL, _req["timeout"])
    try:
        _v = _g[_req["fn"]](*[_dec(_a) for _a in _req["call"]["args"]],
                             **{_k: _dec(_x) for _k, _x
                                in _req["call"]["kwargs"].items()})
    finally:
        _signal.setitimer(_signal.ITIMER_REAL, 0)
    _emit({"status": "returned", "type": type(_v).__name__,
           "repr": repr(_v)[:200]})
except _ProbeTimeout:
    _emit({"status": "timeout"})
except BaseException as _e:
    _emit({"status": "raised", "exc": type(_e).__name__,
           "msg": str(_e)[:200]})
"""

_RUNNER = r"""
import json as _json, os as _os, select as _select
import subprocess as _sp, sys as _sys
_req = _json.loads(open('/work/_probe_payload.json').read())
for _i, _call in enumerate(_req["calls"]):
    _r, _w = _os.pipe()
    _child_req = dict(_req, i=_i, call=_call, fd=_w)
    _child_req.pop("calls", None)
    try:
        _p = _sp.Popen([_sys.executable, "-P", "-c", _req["child"]],
                       stdin=_sp.PIPE, stdout=_sp.DEVNULL,
                       stderr=_sp.DEVNULL, pass_fds=(_w,))
    except OSError as _e:
        _os.close(_r); _os.close(_w)
        print(_json.dumps({"i": _i, "token": _req["token"], "outcome":
              {"status": "cannot_run", "msg": str(_e)[:200]}}),
              flush=True)
        continue
    _os.close(_w)
    try:
        _p.stdin.write(_json.dumps(_child_req).encode())
        _p.stdin.close()
    except (BrokenPipeError, OSError):
        pass
    _buf = b""
    _deadline = _req["timeout"] + 5
    while b"\n" not in _buf:
        _ready, _, _ = _select.select([_r], [], [], _deadline)
        if not _ready:
            break
        _chunk = _os.read(_r, 65536)
        if not _chunk:
            break
        _buf += _chunk
    _os.close(_r)
    if _p.poll() is None:
        _p.kill()
    _p.wait()
    _line = _buf.splitlines()[0] if _buf.splitlines() else b""
    try:
        _msg = _json.loads(_line)
        assert _msg["i"] == _i and _msg["token"] == _req["token"]
        print(_json.dumps(_msg), flush=True)
    except Exception:
        print(_json.dumps({"i": _i, "token": _req["token"], "outcome":
              {"status": "cannot_run",
               "msg": "probe child produced no outcome"}}), flush=True)
"""


def _clean_outcome(raw):
    """Validate one outcome from the runner; anything malformed is
    cannot_run (unproven), never a proven/raised verdict."""
    if not isinstance(raw, dict):
        return {"status": "cannot_run", "msg": "malformed outcome"}
    status = raw.get("status")
    if status == "returned" and isinstance(raw.get("type"), str) \
            and isinstance(raw.get("repr"), str):
        return {"status": "returned", "type": raw["type"][:60],
                "repr": raw["repr"][:200]}
    if status == "raised" and isinstance(raw.get("exc"), str):
        return {"status": "raised", "exc": raw["exc"][:60],
                "msg": str(raw.get("msg", ""))[:200]}
    if status == "timeout":
        return {"status": "timeout"}
    if status == "cannot_run":
        return {"status": "cannot_run",
                "msg": str(raw.get("msg", ""))[:200]}
    return {"status": "cannot_run", "msg": "malformed outcome"}


def _run_probes(source, fn_name, calls):
    """Batch of isolated calls in the sandbox: one child process per
    probe (fresh globals, per-probe timer, function output
    discarded), so one probe cannot forge, poison, or hang the
    rest. Outcomes align with calls; a dead runner leaves the
    remainder cannot_run (unproven, never a flag)."""
    if not calls:
        return []
    import secrets
    token = secrets.token_hex(16)
    payload = json.dumps({"source": source, "fn": fn_name,
                          "timeout": PROBE_TIMEOUT_S, "token": token,
                          "child": _CHILD,
                          "calls": [{"args": a, "kwargs": k}
                                    for a, k in calls]})
    outcomes = []
    # Probes execute extracted code, so they run in the sandbox or not
    # at all (fail-closed): payload and runner go in as files under the
    # work dir (the sandbox forwards no stdin), outcomes come back on
    # stdout. No host-exec fallback exists in this tool. The sandbox
    # runner is invoked by absolute path with -P and a temp cwd:
    # `-m packet_test...` would let a packet_test/ package in the
    # caller's cwd execute on the host (audit 2026-12-19, critical).
    sandbox_runner = os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
        "sandbox", "sandbox_run.py")
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "PYTHONSAFEPATH": "1"}
    # Clamp to the sandbox cap ceilings (timeout 480 / cpu 240): a
    # budget above the ceiling is refused by the runner and every
    # probe would land cannot_run instead of running.
    budget = min(240, int(15 + len(calls) * (PROBE_TIMEOUT_S + 1.5)))
    try:
        with tempfile.TemporaryDirectory() as td:
            with open(os.path.join(td, "_probe_runner.py"), "w") as f:
                f.write(_RUNNER)
            with open(os.path.join(td, "_probe_payload.json"), "w") as f:
                f.write(payload)
            r = subprocess.run(
                [sys.executable, "-P", sandbox_runner,
                 "--workdir", td, "--timeout", str(budget),
                 "--cpu", str(budget), "--mem", "512", "--disk", "64",
                 "--", "/usr/bin/python3", "-P", "/work/_probe_runner.py"],
                capture_output=True, text=True,
                timeout=budget + 15, env=env, cwd=td)
            if r.returncode == 3 and not r.stdout.strip():
                msg = (r.stderr.strip().splitlines() or
                       ["sandbox refused"])[-1][:200]
                return [{"status": "cannot_run",
                         "msg": f"sandbox unavailable: {msg}"}] * len(calls)
            stdout = r.stdout
    except subprocess.TimeoutExpired as e:
        stdout = (e.stdout or b"").decode(errors="replace")
    except OSError as e:
        return [{"status": "cannot_run", "msg": str(e)[:200]}] * len(calls)
    for line in stdout.splitlines():
        if not line.strip():
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            break
        # Only the runner's token+index lines count, in order.
        if not isinstance(msg, dict) or msg.get("token") != token \
                or msg.get("i") != len(outcomes):
            break
        outcomes.append(_clean_outcome(msg.get("outcome")))
    while len(outcomes) < len(calls):
        outcomes.append({"status": "cannot_run",
                         "msg": "runner exited before this probe"})
    return outcomes[:len(calls)]


def _value_repr(v):
    if isinstance(v, dict) and set(v) == {"__set__"}:
        inner = ", ".join(repr(x) for x in v["__set__"])
        return f"{{{inner}}}" if inner else "set()"
    if isinstance(v, dict) and set(v) == {"__tuple__"}:
        return "(" + ", ".join(repr(x) for x in v["__tuple__"]) + ")"
    r = repr(v)
    return r if len(r) <= 60 else r[:57] + "..."


def _call_repr(fn_name, args, kwargs):
    parts = [_value_repr(a) for a in args]
    parts += [f"{k}={_value_repr(v)}" for k, v in kwargs.items()]
    return f"{fn_name}({', '.join(parts)})"


def _outcome_text(outcome):
    if outcome["status"] == "returned":
        return f"returns {outcome['repr']} ({outcome['type']})"
    if outcome["status"] == "raised":
        return f"raises {outcome['exc']}: {outcome['msg']}"
    if outcome["status"] == "timeout":
        return f"times out after {PROBE_TIMEOUT_S}s"
    return f"cannot run ({outcome.get('msg', '')})"


# ---------- per-function analysis ----------

def _analyze_function(rel, fn, tree, text, added, lines):
    entry = {"file": rel, "function": fn.name, "line": fn.lineno,
             "claims": [], "proven": 0, "unproven": 0}
    params = _params(fn)
    if fn.args.vararg or fn.args.kwarg:
        entry["note"] = "variadic parameters are not probed"
    types = _infer_types(fn, params)
    entry["params"] = {name: {"type": types[name][0], "source": types[name][1]}
                       for name in types}
    if not types:
        entry["suppressed_reason"] = "no parameter type could be inferred"
        return entry, None

    # baseline construction: required params need a known type
    def build_args(variant, override_param=None, override_value=None):
        args, kwargs = [], {}
        for name, _ann, default, kind in params:
            if name == override_param:
                value = override_value
            elif default is not None:
                continue  # let the default apply
            elif name in types and types[name][0] in variant:
                value = variant[types[name][0]]
            else:
                return None
            if kind == "pos":
                # positional params before a defaulted one must stay aligned:
                # fill skipped defaults explicitly when a later pos is set
                args.append(value)
            else:
                kwargs[name] = value
        # alignment fix: if some pos params were skipped (defaults) but a
        # later pos param is present, rebuild fully explicit
        pos_params = [p for p in params if p[3] == "pos"]
        if len(args) != len(pos_params):
            args = []
            for name, _ann, default, _k in pos_params:
                if name == override_param:
                    args.append(override_value)
                elif name in types and types[name][0] in variant:
                    args.append(variant[types[name][0]])
                elif default is not None:
                    ok, v = _literal(default)
                    if not ok:
                        return None
                    args.append(v)
                else:
                    return None
        return args, kwargs

    try:
        source = _extract(fn, tree, text)
    except CannotRun as e:
        entry["unproven"] = 1
        return entry, (f"{rel}:{fn.lineno} {fn.name}(): boundary claims "
                       f"unproven — cannot run in isolation ({e}); "
                       f"confirm boundary behaviour by hand")

    baseline = None
    variant_calls = []
    for variant in [BASELINES] + BASELINE_VARIANTS:
        built = build_args(variant)
        if built is None:
            entry["unproven"] = 1
            return entry, (f"{rel}:{fn.lineno} {fn.name}(): boundary claims "
                           f"unproven — baseline arguments cannot be "
                           f"constructed for all required parameters; "
                           f"confirm boundary behaviour by hand")
        variant_calls.append((variant, built))
    outcomes = _run_probes(source, fn.name,
                           [built for _v, built in variant_calls])
    outcome = outcomes[-1] if outcomes else {"status": "cannot_run"}
    for (variant, built), oc in zip(variant_calls, outcomes):
        if oc["status"] == "returned":
            baseline = (variant, built, oc)
            break
    if baseline is None:
        entry["unproven"] = 1
        return entry, (f"{rel}:{fn.lineno} {fn.name}(): boundary claims "
                       f"unproven — baseline call does not return "
                       f"({_outcome_text(outcome)}), so boundary outcomes "
                       f"would prove nothing; confirm by hand")
    variant = baseline[0]
    entry["baseline"] = {"call": _call_repr(fn.name, baseline[1][0],
                                           baseline[1][1]),
                         "outcome": _outcome_text(baseline[2])}

    # probe plan: guards first, then hunk edges, then generic boundaries
    plan = []  # (kind, param, value, description, line, expected_or_None)
    seen_keys = set()

    def add(kind, param, value, desc, line, expected=None):
        key = (param, json.dumps(value, sort_keys=True, default=str), kind)
        if key in seen_keys:
            return
        seen_keys.add(key)
        plan.append((kind, param, value, desc, line, expected))

    guards = []
    for node in ast.walk(fn):
        if isinstance(node, ast.If):
            bv = _boundary_value(node.test, types)
            outcome = _guard_outcome(node)
            if bv and outcome:
                guards.append((node.lineno not in added, node.lineno,
                               bv, outcome))
    for _not_in_hunk, line, (param, value, desc), outcome in sorted(guards):
        add("boundary_guard", param, value, desc, line, outcome)
    for param, value, desc, line in _edge_values(fn, types, added):
        add("boundary_edge", param, value, desc, line)
    generic = []
    per_param = {p: _generic_values(types[p][0]) for p in types}
    idx = 0
    while any(idx < len(v) for v in per_param.values()):
        for p in types:
            if idx < len(per_param[p]):
                generic.append((p, per_param[p][idx]))
        idx += 1
    for param, value in generic:
        add("boundary_probe", param, value,
            f"{param}={_value_repr(value)}"[:60], fn.lineno)

    plan = plan[:MAX_PROBES_PER_FUNCTION]
    failed_generic = []
    runnable = []
    for item in plan:
        built = build_args(variant, item[1], item[2])
        if built is not None:
            runnable.append((item, built))
    outcomes = _run_probes(source, fn.name,
                           [built for _item, built in runnable])
    for ((kind, param, value, desc, line, expected), built), outcome \
            in zip(runnable, outcomes):
        args, kwargs = built
        call = _call_repr(fn.name, args, kwargs)
        ev = [{"file": rel, "line": line,
               "text": lines[line - 1].strip()[:160]
               if 1 <= line <= len(lines) else "",
               "expect": fn.name, "role": "diff"}]
        if kind == "boundary_guard":
            exp_kind, exp_exc = expected
            ok = (outcome["status"] == "returned" if exp_kind == "return"
                  else outcome["status"] == "raised"
                  and outcome.get("exc") == exp_exc)
            if outcome["status"] in ("timeout", "cannot_run"):
                status, basis = "unproven", (
                    f"guard at {rel}:{line} states {desc} -> {exp_kind}"
                    f"{' ' + exp_exc if exp_exc else ''}, but the probe "
                    f"could not run ({_outcome_text(outcome)}); "
                    f"cannot-run is unproven, never a flag")
                entry["unproven"] += 1
                failed_generic.append(f"{call} ({desc})")
            elif ok:
                status, basis = "proven", (
                    f"guard at {rel}:{line} states {desc} -> {exp_kind}"
                    f"{' ' + exp_exc if exp_exc else ''}; execution agrees")
                entry["proven"] += 1
            else:
                status, basis = "proven_violation", (
                    f"guard at {rel}:{line} states {desc} -> {exp_kind}"
                    f"{' ' + exp_exc if exp_exc else ''}, baseline "
                    f"{entry['baseline']['call']} returns, but {call} "
                    f"{_outcome_text(outcome)}")
            claim_text = (f"{fn.name}() guard '{desc}' "
                          f"({rel}:{line}): {call} {_outcome_text(outcome)}")
        else:
            handled = outcome["status"] == "returned" or (
                outcome["status"] == "raised"
                and outcome.get("exc") in DELIBERATE_RAISES)
            if handled:
                status, basis = "proven", (
                    "boundary input executes without an unexpected "
                    "exception; outcome recorded, re-runnable")
                entry["proven"] += 1
            else:
                status, basis = "unproven", (
                    "boundary input does not execute cleanly and no guard "
                    "in the code states the intended behaviour; a crash "
                    "here may be legitimate, so this is unproven, "
                    "never a flag")
                entry["unproven"] += 1
                failed_generic.append(f"{call} {_outcome_text(outcome)}")
            claim_text = (f"{fn.name}() boundary {desc}: "
                          f"{call} {_outcome_text(outcome)}")
        entry["claims"].append({
            "kind": kind, "claim": claim_text, "evidence": ev,
            "verdict": {"status": status, "basis": basis},
            "call": call, "outcome": outcome,
        })

    must_confirm = None
    if failed_generic:
        must_confirm = (f"{rel}:{fn.lineno} {fn.name}(): boundary inputs "
                        f"unproven — {'; '.join(failed_generic[:4])}"
                        f"{' …' if len(failed_generic) > 4 else ''}; "
                        f"confirm intended behaviour")
    return entry, must_confirm


def analyze(files):
    """files: [(rel, post_image_text, added_line_set)] for changed
    Python source files. Returns the boundary bundle section plus
    counts the checker folds into completeness/risk."""
    t0 = time.perf_counter()
    functions, flags, must_confirm = [], [], []
    suppressed = collections.Counter()
    changed = []
    for rel, text, added in files:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        lines = text.splitlines()
        for node in tree.body:
            if isinstance(node, ast.AsyncFunctionDef):
                if any(node.lineno <= l <= (node.end_lineno or node.lineno)
                       for l in added):
                    suppressed["boundary_async_function"] += 1
                continue
            if not isinstance(node, ast.FunctionDef):
                continue
            if not any(node.lineno <= l <= (node.end_lineno or node.lineno)
                       for l in added):
                continue
            if not _params(node):
                suppressed["boundary_no_parameters"] += 1
                continue
            changed.append((rel, node, tree, text, added, lines))

    overflow = changed[MAX_FUNCTIONS:]
    if overflow:
        must_confirm.append(
            f"{len(overflow)} changed function(s) beyond the "
            f"{MAX_FUNCTIONS}-function boundary cap were not probed; "
            f"confirm their boundary behaviour by hand")
    for rel, fn, tree, text, added, lines in changed[:MAX_FUNCTIONS]:
        entry, mc = _analyze_function(rel, fn, tree, text, added, lines)
        if "suppressed_reason" in entry:
            suppressed["boundary_no_inferable_parameters"] += 1
            continue
        if mc:
            entry["unproven_reason"] = mc
            must_confirm.append(mc)
        functions.append(entry)
        for c in entry["claims"]:
            if c["verdict"]["status"] == "proven_violation":
                flags.append({
                    "id": f"boundary_violation-{len(flags) + 1}",
                    "kind": "boundary_violation",
                    "claim": c["claim"], "evidence": c["evidence"],
                    "verdict": c["verdict"], "ledger": [],
                })
    proven = sum(f["proven"] for f in functions)
    unproven = sum(f["unproven"] for f in functions) + (1 if overflow else 0)
    return {
        "version": VERSION,
        "summary": (f"{proven} boundary claim(s) proven, {unproven} "
                    f"unproven, {len(flags)} proven violation(s) across "
                    f"{len(functions)} changed function(s) probed"),
        "functions": functions,
        "proven_claims": proven,
        "unproven_claims": unproven,
        "overflow_functions": len(overflow),
        "flags": flags,
        "must_confirm": must_confirm,
        "suppressed": {"count": sum(suppressed.values()),
                       "by_gate": dict(suppressed)},
        "seconds": round(time.perf_counter() - t0, 3),
        "method": ("changed functions only; extraction + isolated "
                   "subprocess, fresh globals and a timer per probe; "
                   "cannot-run and generic "
                   "boundary crashes are unproven, never flags; only "
                   "an explicit guard contradicted by execution flags"),
    }
