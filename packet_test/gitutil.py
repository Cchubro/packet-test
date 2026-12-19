"""Hardened host git: read-only queries against a repo someone else
may have written.

The repo under review is agent-writable, so its .git/config and
.gitattributes are untrusted input. Plain `git diff` in such a repo
can execute repo-configured commands on the host (external diff,
textconv drivers, core.fsmonitor, hooksPath). Every host git call in
this tool therefore goes through run_git: repo config hooks/drivers
are neutralized, global/system config is ignored, pagers and external
diff/textconv are off, and refs are validated before they reach git
so a spec cannot smuggle an option.
"""
from __future__ import annotations

import os
import re
import subprocess

_HARDENING = (
    "-c", "core.fsmonitor=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.pager=cat",
    "-c", "diff.external=",
    "-c", "core.attributesFile=/dev/null",
    "-c", "protocol.ext.allow=never",
    "-c", "core.sshCommand=false",
)
_DIFF_SUBCOMMANDS = {"diff", "show", "log"}
_REF_RE = re.compile(
    r"^(HEAD|@|[A-Za-z0-9][A-Za-z0-9._/-]*?)"
    r"([~^]\d*)*$")


def valid_ref(ref) -> bool:
    """A ref we are willing to hand to git: no leading dash (option
    injection), no whitespace/control, no '..', no empty component."""
    if not isinstance(ref, str) or not ref or len(ref) > 512:
        return False
    if ref.startswith("-") or ".." in ref or "//" in ref:
        return False
    if any(ord(c) < 0x20 or c in " \t\\:*?[]~^" and c not in "~^"
           for c in ref):
        return False
    if ref.endswith(("/", ".", ".lock")):
        return False
    return bool(_REF_RE.match(ref))


def git_env() -> dict:
    env = dict(os.environ)
    env.update({
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_PAGER": "cat",
        "GIT_EXTERNAL_DIFF": "",
        "GIT_ATTR_NOSYSTEM": "1",
    })
    # A caller-supplied GIT_DIR/GIT_WORK_TREE would redirect every
    # query away from the repo named on the command line.
    for key in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE",
                "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"):
        env.pop(key, None)
    return env


def run_git(repo, *args, timeout=60):
    """Run one hardened read-only git command in repo.

    Returns the CompletedProcess. Raises ValueError on a ref-like
    argument that fails validation is the caller's job; this wrapper
    only neutralizes config-driven execution and diff drivers."""
    args = list(args)
    if args and args[0] in _DIFF_SUBCOMMANDS:
        args[1:1] = ["--no-ext-diff", "--no-textconv"]
    return subprocess.run(
        ["git", *_HARDENING, "-C", str(repo), *args],
        capture_output=True, text=True, timeout=timeout, env=git_env())


def run_git_bytes(repo, *args, timeout=60):
    """run_git with binary stdout (git archive extraction)."""
    args = list(args)
    if args and args[0] in _DIFF_SUBCOMMANDS:
        args[1:1] = ["--no-ext-diff", "--no-textconv"]
    return subprocess.run(
        ["git", *_HARDENING, "-C", str(repo), *args],
        capture_output=True, timeout=timeout, env=git_env())
