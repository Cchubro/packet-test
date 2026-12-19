"""The receipt: what ran, on what inputs, under what config.

A receipt is a JSON file. It is the whole case for a green check: if the
receipt cannot re-derive the verdict, the verdict is a rumor. v0.1 keeps
one format version and refuses to verify receipts it does not understand
rather than guessing.
"""

from __future__ import annotations

import json
import os
import stat
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone

from . import __version__
from .hashing import sha256_file, sha256_text, snapshot_tree
from .parse import parse_test_output

FORMAT = "lie-detector-receipt/1"

# Files whose contents are config, not code: a silent change to any of
# these changes what the verdict means, so they are hashed separately
# from the input tree and reported on their own line.
CONFIG_FILES = (
    "pyproject.toml",
    "pytest.ini",
    "setup.cfg",
    "tox.ini",
    ".coveragerc",
    "setup.py",
    "conftest.py",
    "package.json",
    "package-lock.json",
)

MAX_STORED_OUTPUT = 512 * 1024  # bytes of stdout/stderr kept in a receipt


class ReceiptError(ValueError):
    pass


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def node_version() -> str | None:
    """The Node version in force, or None when Node is not installed.

    v0.3: a green check from a JS repo runs under Node the way a Python
    check runs under Python. The receipt records it so ``verify`` can
    catch a silent runtime change, exactly as it already does for the
    Python version. A repo with no Node records None -- never an error.
    """
    if shutil.which("node") is None:
        return None
    try:
        proc = subprocess.run(
            ["node", "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    version = proc.stdout.strip()
    return version or None


def _store_output(text: str) -> dict:
    if len(text.encode("utf-8", "replace")) <= MAX_STORED_OUTPUT:
        return {"text": text, "truncated": False}
    # "ignore", not "replace": a cut through a multi-byte character
    # drops the partial character instead of storing U+FFFD.
    kept = text.encode("utf-8", "replace")[:MAX_STORED_OUTPUT].decode(
        "utf-8", "ignore"
    )
    return {"text": kept, "truncated": True}


def _config_snapshot(root: str) -> dict[str, str | None]:
    snapshot: dict[str, str | None] = {}
    for name in CONFIG_FILES:
        path = os.path.join(root, name)
        try:
            mode = os.lstat(path).st_mode
        except OSError:
            snapshot[name] = None
            continue
        # Never follow a config symlink out of the tree.
        snapshot[name] = (sha256_file(path)
                          if stat.S_ISREG(mode) else "non-regular")
    return snapshot


def _coverage_snapshot(root: str) -> dict | None:
    """Parse coverage.xml if the run produced one.

    Returns per-file line coverage, or None when there is no coverage
    evidence at all. A file at 0% is a file the verdict never touched.
    """
    path = os.path.join(root, "coverage.xml")
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > 16 * 1024 * 1024:
        return {"source": "coverage.xml", "files": {},
                "unparsable": True}
    try:
        import xml.etree.ElementTree as ET

        tree = ET.parse(path)
        files: dict[str, dict] = {}
        for package in tree.getroot().iter("package"):
            for cls in package.iter("class"):
                filename = cls.get("filename")
                lines = cls.find("lines")
                if filename is None or lines is None:
                    continue
                hits = [
                    int(line.get("hits", 0))
                    for line in lines.iter("line")
                ]
                total = len(hits)
                covered = sum(1 for hit in hits if hit > 0)
                files[filename] = {
                    "lines": total,
                    "covered": covered,
                    "percent": (100.0 * covered / total) if total else None,
                }
        return {"source": "coverage.xml", "files": files}
    except Exception:
        return {"source": "coverage.xml", "files": {}, "unparsable": True}


def build_receipt(
    *,
    command: list[str],
    cwd: str,
    root: str,
    exit_code: int,
    stdout: str,
    stderr: str,
    started_at: str,
    ended_at: str,
    env_names: tuple[str, ...],
    receipt_path: str,
) -> dict:
    """Assemble a receipt from a finished run."""
    inputs = snapshot_tree(root)
    # The receipt itself is never one of its own inputs.
    rel_receipt = os.path.relpath(os.path.abspath(receipt_path), os.path.abspath(root))
    inputs.pop(rel_receipt.replace(os.sep, "/"), None)

    env: dict[str, str | None] = {}
    for name in env_names:
        env[name] = os.environ.get(name)
    for name in ("PYTHONPATH", "PYTHONHASHSEED"):
        if name in os.environ and name not in env:
            env[name] = os.environ[name]

    # Test runners split their output across streams -- unittest prints
    # its summary to stderr, pytest to stdout. Counts come from the
    # combined output, so a green check cannot hide by printing to the
    # stream the parser does not read.
    combined = (stdout + "\n" + stderr) if stderr else stdout

    return {
        "format": FORMAT,
        "tool": f"lie-detector {__version__}",
        "command": command,
        "cwd": os.path.abspath(cwd),
        "root": os.path.abspath(root),
        "started_at": started_at,
        "ended_at": ended_at,
        "exit_code": exit_code,
        "stdout_sha256": sha256_text(stdout),
        "stderr_sha256": sha256_text(stderr),
        "stdout": _store_output(stdout),
        "stderr": _store_output(stderr),
        "python": sys.version.split()[0],
        "node": node_version(),
        "platform": platform.platform(),
        "inputs": inputs,
        "config": _config_snapshot(root),
        "env": env,
        "tests": parse_test_output(combined),
        "coverage": _coverage_snapshot(root),
    }


def write_receipt(receipt: dict, path: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(receipt, handle, indent=2, sort_keys=True)
        handle.write("\n")


MAX_RECEIPT_BYTES = 64 * 1024 * 1024


def load_receipt(path: str) -> dict:
    try:
        if os.path.getsize(path) > MAX_RECEIPT_BYTES:
            raise ReceiptError(
                f"receipt {path} over {MAX_RECEIPT_BYTES // (1024*1024)}MB cap")
        with open(path, encoding="utf-8") as handle:
            receipt = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise ReceiptError(f"cannot read receipt {path}: {exc}") from exc
    if not isinstance(receipt, dict) or receipt.get("format") != FORMAT:
        shown = (
            receipt.get("format") if isinstance(receipt, dict) else "not-json"
        )
        raise ReceiptError(
            f"receipt {path} is not a {FORMAT} receipt (got format={shown!r})"
        )
    for key in ("command", "cwd", "root", "inputs", "config", "tests"):
        if key not in receipt:
            raise ReceiptError(f"receipt {path} is missing key {key!r}")
    if not isinstance(receipt["command"], list) or not all(
            isinstance(x, str) for x in receipt["command"]):
        raise ReceiptError(f"receipt {path} command is not a string list")
    if not isinstance(receipt["inputs"], dict) or not isinstance(
            receipt["config"], dict) or not isinstance(
            receipt["tests"], dict):
        raise ReceiptError(f"receipt {path} has malformed sections")
    return receipt
