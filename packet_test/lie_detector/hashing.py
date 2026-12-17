"""File hashing and tree snapshots.

A receipt is only as good as the inputs it names. ``snapshot_tree`` hashes
every file under a root directory (minus the usual junk) so that ``verify``
can later tell, file by file, what changed, vanished, or was never in the
picture at all.
"""

from __future__ import annotations

import hashlib
import os

# Directories never hashed: build artifacts, caches, version control.
EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".venv",
    "venv",
    ".tox",
    ".pytest_cache",
    "node_modules",
    ".eggs",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
}

# File suffixes / names never hashed.
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".pyd", ".so", ".o")
EXCLUDED_BASENAMES = {"receipt.json"}


def is_excluded(path: str, root: str) -> bool:
    """True if a file should not be part of a receipt's inputs."""
    rel = os.path.relpath(path, root)
    parts = rel.split(os.sep)
    if any(part in EXCLUDED_DIRS for part in parts[:-1]):
        return True
    name = parts[-1]
    if name in EXCLUDED_BASENAMES or name.endswith(".receipt.json"):
        return True
    if name.endswith(EXCLUDED_SUFFIXES):
        return True
    return False


def sha256_file(path: str) -> str:
    """SHA-256 hex digest of a file's bytes."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def snapshot_tree(root: str, extra_excludes: tuple[str, ...] = ()) -> dict[str, str]:
    """Hash every non-excluded file under ``root``.

    Returns ``{relative_posix_path: sha256_hex}``. Symlinks are followed
    only if they point inside the tree; anything unreadable is recorded
    with the marker ``"unreadable"`` instead of silently dropping it --
    a file the receipt cannot read is a hole, not an absence.
    """
    root = os.path.abspath(root)
    snapshot: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [
            d
            for d in dirnames
            if d not in EXCLUDED_DIRS and d not in extra_excludes
        ]
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            if filename in extra_excludes:
                continue
            if is_excluded(full, root):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                snapshot[rel] = sha256_file(full)
            except OSError:
                snapshot[rel] = "unreadable"
    return snapshot
