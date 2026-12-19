"""File hashing and tree snapshots.

A receipt is only as good as the inputs it names. ``snapshot_tree`` hashes
every file under a root directory (minus the usual junk) so that ``verify``
can later tell, file by file, what changed, vanished, or was never in the
picture at all.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat

# Directories never hashed: build artifacts, caches, version control,
# and credential stores (a repo-local .aws/.ssh is a credential
# surface, not source).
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
    ".aws",
    ".ssh",
    ".gnupg",
    ".kube",
}

# Directories whose mere presence is a credential finding.
CREDENTIAL_DIRS = {".aws", ".ssh", ".gnupg", ".kube"}

# File suffixes / names never hashed.
EXCLUDED_SUFFIXES = (".pyc", ".pyo", ".pyd", ".so", ".o")
EXCLUDED_BASENAMES = {"receipt.json"}

# Credential-shaped basenames: never hashed, never copied into the
# sandbox, and surfaced by credential_files() so prove/verify can
# refuse instead of silently sealing around them. Code modules that
# merely talk about credentials (credentials.py, auth.py,
# tokenizer.py) are source, not credentials, and stay in.
_CREDENTIAL_BASENAMES = {
    ".envrc", ".npmrc", ".pypirc", ".netrc", ".git-credentials",
    ".dockercfg", ".htpasswd", "credentials",
}
_CREDENTIAL_SUFFIXES = (
    ".pem", ".key", ".p12", ".pfx", ".keystore", ".jks", ".kdbx",
    ".ovpn", ".ppk",
)
_CREDENTIAL_RE = re.compile(
    r"^(?:"
    r"\.env(?:\..*)?"                                   # .env, .env.*, .env.example
    r"|id_(?:rsa|dsa|ecdsa|ed25519)(?:\..*)?"           # ssh keys (+ .pub)
    r"|(?:credentials|secrets?|tokens?|auth)"
    r"\.(?:json|ya?ml|toml|ini|txt|env)"                # credential data files
    r"|service[-_]?account.*\.json"                     # cloud SA keys
    r"|private[-_]?key(?:\..*)?"                        # private-key.*
    r")$",
    re.IGNORECASE,
)


def is_credential_name(name: str) -> bool:
    """True if a basename is credential-shaped."""
    low = name.lower()
    return (low in _CREDENTIAL_BASENAMES
            or low.endswith(_CREDENTIAL_SUFFIXES)
            or bool(_CREDENTIAL_RE.match(name)))


def is_excluded(path: str, root: str) -> bool:
    """True if a file should not be part of a receipt's inputs."""
    rel = os.path.relpath(path, root)
    parts = rel.split(os.sep)
    if any(part in EXCLUDED_DIRS for part in parts[:-1]):
        return True
    name = parts[-1]
    # Credential files are never inputs and never enter the sandbox
    # copy, by construction (the copy and the snapshot share this).
    if is_credential_name(name):
        return True
    if name in EXCLUDED_BASENAMES or name.endswith(".receipt.json"):
        return True
    if name.endswith(EXCLUDED_SUFFIXES):
        return True
    return False


def credential_files(root: str) -> list[str]:
    """Credential-shaped paths present in the tree (repo-relative,
    names only -- contents are never read). Excluded build/vendor
    dirs are not descended into: what cannot enter the sandbox or
    the packet is not a finding. A credential directory is reported
    once, as the directory."""
    root = os.path.abspath(root)
    found = []
    for dirpath, dirnames, filenames in os.walk(root):
        keep = []
        for d in dirnames:
            if d in CREDENTIAL_DIRS:
                found.append(os.path.relpath(
                    os.path.join(dirpath, d), root).replace(os.sep, "/")
                    + "/")
            elif d not in EXCLUDED_DIRS and not os.path.islink(
                    os.path.join(dirpath, d)):
                keep.append(d)
        dirnames[:] = keep
        for name in filenames:
            if is_credential_name(name):
                found.append(os.path.relpath(
                    os.path.join(dirpath, name), root).replace(os.sep, "/"))
    return sorted(found)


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

    Returns ``{relative_posix_path: sha256_hex}``. Symlinks are never
    followed: a symlink is recorded by the hash of its target string
    (``symlink:<sha256>``), so a link out of the tree cannot pull host
    file contents into the snapshot, and retargeting the link still
    changes the snapshot. Non-regular files (FIFO, socket, device)
    are recorded as ``non-regular`` without being opened -- opening a
    FIFO would hang the snapshot. Anything unreadable is recorded
    with the marker ``"unreadable"`` instead of silently dropping it --
    a file the receipt cannot read is a hole, not an absence.
    """
    root = os.path.abspath(root)
    snapshot: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        keep = []
        for d in dirnames:
            if d in EXCLUDED_DIRS or d in extra_excludes:
                continue
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                rel = os.path.relpath(full, root).replace(os.sep, "/")
                snapshot[rel] = "symlink:" + sha256_text(os.readlink(full))
                continue
            keep.append(d)
        dirnames[:] = keep
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            if filename in extra_excludes:
                continue
            if is_excluded(full, root):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                mode = os.lstat(full).st_mode
            except OSError:
                snapshot[rel] = "unreadable"
                continue
            if stat.S_ISLNK(mode):
                snapshot[rel] = "symlink:" + sha256_text(os.readlink(full))
            elif not stat.S_ISREG(mode):
                snapshot[rel] = "non-regular"
            else:
                try:
                    snapshot[rel] = sha256_file(full)
                except OSError:
                    snapshot[rel] = "unreadable"
    return snapshot
