"""The lie report: what the receipt claims, and what is actually true.

``verify_receipt`` is orchestration only. It loads the receipt, takes
one snapshot of the input tree, runs one replay of the recorded
command, and hands the same context to each detector in turn -- one
detector per lie kind, registered in :mod:`lie_detector.detectors`.
The detectors do the judging; this module only assembles the report.

Anything the report cannot check (no test ids in the output, replay
command missing) is reported as UNCHECKABLE with the reason -- never
silently passed, never silently failed.
"""

from __future__ import annotations

import os
import subprocess

from .detectors import (
    DETECTORS,
    KINDS,
    CheckContext,
    LIE_NOT_REPRODUCIBLE,
)
from .hashing import sha256_text, snapshot_tree
from .parse import parse_test_output
from .receipt import load_receipt


def verify_receipt(
    receipt_path: str,
    *,
    replay: bool = True,
    kinds: list[str] | None = None,
) -> dict:
    """Verify a receipt. Returns the lie report dict.

    ``kinds`` limits the check to those lie kinds (``None`` means all
    five). The replay runs only when it is needed -- when replay is
    requested and not-reproducible is in scope.
    """
    receipt = load_receipt(receipt_path)
    root = receipt["root"]
    cwd = receipt["cwd"]
    wanted = list(kinds) if kinds is not None else list(KINDS)
    for kind in wanted:
        if kind not in DETECTORS:
            raise ValueError(f"unknown lie kind: {kind!r}")

    current = snapshot_tree(root) if os.path.isdir(root) else None

    # -- Replay: run the recorded command once, compare later. -------
    replay_requested = bool(replay) and LIE_NOT_REPRODUCIBLE in wanted
    replayed = None
    replay_error = None
    if replay_requested:
        if not os.path.isdir(cwd):
            replay_error = (
                f"receipt cwd {cwd} no longer exists -- cannot replay."
            )
        else:
            try:
                proc = subprocess.run(
                    receipt["command"],
                    cwd=cwd,
                    capture_output=True,
                    text=True,
                    timeout=600,
                )
                replayed = {
                    "exit_code": proc.returncode,
                    "stdout": proc.stdout,
                    "stderr": proc.stderr,
                    "stdout_sha256": sha256_text(proc.stdout),
                    "stderr_sha256": sha256_text(proc.stderr),
                    # Same combined-stream rule as the receipt: unittest
                    # reports on stderr, pytest on stdout.
                    "tests": parse_test_output(
                        (proc.stdout + "\n" + proc.stderr)
                        if proc.stderr
                        else proc.stdout
                    ),
                }
            except (OSError, subprocess.TimeoutExpired) as exc:
                replay_error = (
                    "replay could not run the recorded command: "
                    f"{exc}"
                )

    ctx = CheckContext(
        receipt=receipt,
        root=root,
        cwd=cwd,
        current=current,
        replayed=replayed,
        replay_error=replay_error,
        replay_requested=replay_requested,
    )
    lies: list[dict] = []
    uncheckable: list[dict] = []
    for kind in wanted:
        kind_lies, kind_uncheckable = DETECTORS[kind](ctx)
        lies.extend(kind_lies)
        uncheckable.extend(kind_uncheckable)

    # Uncheckable is not a pass: a verdict that could not be fully
    # checked does not hold, it is named UNCHECKABLE.
    verdict = ("LIES FOUND" if lies
               else "UNCHECKABLE" if uncheckable else "HOLDS")
    return {
        # Echo the receipt path as given, so the report a reader sees is
        # the report they can reproduce.
        "receipt": receipt_path,
        "verdict": verdict,
        "command": receipt["command"],
        "recorded_exit_code": receipt["exit_code"],
        "recorded_tests": receipt["tests"],
        "replayed": replayed,
        "lies": lies,
        "uncheckable": uncheckable,
        "weakened": (not replay) or wanted != list(KINDS),
    }
