"""Command line: ``lie-detector run``, ``verify``, and ``taxonomy``.

``run`` wraps one command, runs it, and writes one receipt: what command
ran, what inputs were hashed, what config was in force. It exits with
the wrapped command's exit code, so CI semantics do not change -- green
stays green, red stays red; the receipt is the evidence either way.

``verify`` replays the run from the receipt and prints one lie report.
Exit code 0 means the green check holds with every detector checked;
1 means lies were found, something was uncheckable, or the check was
weakened (--no-replay / --kind subset); 2 means the receipt is
unreadable.

``taxonomy`` prints the five named ways a green check can lie, each
with the detector that catches it.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys

from . import __version__
from .detectors import KINDS, render_taxonomy
from .receipt import _utcnow, build_receipt, load_receipt, write_receipt
from .report import render_json, render_text
from .verify import verify_receipt


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lie-detector",
        description=(
            "A green check is guilty until it proves itself innocent. "
            "Wrap a command, get a receipt; verify the receipt, get a "
            "lie report."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="action", required=True)

    run = sub.add_parser(
        "run",
        help="run one command and write a receipt for it",
    )
    run.add_argument("--receipt", required=True, help="path to write the receipt JSON to")
    run.add_argument(
        "--root",
        default=None,
        help="directory whose files are hashed as inputs (default: current directory)",
    )
    run.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="NAME",
        help="record this environment variable in the receipt (repeatable)",
    )
    run.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="the command to wrap, after --",
    )

    verify = sub.add_parser(
        "verify",
        help="replay a receipt and print the lie report",
    )
    verify.add_argument("--receipt", required=True, help="receipt JSON to verify")
    verify.add_argument(
        "--no-replay",
        action="store_true",
        help="skip re-running the recorded command; check inputs and config only",
    )
    verify.add_argument(
        "--kind",
        action="append",
        default=None,
        choices=KINDS,
        metavar="KIND",
        help="run only this lie detector (repeatable); one of: "
        + ", ".join(KINDS),
    )
    verify.add_argument(
        "--json",
        action="store_true",
        help="print the report as JSON instead of text",
    )

    sub.add_parser(
        "taxonomy",
        help="print the five named ways a green check can lie",
    )
    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    if not args.command:
        print("lie-detector run: no command given after --", file=sys.stderr)
        return 2
    command = args.command
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        print("lie-detector run: no command given after --", file=sys.stderr)
        return 2

    root = os.path.abspath(args.root) if args.root else os.getcwd()
    cwd = os.getcwd()
    if not os.path.isdir(root):
        print(f"lie-detector run: root {root} does not exist", file=sys.stderr)
        return 2

    started_at = _utcnow()
    proc = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    ended_at = _utcnow()

    receipt = build_receipt(
        command=command,
        cwd=cwd,
        root=root,
        exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        started_at=started_at,
        ended_at=ended_at,
        env_names=tuple(args.env),
        receipt_path=args.receipt,
    )
    write_receipt(receipt, args.receipt)
    tests = receipt["tests"]
    ran = tests["ran"] if tests["ran"] is not None else "?"
    print(
        f"receipt written: {args.receipt} "
        f"(exit {proc.returncode}, {tests['parser']} ran {ran} tests, "
        f"{len(receipt['inputs'])} inputs hashed)"
    )
    return proc.returncode


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        report = verify_receipt(
            args.receipt,
            replay=not args.no_replay,
            kinds=args.kind,
        )
    except Exception as exc:  # unreadable receipt, bad format
        print(f"lie-detector verify: {exc}", file=sys.stderr)
        return 2
    print(render_json(report) if args.json else render_text(report), end="")
    if report["verdict"] == "HOLDS" and not report.get("weakened"):
        return 0
    return 1


def _cmd_taxonomy(args: argparse.Namespace) -> int:
    print(render_taxonomy(), end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.action == "run":
        return _cmd_run(args)
    if args.action == "verify":
        return _cmd_verify(args)
    if args.action == "taxonomy":
        return _cmd_taxonomy(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
