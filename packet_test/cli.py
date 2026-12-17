"""packet-test CLI.

  packet-test prove --repo R --diff D --out packet.json -- CMD...
      Claim check + sandbox run + result verification, sealed into
      one proof packet. Exit 0 = packet holds (no flags, no
      must-confirm, nothing uncheckable), 1 = a leg failed or was
      weakened, 2 = a leg could not run (nothing sealed).
  packet-test verify packet.json --repo R
      Re-derive the packet: digest, claim re-run, sandbox replay,
      lie detectors. Exit 0 = holds, 1 = fails, 2 = unreadable.
  packet-test belong ... / lie-detector ... / sandbox ...
      The three legs standalone, for when you only need one.
"""
from __future__ import annotations

import argparse
import shlex
import sys

from . import __version__
from .prove import ProveRefused, prove, verify

DEFAULT_CAPS = {"timeout": 120, "cpu": 60, "mem": 2048, "disk": 256}


def _caps(args) -> dict:
    return {"timeout": args.timeout, "cpu": args.cpu,
            "mem": args.mem, "disk": args.disk}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Standalone legs keep their own parsers and exit codes.
    if argv[:1] == ["belong"]:
        from .belong import scanner
        return scanner.main(argv[1:])
    if argv[:1] == ["lie-detector"]:
        from .lie_detector import cli as lie_cli
        return lie_cli.main(argv[1:])
    if argv[:1] == ["sandbox"]:
        from .sandbox import sandbox_run
        return sandbox_run.main(argv[1:])

    parser = argparse.ArgumentParser(
        prog="packet-test",
        description="Run it in the box, check the claim, verify the "
                    "result -- one command, one proof packet a "
                    "reviewer re-runs instead of trusting.")
    parser.add_argument("--version", action="version",
                        version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="action", required=True)

    p = sub.add_parser(
        "prove", help="claim + sandbox + result, sealed in one packet")
    p.add_argument("--repo", required=True,
                   help="git repo whose working tree is tested")
    p.add_argument("--diff", required=True,
                   help="diff file, '-', git ref, A..B, WORKTREE, "
                        "or STAGED (the claim belong checks)")
    p.add_argument("--out", default="packet-test-packet.json",
                   help="where to write the proof packet")
    p.add_argument("--no-boundary", action="store_true",
                   help="skip belong boundary probes (weaker claim leg)")
    p.add_argument("--timeout", type=int, default=DEFAULT_CAPS["timeout"])
    p.add_argument("--cpu", type=int, default=DEFAULT_CAPS["cpu"])
    p.add_argument("--mem", type=int, default=DEFAULT_CAPS["mem"],
                   help="sandbox address-space cap, MB")
    p.add_argument("--disk", type=int, default=DEFAULT_CAPS["disk"],
                   help="sandbox work-dir cap, MB")
    p.add_argument("command", nargs=argparse.REMAINDER,
                   help="test command, after --; runs inside the "
                        "sandbox at /work, never on the host")

    v = sub.add_parser(
        "verify", help="re-derive a sealed proof packet")
    v.add_argument("packet")
    v.add_argument("--repo", required=True)
    v.add_argument("--no-replay", action="store_true",
                   help="skip the sandbox replay (weakened: "
                        "reproducibility uncheckable, never holds)")
    v.add_argument("--no-rerun", action="store_true",
                   help="skip re-running the claim leg from its "
                        "embedded inputs (weakened: never holds)")
    v.add_argument("--expect-command", metavar="CMD",
                   help="bind the packet to this exact command, e.g. "
                        "--expect-command 'python3 -m unittest "
                        "discover -v'; mismatch fails verify")
    v.add_argument("--allow-packet-caps", action="store_true",
                   help="replay under the packet's own caps instead "
                        "of clamping to the verify defaults")

    args = parser.parse_args(argv)
    if args.action == "prove":
        command = args.command[1:] if args.command[:1] == ["--"] \
            else args.command
        try:
            packet, lines = prove(
                args.repo, args.diff, command, args.out, _caps(args),
                run_boundary=not args.no_boundary)
        except ProveRefused as exc:
            print(f"packet-test prove: {exc}", file=sys.stderr)
            return 2
        print("\n".join(lines))
        return 0 if packet["verdict"]["holds"] else 1
    if args.action == "verify":
        try:
            ok, lines = verify(
                args.packet, args.repo,
                replay=not args.no_replay,
                rerun_claim=not args.no_rerun,
                expect_command=(shlex.split(args.expect_command)
                                if args.expect_command else None),
                allow_packet_caps=args.allow_packet_caps)
        except ProveRefused as exc:
            print(f"packet-test verify: {exc}", file=sys.stderr)
            return 2
        print("\n".join(lines))
        return 0 if ok else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
