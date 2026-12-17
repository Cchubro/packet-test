"""The closed loop: one command, one proof packet, three legs.

  claim    -- belong checks the diff against the project's own ledger
              (does this code belong here?), boundary probes included,
              executed inside the sandbox, never on the host.
  behavior -- the test command runs inside a bubblewrap sandbox on a
              throwaway copy of the repo: no network, no home, caps on
              time/CPU/memory/disk/processes, fail-closed preflight.
  result   -- lie-detector seals the sandbox run into a receipt, then
              the same command replays in a second fresh sandbox and
              five detectors judge whether the green check lied.

``prove`` seals all three legs under one sha256 digest. ``verify``
re-derives them: digest recomputed, claim packet re-run from its
embedded inputs, command replayed in a fresh sandbox, detectors
re-judged against the sealed receipt. A digest proves the packet was
not edited after sealing; it does not prove who sealed it -- there is
no identity layer here, by design.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .belong import checker, packet as belong_packet
from .lie_detector.detectors import DETECTORS, KINDS, CheckContext
from .lie_detector.hashing import sha256_text, snapshot_tree
from .lie_detector.parse import parse_test_output
from .lie_detector.receipt import _utcnow, build_receipt

SCHEMA = "packet-test/proof-packet/v1"
COPY_EXCLUDES = {"__pycache__", ".pytest_cache", ".mypy_cache"}


class ProveRefused(Exception):
    """A leg could not run; no packet is sealed (fail-closed)."""


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _digest(packet: dict) -> str:
    body = {k: v for k, v in packet.items() if k != "digest"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def _git(repo: str, *args: str) -> str | None:
    try:
        r = subprocess.run(["git", "-C", repo, *args],
                           capture_output=True, text=True, timeout=30)
    except OSError:
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def _copy_repo(repo: str, dest: str, disk_mb: int) -> int:
    """Copy the working tree (symlinks preserved, never followed out of
    the tree) into the sandbox work dir. Returns bytes copied."""
    def ignore(_dir, names):
        return [n for n in names if n in COPY_EXCLUDES]
    shutil.copytree(repo, dest, symlinks=True, ignore=ignore)
    total = 0
    for dirpath, _dirs, files in os.walk(dest):
        for name in files:
            try:
                total += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                pass
    if total > disk_mb * 1024 * 1024:
        raise ProveRefused(
            f"repo copy is {total // (1024 * 1024)}MB, over the "
            f"--disk {disk_mb}MB sandbox cap; raise --disk or shrink "
            "the tree (nothing was run)")
    return total


def _sandbox_run(repo: str, command: list[str], caps: dict) -> dict:
    """Run command once in the sandbox on a fresh copy of repo."""
    pkg_parent = os.path.dirname(os.path.dirname(
        os.path.abspath(__file__)))
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "PYTHONPATH": pkg_parent}
    with tempfile.TemporaryDirectory(prefix="packet-test-") as td:
        work = os.path.join(td, "work")
        copied = _copy_repo(repo, work, caps["disk"])
        argv = [sys.executable, "-m", "packet_test.sandbox.sandbox_run",
                "--workdir", work,
                "--timeout", str(caps["timeout"]),
                "--cpu", str(caps["cpu"]),
                "--mem", str(caps["mem"]),
                "--disk", str(caps["disk"]),
                "--", *command]
        started = _utcnow()
        t0 = time.monotonic()
        try:
            r = subprocess.run(argv, capture_output=True, text=True,
                               timeout=caps["timeout"] + 60, env=env)
        except subprocess.TimeoutExpired:
            raise ProveRefused(
                "sandbox runner itself timed out; nothing was proven")
        duration = round(time.monotonic() - t0, 3)
        if r.returncode == 3 and "sandbox-run: REFUSED" in r.stderr:
            last = r.stderr.strip().splitlines()[-1]
            raise ProveRefused(f"sandbox refused (fail-closed): {last}")
        # The runner's own diagnostic lines (workdir path, caps) are
        # not command output; sealing them would make every replay
        # "differ" on a random tmp path. Strip them, keep the rest.
        stderr = "\n".join(
            line for line in r.stderr.splitlines()
            if not line.startswith("sandbox-run:")) 
        if stderr:
            stderr += "\n"
        return {
            "exit_code": r.returncode,
            "stdout": r.stdout,
            "stderr": stderr,
            "started_at": started,
            "ended_at": _utcnow(),
            "duration_s": duration,
            "copied_bytes": copied,
        }


def _judge(receipt: dict, repo: str, replayed: dict | None,
           replay_error: str | None, replay_requested: bool) -> dict:
    """Run the five lie detectors against a sealed receipt."""
    ctx = CheckContext(
        receipt=receipt,
        root=repo,
        cwd=repo,
        current=snapshot_tree(repo) if os.path.isdir(repo) else None,
        replayed=replayed,
        replay_error=replay_error,
        replay_requested=replay_requested,
    )
    lies, uncheckable = [], []
    for kind in KINDS:
        found, unknown = DETECTORS[kind](ctx)
        lies.extend(found)
        uncheckable.extend(unknown)
    return {
        "verdict": "LIES FOUND" if lies else "HOLDS",
        "lies": lies,
        "uncheckable": uncheckable,
    }


def _replayed(run: dict) -> dict:
    combined = (run["stdout"] + "\n" + run["stderr"]) \
        if run["stderr"] else run["stdout"]
    return {
        "exit_code": run["exit_code"],
        "stdout": run["stdout"],
        "stderr": run["stderr"],
        "stdout_sha256": sha256_text(run["stdout"]),
        "tests": parse_test_output(combined),
    }


def prove(repo: str, diff: str, command: list[str], out: str,
          caps: dict, run_boundary: bool = True) -> tuple[dict, list[str]]:
    """Run all three legs and seal the packet. Returns (packet, lines).
    Raises ProveRefused if any leg cannot run -- no packet is written
    for a loop that did not close."""
    repo = os.path.abspath(repo)
    if not os.path.isdir(repo):
        raise ProveRefused(f"repo {repo} does not exist")
    if not command:
        raise ProveRefused("no command given after --")

    # Leg 1: claim. belong checks the diff against the ledger; its
    # boundary probes execute inside the sandbox (see belong.boundary).
    claim_packet = checker.check_packet(
        repo, diff, run_boundary=run_boundary)
    bundle = claim_packet["bundle"]

    # Leg 2: behavior. The command runs in the sandbox, twice, each
    # time on a fresh copy -- run A is sealed, run B is the replay the
    # result leg judges. The host never executes the command.
    run_a = _sandbox_run(repo, command, caps)
    receipt = build_receipt(
        command=command, cwd=repo, root=repo,
        exit_code=run_a["exit_code"], stdout=run_a["stdout"],
        stderr=run_a["stderr"], started_at=run_a["started_at"],
        ended_at=run_a["ended_at"], env_names=(), receipt_path=out)
    # The sandbox environment is cleared by construction; record that
    # plainly instead of the host variables build_receipt would name.
    receipt["env"] = {}
    receipt["sandbox"] = {
        "runner": "bubblewrap (packet_test.sandbox)",
        "network": "off", "home": "absent", "preflight": "SANDBOX-OK",
        "caps": caps,
    }
    run_b = _sandbox_run(repo, command, caps)

    # Leg 3: result. Five detectors judge the sealed receipt against
    # the replay and the current tree.
    report = _judge(receipt, repo, _replayed(run_b), None, True)

    flags = len(bundle.get("claims", []))
    holds = (flags == 0 and run_a["exit_code"] == 0
             and report["verdict"] == "HOLDS")
    packet = {
        "schema": SCHEMA,
        "tool": f"packet-test {__version__}",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "repo": {
            "head": _git(repo, "rev-parse", "HEAD"),
            "dirty": bool(_git(repo, "status", "--porcelain")),
            "diff_spec": diff,
        },
        "command": command,
        "caps": caps,
        "legs": {
            "claim": claim_packet,
            "behavior": {
                "exit_code": run_a["exit_code"],
                "duration_s": run_a["duration_s"],
                "replay_exit_code": run_b["exit_code"],
                "replay_duration_s": run_b["duration_s"],
                "sandbox": receipt["sandbox"],
            },
            "result": {"receipt": receipt, "lie_report": report},
        },
        "verdict": {
            "holds": holds,
            "claim_flags": flags,
            "must_confirm": bundle.get("must_confirm_total"),
            "sandbox_exit_code": run_a["exit_code"],
            "lie_verdict": report["verdict"],
            "lies": len(report["lies"]),
            "uncheckable": len(report["uncheckable"]),
        },
        "verify": "packet-test verify <this-file> --repo <repo-path> "
                  "(digest + claim re-run + sandbox replay + detectors; "
                  "exit 0 = packet holds)",
        "limits": "digest proves the packet was not edited after "
                  "sealing, not who sealed it; sandbox is bubblewrap "
                  "(shared kernel, Linux only), not a microVM",
    }
    packet["digest"] = _digest(packet)
    Path(out).write_text(json.dumps(packet, indent=1, ensure_ascii=False))
    lines = [
        f"claim: {flags} flag(s), "
        f"must-confirm {bundle.get('must_confirm_total')}, "
        f"risk {(bundle.get('risk') or {}).get('score')}",
        f"behavior: sandbox exit {run_a['exit_code']} "
        f"({run_a['duration_s']}s), replay exit {run_b['exit_code']} "
        f"({run_b['duration_s']}s), network off, preflight SANDBOX-OK",
        f"result: {report['verdict']} "
        f"({len(report['lies'])} lie(s), "
        f"{len(report['uncheckable'])} uncheckable)",
    ]
    for lie in report["lies"]:
        lines.append(f"  LIE [{lie.get('kind')}] {lie.get('detail')}")
    lines.append(f"packet written: {out} "
                 f"(digest {packet['digest'][:16]}…)")
    lines.append("PACKET HOLDS" if holds else "PACKET DOES NOT HOLD")
    return packet, lines


def verify(packet_path: str, repo: str, replay: bool = True,
           rerun_claim: bool = True) -> tuple[bool, list[str]]:
    """Re-derive a sealed packet against repo. Returns (ok, lines)."""
    repo = os.path.abspath(repo)
    try:
        packet = json.loads(Path(packet_path).read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return False, [f"FAIL unreadable packet: {exc}"]
    if not isinstance(packet, dict) or packet.get("schema") != SCHEMA:
        return False, [f"FAIL not a {SCHEMA} packet"]
    lines, ok = [], True
    if _digest(packet) != packet.get("digest"):
        return False, ["FAIL digest: packet was edited after sealing"]
    lines.append(f"digest ok {packet['digest'][:16]}… (unedited)")

    claim_ok, claim_lines = belong_packet.verify_packet(
        packet["legs"]["claim"], repo, rerun=rerun_claim)
    lines.append(f"claim: {'ok' if claim_ok else 'FAIL'}")
    lines += [f"  {line}" for line in claim_lines]
    ok = ok and claim_ok

    receipt = packet["legs"]["result"]["receipt"]
    replayed, replay_error = None, None
    if replay:
        try:
            run = _sandbox_run(repo, packet["command"], packet["caps"])
            replayed = _replayed(run)
            lines.append(f"behavior: sandbox replay exit "
                         f"{run['exit_code']} ({run['duration_s']}s)")
        except ProveRefused as exc:
            replay_error = str(exc)
            lines.append(f"behavior: FAIL {exc}")
    report = _judge(receipt, repo, replayed, replay_error, replay)
    lines.append(f"result: {report['verdict']} "
                 f"({len(report['lies'])} lie(s), "
                 f"{len(report['uncheckable'])} uncheckable)")
    for lie in report["lies"]:
        lines.append(f"  LIE [{lie.get('kind')}] {lie.get('detail')}")
    for item in report["uncheckable"]:
        lines.append(f"  UNCHECKABLE [{item.get('kind')}] "
                     f"{item.get('detail')}")
    ok = ok and report["verdict"] == "HOLDS" and replay_error is None
    # The sealed verdict is part of what verify re-derives: a packet
    # that sealed a failing loop cannot verify as holding.
    if not packet["verdict"]["holds"]:
        lines.append("sealed verdict: packet did not hold when sealed "
                     f"({packet['verdict']})")
        ok = False
    lines.append("PACKET HOLDS" if ok else "PACKET FAILS")
    return ok, lines
