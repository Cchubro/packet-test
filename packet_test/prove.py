"""The closed loop: one command, one proof packet, three legs.

  claim    -- belong checks the diff against the project's own ledger
              (does this code belong here?), boundary probes included,
              executed inside the sandbox, never on the host. Untracked
              files are part of a WORKTREE diff.
  behavior -- the test command runs inside a bubblewrap sandbox on a
              throwaway copy of the repo: no network, no home, caps on
              time/CPU/memory/disk/processes, fail-closed preflight.
              The copy excludes exactly what the receipt does not hash
              (.git, caches, build output, credential-shaped files),
              so nothing unhashed can run and no credential enters
              the box; prove refuses outright when credential-shaped
              files are present, since a packet embeds the diff.
  result   -- lie-detector seals the sandbox run into a receipt, then
              the same command replays in a second fresh sandbox and
              five detectors judge whether the green check lied.

``prove`` seals all three legs under one sha256 digest. ``verify``
re-derives them: digest recomputed, command/caps/diff-spec printed
for the reviewer (and bindable with --expect-command), claim packet
re-run from its embedded inputs, command replayed in a fresh sandbox
under caps clamped to the prove defaults unless the reviewer opts in
to the packet's caps, detectors re-judged against the sealed receipt.

A packet holds only when every leg fully checked: no claim flags, no
must-confirm points, sandbox exit 0, no lies, and nothing uncheckable.
Anything weaker -- must-confirm, uncheckable, --no-boundary,
--no-replay, --no-rerun -- is named and does not hold.

A digest proves the packet was not edited after sealing; it does not
prove who sealed it, and anyone can seal a packet for any command --
there is no identity layer here, by design. What verify establishes
is that this packet, this command, and this repo agree; whether the
command is the project's real test suite is the reviewer's call,
which is why verify prints it and --expect-command binds it.
"""
from __future__ import annotations

import hashlib
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .belong import checker, packet as belong_packet
from .gitutil import run_git
from .lie_detector.detectors import DETECTORS, KINDS, CheckContext
from .lie_detector.hashing import (
    EXCLUDED_DIRS, credential_files, is_excluded, sha256_text,
    snapshot_tree)
from .lie_detector.parse import parse_test_output
from .lie_detector.receipt import _utcnow, build_receipt

SCHEMA = "packet-test/proof-packet/v1"
# The sandbox copy and the receipt snapshot exclude the same things:
# what is not hashed does not run, and what runs is hashed.
COPY_EXCLUDES = set(EXCLUDED_DIRS)
MAX_PACKET_BYTES = 64 * 1024 * 1024
# Verify-side cap defaults: a packet may not raise the reviewer's
# resource budget past these without explicit opt-in.
VERIFY_CAP_DEFAULTS = {"timeout": 120, "cpu": 60, "mem": 2048, "disk": 256}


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
        r = run_git(repo, *args, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout.strip() if r.returncode == 0 else None


def _copy_plan(repo: str, disk_mb: int):
    """Walk the tree once, before copying: total bytes of what would
    be copied, refusing over-cap trees before a byte is written.
    Returns (total_bytes, [(src, rel, is_symlink)])."""
    total = 0
    entries = []
    for dirpath, dirnames, filenames in os.walk(repo):
        keep = []
        for d in dirnames:
            if d in COPY_EXCLUDES:
                continue
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                rel = os.path.relpath(full, repo)
                entries.append((full, rel, True))
                continue
            keep.append(d)
        dirnames[:] = keep
        for name in filenames:
            full = os.path.join(dirpath, name)
            if is_excluded(full, repo):
                continue
            try:
                st = os.lstat(full)
            except OSError:
                continue
            rel = os.path.relpath(full, repo)
            if stat.S_ISLNK(st.st_mode):
                entries.append((full, rel, True))
            elif stat.S_ISREG(st.st_mode):
                total += st.st_size
                entries.append((full, rel, False))
            # Non-regular files are not copied (a FIFO copy would
            # hang); the snapshot records them and they block holds.
    if total > disk_mb * 1024 * 1024:
        raise ProveRefused(
            f"repo copy is {total // (1024 * 1024)}MB, over the "
            f"--disk {disk_mb}MB sandbox cap; raise --disk or shrink "
            "the tree (nothing was run, nothing was copied)")
    return total, entries


def _copy_repo(repo: str, dest: str, disk_mb: int) -> int:
    """Copy exactly the hashed tree into the sandbox work dir:
    regular files and symlinks (preserved, never followed), minus
    every excluded dir/file. Size is checked before copying."""
    total, entries = _copy_plan(repo, disk_mb)
    os.makedirs(dest)
    for src, rel, is_link in entries:
        dst = os.path.join(dest, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if is_link:
            os.symlink(os.readlink(src), dst)
        else:
            shutil.copy2(src, dst)
    return total


# The sandbox runner is invoked by absolute path, never as
# `-m packet_test...`: for `-m`, cwd is sys.path[0] ahead of
# PYTHONPATH, so a repo under review containing a packet_test/
# package would execute on the host before any sandboxing
# (audit 2026-12-19, critical). -P + PYTHONSAFEPATH keep cwd and
# the script dir off sys.path; cwd is the fresh temp dir anyway.
SANDBOX_RUNNER = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "sandbox", "sandbox_run.py")


def _sandbox_run(repo: str, command: list[str], caps: dict) -> dict:
    """Run command once in the sandbox on a fresh copy of repo."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
           "PYTHONSAFEPATH": "1"}
    with tempfile.TemporaryDirectory(prefix="packet-test-") as td:
        work = os.path.join(td, "work")
        copied = _copy_repo(repo, work, caps["disk"])
        argv = [sys.executable, "-P", SANDBOX_RUNNER,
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
                               timeout=caps["timeout"] + 60, env=env,
                               cwd=td)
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
    current = snapshot_tree(repo) if os.path.isdir(repo) else None
    ctx = CheckContext(
        receipt=receipt,
        root=repo,
        cwd=repo,
        current=current,
        replayed=replayed,
        replay_error=replay_error,
        replay_requested=replay_requested,
    )
    lies, uncheckable = [], []
    for kind in KINDS:
        found, unknown = DETECTORS[kind](ctx)
        lies.extend(found)
        uncheckable.extend(unknown)
    # Files the snapshot could not hash (FIFO/device/unreadable) were
    # not copied into the sandbox and cannot be vouched for.
    for rel, marker in sorted((current or {}).items()):
        if marker in ("non-regular", "unreadable"):
            uncheckable.append({
                "kind": "uncovered-file",
                "detail": f"file {rel} is {marker} -- not hashed, not "
                          "copied into the sandbox, not vouched for."})
    verdict = ("LIES FOUND" if lies
               else "UNCHECKABLE" if uncheckable else "HOLDS")
    return {"verdict": verdict, "lies": lies, "uncheckable": uncheckable}


def _replayed(run: dict) -> dict:
    combined = (run["stdout"] + "\n" + run["stderr"]) \
        if run["stderr"] else run["stdout"]
    return {
        "exit_code": run["exit_code"],
        "stdout": run["stdout"],
        "stderr": run["stderr"],
        "stdout_sha256": sha256_text(run["stdout"]),
        "stderr_sha256": sha256_text(run["stderr"]),
        "tests": parse_test_output(combined),
    }


def _diff_binding(repo: str, claim_packet: dict) -> tuple[bool, str]:
    """The claim diff must describe the tree the behavior leg
    copies: recomputed base -> worktree, plus no git-ignored files
    riding into the sandbox unexamined (audit 2026-12-19 H12:
    empty diff + dirty tree could hold)."""
    inputs = claim_packet.get("inputs") or {}
    bound, reason = checker.diff_binding(
        repo, inputs.get("base_ref"), inputs.get("diff_text", ""))
    if not bound:
        return False, reason
    top, prefix = checker.repo_prefix(repo)
    if top is not None:
        path_args = ["--", prefix] if prefix else ["--", "."]
        r = run_git(top, "ls-files", "--others", "--ignored",
                    "--exclude-standard", "-z", *path_args, timeout=30)
        if r.returncode == 0:
            ignored = []
            for rel_top in r.stdout.split("\0"):
                if not rel_top:
                    continue
                rel = rel_top[len(prefix) + 1:] if prefix and \
                    rel_top.startswith(prefix + "/") else rel_top
                if not is_excluded(os.path.join(repo, rel), repo):
                    ignored.append(rel)
            if ignored:
                return False, (
                    f"{len(ignored)} git-ignored file(s) enter the "
                    "sandbox copy unexamined by the claim diff: "
                    + ", ".join(sorted(ignored)[:5]))
    return True, reason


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
    # Credential-shaped files never enter the sandbox copy or the
    # snapshot, and a packet embeds the diff -- sealing around a
    # credential file could share it. Refuse, naming paths only
    # (contents are never read), before any leg runs.
    creds = credential_files(repo)
    if creds:
        raise ProveRefused(
            "credential-shaped file(s) in repo: " + ", ".join(creds)
            + " -- remove them (or the credential directory) and "
            "re-run; nothing was run, nothing was sealed")
    # Size gate before any leg runs: an over-cap tree refuses cleanly
    # instead of filling /tmp first.
    _copy_plan(repo, caps["disk"])

    # Leg 1: claim. belong checks the diff against the ledger; its
    # boundary probes execute inside the sandbox (see belong.boundary).
    try:
        claim_packet = checker.check_packet(
            repo, diff, run_boundary=run_boundary)
    except SystemExit as exc:
        raise ProveRefused(f"claim leg could not run: {exc}") from exc
    bundle = claim_packet["bundle"]
    diff_bound, binding_reason = _diff_binding(repo, claim_packet)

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
    # Paths are repo-relative: a shared packet must not leak host paths.
    receipt["env"] = {}
    receipt["cwd"] = "."
    receipt["root"] = "."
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
    must_confirm = bundle.get("must_confirm_total") or 0
    weakened = not run_boundary
    holds = (flags == 0 and must_confirm == 0
             and (bundle.get("unproven_claims") or 0) == 0
             and diff_bound
             and not weakened
             and run_a["exit_code"] == 0
             and report["verdict"] == "HOLDS")
    packet = {
        "schema": SCHEMA,
        "tool": f"packet-test {__version__}",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "repo": {
            "head": _git(repo, "rev-parse", "HEAD"),
            "dirty": bool(_git(repo, "status", "--porcelain")),
            "diff_spec": diff,
            "base_ref": (claim_packet.get("inputs") or {}).get(
                "base_ref"),
            "diff_bound": diff_bound,
            "diff_binding": binding_reason,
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
            "must_confirm": must_confirm,
            "sandbox_exit_code": run_a["exit_code"],
            "lie_verdict": report["verdict"],
            "lies": len(report["lies"]),
            "uncheckable": len(report["uncheckable"]),
            "weakened": weakened,
        },
        "verify": "packet-test verify <this-file> --repo <repo-path> "
                  "(digest + claim re-run + sandbox replay + detectors; "
                  "exit 0 = packet holds)",
        "limits": "digest proves the packet was not edited after "
                  "sealing, not who sealed it, and anyone can seal a "
                  "packet for any command -- verify prints the command "
                  "and --expect-command binds it; sandbox is bubblewrap "
                  "(shared kernel, Linux only), not a microVM; the "
                  "packet embeds the full diff and command output, so "
                  "sharing it shares that code",
    }
    packet["digest"] = _digest(packet)
    Path(out).write_text(json.dumps(packet, indent=1, ensure_ascii=False))
    lines = [
        f"command: {shlex.join(command)}",
        f"diff: {diff}  caps: timeout={caps['timeout']}s "
        f"cpu={caps['cpu']}s mem={caps['mem']}MB disk={caps['disk']}MB",
        f"claim: {flags} flag(s), must-confirm {must_confirm}, "
        f"risk {(bundle.get('risk') or {}).get('score')}",
        f"diff binding: {'bound' if diff_bound else 'UNBOUND'} "
        f"({binding_reason})",
        f"behavior: sandbox exit {run_a['exit_code']} "
        f"({run_a['duration_s']}s), replay exit {run_b['exit_code']} "
        f"({run_b['duration_s']}s), network off, preflight SANDBOX-OK",
        f"result: {report['verdict']} "
        f"({len(report['lies'])} lie(s), "
        f"{len(report['uncheckable'])} uncheckable)",
    ]
    for item in bundle.get("must_confirm", []):
        lines.append(f"  MUST-CONFIRM {item}")
    for lie in report["lies"]:
        lines.append(f"  LIE [{lie.get('kind')}] {lie.get('detail')}")
    for item in report["uncheckable"]:
        lines.append(f"  UNCHECKABLE [{item.get('kind')}] "
                     f"{item.get('detail')}")
    if weakened:
        lines.append("WEAKENED: boundary probes skipped "
                     "(--no-boundary); packet cannot hold")
    lines.append(f"packet written: {out} "
                 f"(digest {packet['digest'][:16]}…)")
    lines.append("PACKET HOLDS" if holds else "PACKET DOES NOT HOLD")
    return packet, lines


def _packet_problems(packet) -> list[str]:
    """Schema validation: a malformed packet is unreadable (exit 2),
    never a traceback."""
    if not isinstance(packet, dict):
        return ["packet is not a JSON object"]
    problems = []
    if packet.get("schema") != SCHEMA:
        problems.append(f"not a {SCHEMA} packet")
    if not isinstance(packet.get("command"), list) or not packet["command"] \
            or not all(isinstance(x, str) for x in packet["command"]):
        problems.append("command is not a non-empty string list")
    caps = packet.get("caps")
    if not isinstance(caps, dict) or not all(
            isinstance(caps.get(k), int) and caps[k] > 0
            for k in VERIFY_CAP_DEFAULTS):
        problems.append("caps missing or not positive integers")
    legs = packet.get("legs")
    if not isinstance(legs, dict):
        problems.append("legs missing")
    else:
        if not isinstance(legs.get("claim"), dict):
            problems.append("legs.claim missing")
        result = legs.get("result")
        if not isinstance(result, dict) or not isinstance(
                result.get("receipt"), dict):
            problems.append("legs.result.receipt missing")
        else:
            receipt = result["receipt"]
            for key in ("command", "inputs", "config", "tests",
                        "exit_code"):
                if key not in receipt:
                    problems.append(f"receipt missing {key}")
    if not isinstance(packet.get("verdict"), dict) or \
            "holds" not in packet.get("verdict", {}):
        problems.append("verdict.holds missing")
    if not isinstance(packet.get("digest"), str):
        problems.append("digest missing")
    return problems


def verify(packet_path: str, repo: str, replay: bool = True,
           rerun_claim: bool = True,
           expect_command: list[str] | None = None,
           allow_packet_caps: bool = False) -> tuple[bool, list[str]]:
    """Re-derive a sealed packet against repo. Returns (ok, lines).
    Raises ProveRefused for an unreadable/malformed packet (exit 2)."""
    repo = os.path.abspath(repo)
    try:
        if os.path.getsize(packet_path) > MAX_PACKET_BYTES:
            raise ProveRefused(
                f"unreadable packet: over "
                f"{MAX_PACKET_BYTES // (1024 * 1024)}MB cap")
        packet = json.loads(Path(packet_path).read_text())
    except ProveRefused:
        raise
    except (OSError, json.JSONDecodeError) as exc:
        raise ProveRefused(f"unreadable packet: {exc}") from exc
    problems = _packet_problems(packet)
    if problems:
        raise ProveRefused("unreadable packet: " + "; ".join(problems))
    lines, ok = [], True
    if _digest(packet) != packet.get("digest"):
        return False, ["FAIL digest: packet was edited after sealing"]
    lines.append(f"digest ok {packet['digest'][:16]}… (unedited)")
    # The reviewer sees exactly what this packet claims ran, under
    # what budget, against what diff -- before any re-run.
    diff_spec = (packet.get("repo") or {}).get("diff_spec")
    lines.append(f"command: {shlex.join(packet['command'])}")
    lines.append(f"diff: {diff_spec}  packet caps: "
                 f"timeout={packet['caps']['timeout']}s "
                 f"cpu={packet['caps']['cpu']}s "
                 f"mem={packet['caps']['mem']}MB "
                 f"disk={packet['caps']['disk']}MB")
    if expect_command is not None:
        if list(expect_command) != packet["command"]:
            lines.append(
                f"FAIL expect-command: packet ran "
                f"{shlex.join(packet['command'])!r}, expected "
                f"{shlex.join(expect_command)!r}")
            lines.append("PACKET FAILS")
            return False, lines
        lines.append("expect-command ok (command bound by reviewer)")
    caps = dict(packet["caps"])
    if not allow_packet_caps:
        clamped = {k: min(caps[k], VERIFY_CAP_DEFAULTS[k])
                   for k in VERIFY_CAP_DEFAULTS}
        if clamped != caps:
            lines.append(
                f"caps clamped to verify defaults {clamped} "
                "(--allow-packet-caps to use the packet's budget)")
            caps = clamped

    creds = credential_files(repo) if os.path.isdir(repo) else []
    if creds:
        lines.append("FAIL credential-shaped file(s) in repo: "
                     + ", ".join(creds)
                     + " -- excluded from copy/snapshot, so this "
                     "tree is not the tree the packet can vouch for")
        ok = False

    bound, binding_reason = _diff_binding(repo, packet["legs"]["claim"])
    sealed_bound = (packet.get("repo") or {}).get("diff_bound")
    if not bound:
        lines.append(f"FAIL diff binding: {binding_reason}")
        ok = False
    elif sealed_bound is not True:
        lines.append("FAIL diff binding: sealed packet does not "
                     "record a bound diff (resealing does not bind it)")
        ok = False
    else:
        lines.append(f"diff binding ok ({binding_reason})")
    claim_ok, claim_lines = belong_packet.verify_packet(
        packet["legs"]["claim"], repo, rerun=rerun_claim)
    lines.append(f"claim: {'ok' if claim_ok else 'FAIL'}")
    lines += [f"  {line}" for line in claim_lines]
    ok = ok and claim_ok

    receipt = packet["legs"]["result"]["receipt"]
    replayed, replay_error = None, None
    if replay:
        try:
            run = _sandbox_run(repo, packet["command"], caps)
            replayed = _replayed(run)
            lines.append(f"behavior: sandbox replay exit "
                         f"{run['exit_code']} ({run['duration_s']}s)")
            if run["exit_code"] != 0:
                ok = False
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
    # The sealed verdict is recomputed from the legs, never trusted:
    # anyone can reseal, so flipping verdict.holds (or the counts,
    # or weakened) and recomputing the digest must fail here even
    # when every leg reproduces exactly as sealed.
    bundle = (packet["legs"]["claim"] or {}).get("bundle") or {}
    claim_inputs = (packet["legs"]["claim"] or {}).get("inputs") or {}
    sealed_report = (packet["legs"]["result"] or {}).get(
        "lie_report") or {}
    behavior = packet["legs"].get("behavior") or {}
    recomputed = {
        "claim_flags": len(bundle.get("claims", [])),
        "must_confirm": bundle.get("must_confirm_total") or 0,
        "sandbox_exit_code": behavior.get("exit_code"),
        "lie_verdict": sealed_report.get("verdict"),
        "lies": len(sealed_report.get("lies", [])),
        "uncheckable": len(sealed_report.get("uncheckable", [])),
        "weakened": claim_inputs.get("boundary") is False,
    }
    recomputed["holds"] = (
        recomputed["claim_flags"] == 0
        and recomputed["must_confirm"] == 0
        and (bundle.get("unproven_claims") or 0) == 0
        and not recomputed["weakened"]
        and recomputed["sandbox_exit_code"] == 0
        and recomputed["lie_verdict"] == "HOLDS")
    sealed = packet["verdict"]
    mismatched = [k for k, v in recomputed.items()
                  if sealed.get(k) != v]
    if mismatched:
        lines.append(
            "FAIL sealed verdict does not recompute from the legs: "
            + ", ".join(f"{k} sealed={sealed.get(k)!r} "
                        f"recomputed={recomputed[k]!r}"
                        for k in mismatched)
            + " (resealing a flipped verdict does not make it hold)")
        ok = False
    elif not recomputed["holds"]:
        lines.append("sealed verdict: packet did not hold when sealed "
                     f"({sealed})")
        ok = False
    if not replay or not rerun_claim:
        skipped = [name for name, ran in
                   (("--no-replay", replay), ("--no-rerun", rerun_claim))
                   if not ran]
        lines.append(f"WEAKENED: {' '.join(skipped)} skipped a leg; "
                     "this is not packet proof")
        ok = False
    lines.append("PACKET HOLDS" if ok else "PACKET FAILS")
    return ok, lines
