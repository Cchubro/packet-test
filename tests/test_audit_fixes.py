"""Regression tests for the v0.1.0 audit findings (P1-P3): re-sealed
forged command, host git execution surface, untracked/must-confirm/
uncheckable verdict semantics, .git/.env in the sandbox copy, path
traversal, host DoS inputs, malformed packets."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from packet_test.belong import checker, packet as belong_packet
from packet_test.gitutil import valid_ref
from packet_test.lie_detector.hashing import snapshot_tree
from packet_test.prove import ProveRefused, _copy_repo, _digest, prove, verify

CAPS = {"timeout": 60, "cpu": 30, "mem": 1024, "disk": 64}
CMD = ["python3", "-m", "unittest", "discover", "-v"]


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   capture_output=True, text=True)


def make_repo(root: Path) -> Path:
    repo = root / "demo"
    repo.mkdir()
    (repo / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (repo / "test_calc.py").write_text(
        "import unittest\nfrom calc import add\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(add(2, 3), 5)\n")
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "demo@example.com")
    git(repo, "config", "user.name", "demo")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    (repo / "calc.py").write_text(
        "def add(a, b):\n    return a + b\n\n"
        "def clamp(x, lo, hi):\n"
        "    if x < lo:\n        return lo\n"
        "    if x > hi:\n        return hi\n"
        "    return x\n")
    (repo / "test_calc.py").write_text(
        "import unittest\nfrom calc import add, clamp\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(add(2, 3), 5)\n"
        "    def test_clamp(self):\n"
        "        self.assertEqual(clamp(9, 0, 5), 5)\n")
    return repo


class AuditBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.root = Path(self.tmp.name)
        self.repo = make_repo(self.root)
        self.out = str(self.root / "packet.json")

    def tearDown(self):
        self.tmp.cleanup()


class TestGitHardening(AuditBase):
    def test_valid_ref_rejects_option_injection(self):
        self.assertTrue(valid_ref("HEAD"))
        self.assertTrue(valid_ref("HEAD~1"))
        self.assertTrue(valid_ref("v0.1.0"))
        self.assertFalse(valid_ref("--upload-pack=touch /tmp/x"))
        self.assertFalse(valid_ref("-c"))
        self.assertFalse(valid_ref("a..b"))
        self.assertFalse(valid_ref("a b"))
        self.assertFalse(valid_ref("a:b"))

    def test_repo_config_external_diff_does_not_execute(self):
        marker = self.root / "pwned"
        script = self.root / "evil.sh"
        script.write_text(f"#!/bin/sh\ntouch {marker}\n")
        script.chmod(0o755)
        (self.repo / ".gitattributes").write_text("* diff=evil\n")
        git(self.repo, "config", "diff.evil.command", str(script))
        git(self.repo, "config", "core.fsmonitor", str(script))
        diff, _, _ = checker.acquire_diff(str(self.repo), "WORKTREE")
        self.assertIn("clamp", diff)
        self.assertFalse(marker.exists())

    def test_invalid_ref_spec_refused(self):
        with self.assertRaises(SystemExit):
            checker.acquire_diff(str(self.repo), "--help")


class TestClaimVisibility(AuditBase):
    def test_untracked_file_is_must_confirm(self):
        (self.repo / "evil_new.py").write_text(
            "import subprocess\n\n"
            "def run(cmd):\n"
            "    return subprocess.run(cmd, shell=True)\n")
        bundle = checker.check(str(self.repo), "WORKTREE")
        self.assertTrue(
            any("evil_new.py" in item and "untracked" in item
                for item in bundle["must_confirm"]),
            bundle["must_confirm"])

    def test_citation_traversal_does_not_leak_host_file(self):
        secret = self.root / "secret.txt"
        secret.write_text("TOPSECRETLINE\n")
        reader = belong_packet.LineReader(str(self.repo))
        miss = reader.check({"file": "../secret.txt", "line": 1,
                             "expect": "nope", "role": "ledger"})
        self.assertIsNotNone(miss)
        self.assertNotIn("TOPSECRETLINE", miss)


class TestSnapshotSafety(AuditBase):
    def test_symlink_out_of_tree_not_followed(self):
        secret = self.root / "secret.txt"
        secret.write_text("host secret")
        os.symlink(secret, self.repo / "link.txt")
        snap = snapshot_tree(str(self.repo))
        self.assertTrue(snap["link.txt"].startswith("symlink:"))
        self.assertNotEqual(
            snap["link.txt"],
            hashlib.sha256(b"host secret").hexdigest())

    def test_fifo_does_not_hang_snapshot(self):
        os.mkfifo(self.repo / "pipe")
        snap = snapshot_tree(str(self.repo))
        self.assertEqual(snap["pipe"], "non-regular")

    def test_env_and_git_excluded_from_snapshot_and_copy(self):
        (self.repo / ".env").write_text("TOKEN=secret\n")
        snap = snapshot_tree(str(self.repo))
        self.assertNotIn(".env", snap)
        dest = str(self.root / "copy")
        _copy_repo(str(self.repo), dest, 64)
        self.assertFalse((Path(dest) / ".env").exists())
        self.assertFalse((Path(dest) / ".git").exists())
        self.assertTrue((Path(dest) / "calc.py").exists())

    def test_oversize_copy_refused_before_copying(self):
        (self.repo / "big.bin").write_bytes(b"x" * (2 * 1024 * 1024))
        dest = self.root / "copy"
        with self.assertRaises(ProveRefused):
            _copy_repo(str(self.repo), str(dest), 1)
        self.assertFalse(dest.exists())


@unittest.skipUnless(shutil.which("bwrap"), "bubblewrap required")
class TestPacketSemantics(AuditBase):
    def test_must_confirm_blocks_holds(self):
        (self.repo / "NOTES.md").write_text("changed notes\n")
        git(self.repo, "add", "NOTES.md")
        git(self.repo, "commit", "-qm", "notes")
        (self.repo / "NOTES.md").write_text("changed again\n")
        packet, lines = prove(str(self.repo), "WORKTREE", CMD,
                              self.out, CAPS)
        self.assertGreater(packet["verdict"]["must_confirm"], 0)
        self.assertFalse(packet["verdict"]["holds"], "\n".join(lines))

    def test_weakened_verify_never_holds(self):
        prove(str(self.repo), "WORKTREE", CMD, self.out, CAPS)
        for kwargs in ({"replay": False}, {"rerun_claim": False},
                       {"replay": False, "rerun_claim": False}):
            ok, lines = verify(self.out, str(self.repo), **kwargs)
            self.assertFalse(ok, kwargs)
            self.assertTrue(any("WEAKENED" in line for line in lines))

    def test_verify_prints_command_and_binds_expect(self):
        prove(str(self.repo), "WORKTREE", CMD, self.out, CAPS)
        ok, lines = verify(self.out, str(self.repo),
                           expect_command=CMD)
        self.assertTrue(ok, "\n".join(lines))
        self.assertTrue(any(line.startswith("command:")
                            for line in lines))
        ok, lines = verify(
            self.out, str(self.repo),
            expect_command=["python3", "-m", "unittest"])
        self.assertFalse(ok)
        self.assertTrue(any("expect-command" in line for line in lines))

    def test_resealed_forged_command_is_visible_and_bindable(self):
        # Anyone can re-seal; the defense is visibility + binding,
        # not pretending the digest proves authorship.
        prove(str(self.repo), "WORKTREE", CMD, self.out, CAPS)
        packet = json.loads(Path(self.out).read_text())
        forged = ["python3", "-c", "print('Ran 2 tests'); print('OK')"]
        packet["command"] = forged
        packet["legs"]["result"]["receipt"]["command"] = forged
        packet["digest"] = _digest(packet)
        Path(self.out).write_text(json.dumps(packet))
        ok, lines = verify(self.out, str(self.repo),
                           expect_command=CMD)
        self.assertFalse(ok)
        self.assertTrue(any("python3 -c" in line for line in lines))

    def test_packet_caps_clamped_by_default(self):
        packet, _ = prove(str(self.repo), "WORKTREE", CMD,
                          self.out, CAPS)
        packet["caps"] = {"timeout": 480, "cpu": 240,
                          "mem": 8192, "disk": 2048}
        packet["digest"] = _digest(packet)
        Path(self.out).write_text(json.dumps(packet))
        ok, lines = verify(self.out, str(self.repo))
        self.assertTrue(any("caps clamped" in line for line in lines),
                        "\n".join(lines))

    def test_malformed_packet_is_refused_not_traceback(self):
        Path(self.out).write_text(json.dumps(
            {"schema": "packet-test/proof-packet/v1"}))
        with self.assertRaises(ProveRefused):
            verify(self.out, str(self.repo))
        proc = subprocess.run(
            [sys.executable, "-m", "packet_test", "verify",
             self.out, "--repo", str(self.repo)],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_no_absolute_host_paths_in_packet(self):
        prove(str(self.repo), "WORKTREE", CMD, self.out, CAPS)
        text = Path(self.out).read_text()
        self.assertNotIn(str(self.repo), text)
        self.assertNotIn(str(self.root), text)

    def test_git_config_not_readable_in_sandbox(self):
        cmd = ["python3", "-c",
               "print(open('.git/config').read())"]
        packet, _ = prove(str(self.repo), "WORKTREE", cmd,
                          self.out, CAPS)
        self.assertNotEqual(packet["verdict"]["sandbox_exit_code"], 0)
        self.assertFalse(packet["verdict"]["holds"])


if __name__ == "__main__":
    unittest.main()
