"""End-to-end: prove seals the loop, verify re-derives it, tampering
and a lying green check both fail. Requires bubblewrap (Linux); the
sandbox leg is fail-closed, so without it prove refuses and these
tests skip rather than pass on a weaker loop."""
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from packet_test.prove import ProveRefused, prove, verify

CAPS = {"timeout": 60, "cpu": 30, "mem": 1024, "disk": 64}
CMD = ["python3", "-m", "unittest", "discover", "-v"]


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   capture_output=True, text=True)


def make_repo(root: Path) -> Path:
    repo = root / "demo"
    repo.mkdir()
    (repo / "calc.py").write_text(
        "def add(a, b):\n    return a + b\n")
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
    # The change under review: a guarded clamp plus its test.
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
        "        self.assertEqual(clamp(9, 0, 5), 5)\n"
        "        self.assertEqual(clamp(-1, 0, 5), 0)\n")
    return repo


@unittest.skipUnless(shutil.which("bwrap"), "bubblewrap required")
class ProveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.root = Path(self.tmp.name)
        self.repo = make_repo(self.root)
        self.out = str(self.root / "packet.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_prove_then_verify_holds(self):
        packet, lines = prove(str(self.repo), "WORKTREE", CMD,
                              self.out, CAPS)
        self.assertTrue(packet["verdict"]["holds"], "\n".join(lines))
        self.assertEqual(packet["verdict"]["lie_verdict"], "HOLDS")
        ok, vlines = verify(self.out, str(self.repo))
        self.assertTrue(ok, "\n".join(vlines))
        self.assertIn("PACKET HOLDS", vlines[-1])

    def test_tampered_packet_fails_digest(self):
        prove(str(self.repo), "WORKTREE", CMD, self.out, CAPS)
        packet = json.loads(Path(self.out).read_text())
        packet["verdict"]["claim_flags"] = 99
        Path(self.out).write_text(json.dumps(packet))
        ok, lines = verify(self.out, str(self.repo))
        self.assertFalse(ok)
        self.assertIn("digest", lines[0])

    def test_lying_green_check_is_caught(self):
        # A test file the suite never collects: green, and lying.
        (self.repo / "test_never_collected.py").write_text(
            "import unittest\n\n"
            "class Never(unittest.TestCase):\n"
            "    def check_never(self):\n"
            "        self.assertTrue(False)\n")
        packet, lines = prove(str(self.repo), "WORKTREE", CMD,
                              self.out, CAPS)
        self.assertFalse(packet["verdict"]["holds"], "\n".join(lines))
        self.assertEqual(packet["verdict"]["lie_verdict"], "LIES FOUND")
        ok, vlines = verify(self.out, str(self.repo))
        self.assertFalse(ok, "\n".join(vlines))

    def test_command_never_runs_on_host(self):
        # The command tries to read a host credential path and write
        # outside the box; inside the sandbox both must fail, and the
        # packet must record the failure instead of holding.
        cmd = ["python3", "-c",
               "open('/root/.ssh/id_rsa').read()"]
        packet, lines = prove(str(self.repo), "WORKTREE", cmd,
                              self.out, CAPS)
        self.assertNotEqual(packet["verdict"]["sandbox_exit_code"], 0)
        self.assertFalse(packet["verdict"]["holds"])

    def test_missing_repo_refuses_without_packet(self):
        with self.assertRaises(ProveRefused):
            prove(str(self.root / "nope"), "WORKTREE", CMD,
                  self.out, CAPS)
        self.assertFalse(Path(self.out).exists())


if __name__ == "__main__":
    unittest.main()
