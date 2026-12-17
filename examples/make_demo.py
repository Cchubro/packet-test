#!/usr/bin/env python3
"""Build the demo repo at /tmp/packet-test-demo: a base commit, then
an uncommitted change (a guarded clamp plus its test) for prove to
check with --diff WORKTREE."""
import shutil
import subprocess
from pathlib import Path

repo = Path("/tmp/packet-test-demo")
if repo.exists():
    shutil.rmtree(repo)
repo.mkdir(parents=True)
(repo / "calc.py").write_text("def add(a, b):\n    return a + b\n")
(repo / "test_calc.py").write_text(
    "import unittest\nfrom calc import add\n\n"
    "class T(unittest.TestCase):\n"
    "    def test_add(self):\n"
    "        self.assertEqual(add(2, 3), 5)\n")


def git(*args):
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   capture_output=True, text=True)


git("init", "-q")
git("config", "user.email", "demo@example.com")
git("config", "user.name", "demo")
git("add", "-A")
git("commit", "-qm", "base")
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
print(f"demo repo ready: {repo} (change uncommitted)")
print("next:")
print(f"  packet-test prove --repo {repo} --diff WORKTREE "
      "--out /tmp/packet.json -- python3 -m unittest discover -v")
print(f"  packet-test verify /tmp/packet.json --repo {repo}")
