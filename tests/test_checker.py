#!/usr/bin/env python3
"""Tests for checker.py — stdlib unittest, no pytest needed.
Run: python3 -m unittest test_checker -v   (from this directory)"""
import subprocess
import tempfile
import unittest
from pathlib import Path

from packet_test.belong import checker
from packet_test.belong import scanner


def git(root, *args):
    subprocess.run(["git", "-C", str(root), *args], check=True,
                   capture_output=True, text=True)


def make_repo(root):
    (root / "core.py").write_text(
        '"""Core."""\nimport subprocess\n\nMAX_ROWS = 10\n\n\n'
        "def load_rows(path):\n    return subprocess.run(['cat', path])\n\n\n"
        "def parse_rows(rows):\n    return rows\n\n\n"
        "def count_rows(rows):\n    return len(rows)\n")
    (root / "app.py").write_text(
        "from core import load_rows\n\n\n"
        "def main():\n    return load_rows('x')\n")
    (root / "other.py").write_text(
        "from core import load_rows\n\n\n"
        "def run_it():\n    return load_rows('y')\n")
    git(root, "init", "-q")
    git(root, "config", "user.email", "t@t")
    git(root, "config", "user.name", "t")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "init")
    return root


def write_diff(root, name, text):
    p = root / name
    p.write_text(text)
    return str(p)


class CheckerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_repo(Path(self.tmp.name))
        self.k = scanner.scan(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def check_diff(self, diff_text):
        return checker.check(self.root, write_diff(self.root, "x.diff", diff_text), self.k)

    def test_invented_function_flagged_with_evidence(self):
        (self.root / "app.py").write_text(
            "from core import load_rows\n\n\n"
            "def main():\n    return parse_all_logs('x')\n")
        b = self.check_diff(
            "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
            "@@ -4,2 +4,2 @@\n def main():\n-    return load_rows('x')\n"
            "+    return parse_all_logs('x')\n")
        kinds = [c["kind"] for c in b["claims"]]
        self.assertIn("invented_function", kinds)
        flag = b["claims"][kinds.index("invented_function")]
        self.assertEqual(flag["verdict"]["status"], "proven_violation")
        self.assertTrue(any(e["role"] == "diff" for e in flag["evidence"]))

    def test_missing_import_and_module_qualified_invented(self):
        (self.root / "app.py").write_text(
            "import core\n\n\ndef main():\n    a = parse_rows([])\n"
            "    return core.nope_rows(a)\n")
        b = self.check_diff(
            "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
            "@@ -1,4 +1,6 @@\n-from core import load_rows\n+import core\n"
            " \n \n def main():\n-    return load_rows('x')\n"
            "+    a = parse_rows([])\n+    return core.nope_rows(a)\n")
        kinds = [c["kind"] for c in b["claims"]]
        self.assertIn("missing_import", kinds)
        self.assertIn("invented_function", kinds)
        mi = b["claims"][kinds.index("missing_import")]
        self.assertTrue(any(e["role"] == "ledger" and e["file"] == "core.py"
                            for e in mi["evidence"]))

    def test_clean_diff_is_silence(self):
        (self.root / "app.py").write_text(
            "from core import load_rows\n\n\n"
            "def main():\n    rows = load_rows('x')\n    return len(rows)\n")
        b = self.check_diff(
            "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
            "@@ -4,2 +4,3 @@\n def main():\n-    return load_rows('x')\n"
            "+    rows = load_rows('x')\n+    return len(rows)\n")
        self.assertEqual(b["claims"], [])
        self.assertIn("nothing proven wrong", b["summary"])
        self.assertGreaterEqual(b["proven_claims"], 2)
        self.assertIn("count", b["suppressed"])

    def test_naming_break_and_reimplementation(self):
        (self.root / "app.py").write_text(
            "from core import load_rows\n\n\n"
            "def LoadRowsAgain(path):\n    return load_rows(path)\n\n\n"
            "def load_rows(path):\n    return path\n")
        b = self.check_diff(
            "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
            "@@ -1,4 +1,8 @@\n from core import load_rows\n \n \n"
            "-def main():\n-    return load_rows('x')\n"
            "+def LoadRowsAgain(path):\n+    return load_rows(path)\n+\n+\n"
            "+def load_rows(path):\n+    return path\n")
        kinds = [c["kind"] for c in b["claims"]]
        self.assertIn("naming_break", kinds)
        self.assertIn("bypassed_wrapper", kinds)

    def test_bypassed_wrapper_direct_primitive(self):
        (self.root / "app.py").write_text(
            "import subprocess\nfrom core import load_rows\n\n\n"
            "def main():\n    return subprocess.run(['cat', 'x'])\n")
        b = self.check_diff(
            "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
            "@@ -1,4 +1,5 @@\n+import subprocess\n from core import load_rows\n"
            " \n \n def main():\n-    return load_rows('x')\n"
            "+    return subprocess.run(['cat', 'x'])\n")
        self.assertIn("bypassed_wrapper", [c["kind"] for c in b["claims"]])

    def test_risk_derives_from_completeness_and_must_confirm_capped(self):
        b = self.check_diff(
            "diff --git a/notes.md b/notes.md\n--- a/notes.md\n+++ b/notes.md\n"
            "@@ -0,0 +1 @@\n+hello\n")
        self.assertEqual(b["claims"], [])
        self.assertLessEqual(len(b["must_confirm"]), 5)
        # no mechanically checkable claims: risk is undefined, not 1.0
        self.assertIsNone(b["risk"]["score"])

    def test_ref_range_against_real_history(self):
        (self.root / "app.py").write_text(
            "from core import load_rows\n\n\n"
            "def main():\n    return load_rows('z')\n")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-qm", "change")
        b = checker.check(self.root, "HEAD", scanner.scan(self.root))
        self.assertEqual(b["claims"], [])
        self.assertIn("nothing proven wrong", b["summary"])


if __name__ == "__main__":
    unittest.main()


class RegressionTest(unittest.TestCase):
    """False positives caught on the real tools/ WORKTREE diff, 2026-12-11."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_repo(Path(self.tmp.name))
        self.k = scanner.scan(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_unittest_setup_not_naming_break_and_reexport_not_invented(self):
        (self.root / "core.py").write_text(
            '"""Core."""\nimport subprocess\nfrom datetime import date\n\n'
            "MAX_ROWS = 10\n\n\n"
            "def load_rows(path):\n    return subprocess.run(['cat', path])\n")
        (self.root / "test_core.py").write_text(
            "import unittest\nimport core\n\n\n"
            "class TestCore(unittest.TestCase):\n"
            "    def setUp(self):\n        self.d = core.date(2026, 12, 11)\n"
            "    def tearDown(self):\n        pass\n")
        diff = write_diff(self.root, "x.diff",
            "diff --git a/test_core.py b/test_core.py\n--- /dev/null\n"
            "+++ b/test_core.py\n@@ -0,0 +1,9 @@\n"
            "+import unittest\n+import core\n+\n+\n"
            "+class TestCore(unittest.TestCase):\n"
            "+    def setUp(self):\n+        self.d = core.date(2026, 12, 11)\n"
            "+    def tearDown(self):\n+        pass\n")
        b = checker.check(self.root, diff, scanner.scan(self.root))
        self.assertEqual(b["claims"], [], b["claims"])
