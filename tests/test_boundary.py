#!/usr/bin/env python3
"""Tests for boundary.py — stdlib unittest, no pytest needed.
Run: python3 -m unittest test_boundary -v   (from this directory)"""
import subprocess
import tempfile
import unittest
from pathlib import Path

from packet_test.belong import boundary
from packet_test.belong import checker
from packet_test.belong import scanner


def analyze_one(source, added=None):
    lines = source.splitlines()
    if added is None:
        added = set(range(1, len(lines) + 1))
    return boundary.analyze([("mod.py", source, added)])


class BoundaryTest(unittest.TestCase):
    def test_guard_and_generic_boundaries_proven(self):
        b = analyze_one(
            "def clamp_count(n):\n"
            "    if n < 0:\n"
            "        return 0\n"
            "    if n > 10:\n"
            "        return 10\n"
            "    return n\n")
        self.assertEqual(b["flags"], [])
        self.assertGreaterEqual(b["proven_claims"], 3)
        kinds = [c["kind"] for f in b["functions"] for c in f["claims"]]
        self.assertIn("boundary_guard", kinds)
        self.assertIn("boundary_edge", kinds)  # n > 10 in hunk: 9/10/11
        guard = [c for f in b["functions"] for c in f["claims"]
                 if c["kind"] == "boundary_guard"]
        self.assertTrue(all(c["verdict"]["status"] == "proven" for c in guard))

    def test_guard_contradicted_by_execution_is_flag(self):
        # guard states n < 0 returns, but the return expression divides
        # by n, so n = -1 ... wait: -1 divides fine. Use n <= 0 guard
        # whose return divides by n: n=0 contradicts the stated guard.
        b = analyze_one(
            "def rate(n):\n"
            "    if n <= 0:\n"
            "        return 100 // n\n"
            "    return n\n")
        self.assertEqual(len(b["flags"]), 1)
        self.assertEqual(b["flags"][0]["kind"], "boundary_violation")
        self.assertEqual(b["flags"][0]["verdict"]["status"],
                         "proven_violation")

    def test_generic_crash_is_unproven_never_flag(self):
        # Negative: first() legitimately requires a non-empty list.
        # [] crashes with IndexError and no guard states intent, so the
        # claim must come back unproven, with no flag.
        b = analyze_one(
            "def first(rows):\n"
            "    return rows[0]\n")
        self.assertEqual(b["flags"], [])
        self.assertGreaterEqual(b["unproven_claims"], 1)
        self.assertTrue(b["must_confirm"])
        statuses = [c["verdict"]["status"] for f in b["functions"]
                    for c in f["claims"]]
        self.assertIn("unproven", statuses)

    def test_cannot_run_is_unproven_never_flag(self):
        # Negative: I/O function cannot be extracted/run in isolation.
        b = analyze_one(
            "def load_text(path):\n"
            "    with open(path) as fh:\n"
            "        return fh.read()\n")
        self.assertEqual(b["flags"], [])
        self.assertEqual(b["unproven_claims"], 1)
        self.assertIn("cannot run", b["must_confirm"][0])

    def test_none_and_empty_guards(self):
        b = analyze_one(
            "def shout(text):\n"
            "    if text is None:\n"
            "        return ''\n"
            "    if not text:\n"
            "        return ''\n"
            "    return text.strip().upper()\n")
        self.assertEqual(b["flags"], [])
        guard = [c for f in b["functions"] for c in f["claims"]
                 if c["kind"] == "boundary_guard"]
        self.assertEqual(len(guard), 2)
        self.assertTrue(all(c["verdict"]["status"] == "proven" for c in guard))

    def test_declared_raise_guard_proven(self):
        b = analyze_one(
            "def parse_limit(n):\n"
            "    if n < 0:\n"
            "        raise ValueError('negative')\n"
            "    return n + 1\n")
        self.assertEqual(b["flags"], [])
        guard = [c for f in b["functions"] for c in f["claims"]
                 if c["kind"] == "boundary_guard"]
        self.assertEqual(guard[0]["verdict"]["status"], "proven")

    def test_regex_constant_and_helper_extracted(self):
        b = analyze_one(
            "import re\n"
            "\n"
            "WORD_RE = re.compile(r'[a-z]+')\n"
            "STOP = frozenset({'the', 'a'})\n"
            "\n"
            "\n"
            "def _words(text):\n"
            "    return WORD_RE.findall(text.lower())\n"
            "\n"
            "\n"
            "def content_count(text):\n"
            "    if not text:\n"
            "        return 0\n"
            "    return len([w for w in _words(text) if w not in STOP])\n")
        self.assertEqual(b["flags"], [])
        fn = [f for f in b["functions"] if f["function"] == "content_count"]
        self.assertEqual(len(fn), 1)
        self.assertGreaterEqual(fn[0]["proven"], 2)

    def test_unchanged_function_not_probed(self):
        source = ("def untouched(n):\n"
                  "    return n + 1\n"
                  "\n"
                  "\n"
                  "def touched(n):\n"
                  "    return n + 2\n")
        b = analyze_one(source, added={5, 6})
        self.assertEqual([f["function"] for f in b["functions"]], ["touched"])

    def test_timeout_is_unproven_never_flag(self):
        b = analyze_one(
            "def spin(n):\n"
            "    if n == 0:\n"
            "        while True:\n"
            "            pass\n"
            "    return n\n")
        self.assertEqual(b["flags"], [])
        self.assertGreaterEqual(b["unproven_claims"], 1)


class CheckerIntegrationTest(unittest.TestCase):
    def test_boundary_section_in_bundle_and_risk(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "core.py").write_text(
                "def clamp_count(n):\n"
                "    if n < 0:\n"
                "        return 0\n"
                "    return n\n")
            subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.email",
                            "t@t"], check=True)
            subprocess.run(["git", "-C", str(root), "config", "user.name",
                            "t"], check=True)
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            subprocess.run(["git", "-C", str(root), "commit", "-qm", "init"],
                           check=True)
            (root / "core.py").write_text(
                "def clamp_count(n):\n"
                "    if n < 0:\n"
                "        return 0\n"
                "    if n > 10:\n"
                "        return 10\n"
                "    return n\n")
            diff = root / "x.diff"
            diff.write_text(
                "diff --git a/core.py b/core.py\n--- a/core.py\n"
                "+++ b/core.py\n@@ -1,4 +1,6 @@\n"
                " def clamp_count(n):\n     if n < 0:\n         return 0\n"
                "+    if n > 10:\n+        return 10\n     return n\n")
            b = checker.check(root, str(diff), scanner.scan(root))
            self.assertIn("boundary", b)
            self.assertGreaterEqual(b["boundary"]["proven_claims"], 1)
            self.assertLessEqual(len(b["must_confirm"]), 5)
            self.assertIsNotNone(b["risk"]["score"])
            # risk still derives from completeness over all claims
            proven = b["proven_claims"]
            denom = proven + len(b["claims"]) + \
                b["boundary"]["unproven_claims"]
            # (checker-side unproven entries are 0 in this fixture)
            self.assertAlmostEqual(b["risk"]["score"],
                                   round(1 - proven / denom, 3), places=3)
            md = checker.render_md(b)
            self.assertIn("Boundary claims", md)


if __name__ == "__main__":
    unittest.main()
