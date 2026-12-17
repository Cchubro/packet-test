#!/usr/bin/env python3
"""Tests for scanner.py — stdlib unittest, no pytest needed.
Run: python3 -m unittest test_scanner -v   (from this directory)"""
import json
import tempfile
import unittest
from pathlib import Path

from packet_test.belong import scanner


def make_repo(root):
    (root / "core.py").write_text(
        '"""Core."""\nimport subprocess\n\nMAX_ROWS = 10\n\n\n'
        "def load_rows(path):\n    return subprocess.run(['cat', path])\n\n\n"
        "class RowError(Exception):\n    pass\n")
    (root / "app.py").write_text(
        "import core\nfrom core import load_rows\n\n\n"
        "def main():\n    rows = load_rows('x')\n    print(core.load_rows('y'))\n"
        "    return rows.strip().upper()\n\n\n"
        'if __name__ == "__main__":\n    main()\n')
    (root / "test_core.py").write_text(
        "import unittest\nfrom core import load_rows\n\n\n"
        "class TestCore(unittest.TestCase):\n"
        "    def test_load(self):\n        self.assertTrue(load_rows)\n")
    # planted fixture + nested clone must not define conventions
    fx = root / "fixtures"
    fx.mkdir()
    (fx / "planted.py").write_text("def CamelCaseFunc():\n    pass\n")
    nested = root / "clone"
    nested.mkdir()
    (nested / ".git").mkdir()
    (nested / "theirs.py").write_text("def TheirFunc():\n    pass\n")
    return root


class ScannerTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_repo(Path(self.tmp.name))
        self.k = scanner.scan(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_nested_repo_excluded(self):
        self.assertEqual(self.k["inventory"]["excluded_nested_repos"], ["clone"])
        names = {s["name"] for s in self.k["index"]["symbols"]}
        self.assertNotIn("TheirFunc", names)
        self.assertNotIn("CamelCaseFunc", names)  # fixture

    def test_utility_is_import_resolved_not_name_matched(self):
        utils = {c["id"]: c for c in self.k["claims"] if c["kind"] == "shared_utility"}
        self.assertIn("utility-load_rows", utils)
        self.assertIn("app.py", utils["utility-load_rows"]["verdict"]["basis"])
        self.assertIn("subprocess.run", utils["utility-load_rows"]["claim"])
        # .strip()/.upper() are method calls, not our utilities
        self.assertNotIn("utility-strip", utils)
        self.assertNotIn("utility-upper", utils)

    def test_every_claim_is_claim_evidence_verdict(self):
        self.assertEqual(self.k["schema"], "belong/proof-bundle/v1")
        for c in self.k["claims"]:
            self.assertTrue(c["claim"])
            self.assertTrue(c["evidence"], c["claim"])
            self.assertEqual(c["verdict"]["status"], "proven")
            for e in c["evidence"]:
                self.assertGreaterEqual(e["line"], 1)

    def test_silence_is_scarcity(self):
        # suppressed candidates are counted, never listed as claims
        self.assertIn("count", self.k["suppressed"])
        for c in self.k["claims"]:
            self.assertNotIn("no dominant", c["claim"])

    def test_exists_negative(self):
        out = Path(self.tmp.name) / "k.json"
        out.write_text(json.dumps(self.k))
        self.assertEqual(scanner.cmd_exists(str(out), ["load_rows"]), 0)
        self.assertEqual(scanner.cmd_exists(str(out), ["parse_all_logs"]), 1)

    def test_verify_citations_hit(self):
        out = Path(self.tmp.name) / "k.json"
        out.write_text(json.dumps(self.k))
        self.assertEqual(scanner.cmd_verify(str(out), str(self.root), 0), 0)

    def test_test_layout(self):
        claims = {c["id"]: c for c in self.k["claims"]}
        # 1/1 is below the >=3 evidence bar: suppressed, not claimed
        self.assertNotIn("test-layout", claims)
        self.assertGreaterEqual(self.k["suppressed"]["count"], 1)
        self.assertIn("unittest", claims["test-framework"]["claim"])


if __name__ == "__main__":
    unittest.main()
