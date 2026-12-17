"""Tests for lie-report rendering."""

import json
import unittest

from packet_test.lie_detector.report import render_json, render_text

HOLDS_REPORT = {
    "receipt": "/tmp/receipt.json",
    "verdict": "HOLDS",
    "command": ["python3", "-m", "unittest"],
    "recorded_exit_code": 0,
    "recorded_tests": {"parser": "unittest", "ran": 2},
    "replayed": {"exit_code": 0, "tests": {"ran": 2}},
    "lies": [],
    "uncheckable": [],
}

LIES_REPORT = dict(
    HOLDS_REPORT,
    verdict="LIES FOUND",
    lies=[
        {
            "kind": "never-ran",
            "detail": "test file test_b.py contributed no test to the run.",
        },
        {
            "kind": "stale-input",
            "detail": "input notes.txt changed since the receipt was issued.",
        },
    ],
    uncheckable=[
        {
            "kind": "never-ran",
            "detail": "the output names no individual tests.",
        }
    ],
)


class TestRenderText(unittest.TestCase):
    def test_holds_says_so_plainly(self):
        text = render_text(HOLDS_REPORT)
        self.assertIn("nothing differs -- the green check holds, this time.", text)

    def test_lies_name_each_lie(self):
        text = render_text(LIES_REPORT)
        self.assertIn("verdict: LIES FOUND -- 2 lie(s)", text)
        self.assertIn("[NEVER-RAN] test file test_b.py", text)
        self.assertIn("[STALE INPUT] input notes.txt", text)

    def test_uncheckable_section_present(self):
        text = render_text(LIES_REPORT)
        self.assertIn("could not check:", text)
        self.assertIn("names no individual tests", text)


class TestRenderJson(unittest.TestCase):
    def test_round_trips(self):
        parsed = json.loads(render_json(LIES_REPORT))
        self.assertEqual(parsed["verdict"], "LIES FOUND")
        self.assertEqual(len(parsed["lies"]), 2)


if __name__ == "__main__":
    unittest.main()
