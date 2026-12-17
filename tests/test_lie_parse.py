"""Tests for test-output parsing."""

import unittest

from packet_test.lie_detector.parse import (
    normalize_output,
    parse_test_output,
    test_file_for_id,
)

UNITTEST_SAMPLE = """test_add (test_calc.TestCalc.test_add) ... ok
test_subtract (test_calc.TestCalc.test_subtract) ... ok
----------------------------------------------------------------------
Ran 2 tests in 0.012s

OK
"""

UNITTEST_FAIL_SAMPLE = """test_add (test_calc.TestCalc.test_add) ... FAIL
----------------------------------------------------------------------
Ran 2 tests in 0.009s

FAILED (failures=1)
"""

PYTEST_SAMPLE = """test_calc.py::test_add PASSED
test_calc.py::test_subtract PASSED
============================== 2 passed in 0.08s ==============================
"""

PYTEST_COLLECTED_SAMPLE = """collected 3 items

test_calc.py::test_add PASSED
test_calc.py::test_subtract FAILED
test_calc.py::test_multiply PASSED
=================== 1 failed, 2 passed in 0.11s ===================
"""


class TestParseUnittest(unittest.TestCase):
    def test_counts_and_ids(self):
        parsed = parse_test_output(UNITTEST_SAMPLE)
        self.assertEqual(parsed["parser"], "unittest")
        self.assertEqual(parsed["ran"], 2)
        self.assertEqual(parsed["passed"], 2)
        self.assertEqual(parsed["failed"], 0)
        self.assertEqual(
            parsed["test_ids"],
            ["test_calc.TestCalc.test_add", "test_calc.TestCalc.test_subtract"],
        )

    def test_zero_tests(self):
        parsed = parse_test_output("Ran 0 tests in 0.000s\n\nOK\n")
        self.assertEqual(parsed["parser"], "unittest")
        self.assertEqual(parsed["ran"], 0)

    def test_failure_counts(self):
        parsed = parse_test_output(UNITTEST_FAIL_SAMPLE)
        self.assertEqual(parsed["ran"], 2)
        self.assertEqual(parsed["failed"], 1)
        self.assertEqual(parsed["passed"], 1)


class TestParsePytest(unittest.TestCase):
    def test_counts_and_ids(self):
        parsed = parse_test_output(PYTEST_SAMPLE)
        self.assertEqual(parsed["parser"], "pytest")
        self.assertEqual(parsed["ran"], 2)
        self.assertEqual(parsed["passed"], 2)
        self.assertEqual(
            parsed["test_ids"],
            ["test_calc.py::test_add", "test_calc.py::test_subtract"],
        )

    def test_collected_and_failure(self):
        parsed = parse_test_output(PYTEST_COLLECTED_SAMPLE)
        self.assertEqual(parsed["parser"], "pytest")
        self.assertEqual(parsed["collected"], 3)
        self.assertEqual(parsed["ran"], 3)
        self.assertEqual(parsed["failed"], 1)
        self.assertEqual(parsed["passed"], 2)


class TestParseUnknown(unittest.TestCase):
    def test_plain_output_is_unknown(self):
        parsed = parse_test_output("hello world\nall good\n")
        self.assertEqual(parsed["parser"], "unknown")
        self.assertIsNone(parsed["ran"])
        self.assertEqual(parsed["test_ids"], [])


class TestFileForId(unittest.TestCase):
    def test_unittest_dotted(self):
        self.assertEqual(
            test_file_for_id("tests.test_foo.TestFoo.test_x"),
            "tests/test_foo.py",
        )

    def test_unittest_top_level(self):
        self.assertEqual(
            test_file_for_id("test_calc.TestCalc.test_add"), "test_calc.py"
        )

    def test_pytest_id(self):
        self.assertEqual(
            test_file_for_id("tests/test_foo.py::test_x"),
            "tests/test_foo.py",
        )

    def test_no_file(self):
        self.assertIsNone(test_file_for_id("just-a-name"))


class TestNormalizeOutput(unittest.TestCase):
    def test_strips_timing_lines(self):
        text = "Ran 2 tests in 0.012s\n\nOK\n"
        self.assertEqual(normalize_output(text), "OK\n")

    def test_keeps_real_lines(self):
        text = "test_add (test_calc.TestCalc) ... ok\nOK\n"
        self.assertIn("test_add", normalize_output(text))


if __name__ == "__main__":
    unittest.main()
