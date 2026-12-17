"""End-to-end tests: run the real CLI in temp dirs, verify for real.

Every lie case v0.1 claims to detect gets at least one test here.
No mocks of the CLI itself -- subprocess runs the actual commands.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

WORKDIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASE_ENV = dict(os.environ, PYTHONPATH=WORKDIR)


def run_cli(args, cwd, env=None):
    return subprocess.run(
        [sys.executable, "-m", "packet_test.lie_detector", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        env=env or BASE_ENV,
    )


def verify_json(proc):
    return json.loads(proc.stdout)


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(content)


TEST_A = '''import unittest


class TestA(unittest.TestCase):
    def test_one(self):
        self.assertEqual(1 + 1, 2)
'''

TEST_B_NEVER = '''import unittest


class TestB(unittest.TestCase):
    def check_something(self):
        self.assertEqual(1 + 1, 3)
'''


class EndToEndBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def run_receipt(self, command, receipt="receipt.json", extra=None):
        args = ["run", "--receipt", receipt, "--root", self.dir, "--"]
        args += command
        if extra:
            args = ["run", "--receipt", receipt, "--root", self.dir] + extra + ["--"] + command
        return run_cli(args, cwd=self.dir)

    def verify(self, receipt="receipt.json", extra=None):
        args = ["verify", "--receipt", receipt, "--json"]
        if extra:
            args += extra
        return run_cli(args, cwd=self.dir)


class TestHolds(EndToEndBase):
    def test_green_suite_holds(self):
        write(os.path.join(self.dir, "test_a.py"), TEST_A)
        proc = self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-v", "-s", self.dir, "-t", self.dir]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stdout)
        report = verify_json(result)
        self.assertEqual(report["verdict"], "HOLDS")
        self.assertEqual(report["lies"], [])
        self.assertEqual(report["recorded_tests"]["ran"], 1)


class TestStaleInput(EndToEndBase):
    def test_edited_file_is_stale(self):
        write(os.path.join(self.dir, "test_a.py"), TEST_A)
        write(os.path.join(self.dir, "notes.txt"), "v1")
        self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-v", "-s", self.dir, "-t", self.dir]
        )
        write(os.path.join(self.dir, "notes.txt"), "v2")
        result = self.verify(extra=["--no-replay"])
        self.assertEqual(result.returncode, 1, result.stdout)
        report = verify_json(result)
        kinds = [lie["kind"] for lie in report["lies"]]
        self.assertIn("stale-input", kinds)
        self.assertTrue(
            any("notes.txt" in lie["detail"] for lie in report["lies"])
        )

    def test_deleted_file_is_stale(self):
        write(os.path.join(self.dir, "test_a.py"), TEST_A)
        write(os.path.join(self.dir, "notes.txt"), "v1")
        self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-v", "-s", self.dir, "-t", self.dir]
        )
        os.unlink(os.path.join(self.dir, "notes.txt"))
        result = self.verify(extra=["--no-replay"])
        report = verify_json(result)
        self.assertIn("stale-input", [lie["kind"] for lie in report["lies"]])
        self.assertTrue(
            any("no longer exists" in lie["detail"] for lie in report["lies"])
        )


class TestChangedConfig(EndToEndBase):
    def test_edited_pyproject_is_changed_config(self):
        write(os.path.join(self.dir, "test_a.py"), TEST_A)
        write(os.path.join(self.dir, "pyproject.toml"), "[tool]\n")
        self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-v", "-s", self.dir, "-t", self.dir]
        )
        write(os.path.join(self.dir, "pyproject.toml"), "[tool]\nchanged = true\n")
        result = self.verify(extra=["--no-replay"])
        report = verify_json(result)
        self.assertIn("changed-config", [lie["kind"] for lie in report["lies"]])
        self.assertTrue(
            any("pyproject.toml" in lie["detail"] for lie in report["lies"])
        )

    def test_new_config_file_is_changed_config(self):
        write(os.path.join(self.dir, "test_a.py"), TEST_A)
        self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-v", "-s", self.dir, "-t", self.dir]
        )
        write(os.path.join(self.dir, "pytest.ini"), "[pytest]\n")
        result = self.verify(extra=["--no-replay"])
        report = verify_json(result)
        self.assertIn("changed-config", [lie["kind"] for lie in report["lies"]])


class TestUncoveredFile(EndToEndBase):
    def test_new_file_is_uncovered(self):
        write(os.path.join(self.dir, "test_a.py"), TEST_A)
        self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-v", "-s", self.dir, "-t", self.dir]
        )
        write(os.path.join(self.dir, "new_module.py"), "x = 1\n")
        result = self.verify(extra=["--no-replay"])
        report = verify_json(result)
        self.assertIn("uncovered-file", [lie["kind"] for lie in report["lies"]])
        self.assertTrue(
            any("new_module.py" in lie["detail"] for lie in report["lies"])
        )


class TestNeverRan(EndToEndBase):
    def test_zero_tests_is_a_lie(self):
        # Real runners exit non-zero on zero tests (unittest: 5, pytest:
        # 5) -- that is already red, not a green lie. The lie shape is a
        # wrapper that prints a green summary without running anything
        # and exits 0. That is what this command simulates.
        proc = self.run_receipt(
            [
                sys.executable,
                "-c",
                "print('Ran 0 tests in 0.000s\\n\\nOK')",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = self.verify(extra=["--no-replay"])
        report = verify_json(result)
        self.assertIn("never-ran", [lie["kind"] for lie in report["lies"]])
        self.assertTrue(
            any("0 tests ran" in lie["detail"] for lie in report["lies"])
        )

    def test_real_zero_test_discovery_is_red_not_a_lie(self):
        # Discovery with nothing to run exits 5: the check is already
        # red, so there is no green verdict to lie about.
        empty = os.path.join(self.dir, "empty")
        os.makedirs(empty)
        proc = self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-v", "-s", empty, "-t", empty]
        )
        self.assertEqual(proc.returncode, 5, proc.stderr)

    def test_file_with_no_collected_tests_is_a_lie(self):
        write(os.path.join(self.dir, "test_a.py"), TEST_A)
        write(os.path.join(self.dir, "test_b.py"), TEST_B_NEVER)
        self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-v", "-s", self.dir, "-t", self.dir]
        )
        result = self.verify(extra=["--no-replay"])
        report = verify_json(result)
        self.assertIn("never-ran", [lie["kind"] for lie in report["lies"]])
        self.assertTrue(
            any("test_b.py" in lie["detail"] for lie in report["lies"])
        )

    def test_file_outside_command_scope_is_not_a_lie(self):
        # The verdict only ever claimed to cover the scoped directory.
        # A test file elsewhere in the tree was never the verdict's
        # business -- flagging it would be a false positive.
        scoped = os.path.join(self.dir, "scoped")
        write(os.path.join(scoped, "test_a.py"), TEST_A)
        write(os.path.join(self.dir, "other", "test_other.py"), TEST_B_NEVER)
        self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-v", "-s", scoped, "-t", scoped]
        )
        result = self.verify(extra=["--no-replay"])
        report = verify_json(result)
        # No lie, but a weakened check does not hold.
        self.assertEqual(report["verdict"], "UNCHECKABLE")
        self.assertEqual(report["lies"], [])
        self.assertNotEqual(result.returncode, 0)


class TestNotReproducible(EndToEndBase):
    def test_random_output_does_not_reproduce(self):
        write(os.path.join(self.dir, "test_a.py"), TEST_A)
        proc = self.run_receipt(
            [
                sys.executable,
                "-c",
                "import random; print(random.random())",
            ]
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = self.verify()
        report = verify_json(result)
        self.assertIn(
            "not-reproducible", [lie["kind"] for lie in report["lies"]]
        )


class TestUncheckable(EndToEndBase):
    def test_unknown_runner_is_uncheckable_not_a_lie(self):
        proc = self.run_receipt([sys.executable, "-c", "print('hello')"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        result = self.verify(extra=["--no-replay"])
        report = verify_json(result)
        # Uncheckable is named, never silently passed as HOLDS.
        self.assertEqual(report["verdict"], "UNCHECKABLE")
        self.assertEqual(report["lies"], [])
        self.assertTrue(report["uncheckable"])
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(
            any("no known test runner" in item["detail"] for item in report["uncheckable"])
        )

    def test_nonverbose_output_cannot_do_per_file_check(self):
        write(os.path.join(self.dir, "test_a.py"), TEST_A)
        self.run_receipt(
            [sys.executable, "-m", "unittest", "discover", "-s", self.dir, "-t", self.dir]
        )
        result = self.verify(extra=["--no-replay"])
        report = verify_json(result)
        self.assertTrue(
            any(
                "names no individual tests" in item["detail"]
                for item in report["uncheckable"]
            )
        )


class TestReceiptErrors(EndToEndBase):
    def test_garbage_receipt_exits_2(self):
        write(os.path.join(self.dir, "receipt.json"), "not json at all")
        result = self.verify()
        self.assertEqual(result.returncode, 2)

    def test_missing_receipt_exits_2(self):
        result = self.verify()
        self.assertEqual(result.returncode, 2)


class TestRunPassthrough(EndToEndBase):
    def test_failing_command_still_writes_receipt(self):
        proc = self.run_receipt([sys.executable, "-c", "raise SystemExit(3)"])
        self.assertEqual(proc.returncode, 3)
        with open(os.path.join(self.dir, "receipt.json")) as handle:
            receipt = json.load(handle)
        self.assertEqual(receipt["exit_code"], 3)

    def test_no_command_exits_2(self):
        result = run_cli(["run", "--receipt", "receipt.json"], cwd=self.dir)
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
