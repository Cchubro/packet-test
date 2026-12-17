"""Tests for the v0.2 detectors: one test per detector, at least.

Direct unit tests call the detector functions with a fabricated
context -- no subprocess, no CLI -- plus CLI tests for the
``taxonomy`` subcommand and ``verify --kind``.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from packet_test.lie_detector.detectors import (
    DETECTORS,
    KINDS,
    TAXONOMY,
    CheckContext,
    detect_changed_config,
    detect_never_ran,
    detect_not_reproducible,
    detect_stale_input,
    detect_uncovered_file,
    render_taxonomy,
)
from packet_test.lie_detector.hashing import sha256_file, snapshot_tree
from packet_test.lie_detector.receipt import _utcnow, build_receipt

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


def write(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as handle:
        handle.write(content)


def base_receipt(**overrides):
    """A minimal receipt dict; detectors only read the keys they need."""
    receipt = {
        "format": "lie-detector-receipt/1",
        "command": ["python3", "-m", "unittest", "discover", "-v"],
        "cwd": "/tmp",
        "root": "/tmp",
        "exit_code": 0,
        "stdout": {"text": "Ran 1 test in 0.001s\n\nOK\n", "truncated": False},
        "stderr": {"text": "", "truncated": False},
        "python": "3.12.3",
        "inputs": {},
        "config": {},
        "env": {},
        "tests": {
            "parser": "unittest",
            "ran": 1,
            "passed": 1,
            "failed": 0,
            "test_ids": ["test_a.TestA.test_one"],
        },
        "coverage": None,
    }
    receipt.update(overrides)
    return receipt


_UNSET = object()


def make_ctx(receipt, root="/tmp", current=_UNSET, replayed=None,
             replay_error=None, replay_requested=True):
    return CheckContext(
        receipt=receipt,
        root=root,
        cwd=receipt.get("cwd", "/tmp"),
        current={} if current is _UNSET else current,
        replayed=replayed,
        replay_error=replay_error,
        replay_requested=replay_requested,
    )


class TestDetectorRegistry(unittest.TestCase):
    def test_five_detectors_one_per_kind(self):
        self.assertEqual(set(DETECTORS), set(KINDS))
        self.assertEqual(len(KINDS), 5)

    def test_taxonomy_covers_all_five_kinds(self):
        self.assertEqual([entry["kind"] for entry in TAXONOMY], list(KINDS))
        for entry in TAXONOMY:
            self.assertTrue(entry["title"])
            self.assertTrue(entry["what"])
            self.assertTrue(entry["how"])

    def test_render_taxonomy_names_every_kind(self):
        text = render_taxonomy()
        for kind in KINDS:
            self.assertIn(kind, text)


class TestDetectNeverRan(unittest.TestCase):
    def test_zero_tests_is_a_lie(self):
        receipt = base_receipt(
            tests={"parser": "unittest", "ran": 0, "passed": 0,
                   "failed": 0, "test_ids": []},
        )
        lies, _ = detect_never_ran(make_ctx(receipt))
        self.assertEqual([lie["kind"] for lie in lies], ["never-ran"])
        self.assertIn("0 tests ran", lies[0]["detail"])

    def test_uncollected_file_is_a_lie(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, "test_a.py"), "x = 1\n")
            write(os.path.join(tmp, "test_b.py"), "x = 1\n")
            receipt = base_receipt(
                root=tmp, cwd=tmp,
                command=["python3", "-m", "unittest", "discover",
                         "-v", "-s", tmp, "-t", tmp],
                inputs={"test_a.py": "a", "test_b.py": "b"},
            )
            lies, _ = detect_never_ran(
                make_ctx(receipt, root=tmp, current=snapshot_tree(tmp))
            )
        self.assertEqual([lie["kind"] for lie in lies], ["never-ran"])
        self.assertIn("test_b.py", lies[0]["detail"])

    def test_unknown_runner_is_uncheckable(self):
        receipt = base_receipt(
            tests={"parser": "unknown", "ran": None, "passed": None,
                   "failed": None, "test_ids": []},
        )
        lies, uncheckable = detect_never_ran(make_ctx(receipt))
        self.assertEqual(lies, [])
        self.assertEqual(len(uncheckable), 1)
        self.assertIn("no known test runner", uncheckable[0]["detail"])

    def test_nonverbose_output_is_uncheckable(self):
        receipt = base_receipt(
            tests={"parser": "unittest", "ran": 1, "passed": 1,
                   "failed": 0, "test_ids": []},
        )
        _, uncheckable = detect_never_ran(make_ctx(receipt))
        self.assertTrue(
            any("names no individual tests" in item["detail"]
                for item in uncheckable)
        )


class TestDetectStaleInput(unittest.TestCase):
    def test_edited_file_is_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, "notes.txt"), "v1")
            receipt = build_receipt(
                command=["python3", "-m", "unittest"],
                cwd=tmp, root=tmp, exit_code=0,
                stdout="Ran 0 tests in 0.000s\n\nOK\n", stderr="",
                started_at=_utcnow(), ended_at=_utcnow(),
                env_names=(), receipt_path=os.path.join(tmp, "r.json"),
            )
            write(os.path.join(tmp, "notes.txt"), "v2")
            lies, _ = detect_stale_input(
                make_ctx(receipt, root=tmp, current=snapshot_tree(tmp))
            )
        self.assertEqual([lie["kind"] for lie in lies], ["stale-input"])
        self.assertIn("notes.txt", lies[0]["detail"])

    def test_deleted_file_is_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, "notes.txt"), "v1")
            receipt = build_receipt(
                command=["python3", "-m", "unittest"],
                cwd=tmp, root=tmp, exit_code=0,
                stdout="Ran 0 tests in 0.000s\n\nOK\n", stderr="",
                started_at=_utcnow(), ended_at=_utcnow(),
                env_names=(), receipt_path=os.path.join(tmp, "r.json"),
            )
            os.unlink(os.path.join(tmp, "notes.txt"))
            lies, _ = detect_stale_input(
                make_ctx(receipt, root=tmp, current=snapshot_tree(tmp))
            )
        self.assertEqual([lie["kind"] for lie in lies], ["stale-input"])
        self.assertIn("no longer exists", lies[0]["detail"])

    def test_missing_root_is_uncheckable(self):
        receipt = base_receipt()
        lies, uncheckable = detect_stale_input(
            make_ctx(receipt, root="/tmp/no-such-root", current=None)
        )
        self.assertEqual(lies, [])
        self.assertEqual(len(uncheckable), 1)
        self.assertIn("no longer exists", uncheckable[0]["detail"])


class TestDetectChangedConfig(unittest.TestCase):
    def test_changed_env_var_is_changed_config(self):
        receipt = base_receipt(env={"LIE_MODE": "loose"})
        with mock.patch.dict(os.environ, {"LIE_MODE": "strict"}):
            lies, _ = detect_changed_config(make_ctx(receipt))
        self.assertEqual([lie["kind"] for lie in lies], ["changed-config"])
        self.assertIn("LIE_MODE", lies[0]["detail"])

    def test_edited_config_file_is_changed_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, "pyproject.toml"), "[tool]\n")
            receipt = build_receipt(
                command=["python3", "-m", "unittest"],
                cwd=tmp, root=tmp, exit_code=0,
                stdout="Ran 0 tests in 0.000s\n\nOK\n", stderr="",
                started_at=_utcnow(), ended_at=_utcnow(),
                env_names=(), receipt_path=os.path.join(tmp, "r.json"),
            )
            write(os.path.join(tmp, "pyproject.toml"), "[tool]\nchanged = true\n")
            lies, _ = detect_changed_config(
                make_ctx(receipt, root=tmp, current=snapshot_tree(tmp))
            )
        self.assertEqual([lie["kind"] for lie in lies], ["changed-config"])
        self.assertIn("pyproject.toml", lies[0]["detail"])

    def test_new_config_file_is_changed_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            receipt = build_receipt(
                command=["python3", "-m", "unittest"],
                cwd=tmp, root=tmp, exit_code=0,
                stdout="Ran 0 tests in 0.000s\n\nOK\n", stderr="",
                started_at=_utcnow(), ended_at=_utcnow(),
                env_names=(), receipt_path=os.path.join(tmp, "r.json"),
            )
            write(os.path.join(tmp, "pytest.ini"), "[pytest]\n")
            lies, _ = detect_changed_config(
                make_ctx(receipt, root=tmp, current=snapshot_tree(tmp))
            )
        self.assertEqual([lie["kind"] for lie in lies], ["changed-config"])
        self.assertIn("pytest.ini", lies[0]["detail"])

    def test_python_version_change_is_changed_config(self):
        receipt = base_receipt(python="9.9.9")
        lies, _ = detect_changed_config(make_ctx(receipt))
        self.assertEqual([lie["kind"] for lie in lies], ["changed-config"])
        self.assertIn("9.9.9", lies[0]["detail"])


class TestDetectUncoveredFile(unittest.TestCase):
    def test_new_file_is_uncovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            write(os.path.join(tmp, "test_a.py"), "x = 1\n")
            receipt = build_receipt(
                command=["python3", "-m", "unittest"],
                cwd=tmp, root=tmp, exit_code=0,
                stdout="Ran 0 tests in 0.000s\n\nOK\n", stderr="",
                started_at=_utcnow(), ended_at=_utcnow(),
                env_names=(), receipt_path=os.path.join(tmp, "r.json"),
            )
            write(os.path.join(tmp, "new_module.py"), "x = 1\n")
            lies, _ = detect_uncovered_file(
                make_ctx(receipt, root=tmp, current=snapshot_tree(tmp))
            )
        self.assertEqual([lie["kind"] for lie in lies], ["uncovered-file"])
        self.assertIn("new_module.py", lies[0]["detail"])

    def test_zero_percent_coverage_is_uncovered(self):
        receipt = base_receipt(
            coverage={
                "source": "coverage.xml",
                "files": {
                    "dead.py": {"lines": 4, "covered": 0, "percent": 0.0},
                    "live.py": {"lines": 4, "covered": 4, "percent": 100.0},
                },
            },
        )
        lies, _ = detect_uncovered_file(make_ctx(receipt, current={}))
        self.assertEqual(len(lies), 1)
        self.assertEqual(lies[0]["kind"], "uncovered-file")
        self.assertIn("dead.py", lies[0]["detail"])

    def test_no_coverage_file_means_no_coverage_claim(self):
        receipt = base_receipt(coverage=None)
        lies, uncheckable = detect_uncovered_file(
            make_ctx(receipt, current={})
        )
        self.assertEqual(lies, [])
        self.assertEqual(uncheckable, [])


class TestDetectNotReproducible(unittest.TestCase):
    def _replayed(self, exit_code=0, stdout="Ran 1 test in 0.001s\n\nOK\n",
                  ran=1):
        return {
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": "",
            "tests": {"parser": "unittest", "ran": ran},
        }

    def test_exit_code_difference_is_a_lie(self):
        receipt = base_receipt()
        lies, _ = detect_not_reproducible(
            make_ctx(receipt, replayed=self._replayed(exit_code=1))
        )
        self.assertEqual([lie["kind"] for lie in lies],
                         ["not-reproducible"])
        self.assertIn("exit code 1", lies[0]["detail"])

    def test_output_difference_is_a_lie(self):
        receipt = base_receipt()
        lies, _ = detect_not_reproducible(
            make_ctx(receipt,
                     replayed=self._replayed(stdout="something else\n"))
        )
        self.assertEqual([lie["kind"] for lie in lies],
                         ["not-reproducible"])
        self.assertIn("output differs", lies[0]["detail"])

    def test_matching_replay_holds(self):
        receipt = base_receipt()
        lies, uncheckable = detect_not_reproducible(
            make_ctx(receipt, replayed=self._replayed())
        )
        self.assertEqual(lies, [])
        self.assertEqual(uncheckable, [])

    def test_skipped_replay_is_uncheckable(self):
        # A skipped replay is not a pass: reproducibility was not
        # checked, and the report must say so.
        receipt = base_receipt()
        lies, uncheckable = detect_not_reproducible(
            make_ctx(receipt, replayed=None, replay_requested=False)
        )
        self.assertEqual(lies, [])
        self.assertEqual(len(uncheckable), 1)
        self.assertIn("not requested", uncheckable[0]["detail"])

    def test_failed_replay_is_uncheckable(self):
        receipt = base_receipt()
        _, uncheckable = detect_not_reproducible(
            make_ctx(receipt, replayed=None,
                     replay_error="receipt cwd /tmp/gone no longer exists "
                     "-- cannot replay.")
        )
        self.assertEqual(len(uncheckable), 1)
        self.assertEqual(uncheckable[0]["kind"], "not-reproducible")
        self.assertIn("cannot replay", uncheckable[0]["detail"])


class TestTaxonomyCli(unittest.TestCase):
    def test_taxonomy_lists_all_five_kinds(self):
        proc = run_cli(["taxonomy"], cwd=WORKDIR)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        for kind in KINDS:
            self.assertIn(kind, proc.stdout)

    def test_version_is_0_3_0(self):
        proc = run_cli(["--version"], cwd=WORKDIR)
        self.assertIn("0.3.0", proc.stdout)


class TestVerifyKindCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _setup_two_kind_receipt(self):
        write(os.path.join(self.dir, "test_a.py"),
              "import unittest\n\n\nclass TestA(unittest.TestCase):\n"
              "    def test_one(self):\n"
              "        self.assertEqual(1 + 1, 2)\n")
        write(os.path.join(self.dir, "pyproject.toml"), "[tool]\n")
        proc = run_cli(
            ["run", "--receipt", "receipt.json", "--root", self.dir, "--",
             sys.executable, "-m", "unittest", "discover", "-v",
             "-s", self.dir, "-t", self.dir],
            cwd=self.dir,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        write(os.path.join(self.dir, "pyproject.toml"),
              "[tool]\nchanged = true\n")

    def test_kind_filters_to_one_detector(self):
        # Editing pyproject.toml fires stale-input AND changed-config.
        # --kind changed-config must show only changed-config.
        self._setup_two_kind_receipt()
        proc = run_cli(
            ["verify", "--receipt", "receipt.json", "--json",
             "--no-replay", "--kind", "changed-config"],
            cwd=self.dir,
        )
        report = json.loads(proc.stdout)
        self.assertEqual(
            {lie["kind"] for lie in report["lies"]}, {"changed-config"}
        )

    def test_kind_stale_input_only(self):
        self._setup_two_kind_receipt()
        proc = run_cli(
            ["verify", "--receipt", "receipt.json", "--json",
             "--no-replay", "--kind", "stale-input"],
            cwd=self.dir,
        )
        report = json.loads(proc.stdout)
        self.assertEqual(
            {lie["kind"] for lie in report["lies"]}, {"stale-input"}
        )

    def test_kind_without_not_reproducible_skips_replay(self):
        self._setup_two_kind_receipt()
        proc = run_cli(
            ["verify", "--receipt", "receipt.json", "--json",
             "--kind", "never-ran"],
            cwd=self.dir,
        )
        report = json.loads(proc.stdout)
        self.assertIsNone(report["replayed"])
        self.assertEqual(report["verdict"], "HOLDS")

    def test_kind_unknown_exits_2(self):
        proc = run_cli(
            ["verify", "--receipt", "receipt.json", "--kind", "bogus"],
            cwd=self.dir,
        )
        self.assertEqual(proc.returncode, 2)


if __name__ == "__main__":
    unittest.main()
