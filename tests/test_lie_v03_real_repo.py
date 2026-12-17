"""v0.3 acceptance probes: the gaps a real famous repo forced.

These probes were written BEFORE the fix, against the v0.2 tree, and
run red first (skill: acceptance probes built before the fix). Each
probe names the real-repo fact that forces it; a probe that does not
fail on the broken form is repaired or replaced before authoring.

Forcing repo: ESLint 10.16.0 (eslint/eslint, main @ 8f5174c3), whose
green check is a Node/mocha suite -- not a Python unittest/pytest run.
The v0.2 detector was Python-shaped throughout: it parsed only
unittest/pytest output, recorded only the Python version, and hashed
only Python config files. A JS repo exposes every one of those as a
blind spot, and the probes below pin the ones v0.3 fixes:

* Node version is config, the same way the Python version is: a green
  check run under Node 20 and re-read under Node 24 means something
  else. (Probe: receipt records it; detector flags a change.)
* package.json / package-lock.json are config files, the same way
  pyproject.toml is. (Probe: config snapshot hashes them.)
* A receipt whose stored output was truncated at MAX_STORED_OUTPUT
  cannot be compared text-to-text against a full replay: the recorded
  side is a prefix, so any long output "differs" by construction.
  The full-output hashes the receipt already stores are the honest
  comparison. (Probe: same hashes, truncated storage -> no lie;
  different hashes -> lie.)
"""

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from packet_test.lie_detector.detectors import (
    CheckContext,
    detect_changed_config,
    detect_never_ran,
    detect_not_reproducible,
)
from packet_test.lie_detector.hashing import sha256_text
from packet_test.lie_detector.parse import normalize_output, parse_test_output
from packet_test.lie_detector.receipt import _utcnow, build_receipt


def _node_version_now():
    proc = subprocess.run(
        ["node", "--version"], capture_output=True, text=True
    )
    return proc.stdout.strip()


def _ctx(receipt, replayed=None, replay_requested=True):
    return CheckContext(
        receipt=receipt,
        root="/tmp",
        cwd="/tmp",
        current={},
        replayed=replayed,
        replay_error=None,
        replay_requested=replay_requested,
    )


class TestNodeVersion(unittest.TestCase):
    def test_receipt_records_node_version(self):
        """A receipt names the Node version it ran under, like Python."""
        with tempfile.TemporaryDirectory() as root:
            receipt = build_receipt(
                command=["node", "--version"],
                cwd=root,
                root=root,
                exit_code=0,
                stdout="v24.22.1\n",
                stderr="",
                started_at=_utcnow(),
                ended_at=_utcnow(),
                env_names=(),
                receipt_path=os.path.join(root, "r.receipt.json"),
            )
        self.assertIn("node", receipt)
        self.assertEqual(receipt["node"], _node_version_now())

    def test_node_version_change_is_a_changed_config_lie(self):
        """Node 20 then, Node 24 now: the verdict ran under other config."""
        receipt = {
            "config": {},
            "python": "3.12.3",
            "node": "v20.0.0",
            "env": {},
        }
        lies, _ = detect_changed_config(_ctx(receipt))
        self.assertTrue(
            any(
                lie["kind"] == "changed-config"
                and "Node" in lie["detail"]
                for lie in lies
            ),
            f"no Node-version lie in {lies}",
        )

    def test_node_version_same_is_no_lie(self):
        receipt = {
            "config": {},
            "python": "3.12.3",
            "node": _node_version_now(),
            "env": {},
        }
        lies, _ = detect_changed_config(_ctx(receipt))
        self.assertFalse(
            [lie for lie in lies if "Node" in lie["detail"]],
            f"unexpected Node lie in {lies}",
        )

    def test_old_receipt_without_node_key_is_not_a_lie(self):
        """v0.1/v0.2 receipts have no 'node' key; that is not a change."""
        receipt = {"config": {}, "python": "3.12.3", "env": {}}
        lies, _ = detect_changed_config(_ctx(receipt))
        self.assertFalse(
            [lie for lie in lies if "Node" in lie["detail"]],
            f"unexpected Node lie in {lies}",
        )


class TestJsConfigFiles(unittest.TestCase):
    def test_package_json_is_config(self):
        """package.json changes what the verdict means; hash it as config."""
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "package.json"), "w") as handle:
                handle.write('{"name": "x"}\n')
            receipt = build_receipt(
                command=["true"],
                cwd=root,
                root=root,
                exit_code=0,
                stdout="",
                stderr="",
                started_at=_utcnow(),
                ended_at=_utcnow(),
                env_names=(),
                receipt_path=os.path.join(root, "r.receipt.json"),
            )
        self.assertIn("package.json", receipt["config"])
        self.assertIsNotNone(receipt["config"]["package.json"])

    def test_package_json_change_is_a_changed_config_lie(self):
        with tempfile.TemporaryDirectory() as root:
            with open(os.path.join(root, "package.json"), "w") as handle:
                handle.write('{"name": "x"}\n')
            receipt = build_receipt(
                command=["true"],
                cwd=root,
                root=root,
                exit_code=0,
                stdout="",
                stderr="",
                started_at=_utcnow(),
                ended_at=_utcnow(),
                env_names=(),
                receipt_path=os.path.join(root, "r.receipt.json"),
            )
            with open(os.path.join(root, "package.json"), "w") as handle:
                handle.write('{"name": "y"}\n')
            ctx = CheckContext(
                receipt=receipt,
                root=root,
                cwd=root,
                current={},
                replayed=None,
                replay_error=None,
                replay_requested=False,
            )
            lies, _ = detect_changed_config(ctx)
        self.assertTrue(
            any(
                lie["kind"] == "changed-config"
                and "package.json" in lie["detail"]
                for lie in lies
            ),
            f"no package.json lie in {lies}",
        )


class TestTruncatedOutputComparison(unittest.TestCase):
    def _replayed(self, text):
        return {
            "exit_code": 0,
            "stdout": text,
            "stderr": "",
            "stdout_sha256": sha256_text(text),
            "stderr_sha256": sha256_text(""),
            "tests": {"parser": "unittest", "ran": 1, "test_ids": []},
        }

    def test_truncated_storage_same_hashes_is_no_lie(self):
        """Stored text is a 512KB prefix; same full-output hash = same run."""
        full = "x" * 600_000 + "\nOK\n"
        receipt = {
            "command": ["true"],
            "cwd": "/tmp",
            "root": "/tmp",
            "exit_code": 0,
            "stdout": {"text": full[:100], "truncated": True},
            "stderr": {"text": "", "truncated": False},
            "stdout_sha256": sha256_text(full),
            "stderr_sha256": sha256_text(""),
            "tests": {"parser": "unittest", "ran": 1, "test_ids": []},
        }
        lies, _ = detect_not_reproducible(
            _ctx(receipt, replayed=self._replayed(full))
        )
        self.assertFalse(
            [lie for lie in lies if "output differs" in lie["detail"]],
            f"truncated-but-identical output condemned: {lies}",
        )

    def test_truncated_storage_different_hashes_is_a_lie(self):
        full = "x" * 600_000 + "\nOK\n"
        other = "y" * 600_000 + "\nOK\n"
        receipt = {
            "command": ["true"],
            "cwd": "/tmp",
            "root": "/tmp",
            "exit_code": 0,
            "stdout": {"text": full[:100], "truncated": True},
            "stderr": {"text": "", "truncated": False},
            "stdout_sha256": sha256_text(full),
            "stderr_sha256": sha256_text(""),
            "tests": {"parser": "unittest", "ran": 1, "test_ids": []},
        }
        lies, _ = detect_not_reproducible(
            _ctx(receipt, replayed=self._replayed(other))
        )
        self.assertTrue(
            any(
                lie["kind"] == "not-reproducible"
                and "output differs" in lie["detail"]
                for lie in lies
            ),
            f"no output-difference lie in {lies}",
        )


class TestMochaParse(unittest.TestCase):
    """Mocha is the third runner: ESLint's suite speaks progress-reporter.

    Sample lines below are verbatim from a real run of
    ``mocha --forbid-only -R progress -t 10000 tests/lib/rules/no-undef.js``
    on ESLint 10.16.0 (103 passing, ~1s, this VM): the progress bar
    redraws (``\\r\\x1b[J  [....]``) and the ``N passing (Ts)`` summary.
    """

    BAR = "\r\x1b[J  [....................................]"
    BAR_FULL = "\r\x1b[J  [▬▬..................................]"

    def test_progress_summary_parses(self):
        out = self.BAR + "\n\n  103 passing (1s)\n"
        parsed = parse_test_output(out)
        self.assertEqual(parsed["parser"], "mocha")
        self.assertEqual(parsed["ran"], 103)
        self.assertEqual(parsed["passed"], 103)
        self.assertEqual(parsed["failed"], 0)

    def test_failing_and_pending_parse(self):
        out = (
            self.BAR
            + "\n\n  100 passing (2s)\n  3 failing\n  2 pending\n"
            "\n  1) something\n     AssertionError: boom\n"
        )
        parsed = parse_test_output(out)
        self.assertEqual(parsed["parser"], "mocha")
        self.assertEqual(parsed["ran"], 103)
        self.assertEqual(parsed["passed"], 100)
        self.assertEqual(parsed["failed"], 3)
        self.assertEqual(parsed["pending"], 2)

    def test_zero_passing_is_a_never_ran_lie(self):
        """Exit 0 with 0 tests ran: green because nothing ran."""
        receipt = {
            "command": ["mocha"],
            "cwd": "/tmp",
            "root": "/tmp",
            "exit_code": 0,
            "tests": parse_test_output("\n  0 passing (1s)\n"),
        }
        lies, _ = detect_never_ran(_ctx(receipt))
        self.assertTrue(
            any(lie["kind"] == "never-ran" for lie in lies),
            f"no never-ran lie in {lies}",
        )

    def test_mocha_without_ids_is_uncheckable_per_file(self):
        """The progress reporter names no individual tests: per-file
        never-ran cannot be checked, and the detector must say so."""
        receipt = {
            "command": ["mocha"],
            "cwd": "/tmp",
            "root": "/tmp",
            "exit_code": 0,
            "tests": parse_test_output(
                self.BAR + "\n\n  103 passing (1s)\n"
            ),
        }
        _, uncheckable = detect_never_ran(_ctx(receipt))
        self.assertTrue(
            any(
                item["kind"] == "never-ran"
                and "no individual tests" in item["detail"]
                for item in uncheckable
            ),
            f"no per-file uncheckable in {uncheckable}",
        )

    def test_progress_bars_and_durations_normalize_away(self):
        """Two runs of the same suite differ in bar redraws and in the
        ``(Ts)`` duration; after normalization they are the same output."""
        run_a = (
            self.BAR
            + "\n"
            + self.BAR_FULL
            + "\n\n  103 passing (1s)\n"
        )
        run_b = (
            self.BAR_FULL
            + "\n"
            + self.BAR
            + "\n\n  103 passing (4s)\n"
        )
        self.assertEqual(normalize_output(run_a), normalize_output(run_b))

    def test_summary_lines_normalize_away_counts_checked_numerically(self):
        """The summary lines carry only timing after the counts are
        parsed: they normalize away, and a count drift is caught by the
        parsed numbers (the numeric leg), not by the output text."""
        run_a = self.BAR + "\n\n  103 passing (1s)\n"
        run_b = self.BAR + "\n\n  102 passing (1s)\n  1 failing\n"
        self.assertEqual(normalize_output(run_a), normalize_output(run_b))
        parsed_a = parse_test_output(run_a)
        parsed_b = parse_test_output(run_b)
        # ran alone cannot see it (103 == 102 + 1); passed/failed can,
        # and the exit code moves too -- the numeric leg catches the
        # drift the normalized text no longer carries.
        self.assertEqual(parsed_a["ran"], parsed_b["ran"])
        self.assertNotEqual(parsed_a["passed"], parsed_b["passed"])
        self.assertNotEqual(parsed_a["failed"], parsed_b["failed"])


class TestMochaColor(unittest.TestCase):
    """F6 -- c8 colorizes the mocha output it wraps.

    The subset run was plain mocha, so its bars and summary were bare.
    The real run goes through ``c8 -- mocha``, and c8 forces color:
    the summary is ``ESC[92m ESC[0mESC[32m 39496 passingESC[0mESC[90m
    (3m)ESC[0m`` and every bar is ``ESC[J ESC[90m  [ESC[0m....ESC[90m]
    ESC[0m`` (verbatim from eslint.receipt.json). The v0.3 parser
    returned ``unknown`` on that output -- the run's own counts were
    unreadable, so never-ran and the numeric leg of not-reproducible
    could not work at all. The parser and the normalizer must see
    past the color codes.
    """

    # Verbatim from the real receipt's stdout (ESLint 10.16.0,
    # 2026-12-06, 39,496 passing, 11 pending, 3m44s, exit 0).
    SUMMARY_COLOR = (
        "\x1b[92m \x1b[0m\x1b[32m 39496 passing\x1b[0m"
        "\x1b[90m (3m)\x1b[0m\n"
        "\x1b[36m \x1b[0m\x1b[36m 11 pending\x1b[0m"
    )
    BAR_COLOR = (
        "\x1b[J\x1b[90m  [\x1b[0m"
        "...................................."
        "\x1b[90m]\x1b[0m"
    )
    BAR_COLOR_PENDING = (
        "\x1b[J\x1b[90m  [\x1b[0m"
        "▬▬▬................................."
        "\x1b[90m]\x1b[0m"
    )

    def test_colorized_mocha_summary_parses(self):
        parsed = parse_test_output(self.SUMMARY_COLOR)
        self.assertEqual(parsed["parser"], "mocha")
        self.assertEqual(parsed["ran"], 39496)
        self.assertEqual(parsed["passed"], 39496)
        self.assertEqual(parsed["failed"], 0)
        self.assertEqual(parsed["pending"], 11)

    def test_colorized_progress_bars_normalize_away(self):
        run_a = self.BAR_COLOR + "\n" + self.SUMMARY_COLOR + "\n"
        run_b = self.BAR_COLOR_PENDING + "\n" + self.SUMMARY_COLOR + "\n"
        # The bars differ in fill (timing), the summary is identical;
        # after normalization the two runs must be the same text.
        self.assertEqual(normalize_output(run_a), normalize_output(run_b))
        self.assertNotIn("[", normalize_output(run_a))

    def test_colorized_summary_lines_normalize_away(self):
        run_a = (
            "\x1b[92m \x1b[0m\x1b[32m 39496 passing\x1b[0m"
            "\x1b[90m (3m)\x1b[0m\n"
        )
        run_b = (
            "\x1b[92m \x1b[0m\x1b[32m 39496 passing\x1b[0m"
            "\x1b[90m (4m)\x1b[0m\n"
        )
        # Same counts, different duration: timing only, not a lie.
        self.assertEqual(normalize_output(run_a), normalize_output(run_b))


if __name__ == "__main__":
    unittest.main()
