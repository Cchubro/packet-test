"""Parse test-runner output into counts the lie report can judge.

Three runners are understood, because those are the three a green
check usually comes from:

* ``unittest`` -- ``Ran N tests`` plus, with ``-v``, one line per test
  like ``test_add (test_calc.TestCalc) ... ok``.
* ``pytest`` -- ``N passed in ...`` / ``collected N items`` plus, with
  ``-v``, one line per test like ``test_calc.py::test_add PASSED``.
* ``mocha`` -- the progress reporter's summary lines, ``N passing`` /
  ``N failing`` / ``N pending`` (v0.3: ESLint's suite speaks mocha,
  not a Python runner). The progress reporter names no individual
  tests, so a mocha parse carries no test ids -- per-file never-ran
  is uncheckable for it, and the detector says so.

If the output matches no runner, the result is ``parser: unknown``
and ``ran: null`` -- verify reports that as uncheckable, never as a pass.
A verdict whose evidence cannot even be parsed is not a verdict.
"""

from __future__ import annotations

import re

UNITTEST_RAN = re.compile(r"^Ran (\d+) tests? in ", re.MULTILINE)
UNITTEST_OK = re.compile(r"^OK$", re.MULTILINE)
UNITTEST_FAILED = re.compile(
    r"^FAILED \(failures=(\d+)(?:, errors=(\d+))?(?:, skipped=(\d+))?\)",
    re.MULTILINE,
)
# test_add (test_calc.TestCalc) ... ok
UNITTEST_VERBOSE = re.compile(
    r"^(test\w+) \(([\w\.]+)\) \.\.\. (ok|FAIL|ERROR|skipped)$", re.MULTILINE
)
PYTEST_PASSED = re.compile(r"(\d+) passed")
PYTEST_FAILED = re.compile(r"(\d+) failed")
PYTEST_ERROR = re.compile(r"(\d+) error")
PYTEST_COLLECTED = re.compile(r"collected (\d+) items?", re.MULTILINE)
# test_calc.py::test_add PASSED
PYTEST_VERBOSE = re.compile(
    r"^([\w\-/\.]+\.py)::([\w\[\]\-\.]+) (PASSED|FAILED|ERROR|SKIPPED|XFAIL)$",
    re.MULTILINE,
)
# mocha --reporter progress summary: "  103 passing (1s)" /
# "  3 failing" / "  2 pending". The progress reporter names no
# individual tests, so a mocha parse carries no test ids.
MOCHA_PASSING = re.compile(r"^\s*(\d+) passing", re.MULTILINE)
MOCHA_FAILING = re.compile(r"^\s*(\d+) failing", re.MULTILINE)
MOCHA_PENDING = re.compile(r"^\s*(\d+) pending", re.MULTILINE)


# Any CSI escape sequence: ESC[ ... letter (color, erase-line, cursor).
# c8 forces color on the mocha output it wraps, so a real run's bars
# and summary lines arrive wrapped in ESC[90m / ESC[32m / ESC[0m and
# ESC[J. Nothing the detectors judge lives inside a color code, so the
# parser and the normalizer both strip them first and judge plain text.
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def _unittest_ids(stdout: str) -> list[str]:
    # Python 3.12 -v lines look like:
    #   test_add (test_calc.TestCalc.test_add) ... ok
    # The parenthesised part is already the full test id.
    ids: list[str] = []
    for _name, full_id, _outcome in UNITTEST_VERBOSE.findall(stdout):
        ids.append(full_id)
    return ids


def _pytest_ids(stdout: str) -> list[str]:
    ids: list[str] = []
    for path, name, _outcome in PYTEST_VERBOSE.findall(stdout):
        ids.append(f"{path}::{name}")
    return ids


def parse_test_output(stdout: str) -> dict:
    """Parse runner output. Never raises; unknown output parses to nulls."""
    stdout = strip_ansi(stdout)
    ran_match = UNITTEST_RAN.search(stdout)
    if ran_match:
        ran = int(ran_match.group(1))
        failed_match = UNITTEST_FAILED.search(stdout)
        if failed_match:
            failed = int(failed_match.group(1) or 0) + int(
                failed_match.group(2) or 0
            )
        else:
            failed = 0 if UNITTEST_OK.search(stdout) else None
        return {
            "parser": "unittest",
            "ran": ran,
            "passed": (ran - failed) if failed is not None else None,
            "failed": failed,
            "test_ids": _unittest_ids(stdout),
        }

    passed_match = PYTEST_PASSED.search(stdout)
    failed_match = PYTEST_FAILED.search(stdout)
    error_match = PYTEST_ERROR.search(stdout)
    collected_match = PYTEST_COLLECTED.search(stdout)
    if passed_match or failed_match or error_match or collected_match:
        passed = int(passed_match.group(1)) if passed_match else 0
        failed = int(failed_match.group(1)) if failed_match else 0
        errors = int(error_match.group(1)) if error_match else 0
        collected = int(collected_match.group(1)) if collected_match else None
        ran = passed + failed + errors
        return {
            "parser": "pytest",
            "ran": ran if ran else collected,
            "passed": passed,
            "failed": failed + errors,
            "collected": collected,
            "test_ids": _pytest_ids(stdout),
        }

    passing_match = MOCHA_PASSING.search(stdout)
    failing_match = MOCHA_FAILING.search(stdout)
    pending_match = MOCHA_PENDING.search(stdout)
    if passing_match or failing_match:
        passed = int(passing_match.group(1)) if passing_match else 0
        failed = int(failing_match.group(1)) if failing_match else 0
        pending = int(pending_match.group(1)) if pending_match else 0
        return {
            "parser": "mocha",
            "ran": passed + failed,
            "passed": passed,
            "failed": failed,
            "pending": pending,
            # The progress reporter names no individual tests, so
            # per-file never-ran is uncheckable for a mocha run --
            # the detector says so rather than guessing.
            "test_ids": [],
        }

    return {
        "parser": "unknown",
        "ran": None,
        "passed": None,
        "failed": None,
        "test_ids": [],
    }


def test_file_for_id(test_id: str) -> str | None:
    """Map a recorded test id back to the test file it came from.

    ``tests.test_foo.TestFoo.test_add`` -> ``tests/test_foo.py``;
    ``test_calc.py::test_add`` -> ``test_calc.py``. Returns None when the
    id carries no file (e.g. a doctest id).
    """
    if "::" in test_id:
        return test_id.split("::", 1)[0]
    parts = test_id.split(".")
    if len(parts) >= 3:
        # module.Class.method -- drop the last two components.
        return "/".join(parts[:-2]) + ".py"
    if len(parts) == 2:
        # module.test -- a module-level test function, no class.
        return parts[0] + ".py"
    return None


# Lines whose content changes on every run even when nothing else does.
# Replay comparison ignores them, so a green check is not condemned
# for taking 0.012s one time and 0.015s the next.
VOLATILE_PATTERNS = (
    re.compile(r"^Ran \d+ tests? in [\d\.]+s$", re.MULTILINE),
    re.compile(r"in [\d\.]+s$", re.MULTILINE),
    re.compile(r"^\d+ passed in [\d\.]+s$", re.MULTILINE),
    re.compile(r"^=+ \d+ (passed|failed)[^\n]* in [\d\.]+s =+$", re.MULTILINE),
    # mocha --reporter progress: the progress bar redraws -- their
    # number and fill depend on run timing, not on what the suite did
    # -- and the summary count lines, whose "(Ts)" duration changes
    # every run. After ANSI stripping a bar is a bare "[....]" line
    # (dots for passing, ▬ for pending). The counts themselves are
    # compared numerically by the not-reproducible detector, so
    # dropping these lines loses no signal.
    re.compile(r"^\s*\[[\.\▬ ]*\]\s*$", re.MULTILINE),
    re.compile(
        r"^\s*\d+ (passing|failing|pending)( \(.*\))?$", re.MULTILINE
    ),
)


def normalize_output(text: str) -> str:
    """Strip volatile timing lines so replay comparison is meaningful."""
    text = strip_ansi(text)
    lines = []
    for line in text.splitlines():
        if any(pattern.search(line) for pattern in VOLATILE_PATTERNS):
            continue
        lines.append(line)
    return "\n".join(lines).strip() + "\n"
