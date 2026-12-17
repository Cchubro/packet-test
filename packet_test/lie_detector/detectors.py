"""One detector per lie kind.

v0.1 checked all five kinds inline in ``verify.py``. v0.2 gives each
kind its own detector function, so a kind can be understood, tested,
and run on its own -- and so the taxonomy in the README is a list of
real detectors, not a list of wishes. ``verify_receipt`` is now just
orchestration: load the receipt, take one snapshot, run one replay,
and hand the same context to each detector in turn.

Every detector takes a :class:`CheckContext` and returns
``(lies, uncheckable)`` -- lists of ``{"kind", "detail"}`` dicts.
A detector never raises for a missing input: what it cannot check
it reports as uncheckable, with the reason. What it was not asked
to check (replay skipped) it reports as uncheckable, never a pass.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

from .hashing import sha256_file, snapshot_tree
from .parse import normalize_output, test_file_for_id
from .receipt import CONFIG_FILES, node_version

LIE_NEVER_RAN = "never-ran"
LIE_STALE_INPUT = "stale-input"
LIE_CHANGED_CONFIG = "changed-config"
LIE_UNCOVERED_FILE = "uncovered-file"
LIE_NOT_REPRODUCIBLE = "not-reproducible"

#: The five kinds, in taxonomy order.
KINDS = (
    LIE_NEVER_RAN,
    LIE_STALE_INPUT,
    LIE_CHANGED_CONFIG,
    LIE_UNCOVERED_FILE,
    LIE_NOT_REPRODUCIBLE,
)


@dataclass
class CheckContext:
    """Everything a detector needs, computed once per verification.

    ``current`` is ``snapshot_tree(root)`` -- or None when the receipt's
    root no longer exists. ``replayed`` is the replay result dict (exit
    code, stdout, stderr, parsed tests) -- or None when no replay ran.
    ``replay_error`` names why a requested replay could not run;
    ``replay_requested`` says whether a replay was asked for at all
    (``--no-replay`` and ``--kind`` without not-reproducible skip it).
    """

    receipt: dict
    root: str
    cwd: str
    current: dict | None
    replayed: dict | None
    replay_error: str | None
    replay_requested: bool


def _is_test_file(rel_path: str) -> bool:
    name = rel_path.rsplit("/", 1)[-1]
    return (
        (name.startswith("test_") or name.endswith("_test.py"))
        and name.endswith(".py")
    ) or name == "test.py"


def _command_scope(command: list[str], cwd: str) -> str | None:
    """The directory the recorded command was supposed to cover.

    A test file is a never-ran lie only when it sat inside the
    command's scope and still contributed no test. Files outside the
    scope were never the verdict's business -- flagging them would
    condemn a run for not testing files it never claimed to test.

    Scope is read from the command itself: unittest discovery's ``-s``
    start directory, or pytest's positional path arguments. Commands
    whose scope cannot be determined return None.
    """
    if "discover" in command:
        for index, arg in enumerate(command):
            if arg == "-s" and index + 1 < len(command):
                return os.path.abspath(os.path.join(cwd, command[index + 1]))
            if arg.startswith("-s="):
                return os.path.abspath(os.path.join(cwd, arg[3:]))
            if arg in ("--start-directory",) and index + 1 < len(command):
                return os.path.abspath(os.path.join(cwd, command[index + 1]))
        return os.path.abspath(cwd)
    if "pytest" in command:
        paths = [
            arg
            for arg in command
            if not arg.startswith("-")
            and arg not in ("python3", "python", "pytest", "-m")
            and os.path.exists(os.path.join(cwd, arg))
        ]
        if paths:
            return os.path.abspath(os.path.join(cwd, paths[0]))
        return os.path.abspath(cwd)
    return None


def detect_never_ran(ctx: CheckContext) -> tuple[list[dict], list[dict]]:
    """The test that never ran.

    The verdict says green, but the runner's own numbers say nothing
    ran -- zero tests, or a test file inside the command's scope that
    contributed no test id. Per-file detection needs ``-v`` output:
    without test ids the detector says uncheckable and how to fix it,
    rather than guessing.
    """
    receipt = ctx.receipt
    tests = receipt["tests"]
    exit_code = receipt["exit_code"]
    lies: list[dict] = []
    uncheckable: list[dict] = []

    if exit_code == 0 and tests["parser"] != "unknown" and tests["ran"] == 0:
        lies.append(
            {
                "kind": LIE_NEVER_RAN,
                "detail": (
                    f"exit code 0, but the {tests['parser']} output records "
                    "0 tests ran -- this green check passed because "
                    "nothing ran."
                ),
            }
        )
    if exit_code == 0 and tests["parser"] == "unknown":
        uncheckable.append(
            {
                "kind": LIE_NEVER_RAN,
                "detail": (
                    "exit code 0, but the output matches no known test "
                    "runner, so the number of tests that ran cannot be "
                    "established. Run the command with -v, or wrap a "
                    "test runner, to make this checkable."
                ),
            }
        )

    # Per-file never-ran: a test file inside the command's scope that
    # contributed no test id.
    test_ids = tests.get("test_ids") or []
    scope = _command_scope(receipt["command"], ctx.cwd)
    if exit_code == 0 and test_ids:
        if scope is None:
            uncheckable.append(
                {
                    "kind": LIE_NEVER_RAN,
                    "detail": (
                        "the recorded command's test scope cannot be "
                        "determined, so per-file never-ran cannot be "
                        "checked. Wrap a test runner with an explicit "
                        "scope (unittest -s, pytest <path>) to make this "
                        "checkable."
                    ),
                }
            )
        else:
            touched = {
                test_file_for_id(tid)
                for tid in test_ids
                if test_file_for_id(tid)
            }
            for rel_path in sorted(receipt["inputs"]):
                if not _is_test_file(rel_path):
                    continue
                abs_path = os.path.abspath(os.path.join(ctx.root, rel_path))
                if os.path.commonpath([abs_path, scope]) != scope:
                    continue
                base = rel_path.rsplit("/", 1)[-1]
                if base not in touched and rel_path not in touched:
                    lies.append(
                        {
                            "kind": LIE_NEVER_RAN,
                            "detail": (
                                f"test file {rel_path} contributed no test to "
                                "the run -- it was collected by nothing and "
                                "its tests passed by never running."
                            ),
                        }
                    )
    elif exit_code == 0 and tests["parser"] != "unknown" and not test_ids:
        uncheckable.append(
            {
                "kind": LIE_NEVER_RAN,
                "detail": (
                    "the output names no individual tests, so per-file "
                    "never-ran cannot be checked. Re-run the command "
                    "with -v to list the tests that ran."
                ),
            }
        )
    return lies, uncheckable


def detect_stale_input(ctx: CheckContext) -> tuple[list[dict], list[dict]]:
    """The input that changed after the verdict.

    Every file the receipt hashed is re-hashed now. A hash that
    differs means the verdict no longer refers to the code it ran on;
    a file that vanished means the evidence is gone. A receipt whose
    root no longer exists cannot be re-hashed at all -- uncheckable,
    not a pass.
    """
    receipt = ctx.receipt
    lies: list[dict] = []
    uncheckable: list[dict] = []
    if ctx.current is None:
        uncheckable.append(
            {
                "kind": LIE_STALE_INPUT,
                "detail": (
                    f"receipt root {ctx.root} no longer exists -- inputs "
                    "cannot be re-hashed."
                ),
            }
        )
        return lies, uncheckable
    recorded = receipt["inputs"]
    for rel_path in sorted(recorded):
        if rel_path not in ctx.current:
            lies.append(
                {
                    "kind": LIE_STALE_INPUT,
                    "detail": (
                        f"input {rel_path} was hashed in the receipt "
                        "but no longer exists."
                    ),
                }
            )
        elif ctx.current[rel_path] != recorded[rel_path]:
            lies.append(
                {
                    "kind": LIE_STALE_INPUT,
                    "detail": (
                        f"input {rel_path} changed since the receipt "
                        "was issued -- the green check no longer "
                        "refers to the code it ran on."
                    ),
                }
            )
    return lies, uncheckable


def detect_changed_config(ctx: CheckContext) -> tuple[list[dict], list[dict]]:
    """The config that silently changed.

    Config is hashed separately from the input tree, because a silent
    change to config changes what the verdict means even when the code
    is untouched. The detector checks the config files, the Python
    version, and every recorded environment variable against the
    receipt. A config file that appeared or vanished counts exactly
    like one that changed.
    """
    receipt = ctx.receipt
    lies: list[dict] = []
    if os.path.isdir(ctx.root):
        for name in CONFIG_FILES:
            recorded_hash = receipt["config"].get(name)
            path = os.path.join(ctx.root, name)
            now = None
            if os.path.isfile(path):
                now = sha256_file(path)
            if recorded_hash != now:
                if recorded_hash is None:
                    lies.append(
                        {
                            "kind": LIE_CHANGED_CONFIG,
                            "detail": (
                                f"config file {name} did not exist when "
                                "the receipt was issued and exists now -- "
                                "the verdict ran under different config."
                            ),
                        }
                    )
                elif now is None:
                    lies.append(
                        {
                            "kind": LIE_CHANGED_CONFIG,
                            "detail": (
                                f"config file {name} existed when the "
                                "receipt was issued and is gone now."
                            ),
                        }
                    )
                else:
                    lies.append(
                        {
                            "kind": LIE_CHANGED_CONFIG,
                            "detail": (
                                f"config file {name} changed since the "
                                "receipt was issued -- the verdict ran "
                                "under different config."
                            ),
                        }
                    )
    current_python = sys.version.split()[0]
    if receipt.get("python") and receipt["python"] != current_python:
        lies.append(
            {
                "kind": LIE_CHANGED_CONFIG,
                "detail": (
                    f"Python version changed since the receipt: "
                    f"{receipt['python']} then, {current_python} now."
                ),
            }
        )
    # v0.3: the Node version is config the same way the Python version
    # is -- a JS green check run under Node 20 and re-read under Node 24
    # ran under different config. Receipts older than v0.3 carry no
    # "node" key; that absence is not a change.
    current_node = node_version()
    if receipt.get("node") and receipt["node"] != current_node:
        lies.append(
            {
                "kind": LIE_CHANGED_CONFIG,
                "detail": (
                    f"Node version changed since the receipt: "
                    f"{receipt['node']} then, {current_node} now."
                ),
            }
        )
    for name, recorded_value in (receipt.get("env") or {}).items():
        now_value = os.environ.get(name)
        if recorded_value != now_value:
            lies.append(
                {
                    "kind": LIE_CHANGED_CONFIG,
                    "detail": (
                        f"environment variable {name} changed since the "
                        f"receipt: {recorded_value!r} then, "
                        f"{now_value!r} now."
                    ),
                }
            )
    return lies, []


def detect_uncovered_file(ctx: CheckContext) -> tuple[list[dict], list[dict]]:
    """The file the verdict never touched.

    Two sources. First, the tree: any file that exists under the root
    now but was never hashed into the receipt is a file the verdict
    never looked at. Second, the coverage report: a file the run
    produced a coverage record for at 0% had none of its lines
    executed by the green check. No coverage file means no coverage
    claims -- the detector does not invent them.
    """
    receipt = ctx.receipt
    lies: list[dict] = []
    if ctx.current is not None:
        recorded = receipt["inputs"]
        for rel_path in sorted(ctx.current):
            if rel_path not in recorded:
                lies.append(
                    {
                        "kind": LIE_UNCOVERED_FILE,
                        "detail": (
                            f"file {rel_path} exists now but the receipt "
                            "never hashed it -- the verdict never touched "
                            "this file."
                        ),
                    }
                )
    coverage = receipt.get("coverage")
    if coverage and coverage.get("files"):
        for filename, info in sorted(coverage["files"].items()):
            if info.get("percent") == 0:
                lies.append(
                    {
                        "kind": LIE_UNCOVERED_FILE,
                        "detail": (
                            f"coverage shows {filename} at 0% -- "
                            f"{info.get('lines', 0)} lines, none executed "
                            "by the green check."
                        ),
                    }
                )
    return lies, []


def detect_not_reproducible(ctx: CheckContext) -> tuple[list[dict], list[dict]]:
    """The verdict that does not re-derive.

    The recorded command is run again from the receipt, and the replay
    is compared with the record: exit code, test count, and output
    (after ignoring timing lines). Any difference means the verdict
    cannot be re-derived -- it is a rumor, not a result. When no
    replay was requested there is nothing to compare, so that is
    uncheckable, never a silent pass; when the replay itself could not run, that is
    uncheckable, never a pass.
    """
    receipt = ctx.receipt
    lies: list[dict] = []
    uncheckable: list[dict] = []
    if not ctx.replay_requested:
        uncheckable.append(
            {
                "kind": LIE_NOT_REPRODUCIBLE,
                "detail": (
                    "replay was not requested (--no-replay) -- "
                    "reproducibility was not checked."
                ),
            }
        )
        return lies, uncheckable
    if ctx.replay_error is not None:
        uncheckable.append(
            {
                "kind": LIE_NOT_REPRODUCIBLE,
                "detail": ctx.replay_error,
            }
        )
        return lies, uncheckable
    replayed = ctx.replayed
    if replayed is None:  # pragma: no cover - defensive; cannot happen
        uncheckable.append(
            {
                "kind": LIE_NOT_REPRODUCIBLE,
                "detail": "replay was requested but produced no result.",
            }
        )
        return lies, uncheckable
    tests = receipt["tests"]
    exit_code = receipt["exit_code"]
    if replayed["exit_code"] != exit_code:
        lies.append(
            {
                "kind": LIE_NOT_REPRODUCIBLE,
                "detail": (
                    f"replay exit code {replayed['exit_code']} "
                    f"differs from the receipt's {exit_code} -- "
                    "the verdict does not reproduce."
                ),
            }
        )
    if replayed["tests"]["ran"] != tests["ran"]:
        lies.append(
            {
                "kind": LIE_NOT_REPRODUCIBLE,
                "detail": (
                    f"replay ran {replayed['tests']['ran']} tests; "
                    f"the receipt records {tests['ran']} -- the "
                    "verdict does not reproduce."
                ),
            }
        )
    recorded_stdout = (receipt.get("stdout") or {}).get("text", "")
    recorded_stderr = (receipt.get("stderr") or {}).get("text", "")
    recorded_output = (
        (recorded_stdout + "\n" + recorded_stderr)
        if recorded_stderr
        else recorded_stdout
    )
    replayed_output = (
        (replayed["stdout"] + "\n" + replayed["stderr"])
        if replayed["stderr"]
        else replayed["stdout"]
    )
    # v0.3: a receipt whose stored output was truncated at
    # MAX_STORED_OUTPUT holds only a prefix of the full output.
    # Comparing that prefix text-to-text against a full replay condemns
    # every long run by construction, so when either stored stream is
    # truncated the honest comparison is the full-output hashes the
    # receipt already stores -- one hash per stream, recorded and
    # replayed alike. A truncated receipt with no hashes to compare
    # cannot be judged on output at all: uncheckable, never a pass.
    if (receipt.get("stdout") or {}).get("truncated") or (
        receipt.get("stderr") or {}
    ).get("truncated"):
        recorded_hashes = (
            receipt.get("stdout_sha256"),
            receipt.get("stderr_sha256"),
        )
        replayed_hashes = (
            replayed.get("stdout_sha256"),
            replayed.get("stderr_sha256"),
        )
        if any(hash is None for hash in recorded_hashes + replayed_hashes):
            uncheckable.append(
                {
                    "kind": LIE_NOT_REPRODUCIBLE,
                    "detail": (
                        "the receipt's stored output was truncated and "
                        "the full-output hashes needed to compare it "
                        "are missing -- the replay output cannot be "
                        "judged."
                    ),
                }
            )
        elif recorded_hashes != replayed_hashes:
            lies.append(
                {
                    "kind": LIE_NOT_REPRODUCIBLE,
                    "detail": (
                        "replay output differs from the receipt's "
                        "output (after ignoring timing lines) -- the "
                        "verdict does not reproduce byte for byte."
                    ),
                }
            )
    elif normalize_output(recorded_output) != normalize_output(replayed_output):
        lies.append(
            {
                "kind": LIE_NOT_REPRODUCIBLE,
                "detail": (
                    "replay output differs from the receipt's "
                    "output (after ignoring timing lines) -- the "
                    "verdict does not reproduce byte for byte."
                ),
            }
        )
    return lies, uncheckable


#: Registry: kind -> its detector, in taxonomy order.
DETECTORS = {
    LIE_NEVER_RAN: detect_never_ran,
    LIE_STALE_INPUT: detect_stale_input,
    LIE_CHANGED_CONFIG: detect_changed_config,
    LIE_UNCOVERED_FILE: detect_uncovered_file,
    LIE_NOT_REPRODUCIBLE: detect_not_reproducible,
}


#: The taxonomy itself: one entry per kind -- what it is, and how its
#: detector catches it. The README section and the ``taxonomy``
#: subcommand both render from this, so the docs cannot drift from
#: the detectors.
TAXONOMY = [
    {
        "kind": LIE_NEVER_RAN,
        "title": "The test that never ran",
        "what": (
            "The verdict says green, but the runner's own numbers say "
            "nothing ran -- zero tests, or a test file inside the "
            "command's scope that contributed no test to the run. A "
            "suite can stay green forever on tests it never collects."
        ),
        "how": (
            "Reads the recorded test counts: exit 0 with 0 tests ran "
            "is a lie outright. With -v output it maps every test id "
            "back to its file and flags any in-scope test file that "
            "contributed nothing. Without test ids it says uncheckable "
            "and how to fix it, rather than guessing."
        ),
    },
    {
        "kind": LIE_STALE_INPUT,
        "title": "The input that changed after the verdict",
        "what": (
            "An input file's hash differs from the receipt, or an input "
            "vanished. The verdict no longer refers to the code it ran "
            "on -- the green check is about yesterday's code, quoted "
            "as today's."
        ),
        "how": (
            "Re-hashes every file the receipt hashed and compares, "
            "file by file. A changed hash or a missing file is a lie; "
            "a root that no longer exists is uncheckable, never a pass."
        ),
    },
    {
        "kind": LIE_CHANGED_CONFIG,
        "title": "The config that silently changed",
        "what": (
            "A config file, the Python version, or a recorded "
            "environment variable differs from the receipt. The code "
            "is untouched and the verdict still means something else, "
            "because config changes what the verdict means."
        ),
        "how": (
            "Config is hashed separately from the input tree and "
            "compared on its own line, along with the Python version "
            "and every recorded environment variable. A config file "
            "that appeared or vanished counts exactly like one that "
            "changed."
        ),
    },
    {
        "kind": LIE_UNCOVERED_FILE,
        "title": "The file the verdict never touched",
        "what": (
            "A file exists under the root that the receipt never "
            "hashed, or a coverage report shows a file at 0%. The "
            "verdict never looked at it -- it cannot vouch for it, "
            "and the green check says nothing about it."
        ),
        "how": (
            "Diffs the current tree against the receipt's hashed "
            "inputs: any file present now but absent from the receipt "
            "is a lie. Then reads coverage.xml when the run produced "
            "one: any file at 0% is a lie. No coverage file means no "
            "coverage claims."
        ),
    },
    {
        "kind": LIE_NOT_REPRODUCIBLE,
        "title": "The verdict that does not re-derive",
        "what": (
            "Replaying the recorded command gives a different exit "
            "code, a different test count, or different output. A "
            "verdict you cannot re-derive is a rumor -- the run "
            "depended on something the receipt never captured."
        ),
        "how": (
            "Runs the recorded command again from the receipt and "
            "compares exit code, test count, and output with the "
            "record, ignoring timing lines. Any difference is a lie. "
            "When the replay itself cannot run, that is uncheckable, "
            "never a pass."
        ),
    },
]


def render_taxonomy() -> str:
    """The taxonomy as plain text, for the ``taxonomy`` subcommand."""
    lines = ["THE TAXONOMY -- FIVE WAYS A GREEN CHECK LIES", ""]
    for index, entry in enumerate(TAXONOMY, start=1):
        lines.append(f"{index}. {entry['kind']} -- {entry['title']}")
        lines.append(f"   What it is: {entry['what']}")
        lines.append(f"   How the detector catches it: {entry['how']}")
        lines.append("")
    return "\n".join(lines)
