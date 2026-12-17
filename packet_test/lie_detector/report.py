"""Render a lie report as text or JSON.

The text form is the product: it is what a human reads in CI, and what
gets pasted into the argument about whether the green check meant
anything. It names every lie concretely -- file, config, test -- and
says plainly when something could not be checked at all.
"""

from __future__ import annotations

import json

KIND_LABELS = {
    "never-ran": "NEVER-RAN",
    "stale-input": "STALE INPUT",
    "changed-config": "CHANGED CONFIG",
    "uncovered-file": "UNCOVERED FILE",
    "not-reproducible": "NOT REPRODUCIBLE",
}


def render_text(report: dict) -> str:
    lines: list[str] = []
    lines.append("LIE REPORT")
    lines.append(f"receipt: {report['receipt']}")
    lines.append(f"command: {' '.join(report['command'])}")
    recorded = report["recorded_tests"]
    lines.append(
        "recorded: exit "
        f"{report['recorded_exit_code']}, "
        f"{recorded.get('parser', 'unknown')} ran "
        f"{recorded.get('ran') if recorded.get('ran') is not None else '?'} tests"
    )
    if report.get("replayed") is not None:
        replayed = report["replayed"]
        lines.append(
            "replayed: exit "
            f"{replayed['exit_code']}, ran "
            f"{replayed['tests'].get('ran') if replayed['tests'].get('ran') is not None else '?'} tests"
        )
    lines.append("")
    if report.get("weakened"):
        lines.append("WEAKENED: not every detector ran with replay; "
                     "this is not a full verification.")
    if report["verdict"] == "HOLDS":
        lines.append(
            "nothing differs -- the green check holds, this time."
        )
    else:
        lines.append(f"verdict: {report['verdict']} -- {len(report['lies'])} lie(s)")
        lines.append("")
        for lie in report["lies"]:
            label = KIND_LABELS.get(lie["kind"], lie["kind"].upper())
            lines.append(f"  [{label}] {lie['detail']}")
    if report["uncheckable"]:
        lines.append("")
        lines.append("could not check:")
        for item in report["uncheckable"]:
            label = KIND_LABELS.get(item["kind"], item["kind"].upper())
            lines.append(f"  [{label}] {item['detail']}")
    return "\n".join(lines) + "\n"


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"
