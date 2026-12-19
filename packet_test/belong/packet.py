#!/usr/bin/env python3
"""Proof packet — the bundle a reviewer re-runs, not a report they trust.

A check/scan bundle on its own is flags + evidence: the reviewer still
has to trust that the tool ran on the diff it claims, against the
ledger it claims, and that nobody edited the verdicts afterwards.
A proof packet closes that gap. It wraps one proof bundle
(claim -> evidence -> verdict) together with the exact inputs that
produced it — for a check: the diff text itself, its sha256, the
head ref, and the ledger (knowledge) the diff was checked against —
and seals the whole thing with a sha256 digest over the canonical
JSON. `belong verify packet.json <repo>` then re-derives everything
that can be re-derived without trusting the packet:

1. digest: recomputed over inputs + bundle; any edit breaks it.
2. citations: EVERY evidence citation (not a sample) is opened
   firsthand in the repo; the expected token must be on the cited
   line. Diff-role evidence is read at the packet's head ref when
   one is recorded, ledger-role evidence in the current tree.
3. consistency: counts, suppressed totals, boundary sums, the risk
   score, and the summary line are recomputed from the bundle's own
   claims; a verdict edited without its arithmetic fails here even
   if the digest was recomputed by the editor.
4. re-run: the check (or scan) is executed again from the packet's
   embedded inputs against the repo, and the reproduced verdicts —
   flag set, proven/unproven counts, suppressed gates — must match
   the packet's. This is the step that makes the packet proof
   rather than a claim about proof: the reviewer verifies by
   re-running, the way a node verifies a block instead of trusting
   the miner.

Reproducing is not holding: a check packet verifies as holding
only when the reproduced leg is clean (no flags, no
must-confirm/unproven, boundary probes ran). A resealed packet
whose leg reproduces a failure still fails.

Silence packets verify the same way: "nothing proven wrong, N claims
proven" reproduces or it does not.

Stdlib only. Read-only on the repo.
"""
import hashlib
import json
import subprocess
from pathlib import Path

from ..gitutil import run_git, valid_ref

SCHEMA = "belong/proof-packet/v1"
VERSION = "0.1.0"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def digest_of(inputs, bundle):
    return hashlib.sha256(canonical(
        {"schema": SCHEMA, "inputs": inputs, "bundle": bundle})).hexdigest()


def build_packet(bundle, inputs):
    """Seal a proof bundle + its exact inputs into a proof packet."""
    return {
        "schema": SCHEMA,
        "packet_version": VERSION,
        "kind": bundle.get("kind"),
        "inputs": inputs,
        "bundle": bundle,
        "digest": digest_of(inputs, bundle),
        "verify": "packet-test belong verify <this-file> <repo-path>  "
                  "(digest + every citation + consistency + re-run "
                  "from the embedded inputs; exit 0 = packet holds)",
    }


def is_packet(obj):
    return isinstance(obj, dict) and obj.get("schema") == SCHEMA


# ---------- citation checking ----------

def _git_show(repo, ref, rel):
    if not valid_ref(ref):
        return None
    if Path(rel).is_absolute() or ".." in Path(rel).parts:
        return None
    try:
        top = run_git(repo, "rev-parse", "--show-toplevel", timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if top.returncode != 0:
        return None
    top = Path(top.stdout.strip())
    try:
        prefix = str(Path(repo).resolve().relative_to(top.resolve()))
    except ValueError:
        prefix = ""
    full = rel if prefix in ("", ".") else f"{prefix}/{rel}"
    try:
        r = run_git(top, "show", "--end-of-options", f"{ref}:{full}",
                    timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


class LineReader:
    """Reads cited lines: diff-role at head_ref (the post-image the
    check saw), everything else in the current tree (the ledger)."""

    def __init__(self, repo, head_ref=None):
        self.repo = Path(repo).expanduser().resolve()
        self.head_ref = head_ref
        self.cache = {}

    def lines(self, rel, role):
        key = (rel, role if role == "diff" and self.head_ref else "tree")
        if key not in self.cache:
            text = None
            if key[1] == "diff":
                text = _git_show(self.repo, self.head_ref, rel)
            if text is None:
                # Containment: a citation must never read outside the
                # repo (../, absolute paths, symlinks out of the tree
                # are misses, and the host file's contents are never
                # printed into the report).
                raw = self.repo / rel
                p = raw.resolve()
                inside = p == self.repo or self.repo in p.parents
                text = (p.read_text(errors="replace")
                        if inside and not raw.is_symlink()
                        and p.is_file()
                        and p.stat().st_size <= 2_000_000 else None)
            self.cache[key] = text.splitlines() if text is not None else []
        return self.cache[key]

    def check(self, e):
        lines = self.lines(e["file"], e.get("role", "ledger"))
        if not (1 <= e["line"] <= len(lines)):
            return f"{e['file']}:{e['line']} line does not exist"
        line = lines[e["line"] - 1]
        expect = e.get("expect", "")
        if expect and expect not in line:
            # Never echo the actual line: the citation may point at a
            # file the packet author had no right to disclose.
            return f"{e['file']}:{e['line']} expect {expect!r} not on cited line"
        return None


def collect_citations(bundle):
    """Every evidence citation in the bundle, deduplicated."""
    evs = []
    for c in bundle.get("claims", []):
        evs += c.get("evidence", []) + c.get("counterexamples", [])
    bnd = bundle.get("boundary") or {}
    for fn in bnd.get("functions", []):
        for c in fn.get("claims", []):
            evs += c.get("evidence", [])
    for s in (bundle.get("index") or {}).get("symbols", []):
        evs.append(s["evidence"])
    seen, out = set(), []
    for e in evs:
        if not isinstance(e, dict) or not isinstance(e.get("file"), str) \
                or not isinstance(e.get("line"), int):
            continue
        key = (e["file"], e["line"], e.get("expect", ""), e.get("role", ""))
        if key not in seen:
            seen.add(key)
            out.append(e)
    return out


# ---------- internal consistency ----------

def consistency_problems(bundle):
    """Recompute the bundle's arithmetic from its own claims."""
    problems = []
    sup = bundle.get("suppressed") or {}
    if sup.get("count") != sum((sup.get("by_gate") or {}).values()):
        problems.append(
            f"suppressed count {sup.get('count')} != sum of by_gate "
            f"{sum((sup.get('by_gate') or {}).values())}")
    if bundle.get("kind") == "check":
        flags = len(bundle.get("claims", []))
        proven = bundle.get("proven_claims")
        unproven = bundle.get("unproven_claims",
                               bundle.get("must_confirm_total"))
        denom = (proven or 0) + flags + (unproven or 0)
        completeness = proven / denom if (proven or flags) else None
        risk = bundle.get("risk") or {}
        want_score = (round(1 - completeness, 3)
                      if completeness is not None else None)
        if risk.get("score") != want_score:
            problems.append(
                f"risk score {risk.get('score')} != recomputed "
                f"{want_score} from proven={proven} flags={flags} "
                f"unproven={unproven}")
        want_summary = (f"nothing proven wrong, {proven} claims proven"
                        if not flags else
                        f"{flags} proven violation(s), {proven} claims proven")
        if bundle.get("summary") != want_summary:
            problems.append(
                f"summary {bundle.get('summary')!r} != recomputed "
                f"{want_summary!r}")
        bnd = bundle.get("boundary") or {}
        if bnd:
            fn_proven = sum(f.get("proven", 0)
                            for f in bnd.get("functions", []))
            fn_unproven = sum(f.get("unproven", 0)
                              for f in bnd.get("functions", []))
            overflow = 1 if bnd.get("overflow_functions") else 0
            if bnd.get("proven_claims") != fn_proven:
                problems.append(
                    f"boundary proven {bnd.get('proven_claims')} != "
                    f"sum over functions {fn_proven}")
            if bnd.get("unproven_claims") != fn_unproven + overflow:
                problems.append(
                    f"boundary unproven {bnd.get('unproven_claims')} != "
                    f"sum over functions {fn_unproven} + overflow {overflow}")
        for c in bundle.get("claims", []):
            if c.get("verdict", {}).get("status") != "proven_violation":
                problems.append(
                    f"flag {c.get('id')} verdict status "
                    f"{c.get('verdict', {}).get('status')!r} is not "
                    f"proven_violation")
            if not c.get("evidence"):
                problems.append(f"flag {c.get('id')} carries no evidence")
    if bundle.get("kind") == "scan":
        for c in bundle.get("claims", []):
            if c.get("verdict", {}).get("status") != "proven":
                problems.append(
                    f"scan claim {c.get('id')} verdict status "
                    f"{c.get('verdict', {}).get('status')!r} is not proven")
            if not c.get("evidence"):
                problems.append(
                    f"scan claim {c.get('id')} carries no evidence")
    return problems


# ---------- re-run comparison ----------

def _verdict_fingerprint(bundle):
    """The reproduced-verdict surface: everything except volatile
    fields (seconds, absolute root) and free-text bases."""
    fp = {
        "kind": bundle.get("kind"),
        "claims": sorted((c.get("kind"), c.get("claim"))
                         for c in bundle.get("claims", [])),
        "suppressed_by_gate": (bundle.get("suppressed") or {}).get("by_gate"),
    }
    if bundle.get("kind") == "check":
        bnd = bundle.get("boundary") or {}
        fp.update({
            "proven_claims": bundle.get("proven_claims"),
            "unproven_claims": bundle.get(
                "unproven_claims", bundle.get("must_confirm_total")),
            "boundary_proven": bnd.get("proven_claims"),
            "boundary_unproven": bnd.get("unproven_claims"),
            "boundary_claims": sorted(
                (c.get("kind"), c.get("claim"),
                 c.get("verdict", {}).get("status"))
                for fn in bnd.get("functions", [])
                for c in fn.get("claims", [])),
        })
    if bundle.get("kind") == "scan":
        fp["symbols"] = sorted(
            (s.get("name"), (s.get("evidence") or {}).get("file"),
             (s.get("evidence") or {}).get("line"))
            for s in (bundle.get("index") or {}).get("symbols", []))
        fp["scan_claims"] = sorted(
            (c.get("id"), c.get("kind"), c.get("claim"))
            for c in bundle.get("claims", []))
    return fp


def _rerun(packet, repo):
    """Re-execute from the packet's embedded inputs. Returns the
    reproduced bundle."""
    inputs = packet["inputs"]
    if packet["kind"] == "check":
        from . import checker
        return checker.check(
            repo, inputs.get("diff_spec", "<packet>"),
            knowledge=inputs.get("knowledge"),
            run_boundary=inputs.get("boundary", True),
            _diff=(inputs["diff_text"], inputs.get("head_ref"),
                   packet["bundle"].get("diff", "packet diff"),
                   inputs.get("base_ref")))
    if packet["kind"] == "scan":
        from . import scanner
        return scanner.scan(repo)
    raise ValueError(f"unknown packet kind {packet['kind']!r}")


# ---------- verify entry points ----------

def verify_packet(packet, repo, rerun=True):
    """Returns (ok, report_lines)."""
    lines, ok = [], True
    if not isinstance(packet, dict) or not isinstance(
            packet.get("bundle"), dict) or not isinstance(
            packet.get("inputs"), dict):
        return False, ["FAIL malformed packet: missing bundle/inputs"]
    bundle = packet["bundle"]
    if digest_of(packet["inputs"], bundle) != packet.get("digest"):
        lines.append("FAIL digest: packet contents were edited after "
                     "sealing (digest does not recompute)")
        return False, lines
    lines.append(f"digest ok {packet['digest'][:16]}… "
                 f"(inputs + bundle sealed, unedited)")

    problems = consistency_problems(bundle)
    if problems:
        ok = False
        lines += [f"FAIL consistency: {p}" for p in problems]
    else:
        lines.append("consistency ok (counts, suppressed, risk, "
                     "summary recompute from the claims)")

    reader = LineReader(repo, packet["inputs"].get("head_ref"))
    citations = collect_citations(bundle)
    misses = [m for m in (reader.check(e) for e in citations) if m]
    if misses:
        ok = False
        lines.append(f"FAIL citations: {len(citations) - len(misses)}/"
                     f"{len(citations)} hit")
        lines += [f"  MISS {m}" for m in misses[:20]]
    else:
        lines.append(f"citations ok {len(citations)}/{len(citations)} "
                     f"evidence lines opened firsthand, all hit")

    # Fresh-scan leg: the embedded ledger must reproduce from the
    # repo's base tree. Re-running with packet-embedded knowledge
    # alone lets a forged ledger reproduce cleanly (H12); citations
    # never covered the embedded index.
    if packet.get("kind") == "check":
        inputs = packet["inputs"]
        base_ref = inputs.get("base_ref")
        if not base_ref:
            ok = False
            lines.append("FAIL ledger: packet carries no base ref; "
                         "the embedded ledger cannot be fresh-scan "
                         "verified against the repo")
        elif rerun:
            try:
                from . import checker, scanner
                fresh = checker.scan_base(repo, base_ref)
                # Recompute from the embedded knowledge itself: a
                # sealed fingerprint field alone can be left stale
                # while the ledger under it is forged.
                want_fp = scanner.knowledge_fingerprint(
                    inputs.get("knowledge") or {})
                sealed_fp = inputs.get("ledger_fingerprint")
                if sealed_fp and sealed_fp != want_fp:
                    ok = False
                    lines.append(
                        "FAIL ledger: sealed ledger_fingerprint does "
                        "not recompute from the embedded ledger")
                got_fp = scanner.knowledge_fingerprint(fresh)
                if want_fp != got_fp:
                    ok = False
                    lines.append(
                        "FAIL ledger: embedded ledger does not "
                        "fresh-scan reproduce from base "
                        f"{str(base_ref)[:12]} (fingerprint "
                        f"{want_fp[:12]} vs fresh {got_fp[:12]})")
                else:
                    lines.append(
                        "ledger ok (embedded ledger fresh-scan "
                        f"reproduces from base {str(base_ref)[:12]})")
            except Exception as e:
                ok = False
                lines.append(f"FAIL ledger: fresh scan failed "
                             f"({type(e).__name__}: {e})")
    if rerun:
        try:
            reproduced = _rerun(packet, repo)
        except Exception as e:  # re-run itself failing is a verdict
            lines.append(f"FAIL re-run: could not reproduce from "
                         f"embedded inputs ({type(e).__name__}: {e})")
            return False, lines
        want, got = _verdict_fingerprint(bundle), \
            _verdict_fingerprint(reproduced)
        if want != got:
            ok = False
            lines.append("FAIL re-run: reproduced verdicts differ "
                         "from the packet")
            for key in sorted(set(want) | set(got)):
                if want.get(key) != got.get(key):
                    lines.append(f"  {key}: packet={want.get(key)!r} "
                                 f"reproduced={got.get(key)!r}")
        else:
            proven = bundle.get("proven_claims")
            lines.append(
                f"re-run ok (verdicts reproduce from embedded inputs: "
                f"{len(bundle.get('claims', []))} claim(s)"
                + (f", proven={proven}" if proven is not None else "")
                + f", suppressed="
                  f"{(bundle.get('suppressed') or {}).get('count')})")
    if not rerun:
        lines.append("WEAKENED: claim re-run skipped (--no-rerun); "
                     "this is not packet proof")
        ok = False
    # Reproducing is not holding: a check packet holds only when the
    # reproduced leg is clean -- no flags, no must-confirm/unproven,
    # boundary probes actually ran. Anyone can reseal, so the pass
    # is recomputed from the bundle, never read from a sealed bit
    # (audit 2026-12-19: resealed holds=True verified clean).
    if packet.get("kind") == "check":
        flags = len(bundle.get("claims", []))
        must_confirm = bundle.get("must_confirm_total") or 0
        unproven = bundle.get("unproven_claims") or 0
        boundary_ran = packet["inputs"].get("boundary") is True
        if flags or must_confirm or unproven or not boundary_ran:
            lines.append(
                f"FAIL claim leg does not hold: {flags} flag(s), "
                f"must-confirm {must_confirm}, unproven {unproven}"
                + ("" if boundary_ran else
                   ", boundary probes did not run (--no-boundary)")
                + " -- a reproduced failing leg is still failing")
            ok = False
    lines.append("PACKET HOLDS" if ok else "PACKET FAILS")
    return ok, lines


def verify_bundle(bundle, repo):
    """A bare bundle (no packet): citations + consistency only.
    Says plainly what it cannot establish — no digest, no embedded
    inputs, so no re-run and no tamper evidence."""
    lines, ok = [], True
    lines.append("bare bundle, not a proof packet: no digest and no "
                 "embedded inputs, so tampering and re-run cannot be "
                 "checked — re-issue with --packet for full proof")
    problems = consistency_problems(bundle)
    if problems:
        ok = False
        lines += [f"FAIL consistency: {p}" for p in problems]
    else:
        lines.append("consistency ok (counts, suppressed, risk, "
                     "summary recompute from the claims)")
    reader = LineReader(repo)
    citations = collect_citations(bundle)
    misses = [m for m in (reader.check(e) for e in citations) if m]
    if misses:
        ok = False
        lines.append(f"FAIL citations: {len(citations) - len(misses)}/"
                     f"{len(citations)} hit")
        lines += [f"  MISS {m}" for m in misses[:20]]
    else:
        lines.append(f"citations ok {len(citations)}/{len(citations)} "
                     f"evidence lines opened firsthand, all hit")
    lines.append("BUNDLE CHECKS PASS (not packet proof)" if ok
                 else "BUNDLE CHECKS FAIL")
    return ok, lines
