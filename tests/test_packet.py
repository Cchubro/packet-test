#!/usr/bin/env python3
"""Tests for packet.py — the proof packet a reviewer re-runs.
Run: python3 -m unittest test_packet -v   (from this directory)"""
import copy
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from packet_test.belong import checker
from packet_test.belong import packet
from packet_test.belong import scanner
from tests.test_checker import git, make_repo, write_diff

DIFF = ("diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
        "@@ -4,2 +4,2 @@\n def main():\n-    return load_rows('x')\n"
        "+    return parse_all_logs('x')\n")


class PacketTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_repo(Path(self.tmp.name))
        (self.root / "app.py").write_text(
            "from core import load_rows\n\n\n"
            "def main():\n    return parse_all_logs('x')\n")
        self.diff = write_diff(self.root, "x.diff", DIFF)
        self.packet = checker.check_packet(self.root, self.diff)

    def tearDown(self):
        self.tmp.cleanup()

    def test_flagged_packet_reproduces_but_does_not_hold(self):
        # Reproducing is not holding (audit 2026-12-19): a packet
        # whose leg reproduces a flag fails verify, however sealed.
        self.assertEqual(self.packet["schema"], "belong/proof-packet/v1")
        kinds = [c["kind"] for c in self.packet["bundle"]["claims"]]
        self.assertIn("invented_function", kinds)
        ok, lines = packet.verify_packet(self.packet, self.root)
        self.assertFalse(ok, "\n".join(lines))
        self.assertIn("PACKET FAILS", lines[-1])
        self.assertTrue(any("re-run ok" in l for l in lines), lines)

    def test_edited_verdict_breaks_digest(self):
        p = copy.deepcopy(self.packet)
        p["bundle"]["claims"] = []  # quietly delete the flag
        ok, lines = packet.verify_packet(p, self.root)
        self.assertFalse(ok)
        self.assertIn("digest", lines[0])

    def test_resealed_edit_fails_rerun(self):
        # An editor who recomputes the digest still fails: the
        # verdicts do not reproduce from the embedded inputs.
        p = copy.deepcopy(self.packet)
        p["bundle"]["claims"] = []
        p["bundle"]["summary"] = (
            f"nothing proven wrong, "
            f"{p['bundle']['proven_claims']} claims proven")
        p["digest"] = packet.digest_of(p["inputs"], p["bundle"])
        ok, lines = packet.verify_packet(p, self.root)
        self.assertFalse(ok)
        self.assertTrue(any("re-run" in l for l in lines), lines)

    def test_citation_drift_fails(self):
        # The cited diff line changes under the packet: citations
        # are opened firsthand, so the packet stops holding.
        (self.root / "app.py").write_text(
            "from core import load_rows\n\n\n"
            "def main():\n    return load_rows('x')\n")
        ok, lines = packet.verify_packet(self.packet, self.root,
                                         rerun=False)
        self.assertFalse(ok)
        self.assertTrue(any("citations" in l for l in lines), lines)

    def test_silence_packet_holds(self):
        # H12: the diff must describe the tested tree, so this is a
        # real WORKTREE change, not a hand-written diff file over an
        # unchanged tree (that shape no longer holds).
        (self.root / "x.diff").unlink()
        (self.root / "app.py").write_text(
            "from core import load_rows\n\n\n"
            "def main():\n    return load_rows('y')\n")
        p = checker.check_packet(self.root, "WORKTREE")
        self.assertEqual(p["bundle"]["claims"], [])
        ok, lines = packet.verify_packet(p, self.root)
        self.assertTrue(ok, "\n".join(lines))

    def test_bare_bundle_verifies_without_crashing(self):
        b = checker.check(self.root, self.diff)
        ok, lines = packet.verify_bundle(b, self.root)
        self.assertTrue(ok, "\n".join(lines))
        self.assertIn("not a proof packet", lines[0])

    def test_scan_packet_holds(self):
        k = scanner.scan(self.root)
        p = packet.build_packet(k, {"kind": "scan"})
        ok, lines = packet.verify_packet(p, self.root)
        self.assertTrue(ok, "\n".join(lines))

    def test_cli_check_packet_then_verify(self):
        import sys
        pkt = Path(self.tmp.name) / "packet.json"
        r = subprocess.run(
            [sys.executable, "-m", "packet_test", "belong", "check", str(self.root), self.diff,
             "--packet", str(pkt)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)  # flags
        self.assertTrue(json.loads(pkt.read_text())["digest"])
        r = subprocess.run(
            [sys.executable, "-m", "packet_test", "belong", "verify", str(pkt), str(self.root)],
            capture_output=True, text=True)
        # The flagged leg reproduces, so verify fails (exit 1):
        # reproducing a failure is not holding.
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("PACKET FAILS", r.stdout)


if __name__ == "__main__":
    unittest.main()
