"""Residual audit fixes 2026-12-19: H12 (claim leg bound to tested
tree, ledger from base, fresh-scan verify), M12 (parse_diff shapes,
sandbox env/deps, UTF-8 truncation), H11 (check_public_text).
Dirty case fails / clean case passes for each."""
import copy
import importlib.util
import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from packet_test.belong import checker, packet
from packet_test.belong.checker import parse_diff
from packet_test.lie_detector import receipt
from tests.test_checker import git, make_repo, write_diff

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ParseDiffTest(unittest.TestCase):
    def test_deleted_file_is_deleted(self):
        fds = parse_diff(
            "diff --git a/x.py b/x.py\ndeleted file mode 100644\n"
            "--- a/x.py\n+++ /dev/null\n@@ -1,2 +0,0 @@\n-a=1\n-b=2\n")
        self.assertEqual(len(fds), 1)
        self.assertTrue(fds[0].is_deleted)
        self.assertEqual(fds[0].removed_lines, ["a=1", "b=2"])

    def test_binary_rename_mode_visible(self):
        fds = parse_diff(
            "diff --git a/i.png b/i.png\nnew file mode 100644\n"
            "Binary files /dev/null and b/i.png differ\n"
            "diff --git a/a.py b/b.py\nsimilarity index 100%\n"
            "rename from a.py\nrename to b.py\n"
            "diff --git a/s.sh b/s.sh\nold mode 100644\n"
            "new mode 100755\n")
        self.assertEqual(len(fds), 3)
        self.assertTrue(fds[0].is_binary and fds[0].is_new)
        self.assertTrue(fds[1].is_rename)
        self.assertEqual((fds[1].old, fds[1].new), ("a.py", "b.py"))
        self.assertEqual(fds[2].mode_change, ("100644", "100755"))

    def test_plusplus_content_is_not_a_header(self):
        fds = parse_diff(
            "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
            "@@ -1,1 +1,3 @@\n a=1\n+++ not a header\n+-- content\n")
        self.assertEqual(len(fds), 1)
        self.assertEqual(fds[0].added,
                         {2: "++ not a header", 3: "-- content"})

    def test_minusminus_content_is_removed(self):
        fds = parse_diff(
            "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n"
            "@@ -1,3 +1,1 @@\n a=1\n--- removed\n-b=2\n")
        self.assertEqual(fds[0].removed_lines, ["-- removed", "b=2"])


class CheckerShapesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_repo(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_deletion_and_binary_are_must_confirm(self):
        diff = write_diff(self.root, "x.diff",
                          "diff --git a/other.py b/other.py\n"
                          "deleted file mode 100644\n"
                          "--- a/other.py\n+++ /dev/null\n"
                          "@@ -1,4 +0,0 @@\n-from core import load_rows\n"
                          "-\n-\n-def run_it():\n"
                          "diff --git a/i.png b/i.png\n"
                          "new file mode 100644\n"
                          "Binary files /dev/null and b/i.png differ\n")
        b = checker.check(self.root, diff)
        joined = " ".join(b["must_confirm"])
        self.assertIn("deleted", joined)
        self.assertIn("binary", joined)
        self.assertGreater(b["must_confirm_total"], 0)


class SandboxResidualTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sr = load_module(
            "sandbox_run", ROOT / "packet_test/sandbox/sandbox_run.py")

    def test_credential_env_names_refused(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as td:
            for key in ("SESSION_ID", "MY_COOKIE", "BEARER_TOKEN_X",
                        "DATABASE_URL", "DSN", "OPENSSL_CONF",
                        "OPENSSL_ENGINES"):
                rc = self.sr.main(["--workdir", td, "--env",
                                   f"{key}=x", "--", "true"])
                self.assertEqual(rc, 3, key)

    def test_deps_overlap_refused(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as td:
            sub = Path(td) / "deps"
            sub.mkdir()
            rc = self.sr.main(["--workdir", td, "--deps", str(sub),
                               "--", "true"])
            self.assertEqual(rc, 3)
        self.assertTrue(self.sr.paths_overlap("/tmp/a", "/tmp/a"))
        self.assertFalse(self.sr.paths_overlap("/tmp/a", "/tmp/ab"))

    def test_utf8_truncation_no_replacement(self):
        text = "a" * (receipt.MAX_STORED_OUTPUT - 1) + "é" + "b" * 10
        out = receipt._store_output(text)
        self.assertTrue(out["truncated"])
        self.assertNotIn("�", out["text"])
        clean = receipt._store_output("héllo")
        self.assertEqual(clean["text"], "héllo")

    def test_capped_tail_utf8(self):
        cap = self.sr._CappedTail(io.BytesIO())
        cap.total = self.sr.OUTPUT_CAP + 10
        cap.tail = bytearray("é".encode()[1:] + b"hello")
        out = io.BytesIO()
        cap.emit(out)
        self.assertNotIn("�".encode(), out.getvalue())
        self.assertIn(b"hello", out.getvalue())


class LedgerBindingTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_repo(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def test_ledger_from_base_not_change(self):
        # Helper defined only in the change, called from another
        # changed file: resolves via diff, conventions from base.
        (self.root / "helper.py").write_text(
            "def helper_fn():\n    return 1\n")
        (self.root / "app.py").write_text(
            "from helper import helper_fn\n\n\n"
            "def main():\n    return helper_fn()\n")
        git(self.root, "add", "-A")
        b = checker.check(self.root, "STAGED")
        kinds = [c["kind"] for c in b["claims"]]
        self.assertNotIn("invented_function", kinds, b["claims"])
        self.assertIn("base ref", b["ledger_basis"])

    def test_forged_ledger_fails_fresh_scan(self):
        (self.root / "app.py").write_text(
            "from core import load_rows\n\n\n"
            "def main():\n    return load_rows('x')\n")
        p = checker.check_packet(self.root, "WORKTREE")
        ok, lines = packet.verify_packet(p, self.root)
        self.assertTrue(any("ledger ok" in l for l in lines), lines)
        forged = copy.deepcopy(p)
        forged["inputs"]["knowledge"]["index"]["symbols"].append({
            "name": "invented_xyz", "kind": "function",
            "scope": "module", "file_kind": "source",
            "evidence": {"file": "core.py", "line": 1,
                         "text": "", "expect": ""}})
        forged["digest"] = packet.digest_of(forged["inputs"],
                                             forged["bundle"])
        ok, lines = packet.verify_packet(forged, self.root)
        self.assertFalse(ok)
        self.assertTrue(any("fresh-scan" in l for l in lines), lines)

    def test_empty_diff_dirty_tree_unbound(self):
        (self.root / "app.py").write_text(
            "from core import load_rows\n\n\n"
            "def main():\n    return load_rows('y')\n")
        empty = write_diff(self.root, "empty.diff", "")
        bound, reason = checker.diff_binding(
            self.root, checker.resolve_base(self.root, "WORKTREE"), "")
        self.assertFalse(bound, reason)
        p = checker.check_packet(self.root, empty)
        self.assertIsNone(p["inputs"]["base_ref"])


@unittest.skipUnless(shutil.which("bwrap"), "bubblewrap required")
class ProveBindingTest(unittest.TestCase):
    def test_empty_diff_dirty_does_not_hold_worktree_does(self):
        from packet_test.prove import prove, verify
        caps = {"timeout": 60, "cpu": 30, "mem": 1024, "disk": 64}
        cmd = [sys.executable, "-m", "unittest", "discover", "-v"]
        with tempfile.TemporaryDirectory(dir="/tmp") as td:
            root = Path(td)
            repo = root / "demo"
            repo.mkdir()
            (repo / "calc.py").write_text(
                "def add(a, b):\n    return a + b\n")
            (repo / "test_calc.py").write_text(
                "import unittest\nfrom calc import add\n\n"
                "class T(unittest.TestCase):\n"
                "    def test_add(self):\n"
                "        self.assertEqual(add(2, 3), 5)\n")
            git(repo, "init", "-q")
            git(repo, "config", "user.email", "t@t")
            git(repo, "config", "user.name", "t")
            git(repo, "add", "-A")
            git(repo, "commit", "-qm", "base")
            (repo / "calc.py").write_text(
                "def add(a, b):\n    return a + b\n\n"
                "def clamp(x, lo, hi):\n"
                "    if x < lo:\n        return lo\n"
                "    if x > hi:\n        return hi\n"
                "    return x\n")
            empty = root / "empty.diff"
            empty.write_text("")
            packet, lines = prove(str(repo), str(empty), cmd,
                                  str(root / "p.json"), caps)
            self.assertFalse(packet["verdict"]["holds"], lines)
            self.assertFalse(packet["repo"]["diff_bound"])
            packet, lines = prove(str(repo), "WORKTREE", cmd,
                                  str(root / "p2.json"), caps)
            self.assertTrue(packet["repo"]["diff_bound"], lines)
            self.assertTrue(packet["verdict"]["holds"], lines)
            ok, vlines = verify(str(root / "p2.json"), str(repo))
            self.assertTrue(ok, vlines)


class CheckPublicTextTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_module("check_public_text",
                              ROOT / "tools/check_public_text.py")

    def test_dirty_and_clean(self):
        sc = self.mod.Scanner(private_names=["alpha-secret-repo"])
        sc.scan_text("a.md", "see alpha_secret_repo and " + "run by" + " ai\n")
        self.assertTrue(sc.hits)
        self.assertNotIn("alpha", " ".join(sc.hits))
        sc2 = self.mod.Scanner(private_names=["alpha-secret-repo"])
        sc2.scan_text("a.md", "a normal builder note about agents\n")
        self.assertEqual(sc2.hits, [])

    def test_binary_and_secret(self):
        sc = self.mod.Scanner()
        sc.scan_bytes("i.png", b"\x89PNG\x00\xff", "i.png")
        self.assertTrue(any("binary" in h for h in sc.hits))
        sc2 = self.mod.Scanner(waived=["i.png"])
        sc2.scan_bytes("i.png", b"\x89PNG\x00\xff", "i.png")
        self.assertEqual(sc2.hits, [])
        self.assertTrue(sc2.waived_hits)
        sc3 = self.mod.Scanner()
        sc3.scan_text("a.py", "k = '" + "sk-" + "abc123def456ghi789jkl012'\n")
        self.assertTrue(any("secret" in h for h in sc3.hits))
        sc4 = self.mod.Scanner()
        sc4.scan_text("a.py", "k = '" + "sk-" + "this-is-a-planted-fake-key'\n")
        self.assertEqual(sc4.hits, [])

    def test_names_list_fail_closed(self):
        with self.assertRaises(self.mod.ScanError):
            self.mod.load_private_names("/nonexistent/names.txt")
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "names.txt"
            p.write_text("# only comments\n")
            with self.assertRaises(self.mod.ScanError):
                self.mod.load_private_names(str(p))

    def test_staged_dirty_fails_in_repo(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "tools").mkdir()
            shutil.copy(ROOT / "tools/check_public_text.py",
                        root / "tools/check_public_text.py")
            (root / "README.md").write_text("clean builder notes\n")
            git(root, "init", "-q")
            git(root, "config", "user.email", "t@t")
            git(root, "config", "user.name", "t")
            git(root, "add", "-A")
            git(root, "commit", "-qm", "init")
            clean = subprocess.run(
                [sys.executable, "tools/check_public_text.py"],
                cwd=root, capture_output=True, text=True)
            self.assertEqual(clean.returncode, 0, clean.stderr)
            (root / "README.md").write_text("this is " + "run by" + " ai\n")
            git(root, "add", "README.md")
            dirty = subprocess.run(
                [sys.executable, "tools/check_public_text.py"],
                cwd=root, capture_output=True, text=True)
            self.assertEqual(dirty.returncode, 1, dirty.stderr)


if __name__ == "__main__":
    unittest.main()
