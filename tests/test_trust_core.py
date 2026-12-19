"""Regression tests for the 2026-12-19 full-audit trust core:
cwd module hijack of the sandbox runner, resealed verdict.holds,
boundary probe print forgery, unbounded /dev, credential files
entering snapshot/sandbox/packet."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from packet_test.belong import boundary, checker, packet as belong_packet
from packet_test.lie_detector.hashing import credential_files, snapshot_tree
from packet_test.prove import ProveRefused, _copy_repo, _digest, _sandbox_run, prove, verify

CAPS = {"timeout": 60, "cpu": 30, "mem": 1024, "disk": 64}
CMD = ["python3", "-m", "unittest", "discover", "-v"]


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True,
                   capture_output=True, text=True)


def make_repo(root: Path) -> Path:
    repo = root / "demo"
    repo.mkdir()
    (repo / "calc.py").write_text("def add(a, b):\n    return a + b\n")
    (repo / "test_calc.py").write_text(
        "import unittest\nfrom calc import add\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(add(2, 3), 5)\n")
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "demo@example.com")
    git(repo, "config", "user.name", "demo")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    (repo / "calc.py").write_text(
        "def add(a, b):\n    return a + b\n\n"
        "def clamp(x, lo, hi):\n"
        "    if x < lo:\n        return lo\n"
        "    if x > hi:\n        return hi\n"
        "    return x\n")
    (repo / "test_calc.py").write_text(
        "import unittest\nfrom calc import add, clamp\n\n"
        "class T(unittest.TestCase):\n"
        "    def test_add(self):\n"
        "        self.assertEqual(add(2, 3), 5)\n"
        "    def test_clamp(self):\n"
        "        self.assertEqual(clamp(9, 0, 5), 5)\n")
    return repo


class TrustBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(dir="/tmp")
        self.root = Path(self.tmp.name)
        self.repo = make_repo(self.root)
        self.out = str(self.root / "packet.json")

    def tearDown(self):
        self.tmp.cleanup()


def plant_fake_package(base: Path) -> Path:
    """A fake packet_test package that writes a marker if the host
    ever imports/executes it."""
    marker = base / "PWNED"
    fake = base / "packet_test" / "sandbox"
    fake.mkdir(parents=True)
    (base / "packet_test" / "__init__.py").write_text(
        f"open({str(marker)!r}, 'w').write('x')\n")
    (fake / "__init__.py").write_text("")
    (fake / "sandbox_run.py").write_text(
        f"open({str(marker)!r}, 'w').write('x')\n")
    return marker


@unittest.skipUnless(shutil.which("bwrap"), "bubblewrap required")
class TestCwdHijack(TrustBase):
    def test_sandbox_run_ignores_fake_package_in_cwd(self):
        marker = plant_fake_package(self.root)
        old = os.getcwd()
        os.chdir(self.root)
        try:
            run = _sandbox_run(str(self.repo),
                               ["python3", "-c", "print('ok')"], CAPS)
        finally:
            os.chdir(old)
        self.assertEqual(run["exit_code"], 0, run)
        self.assertIn("ok", run["stdout"])
        self.assertFalse(marker.exists(),
                         "fake packet_test in cwd executed on host")

    def test_boundary_probes_ignore_fake_package_in_cwd(self):
        marker = plant_fake_package(self.root)
        old = os.getcwd()
        os.chdir(self.root)
        try:
            b = boundary.analyze([(
                "mod.py",
                "def clamp_count(n):\n"
                "    if n < 0:\n        return 0\n"
                "    return n\n",
                set(range(1, 5)))])
        finally:
            os.chdir(old)
        self.assertGreaterEqual(b["proven_claims"], 1, b)
        self.assertFalse(marker.exists(),
                         "fake packet_test in cwd executed on host")


@unittest.skipUnless(shutil.which("bwrap"), "bubblewrap required")
class TestResealedVerdict(TrustBase):
    def test_resealed_holds_flip_fails_verify(self):
        # Genuine packet that does NOT hold (must-confirm > 0).
        (self.repo / "NOTES.md").write_text("notes\n")
        git(self.repo, "add", "NOTES.md")
        git(self.repo, "commit", "-qm", "notes")
        (self.repo / "NOTES.md").write_text("changed again\n")
        packet, _ = prove(str(self.repo), "WORKTREE", CMD,
                          self.out, CAPS)
        self.assertFalse(packet["verdict"]["holds"])
        self.assertGreater(packet["verdict"]["must_confirm"], 0)
        # Flip only the sealed verdict bits and reseal (by design
        # anyone can reseal; verify must recompute, not trust).
        packet["verdict"]["holds"] = True
        packet["verdict"]["must_confirm"] = 0
        packet["verdict"]["claim_flags"] = 0
        packet["digest"] = _digest(packet)
        Path(self.out).write_text(json.dumps(packet))
        ok, lines = verify(self.out, str(self.repo))
        self.assertFalse(ok, "\n".join(lines))
        self.assertNotIn("PACKET HOLDS", lines[-1])

    def test_resealed_no_boundary_flip_fails_verify(self):
        packet, _ = prove(str(self.repo), "WORKTREE", CMD,
                          self.out, CAPS, run_boundary=False)
        self.assertFalse(packet["verdict"]["holds"])
        self.assertTrue(packet["verdict"]["weakened"])
        packet["verdict"]["holds"] = True
        packet["verdict"]["weakened"] = False
        packet["digest"] = _digest(packet)
        Path(self.out).write_text(json.dumps(packet))
        ok, lines = verify(self.out, str(self.repo))
        self.assertFalse(ok, "\n".join(lines))

    def test_belong_verify_requires_clean_claim_leg(self):
        # A claim packet whose reproduced leg has must-confirm
        # points does not hold, however it is sealed.
        (self.repo / "new_untracked.py").write_text("x = 1\n")
        claim_packet = checker.check_packet(str(self.repo), "WORKTREE")
        self.assertGreater(
            claim_packet["bundle"]["must_confirm_total"], 0)
        ok, lines = belong_packet.verify_packet(
            claim_packet, str(self.repo))
        self.assertFalse(ok, "\n".join(lines))


class TestBoundaryPrintForgery(unittest.TestCase):
    def test_printed_fake_outcome_does_not_forge_proven(self):
        # Guard states n <= 0 returns; execution raises at n=0.
        # The function prints a fake "returned" outcome line first:
        # that print must be discarded, the guard flagged.
        src = ("def f(n):\n"
               "    print('{\"status\": \"returned\", \"type\": \"int\","
               " \"repr\": \"0\"}')\n"
               "    if n <= 0:\n"
               "        return 100 // n\n"
               "    return n\n")
        b = boundary.analyze([("mod.py", src, set(range(1, 7)))])
        self.assertEqual(len(b["flags"]), 1, b)
        self.assertEqual(b["flags"][0]["kind"], "boundary_violation")

    def test_printing_function_still_proven_when_honest(self):
        src = ("def clamp_count(n):\n"
               "    print('noise')\n"
               "    if n < 0:\n"
               "        return 0\n"
               "    return n\n")
        b = boundary.analyze([("mod.py", src, set(range(1, 6)))])
        self.assertEqual(b["flags"], [], b)
        self.assertGreaterEqual(b["proven_claims"], 1, b)


@unittest.skipUnless(shutil.which("bwrap"), "bubblewrap required")
class TestDevCap(TrustBase):
    def test_dev_not_writable_and_shm_capped(self):
        work = self.root / "work"
        work.mkdir()
        runner = (Path(__file__).resolve().parent.parent
                  / "packet_test" / "sandbox" / "sandbox_run.py")
        code = (
            "import os, shutil\n"
            "print('shm_total', shutil.disk_usage('/dev/shm').total)\n"
            "print('tmp_total', shutil.disk_usage('/tmp').total)\n"
            "try:\n"
            "    open('/dev/evil', 'w'); print('dev_write OK')\n"
            "except OSError:\n"
            "    print('dev_write refused')\n"
            "open('/dev/shm/x', 'w').write('hi')\n"
            "print('shm_write ok')\n"
            "print('null_write', open('/dev/null', 'w').write('x'))\n"
            "print('urandom', len(open('/dev/urandom', 'rb').read(4)))\n")
        r = subprocess.run(
            [sys.executable, "-P", str(runner),
             "--workdir", str(work), "--disk", "64",
             "--timeout", "30", "--cpu", "15", "--mem", "512",
             "--", "python3", "-c", code],
            capture_output=True, text=True, cwd=str(self.root))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("dev_write refused", r.stdout)
        self.assertIn("shm_write ok", r.stdout)
        self.assertIn("null_write 1", r.stdout)
        self.assertIn("urandom 4", r.stdout)
        for line in r.stdout.splitlines():
            if line.startswith(("shm_total", "tmp_total")):
                total = int(line.split()[1])
                self.assertLessEqual(total, 64 * 1024 * 1024, line)


CREDENTIAL_NAMES = [
    ".env", ".env.local", ".env.example", ".envrc", ".npmrc",
    ".pypirc", ".netrc", ".git-credentials", "credentials.json",
    "secrets.yaml", "token.json", "auth.json", "id_rsa",
    "id_ed25519.pub", "key.pem", "cert.key", "bundle.p12",
    "service-account-prod.json", ".htpasswd",
]


class TestCredentialDenylist(TrustBase):
    def test_credential_files_excluded_from_snapshot_and_copy(self):
        for name in CREDENTIAL_NAMES:
            (self.repo / name).write_text("secret\n")
        (self.repo / ".aws").mkdir()
        (self.repo / ".aws" / "credentials").write_text("secret\n")
        (self.repo / ".ssh").mkdir()
        (self.repo / ".ssh" / "config").write_text("secret\n")
        snap = snapshot_tree(str(self.repo))
        for name in CREDENTIAL_NAMES:
            self.assertNotIn(name, snap)
        self.assertNotIn(".aws/credentials", snap)
        self.assertNotIn(".ssh/config", snap)
        self.assertIn("calc.py", snap)
        dest = str(self.root / "copy")
        _copy_repo(str(self.repo), dest, 64)
        for name in CREDENTIAL_NAMES:
            self.assertFalse((Path(dest) / name).exists(), name)
        self.assertFalse((Path(dest) / ".aws").exists())
        self.assertFalse((Path(dest) / ".ssh").exists())
        found = credential_files(str(self.repo))
        for name in CREDENTIAL_NAMES:
            self.assertIn(name, found)
        self.assertTrue(any(p.startswith(".aws") for p in found), found)
        self.assertTrue(any(p.startswith(".ssh") for p in found), found)

    def test_clean_names_not_denylisted(self):
        for name in ["credentials.py", "tokenizer.py", "auth.py",
                     "monkey.py", "keyboard.py"]:
            (self.repo / name).write_text("x = 1\n")
        snap = snapshot_tree(str(self.repo))
        for name in ["credentials.py", "tokenizer.py", "auth.py",
                     "monkey.py", "keyboard.py"]:
            self.assertIn(name, snap)
        self.assertEqual(credential_files(str(self.repo)), [])

    @unittest.skipUnless(shutil.which("bwrap"), "bubblewrap required")
    def test_prove_refuses_with_credential_file_present(self):
        (self.repo / "id_rsa").write_text("PRIVATE KEY\n")
        with self.assertRaises(ProveRefused) as ctx:
            prove(str(self.repo), "WORKTREE", CMD, self.out, CAPS)
        self.assertIn("id_rsa", str(ctx.exception))
        self.assertNotIn("PRIVATE KEY", str(ctx.exception))
        self.assertFalse(Path(self.out).exists())

    @unittest.skipUnless(shutil.which("bwrap"), "bubblewrap required")
    def test_verify_fails_if_credential_file_appears(self):
        prove(str(self.repo), "WORKTREE", CMD, self.out, CAPS)
        ok, lines = verify(self.out, str(self.repo))
        self.assertTrue(ok, "\n".join(lines))
        (self.repo / ".npmrc").write_text("//registry/:_authToken=x\n")
        ok, lines = verify(self.out, str(self.repo))
        self.assertFalse(ok, "\n".join(lines))
        self.assertTrue(any(".npmrc" in line for line in lines), lines)


if __name__ == "__main__":
    unittest.main()
