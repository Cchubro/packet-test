"""Tests for hashing and tree snapshots."""

import hashlib
import os
import tempfile
import unittest

from packet_test.lie_detector.hashing import sha256_file, snapshot_tree


class TestSha256File(unittest.TestCase):
    def test_known_value(self):
        with tempfile.NamedTemporaryFile("w", delete=False, suffix=".txt") as handle:
            handle.write("hello")
            path = handle.name
        try:
            self.assertEqual(
                sha256_file(path),
                hashlib.sha256(b"hello").hexdigest(),
            )
        finally:
            os.unlink(path)


class TestSnapshotTree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, rel, content="x"):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(content)
        return path

    def test_hashes_every_file(self):
        self._write("a.py", "print(1)")
        self._write("sub/b.py", "print(2)")
        snap = snapshot_tree(self.root)
        self.assertEqual(
            snap["a.py"], hashlib.sha256(b"print(1)").hexdigest()
        )
        self.assertEqual(
            snap["sub/b.py"], hashlib.sha256(b"print(2)").hexdigest()
        )

    def test_excludes_caches_and_vcs(self):
        self._write("a.py")
        self._write("__pycache__/a.pyc")
        self._write(".git/config")
        self._write(".venv/lib/x.py")
        snap = snapshot_tree(self.root)
        self.assertEqual(list(snap), ["a.py"])

    def test_excludes_receipt_files(self):
        self._write("a.py")
        self._write("receipt.json", "{}")
        self._write("other.receipt.json", "{}")
        snap = snapshot_tree(self.root)
        self.assertEqual(list(snap), ["a.py"])

    def test_changed_file_changes_hash(self):
        path = self._write("a.py", "v1")
        before = snapshot_tree(self.root)["a.py"]
        with open(path, "w") as handle:
            handle.write("v2")
        after = snapshot_tree(self.root)["a.py"]
        self.assertNotEqual(before, after)


if __name__ == "__main__":
    unittest.main()
