"""Use real no-replace renames on a filesystem with simulated link errors."""
import errno
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from zerotamper import crypto_common as common, vault_crypto as vault


class SafePublication(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.target = self.folder / "sample data.age"
        self.addCleanup(self.check_cleanup)

    def check_cleanup(self):
        self.assertEqual(list(self.folder.glob(".zerotamper-*")), [])

    def write(self, code, producer=lambda f: f.write(b"complete")):
        with patch.object(os, "link", side_effect=OSError(code, os.strerror(code))):
            return common.protected_output(self.target, producer)

    def test_unsupported_link(self):
        self.assertEqual(self.write(errno.EOPNOTSUPP), str(self.target))
        self.assertEqual(self.target.read_bytes(), b"complete")
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o600)

    def test_fat_eperm(self):
        self.write(errno.EPERM)
        self.assertEqual(self.target.read_bytes(), b"complete")

    def test_link_unavailable(self):
        self.write(errno.ENOSYS)
        self.assertEqual(self.target.read_bytes(), b"complete")

    def test_existing(self):
        self.target.write_bytes(b"old")
        with self.assertRaises(FileExistsError):
            self.write(errno.EPERM)
        self.assertEqual(self.target.read_bytes(), b"old")

    def test_race(self):
        def producer(f):
            f.write(b"new")
            self.target.write_bytes(b"other writer")
        with self.assertRaises(FileExistsError):
            self.write(errno.EOPNOTSUPP, producer)
        self.assertEqual(self.target.read_bytes(), b"other writer")

    def test_dangling_link_race(self):
        def producer(f):
            f.write(b"new")
            self.target.symlink_to("missing")
        with self.assertRaises(FileExistsError):
            self.write(errno.EPERM, producer)
        self.assertTrue(self.target.is_symlink())
        self.assertFalse((self.folder / "missing").exists())

    def test_io_failures_propagate(self):
        for code in (errno.EIO, errno.ENOSPC, errno.EACCES, errno.EROFS, errno.EXDEV):
            with self.subTest(code=code), self.assertRaises(OSError) as error:
                self.write(code)
            self.assertEqual(error.exception.errno, code)
            self.assertFalse(self.target.exists())

    def test_no_safe_rename(self):
        with patch("ctypes.CDLL", return_value=SimpleNamespace()), self.assertRaises(RuntimeError):
            self.write(errno.EPERM)
        self.assertFalse(self.target.exists())

    def test_producer_failure(self):
        def fail(f):
            f.write(b"partial")
            raise RuntimeError("interrupted")
        with self.assertRaises(RuntimeError):
            self.write(errno.EPERM, fail)
        self.assertFalse(self.target.exists())

    def test_age_output(self):
        def tool(args, **kw):
            kw["stdout"].write(b"example result")
            return SimpleNamespace(returncode=0)
        with patch.object(vault, "trusted_run", side_effect=tool), \
             patch.object(os, "link", side_effect=OSError(errno.EPERM, "unsupported")):
            vault.age_output(["age"], self.target, payload=b"test")
        self.assertEqual(self.target.read_bytes(), b"example result")

    def test_age_failure(self):
        with patch.object(vault, "trusted_run", return_value=SimpleNamespace(returncode=1)), \
             self.assertRaises(RuntimeError):
            vault.age_output(["age"], self.target, payload=b"test")
        self.assertFalse(self.target.exists())

    def test_normal_publish(self):
        with patch("ctypes.CDLL", side_effect=AssertionError("unexpected fallback")):
            common.protected_output(self.target, lambda f: f.write(b"normal"))
        self.assertEqual(self.target.read_bytes(), b"normal")
