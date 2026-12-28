import hashlib
import importlib.machinery
import importlib.util
import os
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

loader = importlib.machinery.SourceFileLoader(
    "aide_fingerprint_helper",
    str(Path(__file__).resolve().parents[1]
        / "admin/zerotamper-audit-helper")
)

spec = importlib.util.spec_from_loader(
    loader.name, loader
)

helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)


class AIDEFingerprintTests(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()

        self.file = self.root / "reference.db"
        self.content = b"ZeroTamper test reference"
        self.file.write_bytes(self.content)
        self.file.chmod(0o600)

    def fingerprint(self, path=None, limit=4096):
        path = self.file if path is None else path

        real_fstat = os.fstat
        real_lstat = Path.lstat

        def root_metadata(info):
            class Metadata:
                st_uid = 0

                def __getattr__(self, name):
                    return getattr(info, name)

            return Metadata()

        def fake_fstat(fd):
            return root_metadata(real_fstat(fd))

        def fake_lstat(path):
            return root_metadata(real_lstat(path))

        with (
            patch.object(
                helper, "trusted",
                return_value=str(path)
            ),
            patch.object(
                helper.os, "fstat",
                side_effect=fake_fstat
            ),
            patch.object(
                Path, "lstat", fake_lstat
            ),
        ):
            return helper.fingerprint_aide_file(
                path, limit
            )

    def test_valid_fingerprint(self):
        result = self.fingerprint()

        self.assertEqual(
            result["sha256"],
            hashlib.sha256(self.content).hexdigest()
        )
        self.assertEqual(
            result["size"], len(self.content)
        )

    def test_read_only_reference_accepted(self):
        self.file.chmod(0o400)
        self.assertEqual(
            self.fingerprint()["size"],
            len(self.content)
        )

    def test_unsafe_permissions_rejected(self):
        for mode in (0o644, 0o666, 0o660, 0o640, 0o700):
            with self.subTest(mode=oct(mode)):
                self.file.chmod(mode)

                with self.assertRaisesRegex(
                    ValueError, "Unsafe AIDE reference"
                ):
                    self.fingerprint()

    def test_empty_reference_rejected(self):
        self.file.write_bytes(b"")

        with self.assertRaises(ValueError):
            self.fingerprint()

    def test_oversized_reference_rejected(self):
        with self.assertRaises(ValueError):
            self.fingerprint(limit=4)

    def test_hardlinked_reference_rejected(self):
        os.link(self.file, self.root / "duplicate.db")

        with self.assertRaises(ValueError):
            self.fingerprint()

    def test_symlink_reference_rejected(self):
        link = self.root / "alias.db"
        link.symlink_to(self.file)

        with self.assertRaises(OSError):
            self.fingerprint(link)

    def test_fifo_reference_rejected(self):
        fifo = self.root / "reference.fifo"
        os.mkfifo(fifo, 0o600)

        with self.assertRaises(ValueError):
            self.fingerprint(fifo)

    def test_directory_reference_rejected(self):
        with self.assertRaises(ValueError):
            self.fingerprint(self.root)


if __name__ == "__main__":
    unittest.main()
