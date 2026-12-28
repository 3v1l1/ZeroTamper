import io
import shutil
import tarfile
import tempfile
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from zerotamper import __main__ as app
from zerotamper import archive as _archive_module

from zerotamper import vault_crypto as _vault_crypto_module


class ArchiveLimitTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.root = Path(temp.name)
        self.workspace = self.root / "unpacked"
        self.workspace.mkdir(mode=0o700)
        self.archive = self.root / "test.tar.gz"

    def make_archive(self, files):
        with tarfile.open(self.archive, "w:gz") as tar:
            root = tarfile.TarInfo("folder")
            root.type = tarfile.DIRTYPE
            tar.addfile(root)

            for name, content in files:
                item = tarfile.TarInfo(name)
                item.size = len(content)
                tar.addfile(item, io.BytesIO(content))

    def extract(self):
        return app.extract_private_folder(
            self.archive, self.workspace
        )

    def test_individual_file_limit(self):
        self.make_archive([
            ("folder/file", b"12345")
        ])

        with patch.object(_archive_module, "ARCHIVE_MAX_FILE", 4):
            with self.assertRaisesRegex(
                ValueError, "Individual file size"
            ):
                self.extract()

    def test_total_extraction_limit(self):
        self.make_archive([
            ("folder/a", b"123"),
            ("folder/b", b"456"),
        ])

        with patch.object(_archive_module, "ARCHIVE_MAX_TOTAL", 5):
            with self.assertRaisesRegex(
                ValueError, "Total extraction size"
            ):
                self.extract()

    def test_explicit_entry_limit(self):
        self.make_archive([
            ("folder/a", b""),
            ("folder/b", b""),
            ("folder/c", b""),
        ])

        with patch.object(_archive_module, "ARCHIVE_MAX_ENTRIES", 3):
            with self.assertRaisesRegex(
                ValueError, "Archive entry limit"
            ):
                self.extract()

    def test_implicit_directory_limit(self):
        self.make_archive([
            ("folder/a/b/c/file", b"")
        ])

        with patch.object(_archive_module, "ARCHIVE_MAX_ENTRIES", 4):
            with self.assertRaisesRegex(
                ValueError, "filesystem entry limit"
            ):
                self.extract()

    def test_nesting_limit(self):
        self.make_archive([
            ("folder/a/b/file", b"test")
        ])

        with patch.object(_archive_module, "ARCHIVE_MAX_DEPTH", 3):
            with self.assertRaisesRegex(
                ValueError, "nesting limit"
            ):
                self.extract()

    def test_path_length_limit(self):
        self.make_archive([
            ("folder/longfilename", b"test")
        ])

        with patch.object(_archive_module, "ARCHIVE_MAX_PATH", 12):
            with self.assertRaisesRegex(
                ValueError, "path length limit"
            ):
                self.extract()

    def test_filename_length_limit(self):
        self.make_archive([
            ("folder/" + "a" * 256, b"test")
        ])

        with self.assertRaisesRegex(
            ValueError, "filename too long"
        ):
            self.extract()

    def test_disk_reserve(self):
        self.make_archive([
            ("folder/file", b"test")
        ])

        with patch.object(
            app.shutil,
            "disk_usage",
            return_value=SimpleNamespace(free=0)
        ):
            with self.assertRaisesRegex(
                ValueError, "Insufficient disk space"
            ):
                self.extract()

    def test_exact_limits_accepted(self):
        self.make_archive([
            ("folder/a", b"12"),
            ("folder/b", b"34"),
        ])

        with (
            patch.object(_archive_module, "ARCHIVE_MAX_FILE", 2),
            patch.object(_archive_module, "ARCHIVE_MAX_TOTAL", 4),
            patch.object(_archive_module, "ARCHIVE_MAX_ENTRIES", 3),
            patch.object(_archive_module, "ARCHIVE_MAX_DEPTH", 2),
        ):
            restored = self.extract()

        self.assertEqual(
            (restored / "a").read_bytes(), b"12"
        )
        self.assertEqual(
            (restored / "b").read_bytes(), b"34"
        )

    def test_failed_restore_leaves_no_output(self):
        self.make_archive([
            ("folder/a", b"12345")
        ])

        target = self.root / "restored"

        def fake_decrypt(args, output, **kwargs):
            shutil.copyfile(self.archive, output)

        with (
            patch.object(_archive_module, "ARCHIVE_MAX_FILE", 4),
            patch.object(_vault_crypto_module, "vault_crypt", fake_decrypt),
        ):
            with self.assertRaises(ValueError):
                app.restore_folder(
                    [], target, source=self.archive
                )

        self.assertFalse(target.exists())
        self.assertEqual(
            list(self.root.glob(".zerotamper-restore-*")),
            []
        )


if __name__ == "__main__":
    unittest.main()
