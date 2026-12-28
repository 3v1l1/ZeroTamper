import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path

from zerotamper.__main__ import (
    extract_private_folder,
    protected_output,
    publish_folder,
)


class ArchiveSecurityTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory(
            prefix="zt-archive-test-"
        )
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.workspace = self.root / "unpacked"
        self.workspace.mkdir(mode=0o700)
        self.archive = self.root / "test.tar.gz"

    def make_archive(self, entries):
        with tarfile.open(self.archive, "w:gz") as tar:
            for name, kind, content in entries:
                item = tarfile.TarInfo(name)
                item.type = kind
                item.mode = 0o777

                if kind == tarfile.REGTYPE:
                    item.size = len(content)
                    tar.addfile(item, io.BytesIO(content))
                elif kind in (
                    tarfile.SYMTYPE, tarfile.LNKTYPE
                ):
                    item.linkname = content
                    tar.addfile(item)
                else:
                    tar.addfile(item)

    def test_valid_folder_restoration(self):
        self.make_archive([
            ("folder", tarfile.DIRTYPE, None),
            ("folder/sub", tarfile.DIRTYPE, None),
            ("folder/sub/test.txt",
             tarfile.REGTYPE, b"ZeroTamper test"),
        ])

        restored = extract_private_folder(
            self.archive, self.workspace
        )

        file = restored / "sub/test.txt"

        self.assertEqual(
            file.read_bytes(), b"ZeroTamper test"
        )
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(
            restored.stat().st_mode & 0o777, 0o700
        )

    def test_path_traversal_rejected(self):
        for name in (
            "folder/../../escaped.txt",
            str(self.root / "absolute.txt"),
            "folder/./invalid.txt",
        ):
            with self.subTest(name=name):
                self.make_archive([
                    ("folder", tarfile.DIRTYPE, None),
                    (name, tarfile.REGTYPE, b"unsafe"),
                ])

                with self.assertRaises(ValueError):
                    extract_private_folder(
                        self.archive, self.workspace
                    )

        self.assertFalse(
            (self.root / "escaped.txt").exists()
        )
        self.assertFalse(
            (self.root / "absolute.txt").exists()
        )

    def test_links_and_special_files_rejected(self):
        for kind, content in (
            (tarfile.SYMTYPE, "/etc/passwd"),
            (tarfile.LNKTYPE, "folder/original.txt"),
            (tarfile.FIFOTYPE, None),
            (tarfile.CHRTYPE, None),
            (tarfile.BLKTYPE, None),
        ):
            with self.subTest(kind=kind):
                self.make_archive([
                    ("folder", tarfile.DIRTYPE, None),
                    ("folder/unsafe", kind, content),
                ])

                with self.assertRaises(ValueError):
                    extract_private_folder(
                        self.archive, self.workspace
                    )

    def test_duplicate_paths_rejected(self):
        self.make_archive([
            ("folder", tarfile.DIRTYPE, None),
            ("folder/test.txt", tarfile.REGTYPE, b"first"),
            ("folder/test.txt", tarfile.REGTYPE, b"second"),
        ])

        with self.assertRaises(ValueError):
            extract_private_folder(
                self.archive, self.workspace
            )

    def test_multiple_root_folders_rejected(self):
        self.make_archive([
            ("folder1", tarfile.DIRTYPE, None),
            ("folder2", tarfile.DIRTYPE, None),
        ])

        with self.assertRaises(ValueError):
            extract_private_folder(
                self.archive, self.workspace
            )

    def test_missing_root_directory_rejected(self):
        self.make_archive([
            ("folder/test.txt", tarfile.REGTYPE, b"test"),
        ])

        with self.assertRaises(ValueError):
            extract_private_folder(
                self.archive, self.workspace
            )

    def test_malformed_archive_rejected(self):
        self.archive.write_bytes(b"Not a valid archive")

        with self.assertRaises(tarfile.ReadError):
            extract_private_folder(
                self.archive, self.workspace
            )

    def test_secure_output_permissions(self):
        dest = self.root / "output.txt"

        protected_output(
            dest, lambda out: out.write(b"private")
        )

        self.assertEqual(dest.read_bytes(), b"private")
        self.assertEqual(
            dest.stat().st_mode & 0o777, 0o600
        )

    def test_existing_output_not_overwritten(self):
        dest = self.root / "existing.txt"
        dest.write_bytes(b"original")

        with self.assertRaises(FileExistsError):
            protected_output(
                dest, lambda out: out.write(b"replacement")
            )

        self.assertEqual(dest.read_bytes(), b"original")

    def test_failed_output_leaves_no_partial_file(self):
        dest = self.root / "failed.txt"

        def producer(out):
            out.write(b"incomplete data")
            raise RuntimeError("Simulated failure")

        with self.assertRaises(RuntimeError):
            protected_output(dest, producer)

        self.assertFalse(dest.exists())
        self.assertEqual(
            list(self.root.glob(".zerotamper-*")), []
        )

    def test_concurrent_destination_not_overwritten(self):
        dest = self.root / "race.txt"

        def producer(out):
            out.write(b"new data")
            dest.write_bytes(b"existing data")

        with self.assertRaises(FileExistsError):
            protected_output(dest, producer)

        self.assertEqual(
            dest.read_bytes(), b"existing data"
        )
        self.assertEqual(
            list(self.root.glob(".zerotamper-*")), []
        )

    def test_folder_publish_no_overwrite(self):
        source = self.root / "source"
        target = self.root / "target"

        source.mkdir()
        target.mkdir()
        (target / "original.txt").write_bytes(b"keep me")

        with self.assertRaises(OSError):
            publish_folder(source, target)

        self.assertTrue(source.exists())
        self.assertEqual(
            (target / "original.txt").read_bytes(),
            b"keep me"
        )

    def test_successful_folder_publication(self):
        source = self.root / "source"
        target = self.root / "target"

        source.mkdir()
        (source / "test.txt").write_bytes(b"test")

        publish_folder(source, target)

        self.assertFalse(source.exists())
        self.assertEqual(
            (target / "test.txt").read_bytes(), b"test"
        )


if __name__ == "__main__":
    unittest.main()
