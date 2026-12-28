import hashlib
import os
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch
from zerotamper import persistence as p


class PersistenceV2Tests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.base = Path(temp.name).resolve()
        self.root = self.base / "startup"
        self.root.mkdir()

    def collect(self):
        return p.collect_persistence([self.root])

    def test_nested_drop_in(self):
        folder = self.root / "example.service.d"
        folder.mkdir()

        file = folder / "override.conf"
        file.write_bytes(b"[Service]\n")

        result = self.collect()

        self.assertEqual(result["schema"], 2)
        self.assertEqual(
            result["entries"][str(file)]["sha256"],
            hashlib.sha256(b"[Service]\n").hexdigest()
        )
        self.assertEqual(result["notes"], [])

    def test_file_ownership_and_permissions(self):
        file = self.root / "example.service"
        file.write_text("test")
        file.chmod(0o600)

        entry = self.collect()["entries"][str(file)]

        self.assertEqual(entry["uid"], os.getuid())
        self.assertEqual(entry["gid"], file.stat().st_gid)
        self.assertEqual(entry["mode"], 0o600)

    def test_permission_change_detectable(self):
        file = self.root / "example.service"
        file.write_text("test")
        file.chmod(0o600)

        before = self.collect()["entries"][str(file)]

        file.chmod(0o644)

        after = self.collect()["entries"][str(file)]

        self.assertNotEqual(before, after)
        self.assertEqual(before["sha256"], after["sha256"])

    def test_directory_symlink_not_followed(self):
        outside = self.base / "outside"
        outside.mkdir()

        (outside / "secret").write_text("private")

        link = self.root / "linked"
        link.symlink_to(outside)

        result = self.collect()

        self.assertEqual(
            result["entries"][str(link)]["type"], "link"
        )
        self.assertEqual(
            result["entries"][str(link)]["target"],
            str(outside)
        )
        self.assertNotIn(
            str(link / "secret"), result["entries"]
        )

    def test_symlink_root_rejected(self):
        link = self.base / "alias"
        link.symlink_to(self.root)

        result = p.collect_persistence([link])

        self.assertEqual(result["entries"], {})
        self.assertTrue(result["notes"])

    def test_symlink_ancestor_rejected(self):
        nested = self.root / "nested"
        nested.mkdir()

        link = self.base / "alias"
        link.symlink_to(self.root)

        result = p.collect_persistence([link / "nested"])

        self.assertEqual(result["entries"], {})
        self.assertTrue(result["notes"])

    def test_special_file_skipped(self):
        fifo = self.root / "pipe"
        os.mkfifo(fifo)

        result = self.collect()

        self.assertNotIn(str(fifo), result["entries"])
        self.assertTrue(result["notes"])

    def test_oversized_file_metadata_only(self):
        file = self.root / "large"

        with file.open("wb") as f:
            f.truncate(p.MAX_FILE + 1)

        result = self.collect()
        self.assertEqual(result["entries"][str(file)]["type"], "unreadable")
        p.validate_persistence_inventory(result)
        self.assertTrue(result["notes"])

    def test_entry_limit(self):
        for i in range(10):
            (self.root / str(i)).write_text("test")

        with patch.object(p, "MAX_ENTRIES", 4):
            result = self.collect()

        self.assertLessEqual(len(result["entries"]), 4)
        self.assertTrue(
            any("entry limit" in n for n in result["notes"])
        )

    def test_depth_limit(self):
        nested = self.root / "a" / "b" / "c"
        nested.mkdir(parents=True)

        file = nested / "test"
        file.write_text("test")

        with patch.object(p, "MAX_DEPTH", 2):
            result = self.collect()

        self.assertNotIn(str(file), result["entries"])
        self.assertTrue(
            any("depth limit" in n for n in result["notes"])
        )

    def test_total_read_limit(self):
        (self.root / "test").write_bytes(b"x" * 128)

        with patch.object(p, "MAX_TOTAL", 64):
            result = self.collect()

        self.assertTrue(
            any("Total read limit" in n for n in result["notes"])
        )

    def test_deadline(self):
        with patch.object(p, "MAX_SECONDS", 0):
            result = self.collect()

        self.assertTrue(
            any("time limit" in n for n in result["notes"])
        )

    def test_cancellation(self):
        with self.assertRaises(p.PersistenceCancelled):
            p.collect_persistence(
                [self.root], cancelled=lambda: True
            )

    def test_invalid_roots_rejected(self):
        for root in ("/", "relative", "/tmp/../etc"):
            with self.subTest(root=root):
                with self.assertRaises(ValueError):
                    p.collect_persistence([root])

    def test_missing_optional_root(self):
        result = p.collect_persistence(
            [self.base / "missing"]
        )

        self.assertEqual(result["entries"], {})
        self.assertEqual(result["notes"], [])


if __name__ == "__main__":
    unittest.main()
