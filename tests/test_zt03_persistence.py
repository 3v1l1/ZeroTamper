"""ZT-03. All paths are temporary. Permission failures also work under root."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import persistence as p


class StartupVisibility(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        self.root = base / "environment.d"
        self.root.mkdir()
        self.rc = base / ".bashrc"
        self.rc.write_text("original")
        self.job = self.root / "job"
        self.old = self.scan()

    def scan(self, denied=()):
        real = os.open

        def guarded(name, flags, *args, **kwargs):
            if flags == p.FILE_FLAGS and name in denied:
                raise PermissionError("access denied")
            return real(name, flags, *args, **kwargs)

        with patch.object(os, "open", guarded):
            data = p.collect_persistence([self.root], files=[self.rc])
        p.validate_persistence_inventory(data)
        return data

    def review(self, data, key, path):
        row = p.compare_persistence(data, {"persistence_v2": self.old})
        self.assertEqual(row["status"], "REVIEW")
        self.assertGreater(row["persistence"][key], 0)
        self.assertIn(str(path), row["detail"])

    def test_new_denied(self):
        self.job.touch(mode=0)
        data = self.scan({"job"})
        self.review(data, "added", self.job)
        entry = data["entries"][str(self.job)]
        self.assertEqual(entry["type"], "unreadable")
        self.assertEqual(entry["mode"], 0)
        self.assertNotIn("sha256", entry)
        self.assertTrue(data["notes"])

    def test_private_cron(self):
        self.job.touch(mode=0o600)
        data = self.scan({"job"})
        self.review(data, "added", self.job)
        entry = data["entries"][str(self.job)]
        self.assertEqual(entry["mode"], 0o600)
        self.assertEqual(entry["uid"], self.job.stat().st_uid)

    def test_changed_startup_file(self):
        self.rc.write_text("edited")
        self.rc.chmod(0)
        self.review(self.scan({".bashrc"}), "changed", self.rc)

    def test_full_directory_cannot_hide_rc(self):
        self.rc.write_text("edited")
        for i in range(4096):
            (self.root / str(i)).touch(mode=0)
        data = self.scan({str(i) for i in range(4096)})
        self.review(data, "changed", self.rc)
        self.assertLessEqual(len(data["entries"]), 4096)
        self.assertTrue(any("entry limit" in n for n in data["notes"]))

    def test_later_directory_gets_entries(self):
        other = self.root.parent / "z"
        other.mkdir()
        target = other / "service"
        target.touch()
        for i in range(20):
            (self.root / str(i)).touch()
        with patch.object(p, "MAX_ENTRIES", 8):
            data = p.collect_persistence([self.root, other])
            p.validate_persistence_inventory(data)
        self.assertIn(str(target), data["entries"])
        self.assertLessEqual(len(data["entries"]), 8)

    def test_later_directory_gets_bytes(self):
        other = self.root.parent / "z"
        other.mkdir()
        target = other / "service"
        target.write_bytes(b"test")
        self.job.write_bytes(b"x"*100)
        with patch.object(p, "MAX_TOTAL", 32):
            data = p.collect_persistence([self.root, other])
        self.assertIn(str(target), data["entries"])
        self.assertTrue(data["notes"])

    def test_still_unreadable_not_clean(self):
        self.job.touch()
        self.old = self.scan({"job"})
        row = p.compare_persistence(self.scan({"job"}), {"persistence_v2": self.old})
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_unreadable_cannot_claim_hash(self):
        self.job.touch()
        data = self.scan({"job"})
        data["entries"][str(self.job)]["sha256"] = "a"*64
        with self.assertRaises(ValueError):
            p.validate_persistence_inventory(data)

    def test_unreadable_requires_limitation(self):
        self.job.touch()
        data = self.scan({"job"})
        self.assertIn(str(self.job), data["entries"])
        data["notes"] = []
        with self.assertRaises(ValueError):
            p.validate_persistence_inventory(data)

    def test_removal_with_unrelated_denied_read(self):
        self.job.touch()
        self.old = self.scan({"job"})
        self.rc.unlink()
        self.review(self.scan({"job"}), "removed", self.rc)

    def test_denied_then_replaced(self):
        self.job.touch()
        real = os.open

        def swap(name, flags, *args, **kwargs):
            if flags == p.FILE_FLAGS and name == "job":
                self.job.rename(self.root.parent / "previous")
                self.job.touch()
                raise PermissionError("denied")
            return real(name, flags, *args, **kwargs)

        with patch.object(os, "open", swap):
            data = p.collect_persistence([self.root])
        self.assertNotIn(str(self.job), data["entries"])
        self.assertTrue(data["notes"])

    def test_later_directory_gets_time(self):
        other = self.root.parent / "z"
        other.mkdir()
        target = other / "service"
        target.touch()
        clock = [0.0]
        real = p.open_directory

        def slow(path):
            if path == self.root:
                clock[0] = 16.0
            return real(path)

        with patch.object(p.time, "monotonic", lambda: clock[0]), \
                patch.object(p, "open_directory", slow):
            data = p.collect_persistence([self.root, other])
        self.assertIn(str(target), data["entries"])
        self.assertTrue(any("time limit" in n for n in data["notes"]))
