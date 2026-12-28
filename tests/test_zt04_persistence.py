"""ZT-04: compare symlink targets without traversing linked directories."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import persistence as p


class LinkEvidence(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve()
        self.target = self.home / "config"
        self.target.write_text("first")
        self.target.chmod(0o600)
        self.link = self.home / ".bashrc"
        self.link.symlink_to("config")

    def scan(self):
        data = p.collect_persistence([], files=[self.link])
        p.validate_persistence_inventory(data)
        return data

    def status(self, old):
        return p.compare_persistence(self.scan(), {"persistence_v2": old})["status"]

    def limited(self):
        old = self.scan()
        self.assertTrue(old["notes"])
        self.assertIn(str(self.link), old["entries"])
        self.assertEqual(self.status(old), "NOT CHECKED")

    def test_same_size_edit(self):
        old = self.scan()
        self.assertEqual(self.status(old), "NO CHANGE")
        self.target.write_text("other")
        self.assertEqual(self.status(old), "REVIEW")

    def test_mode(self):
        old = self.scan()
        self.target.chmod(0o644)
        self.assertEqual(self.status(old), "REVIEW")

    def test_chain(self):
        actual = self.home / "actual"
        self.target.rename(actual)
        self.target.symlink_to(actual)
        old = self.scan()
        actual.write_text("second")
        self.assertEqual(self.status(old), "REVIEW")

    def test_unit(self):
        root = self.home / "units"
        root.mkdir()
        (root / "example.service").symlink_to("../config")
        old = p.collect_persistence([root])
        self.target.write_text("other")
        row = p.compare_persistence(p.collect_persistence([root]), {"persistence_v2": old})
        self.assertEqual(row["status"], "REVIEW")
        self.assertEqual(row["persistence"]["changed"], 1)

    def test_dangling(self):
        old = self.scan()
        self.target.unlink()
        self.assertEqual(self.status(old), "REVIEW")
        self.limited()

    def test_fifo(self):
        self.target.unlink()
        os.mkfifo(self.target)
        with patch.object(os, "read", side_effect=AssertionError("FIFO read")):
            self.limited()

    def test_cycle(self):
        self.target.unlink()
        self.target.symlink_to(self.link)
        self.limited()

    def test_directory(self):
        self.target.unlink()
        self.target.mkdir()
        self.limited()

    def test_size_limits(self):
        with patch.object(p, "MAX_FILE", 3):
            self.limited()
        with patch.object(p, "MAX_TOTAL", 3):
            self.limited()

    def test_denied(self):
        old = self.scan()
        with patch.object(os, "read", side_effect=PermissionError()):
            self.assertEqual(self.status(old), "REVIEW")
            self.limited()

    def test_replaced_during_read(self):
        real = os.read
        def change(fd, length):
            data = real(fd, length)
            if data:
                self.target.rename(self.home / "previous")
                self.target.write_text("other")
            return data
        with patch.object(os, "read", change):
            scan = self.scan()
        self.assertTrue(scan["notes"])
        self.assertNotIn("resolved", scan["entries"][str(self.link)])

    def test_legacy(self):
        old = self.scan()
        old["entries"][str(self.link)].pop("resolved", None)
        p.validate_persistence_inventory(old)
        self.assertNotEqual(self.status(old), "NO CHANGE")
        self.assertNotEqual(p.compare_persistence(old, {"persistence_v2": old})["status"], "NO CHANGE")

    def test_invalid_evidence(self):
        for bad in ({"type": "file"}, None, {"type": "link"}):
            data = self.scan()
            data["entries"][str(self.link)]["resolved"] = bad
            with self.assertRaises(ValueError):
                p.validate_persistence_inventory(data)
