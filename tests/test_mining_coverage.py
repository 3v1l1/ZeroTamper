import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import mining as m


class CoverageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.p = self.root / "11"
        self.p.mkdir()
        (self.p / "cmdline").write_bytes(b"example\0")
        (self.p / "comm").write_bytes(b"example\n")
        (self.p / "exe").symlink_to("/usr/bin/example")

    def result(self):
        return m.mining_result(self.root)

    def test_denied(self):
        with patch.object(m.os,"readlink",side_effect=PermissionError("private")):
            r = self.result()
        self.assertEqual(r["status"], "NOT CHECKED")
        self.assertEqual(m.process_label(r, "Not checked"),"Partial check")
        self.assertIn("Executable link access denied: 1",r["detail"])
        self.assertNotIn("private",r["detail"])

    def test_missing(self):
        (self.p/"cmdline").unlink()
        self.assertIn("Command line missing or process exited: 1",self.result()["detail"])

    def test_read_error(self):
        with patch.object(m,"_read",side_effect=OSError("private")):
            r = self.result()
        self.assertIn("Process name read error: 1", r["detail"])
        self.assertIn("Incomplete entries: 1", r["detail"])
        self.assertNotIn("private", r["detail"])

    def test_empty(self):
        for entry in self.p.iterdir():
            entry.unlink()
        r = self.result()
        self.assertIn("Complete: 0. Partial: 0. Unreadable: 1",r["detail"])
        self.assertEqual(m.process_label(r,"Not checked"), "Not checked")

    def test_counts(self):
        (self.root/"12").mkdir()
        (self.root/"13").mkdir()
        (self.root/"13/comm").write_bytes(b"example")
        self.assertIn("Entries visited: 3. Complete: 1. Partial: 1. Unreadable: 1.",self.result()["detail"])

    def test_truncated(self):
        (self.p/"cmdline").write_bytes(b"x"*(m.MAX_ARGV+1))
        self.assertIn("Command line exceeded byte limit: 1",self.result()["detail"])

    def test_unterminated(self):
        (self.p/"cmdline").write_bytes(b"example")
        self.assertIn("Unterminated command line: 1",self.result()["detail"])

    def test_review_still_wins(self):
        (self.p/"comm").write_bytes(b"xmrig")
        (self.p/"cmdline").unlink()
        r = self.result()
        self.assertEqual(r["status"],"REVIEW")
        self.assertEqual(m.process_label(r,"Review needed"),"Review needed")
        self.assertNotIn("No match in",r["detail"])

    def test_unconfirmed_empty_command_and_missing_link(self):
        (self.p/"cmdline").write_bytes(b"")
        (self.p/"exe").unlink()
        self.assertEqual(self.result()["status"], "NOT CHECKED")

    def test_empty_argv_denied(self):
        (self.p/"cmdline").write_bytes(b"")
        with patch.object(m.os,"readlink",side_effect=PermissionError()):
            self.assertEqual(self.result()["status"], "NOT CHECKED")

    def test_other_check(self):
        row=dict(name="Secure Boot",status="NOT CHECKED",detail=m.PARTIAL_PREFIX)
        self.assertEqual(m.process_label(row,"Not checked"),"Not checked")

    def test_legacy(self):
        row=dict(name=m.NAME,status="NOT CHECKED",detail="Unknown")
        self.assertEqual(m.process_label(row,"Not checked"),"Not checked")
