import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import mining as m


class KernelCoverage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.p = self.root / "11"
        self.p.mkdir()
        (self.p/"comm").write_bytes(b"kworker\n")
        (self.p/"cmdline").write_bytes(b"")
        self.status = self.p/"status"
        self.status.write_bytes(b"Name:\tkworker\nPid:\t11\nKthread:\t1\n")

    def denied(self):
        with patch.object(m.os,"readlink",side_effect=PermissionError()):
            return m.mining_result(self.root)

    def test_only_kernel(self):
        r = self.denied()
        self.assertEqual(r["status"],"NOT CHECKED")
        self.assertIn("Incomplete entries: 0",r["detail"])
        self.assertIn("outside the process check: 1",r["detail"])

    def test_mixed(self):
        p = self.root/"22"
        p.mkdir()
        (p/"comm").write_bytes(b"python\n")
        (p/"cmdline").write_bytes(b"python\0")
        (p/"exe").symlink_to("/bin/python")
        r = m.mining_result(self.root)
        self.assertEqual(r["status"],"NO FINDING")
        self.assertIn("Entries visited: 2. Complete: 1. Partial: 0.",r["detail"])
        r = self.denied()
        self.assertEqual(r["status"],"NOT CHECKED")
        self.assertIn("Executable link access denied: 1",r["detail"])

    def test_user(self):
        self.status.write_bytes(b"Pid: 11\nKthread: 0\n")
        self.assertIn("Incomplete entries: 1",self.denied()["detail"])

    def test_legacy(self):
        self.status.write_bytes(b"Pid: 11\n")
        self.assertIn("Incomplete entries: 1",self.denied()["detail"])

    def test_bad_record(self):
        for data in (b"Pid: 10\nKthread: 1\n",b"Pid: 11\nKthread: 1",b"Pid: 11\nKthread: 1\nKthread: 0\n"):
            self.status.write_bytes(data)
            self.assertIn("Incomplete entries: 1",self.denied()["detail"])

    def test_changed_identity(self):
        with patch.object(m,"identity",side_effect=[(1,11),(1,22)]):
            self.assertIn("Incomplete entries: 1",self.denied()["detail"])

    def test_match_preserved(self):
        self.status.write_bytes(b"Pid: 11\nKthread: 0\n")
        (self.p/"comm").write_bytes(b"xmrig\n")
        self.assertEqual(self.denied()["status"],"REVIEW")

    def test_nonempty_args(self):
        (self.p/"cmdline").write_bytes(b"test\0")
        self.assertIn("Incomplete entries: 1",self.denied()["detail"])

    def test_inaccessible_cmdline(self):
        (self.p/"cmdline").unlink()
        self.assertIn("Incomplete entries: 1",self.denied()["detail"])
