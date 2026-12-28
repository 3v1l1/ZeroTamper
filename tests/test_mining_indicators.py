import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import mining as m, scanner


class MiningTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def proc(self, name="python3", args=(), pid=77, exe=None):
        folder = self.root / str(pid)
        folder.mkdir()
        (folder / "comm").write_bytes(name.encode()+b"\n")
        (folder / "exe").symlink_to("/usr/bin/" + (exe or name))
        (folder / "cmdline").write_bytes(b"\0".join([name.encode(), *args])+b"\0")
        return folder

    def check(self, status):
        row = m.mining_result(self.root)
        self.assertEqual(row["status"], status)
        return row["detail"]

    def test_known(self):
        self.proc("XMRig")
        self.assertIn("PID 77", self.check("REVIEW"))

    def test_deleted(self):
        self.proc(exe="xmrig (deleted)")
        self.check("REVIEW")

    def test_comm_only(self):
        self.proc("xmrig", exe="other")
        self.check("REVIEW")

    def test_pool_privacy(self):
        self.proc("private", [b"--url=stratum+ssl://secret.example:443",b"-u",b"wallet",b"--pass=hidden"])
        detail = self.check("REVIEW")
        self.assertIn("Stratum", detail)
        for word in ("private", "secret", "wallet", "hidden"):
            self.assertNotIn(word, detail)

    def test_separate_args(self):
        self.proc(args=[b"-o", b"stratum+tcp://host", b"--algo=rx/0"])
        self.check("REVIEW")

    def test_common_processes(self):
        for i, name in enumerate(("clamscan", "steam", "cc1", "firefox", "xmrig-notes", "miner")):
            self.proc(name, [b"xmrig", b"--user", b"stratum guide"], i+1)
        self.check("NO FINDING")

    def test_url_alone(self):
        self.proc(args=[b"stratum://host"])
        self.check("NO FINDING")

    def test_missing(self):
        self.root.rmdir()
        self.check("NOT CHECKED")

    def test_empty(self):
        self.check("NOT CHECKED")

    def test_partial(self):
        (self.proc() / "cmdline").unlink()
        self.check("NOT CHECKED")

    def test_match_survives_partial(self):
        (self.proc("xmrig") / "cmdline").unlink()
        self.assertIn("Incomplete entries: 1", self.check("REVIEW"))

    def test_truncation(self):
        self.proc(args=[b"x"*20000])
        self.check("NOT CHECKED")

    def test_limit(self):
        self.proc()
        with patch.object(m, "MAX_PIDS", 0):
            self.check("NOT CHECKED")

    def test_deadline(self):
        self.proc()
        self.assertEqual(m.mining_result(self.root, budget=0)["status"], "NOT CHECKED")

    def test_bounded_report(self):
        for i in range(15):
            self.proc("xmrig", pid=i+1)
        self.assertIn("3 additional matches", self.check("REVIEW"))

    def test_scan_integration(self):
        self.proc("xmrig")
        row = m.mining_result(self.root)
        with patch.object(scanner,"snapshot", return_value={}), patch.object(scanner,"compare",return_value=[]), \
             patch.object(scanner,"privileged_accounts",return_value={}), patch.object(scanner,"command",return_value=(1,"")), \
             patch.object(m, "mining_result", return_value=row):
            result = scanner.scan()
        self.assertIn(row,result["findings"])
        self.assertEqual(result["snapshot"],{})
