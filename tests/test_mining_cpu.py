import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import mining_cpu as c, scanner


class ProcessCPU(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / "42").mkdir()
        self.enterContext(patch.object(c.time, "sleep"))
        self.enterContext(patch.object(c.os, "sysconf", return_value=100))

    def result(self, points):
        with patch.object(c, "sample", side_effect=points):
            return c.cpu_result(self.root)

    def test_stat(self):
        fields = [b"S"] + [b"0"] * 19
        fields[11:15] = [b"25", b"10", b"999", b"999"]
        fields[19] = b"1234"
        raw = b"42 (private ) name\n)) " + b" ".join(fields)
        self.assertEqual(c.parse_stat(raw, "42"), (1234, 35))

    def test_invalid(self):
        for raw in (b"", b"42 (name) R", b"41 (other) S "+b"0 "*30):
            with self.assertRaises(ValueError):
                c.parse_stat(raw, "42")

    def test_busy_is_info(self):
        row = self.result([(1,0,0),(1,50,.5),(1,100,1)])
        self.assertEqual(row["status"], "INFO")
        self.assertIn("PID 42 - 100% then 100%", row["detail"])

    def test_multicore(self):
        self.assertEqual(c.rates([(1,0,0),(1,100,.5),(1,300,1.5)],100), [200,200])

    def test_spike(self):
        row = self.result([(1,0,0),(1,50,.5),(1,51,1)])
        self.assertNotIn("PID 42", row["detail"])
        self.assertEqual(row["status"], "INFO")

    def test_reused_pid(self):
        row = self.result([(1,0,0),(2,70,.5),(2,130,1)])
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_counter_reset(self):
        self.assertIsNone(c.rates([(1,50,0),(1,1,.5),(1,60,1)],100))

    def test_zero_duration(self):
        self.assertIsNone(c.rates([(1,0,0),(1,50,0),(1,100,1)],100))

    def test_process_exits(self):
        row = self.result([(1,0,0),FileNotFoundError()])
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn("changed processes: 1",row["detail"])

    def test_denied(self):
        self.assertEqual(self.result([PermissionError()])["status"],"NOT CHECKED")

    def test_timeout(self):
        self.assertEqual(c.cpu_result(self.root,budget=0)["status"],"NOT CHECKED")

    def test_privacy_and_limit(self):
        with patch.object(c, "MAX_ROWS", 0):
            row = self.result([(1,0,0),(1,50,.5),(1,100,1)])
        self.assertIn("omitted: 1",row["detail"])
        self.assertNotIn("PID 42",row["detail"])

    def test_scan(self):
        row = self.result([(1,0,0),(1,50,.5),(1,100,1)])
        with patch.object(scanner,"snapshot",return_value={}),patch.object(scanner,"compare",return_value=[]), \
             patch.object(scanner,"privileged_accounts",return_value={}),patch.object(scanner,"command",return_value=(1,"")), \
             patch("zerotamper.mining.mining_result",return_value={"status":"REVIEW"}),patch.object(c,"cpu_result",return_value=row):
            report = scanner.scan()
        self.assertIn(row, report["findings"])
        self.assertIn({"status":"REVIEW"},report["findings"])
        self.assertEqual(report["snapshot"],{})
