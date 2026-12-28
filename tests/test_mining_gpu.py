import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import mining_gpu as g, scanner
from zerotamper.package_exec import PackageExecution


class GPU(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.find = self.enterContext(patch.object(g, "find_executable", return_value="/usr/bin/nvidia-smi"))
        self.run = self.enterContext(patch.object(g, "run_bounded"))
        self.run.return_value = PackageExecution(0,b"0, 100\n",b"",False,"")

    def amd(self, value=b"87\n", vendor=b"0x1002"):
        device = self.root / "card1" / "device"
        device.mkdir(parents=True)
        (device / "vendor").write_bytes(vendor)
        (device / "gpu_busy_percent").write_bytes(value)

    def result(self):
        return g.gpu_result(self.root)

    def test_high_activity_info(self):
        row = self.result()
        self.assertEqual(row["status"], "INFO")
        self.assertIn("100%", row["detail"])
        self.run.assert_called_once_with(["/usr/bin/nvidia-smi","--query-gpu=index,utilization.gpu",
                                          "--format=csv,noheader,nounits"], timeout=4)

    def test_multiple(self):
        self.assertEqual(g.nvidia(b"0, 0\n1, 85\n"),{0:0,1:85})

    def test_na(self):
        self.assertEqual(g.nvidia(b"0, N/A\n1, [N/A]\n"),{0:None,1:None})
        self.run.return_value = PackageExecution(0,b"0, N/A\n",b"",False,"")
        self.assertEqual(self.result()["status"], "NOT CHECKED")

    def test_malformed(self):
        for raw in (b"",b"0, 7",b"0, 101\n",b"1, 0\n1, 12\n",b"bad\n",b"1, -1\n",b"x"*3000):
            with self.assertRaises(ValueError):
                g.nvidia(raw)

    def test_device_cap(self):
        with self.assertRaises(ValueError):
            g.nvidia(b"".join(f"{i}, 1\n".encode() for i in range(17)))

    def test_no_trusted_tool(self):
        self.find.return_value = None
        self.assertEqual(self.result()["status"], "NOT CHECKED")
        self.run.assert_not_called()

    def test_failure_privacy(self):
        self.run.return_value = PackageExecution(1,b"0, 1\n",b"private",False,"")
        row = self.result()
        self.assertNotIn("private",row["detail"])
        self.assertEqual(row["status"],"NOT CHECKED")

    def test_incomplete(self):
        self.run.return_value = PackageExecution(0,b"0, 1\n",b"",True,"timeout")
        self.assertEqual(self.result()["status"],"NOT CHECKED")

    def test_amd_only(self):
        self.find.return_value = None
        self.amd()
        self.assertIn("AMD card1: 87%",self.result()["detail"])

    def test_mixed(self):
        self.amd()
        detail = self.result()["detail"]
        self.assertIn("AMD",detail)
        self.assertIn("NVIDIA",detail)

    def test_partial(self):
        self.amd()
        self.run.side_effect = RuntimeError("private")
        row = self.result()
        self.assertEqual(row["status"],"INFO")
        self.assertIn("could not",row["detail"])

    def test_bad_counter(self):
        self.amd(b"999")
        self.find.return_value = None
        self.assertEqual(self.result()["status"],"NOT CHECKED")

    def test_other_vendor(self):
        self.amd(vendor=b"0x8086")
        self.find.return_value = None
        self.assertEqual(self.result()["status"],"NOT CHECKED")

    def test_scan(self):
        row = self.result()
        with patch.object(scanner,"snapshot",return_value={}),patch.object(scanner,"compare",return_value=[]), \
             patch.object(scanner,"privileged_accounts",return_value={}),patch.object(scanner,"command",return_value=(1,"")), \
             patch("zerotamper.mining.mining_result",return_value={"status":"REVIEW"}), \
             patch("zerotamper.mining_cpu.cpu_result",return_value={}),patch.object(g,"gpu_result",return_value=row):
            report = scanner.scan()
        self.assertIn(row,report["findings"])
        self.assertIn({"status":"REVIEW"},report["findings"])
        self.assertEqual(report["snapshot"],{})
