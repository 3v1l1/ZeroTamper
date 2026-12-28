import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import mining, mining_cpu, mining_gpu, mining_startup, scanner
from zerotamper.mining_assessment import assessment, Evidence, NAME
from zerotamper.package_exec import PackageExecution


def row(status):
    return dict(status=status, detail="private-value")


class AssessmentTests(unittest.TestCase):
    def setUp(self):
        self.e = Evidence()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def detail(self, process="REVIEW", startup="NO FINDING", cpu="INFO", gpu="INFO"):
        result = assessment(row(process),row(cpu),row(gpu),row(startup),self.e)
        expected = "INFO" if "REVIEW" in (process, startup) or (
            process == startup == "NO FINDING" and cpu == gpu == "INFO"
            and not self.e.incomplete) else "NOT CHECKED"
        self.assertEqual(result["status"], expected)
        self.assertNotIn("private-value",result["detail"])
        return result["detail"]

    def test_clean(self):
        self.assertIn("No mining indicators",self.detail("NO FINDING"))

    def test_partial(self):
        self.assertNotIn("No mining indicators",self.detail("NOT CHECKED"))

    def test_unavailable_startup(self):
        self.assertIn("Incomplete",self.detail("NO FINDING","NOT CHECKED"))

    def test_no_double_count(self):
        self.assertIn("may be unrelated",self.detail("REVIEW","REVIEW"))

    def test_startup_only(self):
        self.assertIn("does not establish", self.detail("NO FINDING","REVIEW"))

    def test_gpu_only(self):
        self.e.gpu(100)
        self.e.gpu(12)
        detail = self.detail("NO FINDING")
        self.assertIn("100%",detail)
        self.assertNotIn("PID", detail)

    def test_missing_context(self):
        self.assertIn("CPU, GPU",self.detail(cpu="NOT CHECKED",gpu="NOT CHECKED"))

    def test_unknown_status(self):
        self.assertIn("Incomplete", self.detail("unexpected"))

    def test_changed_pid(self):
        self.e.starts["42"] = 11
        self.e.sample_cpu("42",12)
        self.assertNotIn("PID 42",self.detail())

    def test_unrelated_process(self):
        self.e.starts["42"] = 11
        self.e.sample_cpu("43",11)
        self.assertNotIn("high CPU",self.detail())

    def test_related_process(self):
        self.e.starts["42"] = 11
        self.e.sample_cpu("42",11)
        self.e.port.add("42")
        self.assertIn("configured Stratum port and high CPU", self.detail())

    def test_separate_processes(self):
        self.e.starts.update({"2":1,"8":3})
        self.e.sample_cpu("2",1)
        self.e.tcp.add("8")
        detail = self.detail()
        self.assertIn("PID 2 - high CPU",detail)
        self.assertIn("PID 8 - established TCP",detail)

    def test_fresh_per_scan(self):
        self.e.starts["1"]=123
        self.assertFalse(Evidence().starts)

    def test_incomplete_with_review(self):
        self.e.incomplete.add("startup")
        detail = self.detail("REVIEW","REVIEW")
        self.assertIn("evidence: startup",detail)
        self.assertIn("flagged processes",detail)

    def test_gpu_integration(self):
        with patch.object(mining_gpu,"find_executable",return_value="/usr/bin/nvidia-smi"), \
             patch.object(mining_gpu,"run_bounded",return_value=PackageExecution(0,b"0, 99\n",b"",False,"")):
            mining_gpu.gpu_result(self.root,context=self.e)
        self.assertEqual(self.e.gpu_peak,99)

    def test_cpu_integration(self):
        self.e.starts["42"]=7
        (self.root/"42").mkdir()
        with patch.object(mining_cpu,"sample",side_effect=[(7,0,0),(7,50,.5),(7,100,1)]), \
             patch.object(mining_cpu.time,"sleep"),patch.object(mining_cpu.os,"sysconf",return_value=100):
            mining_cpu.cpu_result(self.root,context=self.e)
        self.assertIn("PID 42 - high CPU",self.detail())

    def test_process_integration(self):
        p=self.root/"42"
        p.mkdir()
        (p/"comm").write_text("xmrig")
        (p/"cmdline").write_bytes(b"xmrig\0--url=stratum://pool.invalid:3333\0")
        (p/"exe").symlink_to("/bin/xmrig")
        (p/"stat").write_text("42 (xmrig) R "+"0 "*18+"91\n")
        (p/"fd").mkdir()
        (p/"fd/3").symlink_to("socket:[123]")
        (p/"net").mkdir()
        header = b"sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        (p/"net/tcp").write_bytes(header+b"0: 0100007F:ABCD 0100007F:0D05 01 0:0 0:0 0 1000 0 123\n")
        (p/"net/tcp6").write_bytes(header)
        result=mining.mining_result(self.root,context=self.e)
        self.assertEqual(result["status"],"REVIEW")
        self.assertEqual(self.e.starts,{"42":91})
        self.assertIn("configured Stratum port",self.detail())
        self.assertNotIn("pool.invalid",self.detail())

    def test_report(self):
        with patch.object(scanner,"snapshot",return_value={}),patch.object(scanner,"compare",return_value=[]), \
             patch.object(scanner,"privileged_accounts",return_value={}),patch.object(scanner,"command",return_value=(1,"")), \
             patch.object(mining,"mining_result",return_value=row("REVIEW")), \
             patch.object(mining_cpu,"cpu_result",return_value=row("INFO")), \
             patch.object(mining_gpu,"gpu_result",return_value=row("INFO")), \
             patch.object(mining_startup,"startup_result",return_value=row("REVIEW")):
            report=scanner.scan()
        summaries=[r for r in report["findings"] if r.get("name")==NAME]
        self.assertEqual(len(summaries),1)
        self.assertEqual(summaries[0]["status"],"INFO")
        self.assertEqual(report["findings"].count(row("REVIEW")),2)
        self.assertEqual(report["snapshot"],{})
        json.dumps(report)
