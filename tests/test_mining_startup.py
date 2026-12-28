import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zerotamper import mining_startup as m, scanner


class StartupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    def check(self, text, kind="shell", name="entry", status="REVIEW"):
        (self.base/name).write_text(text)
        row = m.startup_result([(self.base,kind,None)])
        self.assertEqual(row["status"], status, row)
        return row["detail"]

    def test_unit(self):
        self.check("[Service]\nExecStart=-/opt/xmrig --config=config", "unit", "worker.service")

    def test_dropin(self):
        (self.base/"abc.service.d").mkdir()
        self.check("ExecStartPre=/opt/cpuminer","unit","abc.service.d/local.conf")

    def test_recurring(self):
        self.check("*/5 * * * * root /usr/bin/xmrig","cron")

    def test_user_cron(self):
        self.check("@reboot /opt/xmrig","usercron")

    def test_desktop(self):
        self.check("[Desktop Entry]\nExec=env X=1 /opt/xmrig", "desktop","abc.desktop")

    def test_shell(self):
        self.check("cd /tmp && nohup /opt/xmrig &")

    def test_wrapped(self):
        self.check("ExecStart=/bin/sh -c '/bin/xmrig --threads=2'","unit","abc.service")

    def test_private_details(self):
        detail = self.check("/private/bin/tool --url=stratum+ssl://pool.example:123 --user=wallet --pass secret")
        for word in ("pool.example", "secret","wallet","/private"):
            self.assertNotIn(word, detail)

    def test_comments(self):
        self.check("# xmrig\necho xmrig\ncat /tmp/xmrig\n/opt/xmrig-notes",status="NO FINDING")

    def test_description(self):
        self.check("Description=xmrig\nExecStart=/bin/true","unit","worker.service","NO FINDING")

    def test_nothing_executed(self):
        marker = self.base / "marker"
        self.check(f"touch {marker} && xmrig")
        self.assertFalse(marker.exists())

    def test_link(self):
        (self.base/"ignored").write_text("xmrig")
        (self.base/"entry").symlink_to("ignored")
        row = m.startup_result([(self.base,"shell","entry")])
        self.assertEqual(row["status"],"NOT CHECKED")

    def test_ancestor_link(self):
        (self.base/"link").symlink_to(self.base)
        (self.base/"file").write_text("xmrig")
        self.assertEqual(m.startup_result([(self.base/"link","shell","file")])["status"],"NOT CHECKED")

    def test_fifo(self):
        os.mkfifo(self.base/"pipe")
        self.assertEqual(m.startup_result([(self.base,"shell",None)])["status"],"NOT CHECKED")

    def test_unreadable(self):
        (self.base/"entry").write_text("true")
        with patch.object(m.os,"read",side_effect=PermissionError):
            self.assertEqual(m.startup_result([(self.base,"shell","entry")])["status"],"NOT CHECKED")

    def test_review_over_limit(self):
        (self.base/"entry").write_text("xmrig")
        with patch.object(m,"MAX_ENTRIES",1):
            row = m.startup_result([(self.base,"shell","entry"),(self.base,"shell","next")])
        self.assertEqual(row["status"],"REVIEW")
        self.assertIn("resource limit",row["detail"])

    def test_review_over_link(self):
        (self.base/"link").symlink_to("missing")
        self.assertIn("Skipped links: 1",self.check("xmrig"))

    def test_truncation(self):
        with patch.object(m,"MAX_FILE",10):
            self.check("echo harmless text",status="NOT CHECKED")

    def test_partial_command(self):
        with patch.object(m,"MAX_FILE",5):
            self.check("xmrig-notes",status="NOT CHECKED")

    def test_binary(self):
        self.check("hello\0xmrig",status="NOT CHECKED")

    def test_deadline(self):
        self.assertEqual(m.startup_result([(self.base,"shell",None)],budget=0)["status"],"NOT CHECKED")

    def test_empty_scope(self):
        self.assertEqual(m.startup_result([])["status"],"NOT CHECKED")

    def test_scanner(self):
        row = {"name":m.NAME,"status":"REVIEW","detail":"fixture"}
        with patch.object(scanner,"snapshot",return_value={}),patch.object(scanner,"compare",return_value=[]), \
             patch.object(scanner,"privileged_accounts",return_value={}),patch.object(scanner,"command",return_value=(1,"")), \
             patch("zerotamper.mining.mining_result",return_value={}),patch("zerotamper.mining_cpu.cpu_result",return_value={}), \
             patch("zerotamper.mining_gpu.gpu_result",return_value={}),patch.object(m,"startup_result",return_value=row):
            report = scanner.scan()
        self.assertIn(row,report["findings"])
        self.assertEqual(report["snapshot"],{})
