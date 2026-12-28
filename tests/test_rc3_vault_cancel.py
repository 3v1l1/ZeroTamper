"""Cancellation and time limits with disposable inputs and child processes."""
import io
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from PySide6.QtWidgets import QApplication
from zerotamper import archive, vault_crypto as vault
from zerotamper.crypto_common import protected_output
from zerotamper.vault_control import (operation, checkpoint, managed,
                                       VaultCancelled, transfer_timeout)
from zerotamper.vault_ui import Vault
from zerotamper.workers import VaultWorker


class VaultCancellation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.out = self.base / "out"
        self.stop = threading.Event()

    def test_limits(self):
        self.assertEqual(transfer_timeout(0), 600)
        self.assertEqual(transfer_timeout(0, 300), 300)
        self.assertEqual(transfer_timeout(4*1024**3), 1624)
        self.assertEqual(transfer_timeout(100*1024**3), 7200)

    def test_scope_resets(self):
        with self.assertRaises(VaultCancelled), operation(lambda: True):
            self.fail()
        self.assertFalse(managed())

    def test_staged_cleanup(self):
        def producer(out):
            out.write(b"partial")
            self.stop.set()
        with operation(self.stop.is_set), self.assertRaises(VaultCancelled):
            protected_output(self.out, producer)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_stop_before_publish(self):
        with operation(self.stop.is_set), patch("os.fsync", side_effect=lambda _: self.stop.set()), \
                self.assertRaises(VaultCancelled):
            protected_output(self.out, lambda out: out.write(b"test"))
        self.assertEqual(list(self.base.iterdir()), [])

    def test_restore_cleanup(self):
        def decrypt(args, dest, **kw):
            dest.write_bytes(b"temporary")
        def unpack(path, workspace):
            self.stop.set()
            return workspace
        with operation(self.stop.is_set), patch.object(archive,"extract_private_folder",unpack), \
                self.assertRaises(VaultCancelled):
            archive.restore_folder([],self.out,source="input",vault_crypt=decrypt)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_archive_read(self):
        reader = archive.BoundedArchiveReader(io.BytesIO(b"abc"))
        with operation(self.stop.is_set), self.assertRaises(VaultCancelled):
            self.stop.set()
            reader.read(1)

    def test_manifest(self):
        with operation(self.stop.is_set), self.assertRaises(VaultCancelled):
            self.stop.set()
            archive.folder_manifest(self.base)

    def test_checksum(self):
        self.out.write_bytes(b"x")
        with operation(self.stop.is_set), self.assertRaises(VaultCancelled):
            self.stop.set()
            vault.checksum_file(self.out)

    def launch(self, args, **kwargs):
        self.assertTrue(kwargs["start_new_session"])
        self.child = subprocess.Popen([sys.executable, "-I", "-c",
                                       "import time;time.sleep(10)"], **kwargs)
        return self.child

    def test_timeout_reaps_tool(self):
        with operation(self.stop.is_set), patch.object(vault,"trusted_popen",self.launch), \
                self.assertRaises(subprocess.TimeoutExpired):
            vault._run_tool(["fixture"],timeout=.04)
        self.assertIsNotNone(self.child.returncode)

    def test_interrupt_reaps_tool_and_discards_output(self):
        def start(*args, **kw):
            child = self.launch(*args,**kw)
            self.stop.set()
            return child
        with operation(self.stop.is_set), patch.object(vault,"trusted_popen",start), \
                patch.object(vault,"bounded_age_argv",return_value=["fixture"]), \
                self.assertRaises(VaultCancelled):
            vault.vault_crypt([],self.out,payload=b"private")
        self.assertIsNotNone(self.child.returncode)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_interrupted_password_prompt(self):
        def start(*args, **kw):
            child = self.launch(*args,**kw)
            self.stop.set()
            return child
        with operation(self.stop.is_set), patch.object(vault,"trusted_popen",start), \
                patch.object(vault,"require_executable",return_value=sys.executable), \
                patch.object(vault,"bounded_age_argv",return_value=["fixture"]), \
                self.assertRaises(VaultCancelled):
            vault.vault_crypt([],self.out,payload=b"private",password="test-only-long-passphrase")
        self.assertIsNotNone(self.child.returncode)
        self.assertEqual(list(self.base.iterdir()), [])

    def test_delayed_pipe_input(self):
        cmd = [sys.executable,"-I","-c",
               "import sys,time; time.sleep(.25); sys.stdout.buffer.write(sys.stdin.buffer.read())"]
        payload = b"data"*65536
        with operation(self.stop.is_set), patch.object(vault,"trusted_popen",subprocess.Popen):
            result = vault._run_tool(cmd,input=payload,capture_output=True,timeout=5)
        self.assertEqual(result.stdout,payload)

    def test_existing_destination(self):
        self.out.write_bytes(b"original")
        with operation(self.stop.is_set), self.assertRaises(FileExistsError):
            protected_output(self.out, lambda out: self.fail())
        self.assertEqual(self.out.read_bytes(), b"original")


class VaultUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_cancel_button(self):
        panel = Vault(Mock())
        started = threading.Event()
        def task():
            started.set()
            end = time.monotonic()+3
            while time.monotonic() < end:
                checkpoint()
                time.sleep(.01)
            raise RuntimeError("Cancellation missed")
        panel.launch("Working", task)
        try:
            self.assertTrue(started.wait(2))
            self.assertFalse(panel.cancel_button.isHidden())
            panel.cancel_button.click()
            self.assertFalse(panel.cancel_button.isEnabled())
        finally:
            panel.worker.wait(5000)
            self.app.processEvents()
            panel.close()
        self.assertEqual(panel.status.text(), "Operation cancelled.")
        self.assertTrue(panel.cancel_button.isHidden())
        self.assertIsNone(panel.worker.task)

    def test_completed_task_wins_late_stop(self):
        events = []
        def task():
            worker.requestInterruption()
            return "done"
        worker = VaultWorker(task)
        worker.result.connect(events.append)
        worker.cancelled.connect(lambda: events.append("cancel"))
        worker.start()
        self.assertTrue(worker.wait(3000))
        self.app.processEvents()
        self.assertEqual(events, ["done"])
