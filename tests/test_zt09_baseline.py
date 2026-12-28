"""ZT-09: do not silently replace previously signed evidence."""
import unittest
from copy import deepcopy
from datetime import datetime, timezone, timedelta
from types import SimpleNamespace
from unittest.mock import Mock, patch
from zerotamper import window as ui
from zerotamper.baseline_trust import replacement_warnings


class BaselineEvidence(unittest.TestCase):
    def setUp(self):
        stamp = datetime.now(timezone.utc)
        self.old = dict(created=(stamp-timedelta(minutes=1)).isoformat(),
                        identity="a"*64, files={"/etc/example": "b"*64},
                        enabled_services=["a.service", "b.service"],
                        protected_integrity_v1={"files": {"sample": {"state": "absent"}}})
        self.new = deepcopy(self.old)
        self.new["created"] = stamp.isoformat()
        self.win = SimpleNamespace(baseline=self.old, signing_private=None,
                                   report={"findings": [], "snapshot": self.new},
                                   accept_baseline=Mock())

    def warnings(self):
        return " ".join(replacement_warnings(self.old, self.new))

    def test_identity(self):
        self.new["identity"] = "c"*64
        self.assertIn("Device identity", self.warnings())

    def test_drop_hashes(self):
        self.new["files"] = {}
        self.assertIn("Previously recorded hashes lost: 1", self.warnings())

    def test_unavailable_hash(self):
        self.new["files"]["/etc/example"] = "unavailable"
        self.assertIn("Previously recorded hashes lost: 1", self.warnings())

    def test_changed_hash(self):
        self.new["files"]["/etc/example"] = "c"*64
        self.assertIn("1 changed", self.warnings())

    def test_service_delta(self):
        self.new["enabled_services"] = ["a.service", "c.service"]
        self.assertIn("1 added, 1 removed", self.warnings())

    def test_lost_service_scope(self):
        self.new["enabled_services"] = None
        self.assertIn("no longer available", self.warnings())

    def test_unchanged_reordered(self):
        self.new["enabled_services"].reverse()
        self.assertEqual(self.warnings(), "")

    def test_inventory_removed(self):
        del self.new["protected_integrity_v1"]
        self.assertIn("Protected inventory removed", self.warnings())

    def test_inventory_changed(self):
        self.new["protected_integrity_v1"]["files"] = {}
        self.assertIn("Protected inventory differs", self.warnings())

    def test_rollback_and_evidence(self):
        self.new["created"] = "2020-01-01T00:00:00+00:00"
        self.new["files"] = {}
        self.assertIn("Possible rollback", self.warnings())
        self.assertIn("File inventory", self.warnings())

    def test_combined_downgrade_declined(self):
        self.new.update(identity="d"*64, files={}, enabled_services=["other"])
        del self.new["protected_integrity_v1"]
        with patch.object(ui.QMessageBox, "question",
                          return_value=ui.QMessageBox.StandardButton.No) as q:
            self.assertFalse(ui.confirm_baseline_candidate(self.win, self.new))
        for part in ("Device identity", "File inventory", "Enabled services", "Protected inventory"):
            self.assertIn(part, q.call_args.args[2])
        self.assertIs(self.win.baseline, self.old)

    def test_decline_before_key(self):
        self.new["files"] = {}
        self.win.report["findings"] = [
            {"name": "Protected integrity", "status": "REVIEW", "detail": "private"},
            {"name": "Service changes", "status": "REVIEW"},
            {"name": "Other check", "status": "INFO"}]
        with patch.object(ui.QMessageBox, "question",
                          return_value=ui.QMessageBox.StandardButton.No) as q, \
             patch.object(ui.QFileDialog, "getOpenFileName") as key, \
             patch.object(ui, "sign_baseline") as sign:
            ui.Window.save_baseline(self.win)
        text = q.call_args.args[2]
        for part in ("Protected integrity", "Service changes", "File inventory"):
            self.assertIn(part, text)
        self.assertNotIn("private", text)
        self.assertNotIn("Other check", text)
        self.assertEqual(q.call_args.args[-1], ui.QMessageBox.StandardButton.No)
        key.assert_not_called()
        sign.assert_not_called()

    def test_detected_blocks(self):
        self.win.report["findings"] = [{"status": "DETECTED"}]
        with patch.object(ui.QMessageBox, "warning") as warning, \
             patch.object(ui.QMessageBox, "question") as question:
            ui.Window.save_baseline(self.win)
        warning.assert_called_once()
        question.assert_not_called()

    def test_changed_after_approval(self):
        def edit(*args):
            self.new["files"] = {}
            return "example", True
        with patch.object(ui.QMessageBox, "question", return_value=ui.QMessageBox.StandardButton.Yes), \
             patch.object(ui.QMessageBox, "warning") as warning, \
             patch.object(ui.QFileDialog, "getOpenFileName", return_value=("key", "")), \
             patch.object(ui.QFileDialog, "getSaveFileName", return_value=("output", "")), \
             patch.object(ui.QInputDialog, "getText", side_effect=edit), \
             patch.object(ui, "sign_baseline") as sign:
            ui.Window.save_baseline(self.win)
        self.assertIn("Scan changed", warning.call_args.args[2])
        sign.assert_not_called()

    def test_approved_snapshot_verified_before_publish(self):
        with patch.object(ui.QMessageBox, "question", return_value=ui.QMessageBox.StandardButton.Yes), \
             patch.object(ui.QMessageBox, "information"), \
             patch.object(ui.QMessageBox, "warning") as warning, \
             patch.object(ui.QFileDialog, "getOpenFileName", return_value=("key", "")), \
             patch.object(ui.QFileDialog, "getSaveFileName", return_value=("output", "")), \
             patch.object(ui.QInputDialog, "getText", return_value=("example", True)), \
             patch.object(ui, "sign_baseline", return_value=({}, b"public")) as sign, \
             patch.object(ui, "verify_baseline", return_value=(self.new, "fp")) as verify, \
             patch.object(ui, "protected_output") as publish:
            ui.Window.save_baseline(self.win)
        warning.assert_not_called()
        sign.assert_called_once_with(self.new, "key", "example")
        verify.assert_called_once()
        publish.assert_called_once()
        self.win.accept_baseline.assert_called_once_with(self.new, "fp")
