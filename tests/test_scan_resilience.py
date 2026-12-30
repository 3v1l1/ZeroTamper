"""Failures must leave useful results without inventing a clean verdict."""
import unittest
from unittest.mock import Mock, patch

from zerotamper import live_audit, scanner, scan_results


class CoreChecks(unittest.TestCase):
    def test_inventory_independent(self):
        usb, login = scan_results.extra_inventory(Mock(side_effect=[
            RuntimeError("private"), (0, "login")]))
        self.assertEqual(usb["status"], "NOT CHECKED")
        self.assertNotIn("private", usb["detail"])
        self.assertEqual(login["status"], "INFO")

    def test_snapshot_and_boot_failure(self):
        with patch.object(scanner, "snapshot", side_effect=OSError()), \
             patch.object(scanner, "privileged_accounts", side_effect=RuntimeError()), \
             patch.object(scanner, "command", side_effect=[OSError(), (0, "LISTEN")]), \
             patch("zerotamper.mining.mining_result", side_effect=RuntimeError()), \
             patch("zerotamper.mining_cpu.cpu_result", side_effect=RuntimeError()), \
             patch("zerotamper.mining_gpu.gpu_result", side_effect=RuntimeError()), \
             patch("zerotamper.mining_startup.startup_result", side_effect=RuntimeError()):
            report = scanner.scan()
        self.assertTrue(report["snapshot_failed"])
        states = {r["name"]: r["status"] for r in report["findings"]}
        for name in ("Device identity", "Protected file integrity", "Enabled services",
                     "Privileged local accounts", "Secure Boot", "Mining assessment",
                     "Process CPU activity", "GPU activity", "Mining startup indicators"):
            self.assertEqual(states[name], "NOT CHECKED")
        self.assertEqual(states["Listening network sockets"], "INFO")

    def test_disabled_even_with_helper(self):
        self.assertFalse(live_audit.LIVE_AUDITS_ENABLED)
        with patch.object(live_audit, "_matching_helper", return_value=True) as match:
            self.assertFalse(live_audit.helper_ready())
            match.assert_not_called()
        with patch.object(live_audit, "helper_ready", return_value=True), \
             patch.object(live_audit, "trusted_popen") as launch:
            for engine in live_audit.ENGINES:
                with self.assertRaisesRegex(ValueError, "disabled"):
                    live_audit.run_audit(engine)
            launch.assert_not_called()


class DesktopChecks(unittest.TestCase):
    def test_imports_only(self):
        from zerotamper import window as ui
        from PySide6.QtWidgets import QApplication, QPushButton
        app = QApplication.instance() or QApplication([])
        w = ui.Window()
        self.addCleanup(w.deleteLater)
        w.report = {"findings": [], "snapshot": {}}
        buttons = []
        def inspect(dialog):
            buttons.extend(b.text() for b in dialog.findChildren(QPushButton))
        with patch.object(ui.QDialog, "exec", inspect), \
             patch.object(ui, "helper_ready", return_value=True), \
             patch.object(ui.QMessageBox, "question") as prompt:
            w.import_audit()
            w.run_live_audit("lynis")
            prompt.assert_not_called()
        self.assertCountEqual(buttons, ["Import Lynis report", "Import AIDE report"])

    def run_scan(self, **overrides):
        from zerotamper import workers
        row = scanner.finding
        mocks = dict(
            scan=Mock(return_value={"snapshot": {}, "findings": [
                row("Protected file integrity", "REVIEW", "changed")]}),
            protected_integrity_result=Mock(side_effect=OSError()),
            collect_startup_persistence=Mock(side_effect=RuntimeError("sensitive")),
            extra_inventory=Mock(side_effect=OSError()),
            collect_package_finding=Mock(side_effect=RuntimeError()),
            malware_targets=Mock(return_value=(["/test"], [])),
            scan_clamav=Mock(return_value=row("ClamAV malware scan", "DETECTED", "marker")),
            baseline_signature_row=Mock(side_effect=OSError()))
        mocks.update(overrides)
        w = workers.Worker(None, None, "Deep")
        self.events = []
        w.result.connect(self.events.append)
        w.failure.connect(self.events.append)
        w.cancelled.connect(lambda: self.events.append("cancelled"))
        with patch.multiple(workers, **mocks):
            w.run()
        self.assertEqual(len(self.events), 1)
        return self.events[0]

    def test_earlier_review_and_later_detection_survive(self):
        report = self.run_scan()
        rows = {r["name"]: r for r in report["findings"]}
        self.assertEqual(rows["Protected file integrity"]["status"], "REVIEW")
        self.assertEqual(rows["ClamAV malware scan"]["status"], "DETECTED")
        for name in ("Startup persistence inventory", "Connected USB devices",
                     "Recent recorded logins", "Package integrity", "Baseline signature"):
            self.assertEqual(rows[name]["status"], "NOT CHECKED")
        self.assertNotIn("sensitive", str(report))

    def test_target_failure(self):
        launch = Mock()
        from zerotamper.window import signing_block
        def startup(snapshot, *args):
            snapshot["persistence_v2"] = {"entries": []}
            return scanner.finding("Startup persistence inventory", "INFO", "collected")

        report = self.run_scan(collect_startup_persistence=startup,
                               malware_targets=Mock(side_effect=OSError()), scan_clamav=launch)
        self.assert_signing_blocked(report)
        self.assertEqual(signing_block(report), "The malware check failed.")
        launch.assert_not_called()
        self.assertEqual([r["status"] for r in report["findings"]
                          if r["name"] == "ClamAV malware scan"], ["NOT CHECKED"])

    def test_cancel_stops_later_checks(self):
        from zerotamper.malware import ScanCancelled
        launch = Mock()
        result = self.run_scan(collect_startup_persistence=Mock(side_effect=ScanCancelled()),
                               scan_clamav=launch)
        self.assertEqual(result, "cancelled")
        launch.assert_not_called()

    def test_missing_snapshot_cannot_be_signed(self):
        from types import SimpleNamespace
        from zerotamper import window as ui
        w = SimpleNamespace(report={"snapshot_failed": True, "snapshot": {}})
        with patch.object(ui.QMessageBox, "warning") as warning, \
             patch.object(ui, "sign_baseline") as sign:
            ui.Window.save_baseline(w)
            warning.assert_called_once()
            sign.assert_not_called()

    def test_clamav_failure_is_not_a_clean_scan(self):
        report = self.run_scan(scan_clamav=Mock(side_effect=OSError()))
        rows = {row["name"]: row for row in report["findings"]}
        self.assertEqual(rows["ClamAV malware scan"]["status"], "NOT CHECKED")
        self.assertEqual(rows["Protected file integrity"]["status"], "REVIEW")
        self.assertIn("Baseline signature", rows)

    def assert_signing_blocked(self, report):
        from types import SimpleNamespace
        from zerotamper import window as ui
        with patch.object(ui.QMessageBox, "warning") as warning, \
             patch.object(ui, "confirm_baseline_candidate") as confirm, \
             patch.object(ui.QFileDialog, "getOpenFileName") as key, \
             patch.object(ui, "sign_baseline") as sign:
            ui.Window.save_baseline(SimpleNamespace(report=report))
        warning.assert_called_once()
        confirm.assert_not_called()
        key.assert_not_called()
        sign.assert_not_called()

    def test_incomplete_detection_stops_before_key_selection(self):
        from zerotamper import malware

        def capture(child, output, cancelled, timeout):
            output.write(b"/d/marker\n: ZT.Marker FOUND\n")
            return 1, None

        with patch.object(malware, "_capture_clamav", capture), patch(
                "zerotamper.clamav_freshness.probe_database_freshness",
                return_value=("fresh", "ok")), patch("subprocess.Popen") as launch:
            finding = malware.scan_clamav(
                ["/file"], lambda: False, lambda _: None, 30,
                find_executable=lambda _: "/fake", trusted_popen=launch)
        self.assertEqual(finding["status"], "DETECTED")
        self.assertTrue(finding["coverage_incomplete"])
        self.assertTrue(finding["clamav_run"]["signature_alert"])
        self.assert_signing_blocked({"findings": [finding], "snapshot": {}})

    def test_failed_startup_blocks_signing_without_active_reference(self):
        report = self.run_scan(scan_clamav=Mock(return_value=scanner.finding(
            "ClamAV malware scan", "NO FINDING", "ok")))
        self.assertTrue(report["startup_reference_failed"])
        self.assertTrue(any(r["name"] == "Package integrity" for r in report["findings"]))
        self.assert_signing_blocked(report)

    def test_lost_alert_evidence_blocks_signing(self):
        def startup(snapshot, *args):
            snapshot["persistence_v2"] = {"entries": []}
            return scanner.finding("Startup persistence inventory", "INFO", "collected")

        report = self.run_scan(collect_startup_persistence=startup,
                               scan_clamav=Mock(side_effect=MemoryError()))
        self.assertFalse(report.get("startup_reference_failed"))
        self.assert_signing_blocked(report)
