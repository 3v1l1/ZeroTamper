"""Verify worker result navigation without a running scan or desktop."""
import unittest
from unittest.mock import Mock, patch
from zerotamper import window as ui


class ScanNavigation(unittest.TestCase):
    def setUp(self):
        self.win = Mock()
        self.win.cancel_requested = False
        self.win.stack.currentIndex.return_value = 0
        self.report = dict(scan_mode="Quick",findings=[dict(status="REVIEW")])

    def finish(self):
        ui.Window.scan_result_ready(self.win, self.report)

    def test_home_result(self):
        self.finish()
        self.win.finished_scan.assert_called_once_with(self.report)
        self.win.go_dashboard.assert_called_once_with()
        self.win.dashboard_scroll.verticalScrollBar.return_value.setValue.assert_called_once_with(0)

    def test_deep_and_custom(self):
        for mode in ("Deep","Custom"):
            self.win.reset_mock()
            self.report.update(scan_mode=mode,findings=[dict(status="DETECTED")])
            self.finish()
            self.win.go_dashboard.assert_called_once_with()

    def test_leave_other_pages_alone(self):
        for page in (1,2,3):
            self.win.stack.currentIndex.return_value = page
            self.finish()
        self.win.go_dashboard.assert_not_called()
        self.win.dashboard_scroll.verticalScrollBar.assert_not_called()
        self.assertEqual(self.win.finished_scan.call_count,3)

    def test_cancelled(self):
        self.win.cancel_requested = True
        self.finish()
        self.win.scan_cancelled.assert_called_once_with()
        self.win.finished_scan.assert_not_called()
        self.win.go_dashboard.assert_not_called()

    def test_failure(self):
        ui.Window.failed_scan(self.win,"Test error")
        self.win.go_dashboard.assert_not_called()

    def test_worker_wiring(self):
        self.win.worker=None
        self.win.scan_mode="Quick"
        self.win.mode_buttons={}
        with patch.object(ui,"Worker") as worker:
            ui.Window.start_scan(self.win)
            worker.return_value.result.connect.assert_called_once_with(self.win.scan_result_ready)
            worker.return_value.failure.connect.assert_called_once_with(self.win.failed_scan)
            worker.return_value.cancelled.connect.assert_called_once_with(self.win.scan_cancelled)
