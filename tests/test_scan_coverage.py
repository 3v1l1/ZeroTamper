"""Synthetic scan summaries and temporary package records only."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_rc13
from test_rc6_clamav import HIT, SUMMARY
from test_package_dashboard import fixture
from zerotamper import malware as m, package_finding as pf
from zerotamper.dashboard_model import beginner_view, finding_view
from zerotamper.dashboard_reasons import coverage_reason


class PartialPackages(unittest.TestCase):
    def test_partial(self):
        row = fixture()
        data = row["package_integrity"]
        data.update(selected_packages=list(map(str, range(17))), attempted_packages=17,
                    no_finding_packages=13, incomplete_packages=4,
                    unverifiable_records=71, unreadable_digest_records=71)
        self.assertEqual(coverage_reason(row), "Partial check")
        for view in (beginner_view, finding_view):
            summary = view(row)["summary"]
            self.assertIn("13 of 17", summary)
            self.assertIn("71 unverified", summary)
        self.assertEqual(row["status"], "NOT CHECKED")
        data.update(status="REVIEW", review_packages=1)
        row["status"] = "REVIEW"
        self.assertIsNone(coverage_reason(row))
        self.assertIn("require review", beginner_view(row)["summary"])

    def test_no_access_inference_from_digest_alone(self):
        row = fixture()
        self.assertNotIn("Read access", beginner_view(row)["summary"])
        row["package_integrity"]["no_finding_packages"] = 0
        self.assertEqual(coverage_reason(row), "Not checked")

    def test_access_observations(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "config"
            f.touch()
            link = f.with_name("link")
            link.symlink_to(f)
            records = [{"path": str(p), "unavailable": ["digest"]}
                       for p in (f, link, f.with_name("gone"))]
            report = {"results": [{"evidence": records}]}
            with patch.object(pf.os, "access", return_value=False) as access:
                self.assertEqual(pf._access_notes(report, lambda: False), 1)
                access.assert_called_once()
            self.assertEqual(pf._access_notes(report, lambda: False), 0)
            with self.assertRaises(m.ScanCancelled):
                pf._access_notes(report, lambda: True)


class DeepCounts(unittest.TestCase):
    def run_phases(self, events):
        groups = [[Path("/etc")], [Path("/tmp")], [Path("/home/private")]]
        with patch.object(m, "_deep_phases", return_value=groups):
            return test_rc13.Scheduler().scan(events)

    def test_last_timeout(self):
        error = (SUMMARY+b"Total errors: 2\n", 2, None, 1)
        row = self.run_phases([error, error, (HIT+SUMMARY, -15, m.TIME_LIMIT, 88)])
        run = row["clamav_run"]
        self.assertNotIn("/home", json.dumps(run))
        self.assertEqual(run["partial_counts"]["scanned_files"], 8)
        self.assertEqual(run["partial_counts"]["reported_errors"], 4)
        self.assertEqual(run["timed_out_phase_labels"], ["3 of 3 · Other locations"])
        self.assertEqual(row["clamav_metrics"], {})
        self.assertEqual(row["status"], "DETECTED")
        self.assertTrue(row["coverage_incomplete"])
        for view in (beginner_view, finding_view):
            summary = view(row)["summary"]
            self.assertIn("3 of 3", summary)
            self.assertIn("Partial counts", summary)
            self.assertIn("signature detection", summary)

    def test_no_usable_summary(self):
        row = self.run_phases([(b"", -15, m.TIME_LIMIT, 30)] * 3)
        self.assertNotIn("partial_counts", row["clamav_run"])
        self.assertNotEqual(row["status"], "NO FINDING")
        self.assertEqual(len(row["clamav_run"]["timed_out_phase_labels"]), 3)

    def test_complete(self):
        row = self.run_phases([(SUMMARY, 0, None, 1)] * 3)
        self.assertEqual(row["clamav_metrics"]["Scanned files"], 12)
        self.assertNotIn("partial_counts", row["clamav_run"])

    def test_middle_timeout(self):
        ok = (SUMMARY, 0, None, 1)
        row = self.run_phases([ok, (b"", -15, m.TIME_LIMIT, 44), ok])
        self.assertEqual(row["clamav_run"]["partial_counts"]["scanned_files"], 8)
        self.assertIn("Temporary files", beginner_view(row)["summary"])
        self.assertNotEqual(row["status"], "NO FINDING")

    def test_early_timeout_then_no_hit(self):
        ok = (SUMMARY, 0, None, 1)
        row = self.run_phases([(b"", -15, m.TIME_LIMIT, 30), ok, ok])
        self.assertIn("System", beginner_view(row)["summary"])
        self.assertEqual(row["status"], "NOT CHECKED")


class DisplayTimer(unittest.TestCase):
    def test_timer_keeps_phase_and_cancellation(self):
        from unittest.mock import Mock
        from zerotamper.window import Window
        w = Mock(scan_mode="Deep", cancel_requested=False, scan_started=10)
        w.worker.deep_minutes = 120
        with patch("zerotamper.window.time.monotonic", return_value=70):
            Window.show_scan_stage(w, "ClamAV • loading signatures")
            Window.show_scan_stage(w, "ClamAV • phase 2 of 3 · Temporary files")
            Window.update_elapsed(w)
            self.assertIn("Temporary files", w.status.setText.call_args.args[0])
            w.cancel_requested = True
            w.status.setText.reset_mock()
            Window.update_elapsed(w)
            w.status.setText.assert_not_called()
