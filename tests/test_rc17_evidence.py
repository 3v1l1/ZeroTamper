"""Recover alerts from bounded captures. No external engine or real files."""
from contextlib import nullcontext
import io
import unittest
from unittest.mock import Mock, patch

from zerotamper import malware as m

HIT = b"/test/marker.bin: Local.Marker FOUND\n"
SUMMARY = b"--- SCAN SUMMARY ---\nScanned files: 1\nInfected files: 1\n"


class AlertRecovery(unittest.TestCase):
    def run_engine(self, capture, launch=None, deep=False):
        with patch.object(m, "_capture_clamav", capture), patch(
                "zerotamper.clamav_freshness.probe_database_freshness",
                return_value=("fresh", "ok")):
            return m.scan_clamav(["/one", "/two"] if deep else ["/one"],
                                 lambda: False, lambda _: None,
                                 mode="Deep" if deep else "Quick",
                                 find_executable=lambda _: "/fake",
                                 trusted_popen=launch or Mock(return_value=nullcontext()))

    def capture(self, child, output, *args):
        output.write(HIT + SUMMARY)
        return 1, None

    def assert_retained(self, row):
        self.assertEqual(row["status"], "DETECTED")
        self.assertTrue(row["coverage_incomplete"])
        self.assertIn("marker.bin", row["alert_examples"][0])

    def test_reported_hit_without_record_blocks_signing(self):
        def capture(child, output, *args):
            output.write(SUMMARY)
            return 1, None
        row = self.run_engine(capture)
        self.assertEqual(row["status"], "REVIEW")
        self.assertTrue(row["alert_evidence_failed"])
        self.assertTrue(row["coverage_incomplete"])

    def test_output_ceiling_blocks_signing(self):
        def capture(child, output, *args):
            output.write(b"padding\n")
            return 0, None
        with patch.object(m, "CLAMAV_OUTPUT_LIMIT", 8):
            row = self.run_engine(capture)
        self.assertTrue(row["alert_evidence_failed"])
        self.assertTrue(row["coverage_incomplete"])

    def test_capture_exception(self):
        def fail(child, output, *args):
            output.write(HIT)
            raise KeyError("after capture")
        self.assert_retained(self.run_engine(fail))

    def test_later_phase_exception(self):
        launch = Mock(side_effect=[nullcontext(), KeyError("phase two")])
        self.assert_retained(self.run_engine(self.capture, launch, True))
        self.assertEqual(launch.call_count, 2)

    def test_separator_exception(self):
        class BrokenSeparator(io.BytesIO):
            def write(self, data):
                if data == b"?\n":
                    raise OSError("separator")
                return super().write(data)
        def partial(child, output, *args):
            output.write(HIT + b"partial")
            return 1, None
        with patch.object(m.tempfile, "TemporaryFile", return_value=BrokenSeparator()):
            self.assert_retained(self.run_engine(partial, deep=True))

    def test_summary_exception(self):
        with patch.object(m, "_summary_metrics", side_effect=MemoryError):
            for deep in (False, True):
                with self.subTest(deep=deep):
                    self.assert_retained(self.run_engine(self.capture, deep=deep))

    def test_unreadable_evidence(self):
        with patch.object(m, "_scan_clamav_evidence", side_effect=MemoryError):
            row = self.run_engine(self.capture)
        self.assertTrue(row["alert_evidence_failed"])
        self.assertTrue(row["coverage_incomplete"])
        self.assertEqual(row["status"], "REVIEW")

    def test_cancel_propagates(self):
        with self.assertRaises(m.ScanCancelled):
            self.run_engine(Mock(side_effect=m.ScanCancelled()), deep=True)
