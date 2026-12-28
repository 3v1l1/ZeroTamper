"""Exercise dashboard geometry with the actual installed Qt theme and fonts."""
import unittest
from PySide6.QtWidgets import QApplication
from zerotamper.window import Window


class DashboardSpace(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.w = Window()
        self.addCleanup(self.w.deleteLater)
        self.addCleanup(self.w.close)
        self.w.show()
        self.w.go_dashboard()
        self.app.processEvents()

    def test_header_controls(self):
        w = self.w
        self.assertTrue(w.chart_button.isVisible())
        self.assertTrue(w.compact_overview.isAncestorOf(w.chart_button))
        self.assertLess(w.chart_button.mapTo(w.dashboard_page,w.chart_button.rect().center()).y(),
                        w.chart_row.mapTo(w.dashboard_page,w.chart_row.rect().center()).y())

    def test_sizes(self):
        w = self.w
        for width,height,compact in ((960,720,True),(1440,960,False),(1240,820,True),(1150,900,False),(1149,900,True),(1150,899,True)):
            w.resize(width,height)
            self.app.processEvents()
            self.assertEqual(w.compact_overview.isVisible(), compact)
            self.assertEqual(w.chart_button.isVisible(), compact)
            self.assertTrue(w.overview.isVisible())
            self.assertFalse(w.compact_coverage.isVisible())
            self.assertTrue(w.activity_note.isVisible())
            self.assertFalse(w.dashboard_scroll.isAncestorOf(w.activity_note))
            self.assertTrue(w.dashboard_scroll.isAncestorOf(w.home_findings_split))

    def test_results(self):
        w = self.w
        w.go_home()
        w.cancel_requested = False
        report = dict(scan_mode="Quick",scanned_at="2026-12-26T01:08:21+05:30",snapshot={},
                      findings=[dict(name="ClamAV malware scan",status="REVIEW",
                                     detail="Review needed. Aging signatures.\nScanned files: 51\nInfected files: 0"),
                                dict(name="Device identity",status="NOT CHECKED",detail="No trusted baseline selected.")])
        w.scan_result_ready(report)
        self.app.processEvents()
        self.assertEqual(w.stack.currentIndex(),w.dashboard_index)
        self.assertIn("Aging signatures",w.review_summary.text())
        self.assertIn("1 of 2",w.chart_button.accessibleDescription())
        self.assertTrue(w.chart_button.isVisible())
        self.assertTrue(w.activity_note.isVisible())
