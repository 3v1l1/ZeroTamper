import unittest
from PySide6.QtWidgets import QApplication
from zerotamper.window import Window

class AlertDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])

    def test_partial_alerts(self):
        w=Window()
        self.addCleanup(w.deleteLater)
        self.addCleanup(w.close)
        w.cancel_requested=False
        for status,detail in (("DETECTED","Timeout"),("REVIEW","Heuristic with error"),("REVIEW","Engine limit")):
            with self.subTest(detail=detail):
                row=dict(name="ClamAV malware scan",status=status,detail=detail,coverage_incomplete=True)
                w.scan_result_ready(dict(scan_mode="Quick",scanned_at="2026-12-26T01:08:21+05:30",snapshot={},findings=[row]))
                self.app.processEvents()
                self.assertIn("incomplete",w.tree.topLevelItem(0).text(1))
                self.assertIn("ClamAV scan incomplete",w.review_summary.text())
                self.assertNotIn("automatic updates",w.review_summary.text())
                self.assertEqual(w.report["findings"][0]["status"],status)

    def test_identical_incomplete_titles(self):
        from zerotamper.dashboard_reasons import result_label
        w=Window()
        self.addCleanup(w.deleteLater)
        self.addCleanup(w.close)
        w.cancel_requested=False
        for status in ('REVIEW','DETECTED'):
            row=dict(name='ClamAV malware scan', status=status, coverage_incomplete=True,
                     detail='Sample', clamav_run=dict(outcome='finished_with_errors',
                     limit_types=['MaxFileSize'], signature_alert=status=='DETECTED'))
            w.scan_result_ready(dict(scan_mode='Quick',scanned_at='2026-12-26T01:08:21+05:30',
                                     snapshot={}, findings=[row]))
            self.app.processEvents()
            item=w.tree.topLevelItem(0)
            w.show_detail(item,None)
            expected=result_label(row,'')
            self.assertTrue(item.text(1).endswith(expected))
            self.assertEqual(item.toolTip(1),expected)
            self.assertEqual(w.detail_title.text().splitlines()[-1],expected)
