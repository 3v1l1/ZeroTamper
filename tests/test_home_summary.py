import os
import tempfile
import unittest
from zerotamper.dashboard_model import home_scan_summary

REPORT={'scan_mode':'Quick','completed_at':'2026-12-20T20:04:27+00:00','findings':[
    {'name':'Secure Boot','status':'REVIEW','detail':'SecureBoot disabled'},
    {'name':'ClamAV malware scan','status':'NO FINDING','detail':'0 infected'},
    {'name':'AIDE file integrity','status':'NOT CHECKED','detail':'Not run'},
]}

class HomeSummaryTests(unittest.TestCase):
    def test_timeout_preserves_alert_and_incomplete_title(self):
        from zerotamper.dashboard_reasons import result_label
        for status, label in [('REVIEW', 'Review'), ('DETECTED', 'Detection')]:
            with self.subTest(status=status):
                row = dict(name='ClamAV malware scan', status=status, coverage_incomplete=True,
                           clamav_run={'outcome': 'timeout'})
                report = dict(REPORT, findings=[row])
                self.assertIn('ClamAV timed out', home_scan_summary(report)['title'])
                self.assertEqual(result_label(row, ''), label + ' • incomplete')
                self.assertEqual(home_scan_summary(dict(report, cancelled=True))['title'], 'Scan cancelled')

    def test_interruption_is_not_completion(self):
        from test_rc6_clamav import scan, HIT
        from zerotamper.dashboard_reasons import result_label
        for data, code, failure in [(b'', -9, None), (HIT, -15, None), (b'', 2, 'Capture failed')]:
            with self.subTest(code=code):
                row = scan(data, code, failure)
                report = dict(REPORT, findings=[row])
                self.assertIn('interrupted', home_scan_summary(report)['title'])
                self.assertEqual(row['status'], 'DETECTED' if data else 'NOT CHECKED')
                expected = 'Detection • incomplete' if data else 'Interrupted • incomplete'
                self.assertEqual(result_label(row, ''), expected)
                self.assertEqual(home_scan_summary(dict(report, cancelled=True))['title'], 'Scan cancelled')

    def test_engine_error_and_output_limit(self):
        from unittest.mock import patch
        from test_rc6_clamav import scan, HIT
        from zerotamper import malware
        from zerotamper.dashboard_reasons import coverage_summary, result_label
        error = scan(b'ERROR: Database load failed\n', 2)
        with patch.object(malware, 'CLAMAV_OUTPUT_LIMIT', len(HIT)):
            capped = scan(b'x' * len(HIT), -15)
            detected = scan(HIT, -15)
        for row, reason in [(error, 'engine error'), (capped, 'output limit reached')]:
            with self.subTest(reason=reason):
                self.assertEqual(row['status'], 'NOT CHECKED')
                self.assertEqual(result_label(row, ''), reason.capitalize() + ' • incomplete')
                self.assertIn('1 ' + reason, coverage_summary([row]))
        self.assertEqual(result_label(detected, ''), 'Detection • incomplete')
        report = dict(REPORT, findings=[detected])
        self.assertIn('output limit reached', home_scan_summary(report)['title'])
        self.assertEqual(home_scan_summary(dict(report, cancelled=True))['title'], 'Scan cancelled')

    def test_completion(self):
        result=home_scan_summary(REPORT)
        self.assertEqual(result['title'],'Scan completed')
        self.assertEqual(result['message'],'Quick scan · 2 of 3 checks with results')
        self.assertEqual(result['counts']['review'],1)
        self.assertEqual(result['counts']['unchecked'],1)
        self.assertIn('Review the flagged',result['next_step'])
        self.assertNotEqual(result['timestamp'],'Time not recorded')
    def test_incomplete_states_do_not_show_zero(self):
        for phase,title in [('idle','No current scan results'),('running','Scan in progress'),('cancelled','Scan cancelled'),('failed','Scan failed')]:
            result=home_scan_summary(None,phase)
            self.assertEqual(result['title'],title)
            self.assertIsNone(result['counts'])
            self.assertEqual(result['timestamp'],'')
    def test_detection_priority(self):
        report=dict(REPORT,findings=REPORT['findings']+[{'status':'DETECTED'}])
        self.assertIn('detections first',home_scan_summary(report)['next_step'])
    def test_missing_timestamp_and_unchecked(self):
        result=home_scan_summary({'findings':[{'status':'NOT CHECKED'}]})
        self.assertEqual(result['timestamp'],'Time not recorded')
        self.assertIn('unchecked items',result['next_step'])

os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
try:
    from PySide6.QtWidgets import QApplication
    from PySide6.QtCore import QSettings
except ModuleNotFoundError:
    QApplication=None

@unittest.skipIf(QApplication is None,'PySide6 unavailable')
class HomeSummaryGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])
        cls.tmp=tempfile.TemporaryDirectory()
        QSettings.setPath(QSettings.Format.IniFormat,QSettings.Scope.UserScope,cls.tmp.name)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def setUp(self):
        from zerotamper.__main__ import Window
        self.w=Window(); self.w.show(); self.app.processEvents()
    def tearDown(self): self.w.close(); self.app.processEvents()
    def test_completion_and_filter(self):
        self.w.finished_scan(REPORT)
        self.assertEqual(self.w.home_result_title.text(),'Scan completed')
        self.assertEqual(self.w.home_result_cards['review'][1].text(),'1')
        self.w.home_result_cards['review'][0].click()
        self.assertEqual(self.w.stack.currentIndex(),self.w.dashboard_index)
        self.assertEqual(self.w.tree.currentItem().text(0),'Secure Boot')
        self.w.go_home(); self.assertIs(self.w.report,REPORT)
    def test_reset_and_cancel(self):
        self.w.finished_scan(REPORT); self.w.reset_results(); self.w.scan_cancelled()
        self.assertEqual(self.w.home_result_title.text(),'Scan cancelled')
        self.assertEqual(self.w.home_result_cards['detected'][1].text(),'—')
        self.assertFalse(self.w.home_result_cards['detected'][0].isEnabled())
