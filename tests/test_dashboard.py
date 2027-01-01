import copy
import os
import unittest
from zerotamper.dashboard_model import counts_for, finding_view

class DashboardModelTests(unittest.TestCase):
    def test_counts_keep_unchecked_distinct(self):
        rows=[{'status':s} for s in ('NO FINDING','NO CHANGE','REVIEW','DETECTED','NOT CHECKED','INFO')]
        self.assertEqual(counts_for(rows),dict(clear=2,review=1,detected=1,unchecked=1,info=1))
        self.assertEqual(sum(counts_for([]).values()),0)
    def test_lynis_uses_real_counts_without_mutation(self):
        row={'name':'Lynis security audit','status':'REVIEW','detail':'raw','audit':{'hardening_index':90,'tests':261,'warnings':[],'suggestions':['s']*23}}
        old=copy.deepcopy(row); result=finding_view(row)
        self.assertEqual(dict(result['stats']),{'Hardening index':'90/100','Tests':'261','Warnings':'0','Suggestions':'23'})
        self.assertEqual(row,old); self.assertIn('not a probability',result['why'])
    def test_rootkit_preserves_limitations_and_context(self):
        row={'name':'Rootkit screening','status':'REVIEW','detail':'ENGINE DIAGNOSTICS','rootkit':{'engine':'chkrootkit','indicator_count':1,'output':'Searching for suspicious files and dirs...\n/usr/lib/.build-id /usr/lib/.x\nChecking foo... not tested'}}
        result=finding_view(row); self.assertIn('/usr/lib/.build-id',result['evidence']); self.assertIn('Some engine checks were not tested.',result['evidence']); self.assertIn('false positives',result['why'])
    def test_missing_audit_not_given_metrics(self):
        result=finding_view({'name':'Lynis security audit','status':'NOT CHECKED','detail':'No audit performed'})
        self.assertEqual(result['stats'],[]); self.assertIn('No completed verdict',result['summary'])
    def test_aide_counts(self):
        result=finding_view({'name':'AIDE file integrity','status':'REVIEW','aide':{'counts':{'added':1,'removed':2,'changed':3}}})
        self.assertEqual(dict(result['stats']),{'Added':'1','Removed':'2','Changed':'3'})
    def test_clam_scope(self):
        result=finding_view({'name':'ClamAV malware scan','status':'NO FINDING','clamav_metrics':{'Scanned files':4,'Infected files':0},'detail':'Scanned files: 4\nInfected files: 0'})
        self.assertEqual(dict(result['stats']),{'Files scanned':'4','Infected files':'0'}); self.assertIn('selected',result['why'])

os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
try:
    from PySide6.QtWidgets import QApplication,QDialog
    from PySide6.QtCore import QSettings
except ModuleNotFoundError:
    QApplication=None

@unittest.skipIf(QApplication is None,'PySide6 unavailable')
class DashboardGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tempfile
        cls.app=QApplication.instance() or QApplication([]); cls.tmp=tempfile.TemporaryDirectory(); QSettings.setPath(QSettings.Format.IniFormat,QSettings.Scope.UserScope,cls.tmp.name)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def setUp(self):
        from zerotamper.__main__ import Window
        self.w=Window()
    def tearDown(self): self.w.close()
    def test_timeout_without_alert_remains_unchecked(self):
        row = dict(name='ClamAV malware scan', status='NOT CHECKED', detail='Time limit reached.',
                   coverage_incomplete=True, clamav_run={'outcome': 'timeout'})
        self.w.finished_scan({'scan_mode': 'Deep', 'findings': [row]})
        self.assertIn('Timed out • incomplete', self.w.tree.topLevelItem(0).text(1))
        self.assertIn('ClamAV scan incomplete', self.w.status.text())
        self.assertIn('timed out', self.w.heading.text())
        self.assertEqual(self.w.metrics['unchecked'].text(), '1')

    def test_timeout_with_alert_retains_priority(self):
        for status, title in [('REVIEW', 'Review recommended'), ('DETECTED', 'Detections found')]:
            with self.subTest(status=status):
                row = dict(name='ClamAV malware scan', status=status, detail='Time limit reached.',
                           coverage_incomplete=True, clamav_run={'outcome': 'timeout'})
                self.w.finished_scan({'scan_mode': 'Deep', 'findings': [row]})
                self.assertEqual(self.w.heading.text(), title)
                self.assertIn('Timed out', self.w.status.text())
                self.assertIn('timed out', self.w.dash_status.text())
                self.assertIn('timed out', self.w.activity[-1])
                self.assertIn('timed out', self.w.home_result_title.text())

    def test_scanner_stops_are_visible_across_the_window(self):
        for outcome, reason in [('interrupted', 'interrupted'), ('engine_error', 'engine error'),
                                ('output_limit', 'output limit reached')]:
            for status, title in [('NOT CHECKED', reason), ('REVIEW', 'Review recommended'),
                                  ('DETECTED', 'Detections found')]:
                with self.subTest(status=status, outcome=outcome):
                    row = dict(name='ClamAV malware scan', status=status, detail='Scanner stopped.',
                               coverage_incomplete=True, clamav_run={'outcome': outcome})
                    self.w.finished_scan({'scan_mode': 'Deep', 'findings': [row]})
                    self.assertIn(title, self.w.heading.text())
                    for value in (self.w.activity[-1], self.w.home_result_title.text(),
                                  self.w.dash_status.text(), self.w.status.text()):
                        self.assertIn(reason, value.lower())
                        self.assertNotIn('completed', value.lower())

    def test_chart_filters_and_reset(self):
        self.w.finished_scan({'findings':[{'name':'Lynis security audit','status':'REVIEW','detail':'raw text'},{'name':'AIDE file integrity','status':'NOT CHECKED','detail':'not run'}]})
        self.assertEqual(self.w.metrics['unchecked'].text(),'1'); self.assertEqual(self.w.overview.bar.value(),50)
        self.w.finding_filter.setCurrentText('Not checked'); self.assertEqual(self.w.tree.currentItem().text(0),'AIDE file integrity')
        self.w.finding_search.setText('no such check'); self.assertFalse(self.w.detail.open_button.isEnabled())
        self.w.reset_results(); self.assertIsNone(self.w.overview.donut.counts)
    def test_audit_dialog_completion(self):
        from unittest.mock import patch
        from zerotamper.__main__ import LiveAuditDialog
        with patch('zerotamper.__main__.QTimer.singleShot'):
            dialog=LiveAuditDialog(self.w,'lynis'); dialog.finished_worker()
        self.assertTrue(callable(dialog.done)); self.assertEqual(dialog.result(),QDialog.DialogCode.Accepted)
    def test_evidence_kept(self):
        row={'name':'Rootkit screening','status':'REVIEW','detail':'diagnostics','rootkit':{'output':'raw scanner lines','indicator_count':0}}
        self.w.finished_scan({'findings':[row]}); self.assertIn('raw scanner lines',self.w.detail.raw_full); self.assertIn('diagnostics',self.w.detail.raw_full)
