"""M-2. Historical imports must not replace live evidence."""
import copy
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock,patch
from zerotamper import window as ui

class AuditImports(unittest.TestCase):
    def setUp(self):
        self.live=dict(name='AIDE file integrity',status='REVIEW',detail='Live change')
        self.reference={'sha256':'sample'}
        self.report=dict(snapshot={'aide_reference_v1':self.reference},findings=[self.live])
        self.win=SimpleNamespace(report=self.report,worker=None,go_dashboard=Mock(),
            finding_search=Mock(),finding_filter=Mock(),finished_scan=Mock(),activity=[],
            refresh_workspace=Mock(),tree=Mock())
        self.win.tree.topLevelItemCount.return_value=0
        self.win.attach_audit_row=lambda row:ui.Window.attach_audit_row(self.win,row)

    def load(self,engine='AIDE',status='INFO',path='example',effect=None):
        row=dict(name='AIDE file integrity' if engine=='AIDE' else 'Lynis security audit',
                 status=status,detail='file evidence')
        with patch.object(ui.QFileDialog,'getOpenFileName',return_value=(path,'')), \
             patch.object(ui,'read_aide_report' if engine=='AIDE' else 'read_lynis_report',
                          return_value=row,side_effect=effect),patch.object(ui.QMessageBox,'warning'):
            ui.Window.import_audit_file(self.win,engine)

    def test_clean_import_keeps_review(self):
        self.load(status='NO FINDING')
        live,historical=json.loads(json.dumps(self.report))['findings']
        self.assertEqual(live,self.live)
        self.assertEqual(historical['name'],'Imported AIDE report')
        self.assertEqual(historical['evidence_origin'],'historical_import')
        self.assertIn('unsigned',historical['detail'])

    def test_lynis_keeps_detection(self):
        self.live.update(name='Lynis security audit',status='DETECTED')
        self.load('Lynis')
        self.assertEqual(self.report['findings'][0]['status'],'DETECTED')
        self.assertEqual(self.report['findings'][1]['name'],'Imported Lynis report')

    def test_reference_preserved(self):
        self.load()
        self.assertIs(self.report['snapshot']['aide_reference_v1'],self.reference)

    def test_import_cannot_create_reference(self):
        self.report['snapshot'].clear()
        self.load()
        self.assertFalse(self.report['snapshot'])

    def test_retry_history_preserved(self):
        self.live.update(audit_retry_incomplete=True,previous_audit={'detail':'old'})
        before=copy.deepcopy(self.live)
        self.load()
        self.assertEqual(self.report['findings'][0],before)

    def test_separate_pending_check(self):
        self.live.update(status='NOT CHECKED')
        self.load(status='REVIEW')
        self.assertEqual([r['status'] for r in self.report['findings']],['NOT CHECKED','REVIEW'])

    def test_repeat_import(self):
        self.load()
        self.load(status='REVIEW')
        self.assertEqual(len(self.report['findings']),2)
        self.assertIs(self.report['findings'][0],self.live)
        self.assertEqual(self.report['findings'][1]['status'],'REVIEW')

    def test_cancel_or_error(self):
        before=copy.deepcopy(self.report)
        self.load(path='')
        self.load(effect=ValueError('bad report'))
        self.assertEqual(self.report,before)
        self.win.finished_scan.assert_not_called()

    def test_report_changed(self):
        def change(path):
            self.win.report={'snapshot':{},'findings':[]}
            return {}
        self.load(effect=change)
        self.win.finished_scan.assert_not_called()
