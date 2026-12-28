"""Exercise retry handling without invoking a real audit or privilege prompt."""
import json
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from zerotamper import window as ui
from zerotamper.dashboard_reasons import result_label

ENGINES={'chkrootkit':'Rootkit screening','lynis':'Lynis security audit',
         'integrity':'Administrator protected integrity','aide':'AIDE file integrity'}

@patch("zerotamper.live_audit.LIVE_AUDITS_ENABLED", True)
class Retry(unittest.TestCase):
    def setUp(self):
        self.old=dict(name=ENGINES['chkrootkit'],status='REVIEW',detail='Previous warning',
                      rootkit={'indicator_count':1},audit_completed_at='2026-12-25T09:00:00Z')
        self.win=SimpleNamespace(report=dict(snapshot={},findings=[self.old]),
                                 worker=None,baseline=None,baseline_fingerprint=None,
                                 vault=Mock(),attach_audit_row=Mock())
        self.win.vault.busy.return_value=False
        self.win.attach_audit_row.side_effect=lambda r:self.win.report.update(findings=[r])

    def retry(self,engine='chkrootkit',row=None,accept=True,action=None):
        d=Mock(row=row,error='Authorization cancelled.')
        d.exec.side_effect=action
        buttons=ui.QMessageBox.StandardButton
        with patch.object(ui,'ENGINES',ENGINES),patch.object(ui,'helper_ready',return_value=True), \
             patch.object(ui,'LiveAuditDialog',return_value=d) as launch, \
             patch.object(ui.QMessageBox,'question',return_value=buttons.Yes if accept else buttons.No), \
             patch.object(ui.QMessageBox,'warning'):
            ui.Window.run_live_audit(self.win,engine)
            if not accept:
                launch.assert_not_called()
        return self.win.report['findings'][0]

    def test_cancel_preserves_alert(self):
        r=self.retry()
        self.assertEqual(r['status'],'REVIEW')
        self.assertEqual(r['previous_audit'],self.old)
        self.assertIn('Previous warning',r['detail'])
        self.assertIn('cancelled',r['detail'])
        self.assertTrue(r['rootkit']['historical'])
        self.assertNotIn('historical',self.old['rootkit'])
        self.assertEqual(result_label(r,''),'Previous review')
        self.assertEqual(json.loads(json.dumps(r))['previous_audit'],self.old)

    def test_repeated_cancel(self):
        self.retry()
        self.assertIs(self.retry()['previous_audit'],self.old)

    def test_no_stale_clear(self):
        self.old['status']='NO CHANGE'
        r=self.retry()
        self.assertEqual(r['status'],'NOT CHECKED')
        self.assertEqual(result_label(r,''),'Retry incomplete')

    def test_decline(self):
        self.assertIs(self.retry(accept=False),self.old)
        self.win.attach_audit_row.assert_not_called()

    def test_first_attempt(self):
        self.win.report['findings']=[]
        r=self.retry()
        self.assertEqual(r['status'],'NOT CHECKED')
        self.assertNotIn('previous_audit',r)

    def test_success_replaces_old(self):
        self.retry()
        fresh=dict(name=self.old['name'],status='INFO',detail='New result')
        self.assertIs(self.retry(row=fresh),fresh)

    def test_failed_engine(self):
        r=self.retry(row=dict(name=self.old['name'],status='NOT CHECKED',detail='Engine failed'))
        self.assertIn('Engine failed',r['detail'])
        self.assertEqual(r['status'],'REVIEW')

    def test_no_stale_signed_inventory(self):
        self.old['name']=ENGINES['integrity']
        self.win.report['snapshot'].update(protected_integrity_v1={},protected_integrity_collected_at='old')
        self.assertEqual(self.retry('integrity')['status'],'REVIEW')
        self.assertEqual(self.win.report['snapshot'],{})

    def test_no_stale_aide_reference(self):
        self.old['name']=ENGINES['aide']
        self.win.report['snapshot']['aide_reference_v1']={}
        self.assertEqual(self.retry('aide')['status'],'REVIEW')
        self.assertEqual(self.win.report['snapshot'],{})

    def test_different_report(self):
        new=dict(snapshot={},findings=[dict(name='unrelated')])
        self.retry(action=lambda:setattr(self.win,'report',new))
        self.win.attach_audit_row.assert_not_called()
