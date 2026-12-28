import os, tempfile, unittest
from zerotamper.dashboard_model import finding_view

class WorkspaceModelTests(unittest.TestCase):
    def test_aide_actual_path(self):
        view=finding_view({'name':'AIDE file integrity','status':'REVIEW','aide':{'counts':{'added':0,'removed':0,'changed':1},'sample_paths':{'changed':['/lab/test.txt']}}})
        self.assertIn('Changed: /lab/test.txt',view['evidence']); self.assertIn('1 changed',view['summary'])
    def test_secure_boot_not_infection(self):
        view=finding_view({'name':'Secure Boot','status':'REVIEW','detail':'SecureBoot disabled'})
        self.assertIn('not evidence of infection',view['summary'])

os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
try:
    from PySide6.QtWidgets import QApplication
    from PySide6.QtCore import QSettings
except ModuleNotFoundError:
    QApplication=None

@unittest.skipIf(QApplication is None,'PySide6 unavailable')
class WorkspaceGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([]); cls.tmp=tempfile.TemporaryDirectory(); QSettings.setPath(QSettings.Format.IniFormat,QSettings.Scope.UserScope,cls.tmp.name)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def setUp(self):
        from zerotamper.__main__ import Window
        self.w=Window(); self.w.show(); self.app.processEvents()
        self.report={'scan_mode':'Quick','findings':[{'name':'Secure Boot','status':'REVIEW','detail':'SecureBoot disabled'},{'name':'ClamAV malware scan','status':'DETECTED','detail':'Test detection'},{'name':'AIDE file integrity','status':'NOT CHECKED','detail':'Not run'}]}
    def tearDown(self): self.w.close(); self.app.processEvents()
    def test_page_order_and_report_preservation(self):
        self.assertEqual(list(self.w.nav)[:2],['Home','Dashboard']); self.w.finished_scan(self.report)
        self.w.go_dashboard(); self.assertTrue(self.w.dashboard_page.isAncestorOf(self.w.tree)); self.assertFalse(self.w.home_scroll.isAncestorOf(self.w.tree))
        self.w.go_home(); self.assertIs(self.w.report,self.report); self.assertTrue(self.w.scan_button.isVisible()); self.assertFalse(self.w.tree.isVisible())
    def test_real_history_and_audit_not_counted(self):
        self.assertEqual(self.w.scan_history,[]); self.w.finished_scan(self.report); self.assertEqual(self.w.scan_history,[('Quick',2,2)])
        self.w.attach_audit_row({'name':'AIDE file integrity','status':'INFO','detail':'No changes'})
        self.assertEqual(len(self.w.scan_history),1); self.assertEqual(self.w.stack.currentIndex(),self.w.dashboard_index)
        self.w.reset_results(); self.assertEqual(len(self.w.scan_history),1); self.assertFalse(self.w.dash_export.isEnabled())
    def test_review_buttons(self):
        self.w.finished_scan(self.report); self.w.go_dashboard(); self.w.review_button.click(); self.assertEqual(self.w.tree.currentItem().text(0),'Secure Boot'); self.w.detection_button.click(); self.assertEqual(self.w.tree.currentItem().text(0),'ClamAV malware scan')
