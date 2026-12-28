import unittest
from zerotamper.dashboard_model import beginner_view, review_overview, BEGINNER_GUIDES
class BeginnerTests(unittest.TestCase):
    def test_all_guides(self):
        self.assertEqual(len(BEGINNER_GUIDES),16)
        self.assertIn('Package integrity', BEGINNER_GUIDES)
        self.assertIn(
            'Administrator protected integrity',
            BEGINNER_GUIDES
        )
        for name in BEGINNER_GUIDES:
            v=beginner_view({'name':name,'status':'NOT CHECKED'})
            self.assertIn('no security conclusion',v['verdict'])
            self.assertTrue(v['action'])
    def test_review_not_infection(self):
        v=beginner_view({'name':'Secure Boot','status':'REVIEW','detail':'SecureBoot disabled'})
        self.assertIn('disabled',v['summary']); self.assertIn('not',v['verdict']); self.assertIn('before changing firmware',v['action'])
    def test_priority(self):
        self.assertIn('detection',review_overview([{'status':'REVIEW'},{'status':'DETECTED'}]))
        self.assertIn('no verdict',review_overview([{'status':'NOT CHECKED'}]))
    def test_aide_preserves_paths(self):
        v=beginner_view({'name':'AIDE file integrity','status':'REVIEW','aide':{'counts':{'changed':1},'sample_paths':{'changed':['/lab/test.txt']}}})
        self.assertIn('Changed: /lab/test.txt',v['evidence']); self.assertIn('Keep the original reference',v['action'])
    def test_empty(self):
        self.assertIn('Run a scan',review_overview([]))

    def test_render_contract_for_all_checks_and_statuses(self):
        from zerotamper.dashboard_model import STATUS_HELP
        for name in BEGINNER_GUIDES:
            for status in STATUS_HELP:
                with self.subTest(name=name,status=status):
                    v=beginner_view({'name':name,'status':status,'detail':'sample evidence'})
                    for key in ('summary','verdict','action','meaning'):
                        self.assertIsInstance(v[key],str); self.assertTrue(v[key])
                    for key in ('stats','evidence'):
                        self.assertIsInstance(v[key],list)

    def test_secure_boot_render_without_qt(self):
        # Exercise the real render method's data contract without a Qt install.
        import ast
        from pathlib import Path
        from types import SimpleNamespace
        from zerotamper.dashboard_model import finding_view
        from unittest.mock import Mock
        tree=ast.parse((Path(__file__).resolve().parents[1]/'zerotamper/dashboard.py').read_text())
        cls=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name=='FindingPanel')
        method=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='show_finding')
        env={'finding_view':finding_view,'beginner_view':beginner_view}
        exec(compile(ast.Module(body=[method],type_ignores=[]),'<render contract>','exec'),env)
        panel=SimpleNamespace(technical=False,mode_button=Mock(),open_button=Mock(),_reset=Mock(),section=Mock(),layout=Mock(),scroll=Mock())
        row={'name':'Secure Boot','status':'REVIEW','detail':'SecureBoot disabled'}
        env['show_finding'](panel,row,'Boot state')
        sections=dict(c.args for c in panel.section.call_args_list)
        self.assertIn('disabled',sections['What happened?'])
        self.assertIn('not',sections['Should I worry?'])
        self.assertIn('before changing firmware',sections['What should I do next?'])
        panel.open_button.setEnabled.assert_called_with(True)
        panel.technical=True; panel.section.reset_mock()
        env['show_finding'](panel,row,'Boot state')
        self.assertIn('Summary',dict(c.args for c in panel.section.call_args_list))

import os, tempfile
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
try:
    from PySide6.QtWidgets import QApplication,QLabel
    from PySide6.QtCore import QSettings
except ModuleNotFoundError:
    QApplication=None

@unittest.skipIf(QApplication is None,'PySide6 unavailable')
class BeginnerGuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])
        cls.tmp=tempfile.TemporaryDirectory(); QSettings.setPath(QSettings.Format.IniFormat,QSettings.Scope.UserScope,cls.tmp.name)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def test_simple_and_technical_render_and_review_state(self):
        from zerotamper.__main__ import Window
        w=Window()
        try:
            w.show(); w.go_dashboard(); self.app.processEvents()
            self.assertFalse(w.dash_priority.isEnabled())
            report={'scan_mode':'Quick','findings':[{'name':'Secure Boot','status':'REVIEW','detail':'SecureBoot disabled'}]}
            w.finished_scan(report); self.app.processEvents()
            self.assertTrue(w.dash_priority.isEnabled()); self.assertIn('attention',w.dash_guide.text())
            w.dash_priority.click(); self.app.processEvents()
            texts=[x.text() for x in w.detail.body.findChildren(QLabel) if x.isVisible()]
            self.assertIn('What happened?',texts); self.assertIn('What should I do next?',texts)
            self.assertTrue(w.detail.open_button.isEnabled())
            w.detail.mode_button.click(); self.app.processEvents()
            self.assertIn('Summary',[x.text() for x in w.detail.body.findChildren(QLabel) if x.isVisible()])
            w.detail.mode_button.click(); self.app.processEvents()
            self.assertIn('What happened?',[x.text() for x in w.detail.body.findChildren(QLabel) if x.isVisible()])
            self.assertIs(w.report,report)
            w.reset_results(); self.assertFalse(w.dash_priority.isEnabled())
        finally: w.close(); self.app.processEvents()
