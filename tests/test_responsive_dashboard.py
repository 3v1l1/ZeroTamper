"""Offscreen checks of compact/expanded Home layouts; no real audit runs."""
import os
import tempfile
import unittest
from unittest.mock import patch
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
try:
    from PySide6.QtCore import QPoint, QSettings
    from PySide6.QtWidgets import QApplication, QDialog
except ModuleNotFoundError:
    QApplication = None

@unittest.skipIf(QApplication is None, 'PySide6 unavailable')
class ResponsiveDashboardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])
        cls.tmp=tempfile.TemporaryDirectory()
        QSettings.setPath(QSettings.Format.IniFormat,QSettings.Scope.UserScope,cls.tmp.name)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def setUp(self):
        from zerotamper.__main__ import Window
        self.w=Window(); self.w.resize(1240,780); self.w.go_dashboard(); self.w.show(); self.app.processEvents()
    def tearDown(self): self.w.close(); self.app.processEvents()
    def test_compact_and_expanded_preserve_results(self):
        report={'findings':[{'name':'Secure Boot','status':'REVIEW','detail':'SecureBoot disabled'}, {'name':'AIDE file integrity','status':'NOT CHECKED','detail':'Not run'}]}
        self.w.finished_scan(report); self.app.processEvents()
        self.assertTrue(self.w._compact_home)
        self.assertTrue(self.w.overview.isVisible()); self.assertTrue(self.w.history_chart.isVisible()); self.assertTrue(self.w.chart_button.isVisible())
        self.assertIn('1 of 2',self.w.compact_coverage.text())
        self.w.resize(1600,1000); self.app.processEvents()
        self.assertFalse(self.w._compact_home); self.assertTrue(self.w.overview.isVisible())
        self.assertFalse(self.w.compact_overview.isVisible()); self.assertEqual(self.w.overview.bar.value(),50)
        self.assertIs(self.w.report,report)
        self.w.resize(1240,780); self.app.processEvents()
        self.assertTrue(self.w._compact_home); self.assertEqual(self.w.tree.topLevelItemCount(),2)
        self.assertTrue(self.w.overview.isVisible()); self.assertTrue(self.w.history_chart.isVisible())
        self.assertIn('SecureBoot disabled',self.w.detail.raw_full)
    def test_compact_evidence_and_footer_in_view(self):
        self.w.finished_scan({'findings':[{'name':'Secure Boot','status':'REVIEW','detail':'SecureBoot disabled'}]}); self.app.processEvents()
        viewport=self.w.dashboard_scroll.viewport()
        self.w.dashboard_scroll.verticalScrollBar().setValue(0); self.app.processEvents()
        button=self.w.detail.open_button
        self.w.dashboard_scroll.ensureWidgetVisible(button); self.app.processEvents()
        top=button.mapTo(viewport,QPoint(0,0))
        self.assertTrue(viewport.rect().contains(top+QPoint(button.width()-1,button.height()-1)))
        self.assertTrue(self.w.dash_export.isVisible())
        self.w.go_home(); self.assertTrue(self.w.home_footer.isVisible())
    def test_chart_dialog_uses_report(self):
        self.w.finished_scan({'findings':[{'name':'Secure Boot','status':'REVIEW','detail':'SecureBoot disabled'}]})
        from zerotamper.dashboard import Overview
        def inspect(dialog):
            overview=dialog.findChild(Overview)
            self.assertIsNotNone(overview); self.assertEqual(overview.bar.value(),100)
            return QDialog.DialogCode.Accepted
        with patch.object(QDialog,'exec',inspect): self.w.chart_button.click()
    def test_reset_and_custom_targets(self):
        self.w.reset_results(); self.assertEqual(self.w.compact_coverage.text(),'No current results')
        self.w.go_home(); self.w.set_scan_mode('Custom'); self.app.processEvents()
        self.assertTrue(self.w.pick_file.isVisible()); self.assertTrue(self.w.pick_folder.isVisible())
        self.assertIsNone(self.w.worker)
