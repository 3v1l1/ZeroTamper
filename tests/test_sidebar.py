"""Offscreen GUI regression tests; no real scan, network or admin action."""
import os
import tempfile
import unittest
from unittest.mock import patch
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
try:
    from PySide6.QtCore import QSettings
    from PySide6.QtWidgets import QApplication
except ModuleNotFoundError:
    QApplication = None

@unittest.skipIf(QApplication is None, 'PySide6 unavailable')
class SidebarTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.tmp = tempfile.TemporaryDirectory()
        QSettings.setPath(QSettings.Format.IniFormat, QSettings.Scope.UserScope, cls.tmp.name)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def setUp(self):
        from zerotamper.__main__ import Window
        self.window = Window(); self.window.settings.clear(); self.window.settings.sync()
        self.window.set_scan_mode('Quick')
    def tearDown(self): self.window.close()
    def test_navigation(self):
        self.assertNotIn('Scan',self.window.nav)
        for name,index in [('Dashboard',3),('Settings',2),('Vault',1),('Home',0)]:
            self.window.nav[name].click()
            self.assertEqual(self.window.stack.currentIndex(),index)
            self.assertTrue(self.window.nav[name].isChecked())
        self.assertIsNone(self.window.worker)
    def test_settings_checkbox_visibility_and_input(self):
        from PySide6.QtCore import Qt, QPoint
        from PySide6.QtTest import QTest

        def indicator_colors(box):
            image = box.grab().toImage()
            scale = image.devicePixelRatio()
            return {image.pixelColor(x, y).name()
                    for x in range(round(20 * scale)) for y in range(image.height())}

        w = self.window
        w.nav['Settings'].click()
        for box in (w.pref_extended, w.pref_online):
            with self.subTest(label=box.text()):
                box.setChecked(False)
                self.assertTrue(indicator_colors(box) & {'#91b8c5', '#f3ffff'})
                QTest.keyClick(box, Qt.Key.Key_Space)
                self.assertTrue(box.isChecked())
                self.assertTrue({'#45e5be', '#04251e'} <= indicator_colors(box))
                QTest.mouseClick(box, Qt.MouseButton.LeftButton, pos=QPoint(36, box.height() // 2))
                self.assertFalse(box.isChecked())

    def test_extended_scan_preferences(self):
        w = self.window
        w.nav['Settings'].click()
        self.assertFalse(w.pref_extended.isChecked())
        for minutes in (480, 720):
            w.pref_deep.setCurrentIndex(w.pref_deep.findData(minutes))
            w.pref_extended.setChecked(True)
            w.save_preferences()
            w.reset_preferences_form()
            self.assertFalse(w.pref_extended.isChecked())
            w.show_settings()
            self.assertTrue(w.pref_extended.isChecked())
            self.assertEqual(w.pref_deep.currentData(), minutes)
        w.set_scan_mode('Deep')
        self.assertIn('extended file limits', w.scope_label.text())
        w.reset_preferences_form()
        w.save_preferences()
        self.assertFalse(w.saved_extended_files())
        self.assertNotIn('extended file limits', w.scope_label.text())

    def test_deep_budget(self):
        self.window.nav['Settings'].click()
        box = self.window.pref_deep
        self.assertEqual(box.currentData(), 120)
        box.setCurrentIndex(box.findData(60))
        self.window.save_preferences()
        self.assertEqual(self.window.saved_deep_minutes(), 60)
        self.window.reset_preferences_form()
        self.assertEqual(box.currentData(), 120)
        self.assertEqual(self.window.saved_deep_minutes(), 60)

    def test_preferences_persist(self):
        from zerotamper.__main__ import Window
        self.window.nav['Settings'].click()
        self.window.pref_scan.setCurrentText('Deep'); self.window.pref_vault.setCurrentIndex(1)
        self.window.pref_online.setChecked(False); self.window.pref_folder.setText(self.tmp.name)
        self.window.save_preferences()
        other=Window()
        try:
            self.assertEqual(other.scan_mode,'Deep'); self.assertEqual(other.vault.mode_index,1)
            self.assertFalse(other.online_lookup_allowed()); self.assertEqual(str(other.report_directory()),self.tmp.name)
            self.assertIsNone(other.worker)
        finally: other.close()
    def test_disabled_lookup_blocks_both_entries(self):
        self.window.settings.setValue('privacy/allow_virustotal',False)
        with patch('zerotamper.__main__.QFileDialog.getOpenFileName') as choose, patch('zerotamper.__main__.webbrowser.open') as browser:
            self.window.vault.vt_lookup(); self.window.go_threat_intel(); self.window.vault.vt_confirm(('0'*64,None))
            choose.assert_not_called(); browser.assert_not_called()
    def test_report_folder_used(self):
        # ZT-17: simulate explicit JSON consent only in this folder test.
        from unittest.mock import patch as _zt_patch
        _zt_prompt = _zt_patch('zerotamper.window.QMessageBox')
        _zt_dialog = _zt_prompt.start().return_value
        self.addCleanup(_zt_prompt.stop)
        _zt_plain = object()
        _zt_dialog.addButton.side_effect = lambda label, *args: (
            _zt_plain if label == 'Export unencrypted JSON' else object()
        )
        _zt_dialog.clickedButton.return_value = _zt_plain
        self.window.settings.setValue('reports/directory',self.tmp.name); self.window.report={"findings":[]}
        with patch('zerotamper.__main__.QFileDialog.getSaveFileName',return_value=('','')) as save:
            self.window.export_report()
        self.assertEqual(save.call_args.args[2],os.path.join(self.tmp.name,'zerotamper-report.json'))
    def test_reset_requires_save(self):
        self.window.settings.setValue('privacy/allow_virustotal',False); self.window.show_settings(); self.window.reset_preferences_form()
        self.assertFalse(self.window.online_lookup_allowed()); self.window.save_preferences(); self.assertTrue(self.window.online_lookup_allowed())

    def test_home_actions_stay_visible_at_small_window_size(self):
        from PySide6.QtCore import QPoint
        self.window.resize(960,720)
        self.window.show(); self.app.processEvents()
        footer=self.window.home_footer
        scroll=self.window.home_scroll
        self.assertFalse(scroll.isAncestorOf(footer))
        for position in (0,scroll.verticalScrollBar().maximum()):
            scroll.verticalScrollBar().setValue(position); self.app.processEvents()
            for button in (self.window.load,self.window.save,self.window.export):
                self.assertTrue(footer.isAncestorOf(button))
                self.assertTrue(button.isVisible())
                top=button.mapTo(self.window,QPoint(0,0))
                self.assertTrue(self.window.rect().contains(top))
                self.assertTrue(self.window.rect().contains(top+QPoint(button.width()-1,button.height()-1)))
        self.window.go_vault(); self.assertFalse(footer.isVisible())
        self.window.go_home(); self.app.processEvents(); self.assertTrue(footer.isVisible())
