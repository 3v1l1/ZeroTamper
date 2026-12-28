"""GUI regression tests: metric cards are presentation filters only."""
import copy, os, tempfile, unittest
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
try:
    from PySide6.QtWidgets import QApplication
    from PySide6.QtCore import QSettings, Qt
    from PySide6.QtTest import QTest
except ModuleNotFoundError:
    QApplication=None

@unittest.skipIf(QApplication is None,'PySide6 unavailable')
class MetricFilterTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app=QApplication.instance() or QApplication([])
        cls.tmp=tempfile.TemporaryDirectory()
        QSettings.setPath(QSettings.Format.IniFormat,QSettings.Scope.UserScope,cls.tmp.name)
    @classmethod
    def tearDownClass(cls): cls.tmp.cleanup()
    def setUp(self):
        from zerotamper.__main__ import Window
        self.w=Window(); self.w.go_dashboard(); self.w.show(); self.app.processEvents()
        self.report={'scan_mode':'Quick','findings':[{'name':n,'status':s,'detail':'Example evidence'} for n,s in [('Secure Boot','REVIEW'),('Rootkit screening','REVIEW'),('AIDE file integrity','NOT CHECKED'),('Listening network sockets','INFO'),('Device identity','NO CHANGE'),('ClamAV malware scan','NO FINDING')]]}
    def tearDown(self): self.w.close(); self.app.processEvents()
    def visible(self):
        return [self.w.tree.topLevelItem(i).text(0) for i in range(self.w.tree.topLevelItemCount()) if not self.w.tree.topLevelItem(i).isHidden()]
    def test_review_click_and_toggle(self):
        self.w.finished_scan(self.report); before=copy.deepcopy(self.report)
        self.w.finding_search.setText('unmatched')
        QTest.mouseClick(self.w.metric_cards['review'],Qt.MouseButton.LeftButton)
        self.assertEqual(self.visible(),['Secure Boot','Rootkit screening'])
        self.assertEqual(self.w.finding_search.text(),'')
        self.assertIn('Showing 2 of 6',self.w.results_hint.text())
        self.assertIn('Secure Boot',self.w.detail_title.text())
        self.assertTrue(self.w.metric_cards['review'].isChecked())
        self.w.metric_cards['review'].click(); self.assertEqual(len(self.visible()),6)
        self.assertEqual(self.report,before)
    def test_all_cards_and_dropdown_sync(self):
        self.w.finished_scan(self.report)
        for k,n in [('clear',2),('info',1),('unchecked',1),('detected',0)]:
            self.w.metric_cards[k].click(); self.assertEqual(len(self.visible()),n)
            self.assertEqual(sum(b.isChecked() for b in self.w.metric_cards.values()),1)
        self.assertEqual(self.w.detail_title.text(),'No matching findings')
        self.assertFalse(self.w.detail.open_button.isEnabled())
        self.w.finding_filter.setCurrentIndex(1); self.assertTrue(self.w.metric_cards['review'].isChecked())
        self.assertEqual(len(self.visible()),2)
    def test_reset_disables_cards_and_clears_filter(self):
        self.assertFalse(self.w.metric_cards['review'].isEnabled())
        self.w.finished_scan(self.report); self.w.metric_cards['review'].click()
        self.w.reset_results()
        self.assertEqual(self.w.finding_filter.currentIndex(),0)
        self.assertFalse(any(b.isEnabled() or b.isChecked() for b in self.w.metric_cards.values()))
        self.w.finished_scan(self.report); self.assertEqual(len(self.visible()),6)
