"""Privacy and consent checks for scan report export."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from zerotamper import window as ui


class ReportExport(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / 'report.json'
        self.win = Mock()
        self.win.report = {'snapshot': {'identity': 'sensitive-value'}, 'findings': ['sample']}
        self.win.report_directory.return_value = self.path.parent
        self.win.vault.busy.return_value = False
        boxes = patch.object(ui, 'QMessageBox')
        files = patch.object(ui, 'QFileDialog')
        self.box = boxes.start()
        self.addCleanup(boxes.stop)
        self.save = files.start().getSaveFileName
        self.addCleanup(files.stop)
        self.save.return_value = (str(self.path), 'JSON')
        self.dialog = self.box.return_value
        self.encrypt, self.plain, self.cancel = object(), object(), object()
        self.dialog.addButton.side_effect = [self.encrypt, self.plain, self.cancel]

    def choose(self, button):
        self.dialog.clickedButton.return_value = button
        ui.Window.export_report(self.win)

    def no_plain(self):
        self.save.assert_not_called()
        self.assertFalse(self.path.exists())

    def test_disclosure(self):
        self.choose(self.cancel)
        self.dialog.exec.assert_called_once()
        info = self.dialog.setInformativeText.call_args.args[0].lower()
        for term in ('machine id hash', 'usernames', 'file paths', 'login history',
                     'listening addresses', 'unencrypted json'):
            self.assertIn(term, info)
        self.assertNotIn('sensitive-value', info)
        buttons = self.dialog.addButton.call_args_list
        self.assertIn('Encrypt', buttons[0].args[0])
        self.assertIn('unencrypted', buttons[1].args[0])
        self.assertEqual(buttons[2].args[0], self.box.StandardButton.Cancel)

    def test_cancel_default_and_escape(self):
        self.choose(self.cancel)
        self.dialog.setDefaultButton.assert_called_once_with(self.cancel)
        self.dialog.setEscapeButton.assert_called_once_with(self.cancel)
        self.no_plain()
        self.win.vault.encrypt_report.assert_not_called()

    def test_close(self):
        self.choose(None)
        self.no_plain()
        self.win.go_vault.assert_not_called()

    def test_no_scan(self):
        self.win.report = None
        self.choose(self.plain)
        self.box.assert_not_called()
        self.no_plain()

    def test_encryption_or_cancel_in_vault_never_falls_back(self):
        self.win.vault.encrypt_report.return_value = None
        self.choose(self.encrypt)
        self.win.go_vault.assert_not_called()
        self.win.vault.encrypt_report.assert_called_once_with()
        self.win.vault.encrypt_baseline.assert_not_called()
        self.no_plain()

    def test_busy_vault(self):
        self.win.vault.busy.return_value = True
        self.choose(self.encrypt)
        self.win.vault.encrypt_report.assert_not_called()
        self.box.information.assert_called_once()
        self.no_plain()

    def test_explicit_plain_json(self):
        self.choose(self.plain)
        self.assertEqual(json.loads(self.path.read_bytes()), self.win.report)
        self.win.go_vault.assert_not_called()

    def test_nonfinite_report_rejected(self):
        self.win.report['bad'] = float('nan')
        self.choose(self.plain)
        self.assertFalse(self.path.exists())
        self.box.warning.assert_called_once()

    def test_existing_destination(self):
        self.path.write_bytes(b'keep')
        self.choose(self.plain)
        self.assertEqual(self.path.read_bytes(), b'keep')
        self.box.warning.assert_called_once()

    def test_cancel_save(self):
        self.save.return_value = ('', '')
        self.choose(self.plain)
        self.assertFalse(self.path.exists())
        self.box.warning.assert_not_called()

    def test_new_scan_during_consent(self):
        self.dialog.exec.side_effect = lambda: setattr(self.win, 'report', {'new': True})
        self.choose(self.encrypt)
        self.win.vault.encrypt_report.assert_not_called()
        self.no_plain()

    def test_new_scan_during_save(self):
        def change(*args, **kwargs):
            self.win.report = {'new': True}
            return str(self.path), ''
        self.save.side_effect = change
        self.choose(self.plain)
        self.assertFalse(self.path.exists())
