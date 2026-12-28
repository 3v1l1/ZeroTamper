"""Exercise the report workflow without creating keys or using live files."""
from pathlib import Path
import json
import unittest
from unittest.mock import Mock, patch
from zerotamper import vault_ui as ui


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.v = Mock()
        self.v.recipient.text.return_value = ''
        self.v.owner.report = {'app_version':'0.9.0rc15','findings':[{'status':'INFO'}]}
        self.v.owner.report_directory.return_value = Path('/example')
        self.v.busy.return_value = False
        self.v.report_credentials.side_effect = lambda: ui.Vault.report_credentials(self.v)
        self.v.passphrase_credentials.side_effect = lambda *a: ui.Vault.passphrase_credentials(self.v,*a)
        self.box = self.mock('QMessageBox')
        self.prompt = self.box.return_value
        self.phrase, self.key, self.cancel = object(), object(), object()
        self.prompt.addButton.side_effect = [self.phrase, self.key, self.cancel]
        self.prompt.clickedButton.return_value = self.phrase
        self.dialog = self.mock('PassphraseDialog').return_value
        self.dialog.exec.return_value = ui.QDialog.DialogCode.Accepted
        self.dialog.take_secret.return_value = 'only for testing'
        self.entry = self.mock('QInputDialog').getText
        self.save = self.mock('QFileDialog').getSaveFileName
        self.save.return_value = ('/example/test', '')
        self.mock('QProgressDialog')
        self.mock('age_command').return_value = '/usr/bin/age'
        self.crypt = self.mock('vault_crypt')

    def mock(self, name):
        p = patch.object(ui,name)
        self.addCleanup(p.stop)
        return p.start()

    def export(self):
        ui.Vault.encrypt_report(self.v)
        self.v.set_mode.assert_not_called()
        self.v.owner.go_vault.assert_not_called()

    def test_phrase(self):
        self.export()
        self.dialog.take_secret.assert_called_once()
        self.entry.assert_not_called()
        self.v.launch.call_args.args[1]()
        args,kw=self.crypt.call_args
        self.assertEqual(args,(['/usr/bin/age','-p'],'/example/test.age'))
        self.assertEqual(kw['password'],'only for testing')
        self.assertEqual(json.loads(kw['payload']),self.v.owner.report)
        self.assertNotIn(b'only for testing',kw['payload'])

    def test_recipient(self):
        key='age1'+'a'*58
        self.prompt.clickedButton.return_value=self.key
        self.entry.return_value=(key, True)
        self.export()
        self.dialog.exec.assert_not_called()
        self.v.launch.call_args.args[1]()
        self.assertEqual(self.crypt.call_args.args[0],['/usr/bin/age','-e','-r',key])
        self.assertIsNone(self.crypt.call_args.kwargs['password'])

    def test_cancel_method(self):
        self.prompt.clickedButton.return_value=self.cancel
        self.export()
        self.prompt.setDefaultButton.assert_called_once_with(self.cancel)
        self.prompt.setEscapeButton.assert_called_once_with(self.cancel)
        self.save.assert_not_called()
        self.v.launch.assert_not_called()

    def test_cancel_password(self):
        self.dialog.exec.return_value=ui.QDialog.DialogCode.Rejected
        self.export()
        self.save.assert_not_called()
        self.v.launch.assert_not_called()

    def test_cancel_key(self):
        self.prompt.clickedButton.return_value=self.key
        self.entry.return_value=('',False)
        self.export()
        self.save.assert_not_called()
        self.v.launch.assert_not_called()

    def test_invalid_key(self):
        self.prompt.clickedButton.return_value=self.key
        self.entry.return_value=('invalid',True)
        self.export()
        self.box.warning.assert_called_once()
        self.save.assert_not_called()
        self.v.launch.assert_not_called()

    def test_cancel_target(self):
        self.save.return_value=('','')
        self.export()
        self.v.launch.assert_not_called()

    def test_report_replaced(self):
        def replace(*args, **kwargs):
            self.v.owner.report={'findings':[]}
            return '/example/test.age',''
        self.save.side_effect=replace
        self.export()
        self.v.launch.assert_not_called()

    def test_reject_nonfinite(self):
        self.v.owner.report['invalid']=float('nan')
        self.export()
        self.box.warning.assert_called_once()
        self.v.launch.assert_not_called()


    def test_empty_vault_feedback(self):
        self.v.owner.report = None
        self.export()
        self.box.information.assert_called_once()
        self.assertIn('Run a scan',self.v.status.setText.call_args.args[0])
        self.v.report_credentials.assert_not_called()
        self.v.launch.assert_not_called()

    def test_edit_prefilled_public_key(self):
        original='age1'+'a'*58
        edited='age1'+'c'*58
        self.v.recipient.text.return_value=original
        self.prompt.clickedButton.return_value=self.key
        self.entry.return_value=(edited, True)
        self.export()
        self.assertEqual(self.entry.call_args.kwargs['text'],original)
        self.v.launch.call_args.args[1]()
        self.assertEqual(self.crypt.call_args.args[0][-1],edited)
        self.v.recipient.setText.assert_not_called()

    def test_cancel_prefilled_key(self):
        self.v.recipient.text.return_value='age1'+'a'*58
        self.prompt.clickedButton.return_value=self.key
        self.entry.return_value=(self.v.recipient.text(),False)
        self.export()
        self.v.launch.assert_not_called()
        self.save.assert_not_called()

    def test_unusable_vault_text_is_not_suggested(self):
        self.v.recipient.text.return_value='invalid'
        self.prompt.clickedButton.return_value=self.key
        self.entry.return_value=('',False)
        self.export()
        self.assertEqual(self.entry.call_args.kwargs['text'],'')
        self.v.launch.assert_not_called()

    def test_existing_after_auto_extension(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            self.v.owner.report_directory.return_value=root
            existing=root/'zerotamper-report.json.age'
            existing.write_bytes(b'keep')
            self.save.side_effect=[(str(existing.with_suffix('')),''),(str(root/'next.age'),'')]
            self.export()
            self.assertEqual(self.save.call_args.args[2],str(root/'zerotamper-report-2.json.age'))
            self.box.warning.assert_called_once()
            self.v.report_credentials.assert_called_once()
            self.v.launch.call_args.args[1]()
            self.assertEqual(self.crypt.call_args.args[1],str(root/'next.age'))
            self.assertEqual(existing.read_bytes(),b'keep')

    def test_cancel_after_collision(self):
        self.save.side_effect=[(__file__+'.age',''),('','')]
        with patch.object(ui.os.path,'lexists',side_effect=[False,True,False]):
            self.export()
        self.v.launch.assert_not_called()
        self.v.report_credentials.assert_called_once()

    def test_broken_link_and_plain_suggestions(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'zerotamper-report.json').symlink_to(root/'absent')
            (root/'zerotamper-report-2.json').touch()
            self.assertEqual(ui.report_suggestion(root,False),str(root/'zerotamper-report-3.json'))
            self.assertEqual(ui.report_suggestion(root,True),str(root/'zerotamper-report.json.age'))

    def test_installed_age_public_export(self):
        import subprocess, tempfile
        from zerotamper.vault_crypto import age_public
        for name in ('age','age-keygen'):
            if not ui.find_executable(name):
                self.skipTest('Trusted age tools unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            identity=Path(tmp)/'test.key'
            dest=Path(tmp)/'report.json.age'
            subprocess.run([ui.find_executable('age-keygen'),'-o',str(identity)],
                           check=True,timeout=30,capture_output=True)
            identity.chmod(0o600)
            public=age_public(identity)
            self.v.recipient.text.return_value=public
            self.prompt.clickedButton.return_value=self.key
            self.entry.side_effect=lambda *a,**kw:(kw['text'],True)
            self.save.return_value=(str(dest),'')
            from zerotamper import vault_crypto
            with patch.object(ui,'age_command',vault_crypto.age_command), patch.object(ui,'vault_crypt',vault_crypto.vault_crypt):
                self.export()
                self.v.launch.call_args.args[1]()
            result=subprocess.run([ui.find_executable('age'),'-d','-i',str(identity),str(dest)],
                                  check=True,timeout=30,capture_output=True)
            self.assertEqual(json.loads(result.stdout),self.v.owner.report)
            self.assertEqual(set(Path(tmp).iterdir()),{identity,dest})


class DesktopFlow(unittest.TestCase):
    """Drive real controls offscreen, using only a synthetic report."""
    def test_dashboard_passphrase_export(self):
        self.exercise(False)

    def test_installed_age_roundtrip(self):
        if not ui.find_executable('age'):
            self.skipTest('Trusted age executable unavailable')
        self.exercise(True)

    def exercise(self, live):
        from contextlib import nullcontext
        from zerotamper.window import Window
        from PySide6.QtWidgets import QApplication, QWidget
        import secrets
        import tempfile
        import time
        app = QApplication.instance() or QApplication([])
        owner = QWidget()
        owner.settings = Mock()
        owner.settings.value.return_value = 'Key'
        owner.report = {'app_version':'0.9.0rc15','scan_mode':'Quick','findings':[]}
        owner.vault = ui.Vault(owner)
        secret = secrets.token_urlsafe(24)
        steps = []
        def click(box):
            name=box.windowTitle()
            steps.append(name)
            label={'Export scan report':'Encrypt report (.age)',
                   'Encrypt scan report':'Passphrase'}.get(name)
            if label:
                next(b for b in box.buttons() if b.text().replace('&','') == label).click()
            return 0
        def enter(dialog):
            steps.append('Credentials')
            dialog.secret.setText(secret)
            dialog.confirm.setText(secret)
            dialog.accept()
            return dialog.result()
        def save(*args,**kwargs):
            steps.append('Save')
            return str(dest),''
        with tempfile.TemporaryDirectory() as tmp:
            dest=Path(tmp)/'check.json.age'
            owner.report_directory=lambda:Path(tmp)
            command = nullcontext() if live else patch.object(ui, 'age_command',return_value='/usr/bin/age')
            crypto = nullcontext() if live else patch.object(ui, 'vault_crypt',return_value=str(dest))
            with (patch.object(ui.QMessageBox,'exec',click),
                  patch.object(ui.PassphraseDialog,'exec',enter),
                  patch.object(ui.QFileDialog,'getSaveFileName',save),
                  command, crypto as encrypt):
                Window.export_report(owner)
                worker=owner.vault.worker
                self.assertIsNotNone(worker)
                if not worker.wait(60000):
                    worker.requestInterruption()
                    worker.wait()
                    self.fail('Timed out waiting for report export')
                deadline=time.monotonic()+3
                while owner.vault.report_progress is not None and time.monotonic()<deadline:
                    app.processEvents()
                self.assertEqual(steps,['Export scan report','Encrypt scan report','Credentials','Save','Encrypted report'])
                self.assertEqual(owner.vault.mode_index,0)
                self.assertIsNone(worker.task)
                self.assertIn('Complete',owner.vault.status.text())
                if live:
                    self.assertEqual(list(Path(tmp).iterdir()),[dest])
                    restored=Path(tmp)/'restored.json'
                    ui.vault_crypt([ui.age_command('age'),'-d'],restored,source=dest,
                                   password=secret,encrypt=False)
                    self.assertEqual(json.loads(restored.read_bytes()),owner.report)
                else:
                    self.assertEqual(json.loads(encrypt.call_args.kwargs['payload']),owner.report)
                    self.assertEqual(encrypt.call_args.kwargs['password'],secret)
                    self.assertEqual(list(Path(tmp).iterdir()),[])
        owner.vault.close()
        owner.close()
