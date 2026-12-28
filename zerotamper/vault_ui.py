"""ZeroTamper Vault desktop interface."""

import json
import os
import re
import webbrowser
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication, QDialog, QFileDialog, QFrame,
    QGridLayout, QHBoxLayout, QInputDialog,
    QLineEdit, QMessageBox, QProgressBar, QProgressDialog,
    QPushButton, QVBoxLayout, QWidget,
)

from .ui_widgets import label, panel, Shield
from .dialogs import (
    PassphraseDialog,
    RestoreFolderDialog,
    restore_destination,
)
from .workers import VaultWorker
from .crypto_common import check_passphrase
from .trusted_exec import find_executable
from .vault_crypto import (
    age_command,
    checksum_file,
    folder_paths,
    generate_protected_age_identity,
    migrate_age_identity,
    protected_age_identity,
    protected_age_public,
    recipient_value,
    restore_folder,
    vault_crypt,
)


def report_suggestion(directory, encrypted):
    """Suggest a free name. The writer still enforces exclusive publication."""
    suffix = '.json.age' if encrypted else '.json'
    for index in range(1, 101):
        number = '' if index == 1 else f'-{index}'
        path = Path(directory) / f'zerotamper-report{number}{suffix}'
        if not os.path.lexists(path):
            return str(path)
    # Bound filesystem lookups even in a crowded export directory.
    from secrets import token_hex
    return str(Path(directory) / f'zerotamper-report-{token_hex(6)}{suffix}')


def vt_report_url(digest):
    if not re.fullmatch(r'[0-9a-fA-F]{64}',digest): raise ValueError('Invalid SHA-256.')
    return 'https://www.virustotal.com/gui/file/'+digest.lower()+'/detection'


class Vault(QWidget):
    def __init__(self, owner):
        super().__init__(); self.owner=owner; self.worker=None; self.identity=None; self.controls=[]; self.last_checksum=None
        self.report_progress = None
        self.setAcceptDrops(True)
        layout=QVBoxLayout(self); layout.setContentsMargins(19,15,19,12); layout.setSpacing(10)
        header=QHBoxLayout(); header.addWidget(label('WORKSPACE  /  ENCRYPTION','eyebrow')); header.addStretch(); header.addWidget(label('●  LOCAL VAULT','badge')); layout.addLayout(header)
        hero,h=panel('hero'); row=QHBoxLayout(); row.addWidget(Shield(82)); col=QVBoxLayout(); col.addWidget(label('ZERO TAMPER  /  AGE','eyebrow')); col.addWidget(label('ZeroTamper Vault','heading')); desc=label('Protect files, folders, reports and snapshots. No cloud.','muted'); desc.setWordWrap(True); col.addWidget(desc); row.addLayout(col,1); h.addLayout(row); layout.addWidget(hero)
        keys,k=panel(); k.addWidget(label('01  •  Encryption method','section'))
        self.availability=label('age: '+('available' if find_executable('age') else 'not installed')+'  •  age-keygen: '+('available' if find_executable('age-keygen') else 'not installed'),'muted'); k.addWidget(self.availability)
        mode=QHBoxLayout(); mode.setSpacing(10)
        mode.addWidget(label('Mode','muted'))
        self.mode_wrap = QFrame(); self.mode_wrap.setObjectName('segwrap')
        mw = QHBoxLayout(self.mode_wrap); mw.setContentsMargins(6,6,6,6); mw.setSpacing(6)
        self.mode_key = QPushButton('Public / private key'); self.mode_key.setObjectName('seg'); self.mode_key.setCheckable(True)
        self.mode_pass = QPushButton('Passphrase'); self.mode_pass.setObjectName('seg'); self.mode_pass.setCheckable(True)
        self.mode_key.clicked.connect(lambda: self.set_mode(0))
        self.mode_pass.clicked.connect(lambda: self.set_mode(1))
        mw.addWidget(self.mode_key, 1); mw.addWidget(self.mode_pass, 1)
        mode.addWidget(self.mode_wrap,1); k.addLayout(mode)
        self.key_panel=QWidget(); kl=QVBoxLayout(self.key_panel); kl.setContentsMargins(0,0,0,0); kl.setSpacing(6)
        kl.addWidget(label('RECIPIENT PUBLIC KEY  •  used to encrypt','eyebrow'))
        self.recipient=QLineEdit(); self.recipient.setPlaceholderText('Paste age1… or age1pq1… public key'); self.recipient.setMaxLength(8192); kl.addWidget(self.recipient)
        kl.addWidget(label('PRIVATE IDENTITY  •  used to decrypt','eyebrow'))
        self.identity_label=label('No private identity selected','muted'); self.identity_label.setWordWrap(True); kl.addWidget(self.identity_label)
        r=QHBoxLayout()
        for title,action in [('Generate keys',self.generate),('Load identity',self.load_identity),('Copy public key',self.copy_public),('Clear keys',self.clear_keys)]: r.addWidget(self.button(title,action))
        kl.addLayout(r)
        kl.addWidget(self.button('Protect existing private identity',self.protect_existing_identity))
        k.addWidget(self.key_panel)
        self.pass_hint=label('You will be asked for a passphrase for each operation. No key file needed. For new encryption, use at least 12 characters, not words.','muted'); self.pass_hint.setWordWrap(True); self.pass_hint.hide(); k.addWidget(self.pass_hint)
        self.set_mode(1 if owner.settings.value('vault/default_mode', 'Key', type=str)=='Passphrase' else 0); layout.addWidget(keys)
        actions,a=panel(); a.addWidget(label('02  •  Protect your data','section'))
        grid=QGridLayout(); grid.setSpacing(8)
        for i,(title,desc,action) in enumerate([('Encrypt file','Any regular file → .age',self.encrypt_file),('Decrypt file','Recover file or .tar.gz archive',self.decrypt_file),('Encrypt folder','Stream folder → .tar.gz.age',self.encrypt_folder),('Decrypt folder','Restore files and subfolders directly',self.decrypt_folder),('Encrypt scan report','Current report → .json.age',self.encrypt_report),('Encrypt baseline','Current snapshot → .json.age (unsigned)',self.encrypt_baseline),('Calculate / Verify SHA-256','Calculate or compare a trusted hash',self.checksum)]):
            tile,t=panel(); t.setContentsMargins(8,7,8,7); t.setSpacing(4); t.addWidget(self.button(title,action)); sub=label(desc,'muted'); sub.setWordWrap(True); t.addWidget(sub); grid.addWidget(tile,i//2,i%2,1,2 if i==6 else 1)
        a.addLayout(grid); self.drop_hint=label('↓  Drop one local file or folder here to choose an action.','muted'); self.drop_hint.setAlignment(Qt.AlignmentFlag.AlignCenter); self.drop_hint.setStyleSheet('border:1px dashed #2b5961;border-radius:10px;padding:10px;color:#8fded2;background:#0a1922;'); a.addWidget(self.drop_hint); layout.addWidget(actions)
        status,s=panel(); sr=QHBoxLayout(); sr.addWidget(label('Operation status','section')); sr.addStretch()
        self.cancel_button = QPushButton('Cancel')
        self.cancel_button.clicked.connect(self.cancel_operation)
        self.cancel_button.hide()
        sr.addWidget(self.cancel_button)
        self.copy_hash=self.button('Copy SHA-256',self.copy_checksum); self.copy_hash.setEnabled(False); sr.addWidget(self.copy_hash); self.vt_button=self.button('VirusTotal lookup',self.vt_lookup); sr.addWidget(self.vt_button); s.addLayout(sr); self.status=label('Ready. Choose an encryption method or calculate a checksum.','muted'); self.status.setWordWrap(True); s.addWidget(self.status); self.progress=QProgressBar(); self.progress.setRange(0,0); self.progress.setTextVisible(False); self.progress.hide(); s.addWidget(self.progress); layout.addWidget(status)
        note=label('Originals are never deleted. Back up private keys. Folder restore accepts regular files and directories only; uses temporary plaintext in the destination parent. Encrypted snapshots are unsigned and cannot be loaded as trusted baselines.','muted'); note.setWordWrap(True); layout.addWidget(note); layout.addStretch()
    def button(self,title,action):
        b=QPushButton(title); b.clicked.connect(action); self.controls.append(b); return b
    def set_mode(self,index):
        self.mode_index=index
        self.mode_key.setChecked(index==0)
        self.mode_pass.setChecked(index==1)
        self.mode_changed(index)

    def mode_changed(self,index):
        self.key_panel.setVisible(index==0); self.pass_hint.setVisible(index==1)
    def busy(self): return self.worker is not None and self.worker.isRunning()
    def cancel_operation(self):
        if self.busy():
            self.worker.requestInterruption()
            self.cancel_button.setEnabled(False)
            self.status.setText('Cancelling… waiting for cleanup.')

    def on_cancelled(self):
        self.status.setText('Operation cancelled.')

    def launch(self,text,task,callback=None):
        if self.busy(): return
        self.status.setStyleSheet(''); self.status.setText(text); self.progress.show()
        for b in self.controls: b.setEnabled(False)
        self.recipient.setEnabled(False); self.mode_key.setEnabled(False); self.mode_pass.setEnabled(False)
        self.worker=VaultWorker(task)
        self.worker.cancelled.connect(self.on_cancelled)
        self.cancel_button.setEnabled(True)
        self.cancel_button.show()
        # Bound Qt slots run on the GUI thread, unlike a worker-thread closure.
        self.callback=callback
        self.worker.result.connect(self.on_success); self.worker.failure.connect(self.on_failure); self.worker.finished.connect(self.enable); self.worker.start()
    def on_success(self,result):
        if self.callback: self.callback(result)
        else: self.status.setText('Complete • '+str(result))
    def on_failure(self,error): self.status.setText('Operation failed • '+error)
    def enable(self):
        self.cancel_button.hide()
        self.progress.hide(); self.recipient.setEnabled(True); self.mode_key.setEnabled(True); self.mode_pass.setEnabled(True)
        for b in self.controls: b.setEnabled(True)
        self.copy_hash.setEnabled(self.last_checksum is not None); self.callback=None
        # Drop the task closure (which might hold a passphrase).
        if self.worker is not None: self.worker.task=None
        if self.report_progress is not None:
            progress, self.report_progress = self.report_progress, None
            progress.reset()
            progress.deleteLater()
            notice = QMessageBox(self.owner)
            notice.setWindowTitle('Encrypted report')
            notice.setTextFormat(Qt.TextFormat.PlainText)
            notice.setText(self.status.text())
            notice.exec()
    def guard(self,action):
        try: return action()
        except Exception as exc: self.status.setText(str(exc)); return None
    def choose_output(self,title,suggested,pattern='All files (*)'):
        path,_=QFileDialog.getSaveFileName(self,title,str(suggested),pattern,options=QFileDialog.Option.DontConfirmOverwrite)
        return path
    def apply_identity(self, result):
        path, public = result
        self.identity = path
        self.recipient.setText(public)
        self.recipient.setCursorPosition(0)

        kind = (
            'Post-quantum hybrid'
            if public.startswith('age1pq1')
            else 'Classic X25519'
        )

        self.identity_label.setText(
            'Protected: ' + Path(path).name + ' | ' + kind
        )

        self.status.setText(
            'Encrypted private identity ready. '
            'Back up the identity and passphrase securely. '
            'Share only the public key.'
        )

    def generate(self):
        choices = [
            'Post-quantum hybrid (ML-KEM-768 + X25519)',
            'Classic X25519'
        ]

        choice, ok = QInputDialog.getItem(
            self, 'Choose encryption key type',
            'Private identity algorithm:',
            choices, 0, False
        )

        if not ok:
            return

        path = self.choose_output(
            'Save encrypted private identity',
            Path.home() / 'zerotamper-identity.age',
            'Encrypted identity (*.age)'
        )

        if not path:
            return

        password = self.identity_password(True)

        if password is None:
            return

        self.launch(
            'Generating protected private identity...',
            lambda: generate_protected_age_identity(
                path, password, classic=(choice == choices[1])
            ),
            self.apply_identity
        )

    def identity_password(self, encrypt):
        dialog = PassphraseDialog(self, encrypt)

        dialog.setWindowTitle(
            'Protect private identity'
            if encrypt else 'Unlock private identity'
        )

        dialog.action.setText(
            'Protect key' if encrypt else 'Unlock key'
        )

        try:
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return None

            return dialog.take_secret()
        finally:
            dialog.deleteLater()


    def load_identity(self):
        path, _ = QFileDialog.getOpenFileName(
            self, 'Select encrypted private identity',
            str(Path.home()),
            'Encrypted identity (*.age);;All files (*)'
        )

        if not path:
            return

        if self.guard(lambda: protected_age_identity(path)) is None:
            return

        password = self.identity_password(False)

        if password is None:
            return

        self.launch(
            'Unlocking identity and deriving public key...',
            lambda: (path, protected_age_public(path, password)),
            self.apply_identity
        )

    def protect_existing_identity(self):
        path, _ = QFileDialog.getOpenFileName(
            self, 'Select legacy unencrypted identity',
            str(Path.home()), 'All files (*)'
        )

        if not path:
            return

        target = self.choose_output(
            'Save protected private identity',
            Path(path).with_suffix('.protected.age'),
            'Encrypted identity (*.age)'
        )

        if not target:
            return

        password = self.identity_password(True)

        if password is None:
            return

        def completed(result):
            self.apply_identity(result)

            QMessageBox.information(
                self, 'Private identity protected',
                'Encrypted copy saved successfully. '
                'The original public key is preserved.\n\n'
                'The original unencrypted identity remains. '
                'Secure it separately after verifying recovery '
                'with the new protected copy.'
            )

        self.launch(
            'Protecting existing private identity...',
            lambda: migrate_age_identity(
                path, target, password
            ),
            completed
        )

    def clear_keys(self):
        self.identity=None; self.recipient.clear(); self.identity_label.setText('No private identity selected'); self.status.setText('Key selection cleared. No files deleted.')
    def copy_public(self):
        value=self.guard(lambda:recipient_value(self.recipient.text()))
        if value: QApplication.clipboard().setText(value); self.status.setText('Public key copied. Never share your private identity.')
    def credentials(self, encrypt):
        if self.mode_index == 0:
            if encrypt:
                return [
                    age_command('age'), '-e', '-r',
                    recipient_value(self.recipient.text())
                ], None

            if not self.identity:
                raise ValueError(
                    'Load the matching encrypted private identity first.'
                )

            protected_age_identity(self.identity)

            password = self.identity_password(False)

            if password is None:
                return None

            return [
                age_command('age'), '-d', '-i', self.identity
            ], password

        return self.passphrase_credentials(self, encrypt)

    def passphrase_credentials(self, parent, encrypt):
        dialog = PassphraseDialog(parent, encrypt)

        try:
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return None

            value = dialog.take_secret()
            check_passphrase(value, encrypt)

            return [
                age_command('age'), '-p' if encrypt else '-d'
            ], value
        finally:
            dialog.deleteLater()

    def encrypt_file(self):
        source,_=QFileDialog.getOpenFileName(self,'Select file to encrypt',str(Path.home()))
        if source: self.process_file(source,True)
    def decrypt_file(self):
        source,_=QFileDialog.getOpenFileName(self,'Select encrypted file',str(Path.home()),'age encrypted (*.age);;All files (*)')
        if source: self.process_file(source,False)
    def process_file(self,source,encrypt):
        if encrypt and self.identity and Path(source).resolve()==Path(self.identity).resolve():
            if QMessageBox.question(self,'Private identity selected','You selected your private key as input. Do not rely on an encrypted copy protected only by that same key. Continue?')!=QMessageBox.StandardButton.Yes: return
        suggested=source+'.age' if encrypt else source[:-4] if source.endswith('.age') else source+'.decrypted'
        if not encrypt and os.path.lexists(suggested): suggested += '.restored'
        target=self.choose_output('Save encrypted file' if encrypt else 'Save decrypted file',suggested,'age encrypted (*.age)' if encrypt else 'All files (*)')
        if not target: return
        creds=self.guard(lambda:self.credentials(encrypt))
        if creds is None: return
        args,password=creds
        self.launch('Encrypting file…' if encrypt else 'Decrypting file…',lambda:vault_crypt(args,target,source=source,password=password,encrypt=encrypt))
    def decrypt_folder(self):
        source,_=QFileDialog.getOpenFileName(self,'Select encrypted folder',str(Path.home()),'Encrypted archives (*.tar.gz.age);;age encrypted (*.age);;All files (*)')
        if source: self.process_restore_folder(source)
    def process_restore_folder(self,source):
        p=Path(source)
        name=p.name.removesuffix('.tar.gz.age') if p.name.endswith('.tar.gz.age') else p.name.removesuffix('.age')
        parent=QFileDialog.getExistingDirectory(self,'Choose where to restore the folder',str(p.parent))
        if not parent: return
        suggested=name+'-restored'; n=2
        while os.path.lexists(Path(parent)/suggested):
            suggested=name+'-restored-'+str(n); n+=1
        dialog=RestoreFolderDialog(self,parent,suggested)
        try:
            if dialog.exec()!=QDialog.DialogCode.Accepted: return
            target=self.guard(lambda:restore_destination(parent,dialog.name.text()))
            if target is None: return
        finally:
            dialog.deleteLater()
        creds=self.guard(lambda:self.credentials(False))
        if creds is None: return
        args,password=creds
        self.launch('Decrypting and restoring folder…',lambda:restore_folder(args,target,source=source,password=password))
    def encrypt_folder(self):
        source=QFileDialog.getExistingDirectory(self,'Select folder to encrypt',str(Path.home()))
        if source: self.process_folder(source)
    def process_folder(self,source):
        p=Path(source)
        target=self.choose_output('Save encrypted folder (outside source)',p.parent/(p.name+'.tar.gz.age'),'Encrypted archive (*.tar.gz.age)')
        if not target: return
        if not self.guard(lambda:folder_paths(source,target)): return
        creds=self.guard(lambda:self.credentials(True))
        if creds is None: return
        args,password=creds
        self.launch('Archiving and encrypting folder…',lambda:vault_crypt(args,target,folder=source,password=password))
    def report_credentials(self):
        prompt = QMessageBox(self.owner)
        prompt.setWindowTitle('Encrypt scan report')
        prompt.setText('How would you like to encrypt this report?')
        prompt.setInformativeText(
            'Use a passphrase to open it yourself or an age public key for a recipient. '
            'This choice applies only to this export.')
        password = prompt.addButton('Passphrase', QMessageBox.ButtonRole.AcceptRole)
        key = prompt.addButton('Public key', QMessageBox.ButtonRole.ActionRole)
        cancel = prompt.addButton(QMessageBox.StandardButton.Cancel)
        prompt.setDefaultButton(cancel)
        prompt.setEscapeButton(cancel)
        prompt.exec()
        choice = prompt.clickedButton()
        if choice is password:
            return self.passphrase_credentials(self.owner, True)
        if choice is key:
            try:
                suggested = recipient_value(self.recipient.text())
            except ValueError:
                suggested = ''
            message = ('Check the public key from Vault against your intended recipient. '
                       'Edit it here for this export only.' if suggested else
                       'Paste the verified age public key (age1… or age1pq1…).')
            value, ok = QInputDialog.getText(
                self.owner, 'Recipient public key', message, text=suggested)
            if ok:
                public = recipient_value(value)
                return [age_command('age'), '-e', '-r', public], None
        return None

    def encrypt_report(self):
        # Select a method for this export without switching pages or changing
        # the Vault identity. Never fall back to plaintext on cancellation.
        report = self.owner.report
        if self.busy():
            return
        if not report:
            message = 'Run a scan from Home before encrypting a report.'
            self.status.setText(message)
            QMessageBox.information(self.owner, 'No scan report', message)
            return
        try:
            creds = self.report_credentials()
            if creds is None or self.owner.report is not report:
                return
            directory = self.owner.report_directory()
            while True:
                target, _ = QFileDialog.getSaveFileName(
                    self.owner, 'Save encrypted scan report',
                    report_suggestion(directory, True),
                    'age encrypted (*.age)', options=QFileDialog.Option.DontConfirmOverwrite)
                if not target or self.owner.report is not report or self.busy():
                    return
                if not target.lower().endswith('.age'):
                    target += '.age'
                if not os.path.lexists(target):
                    break
                QMessageBox.warning(self.owner, 'Name already in use',
                                    'Choose a different name. The existing file will be kept.')
                if self.owner.report is not report or self.busy():
                    return
                directory = Path(target).parent
            payload = (json.dumps(report, indent=2, allow_nan=False) + '\n').encode('utf-8')
        except (ValueError, TypeError, RuntimeError, OSError) as exc:
            QMessageBox.warning(self.owner, 'Cannot encrypt report', str(exc))
            return

        args, password = creds
        progress = QProgressDialog('Encrypting report…', 'Cancel', 0, 0, self.owner)
        progress.setWindowTitle('Export report')
        progress.setWindowModality(Qt.WindowModality.WindowModal)
        progress.setMinimumDuration(0)
        progress.canceled.connect(self.cancel_operation)
        self.report_progress = progress
        self.launch('Encrypting report…',
                    lambda: vault_crypt(args, target, payload=payload, password=password))
        progress.show()

    def encrypt_baseline(self):
        report=self.owner.report
        if report is None: self.status.setText('Run a device scan first.'); return
        if report.get('cancelled') is True:
            self.status.setText('A cancelled scan cannot provide a baseline. Run a new scan first.')
            return
        if QMessageBox.question(self,'Unsigned baseline','Only create a baseline from a device you independently trust. Encryption does not verify its authenticity. Continue?') != QMessageBox.StandardButton.Yes: return
        name='zerotamper-baseline.json.age'
        target=self.choose_output('Save encrypted baseline',Path.home()/name,'age encrypted (*.age)')
        if not target: return
        creds=self.guard(lambda:self.credentials(True))
        if creds is None: return
        args,password=creds
        try:
            payload=(json.dumps(report['snapshot'],indent=2,allow_nan=False)+'\n').encode('utf-8')
        except (ValueError, TypeError) as exc:
            self.status.setText('Cannot serialize report: ' + str(exc))
            return
        self.launch('Encrypting JSON directly from memory…',lambda:vault_crypt(args,target,payload=payload,password=password))
    def checksum(self):
        source,_=QFileDialog.getOpenFileName(self,'Choose file for SHA-256',str(Path.home()))
        if source: self.process_checksum(source)
    def process_checksum(self,source):
        expected,ok=QInputDialog.getText(self,'SHA-256 verification','Paste a trusted SHA-256 (optional; leave blank to calculate):')
        if not ok: return
        self.last_checksum=None; self.copy_hash.setEnabled(False)
        self.launch('Calculating SHA-256…',lambda:checksum_file(source,expected),self.show_checksum)
    def show_checksum(self,result):
        digest,matches=result; self.last_checksum=digest
        title='SHA-256 match' if matches is True else 'SHA-256 MISMATCH' if matches is False else 'SHA-256 calculated (not verified)'
        self.status.setStyleSheet('color: '+('#61dfc4' if matches is True else '#fb8495' if matches is False else '#9db8c5')+';')
        self.status.setText(title+'\n'+digest+'\nA checksum match is only as trustworthy as its reference.')
    def vt_lookup(self):
        if self.busy(): return
        if not self.owner.online_lookup_allowed():
            self.status.setText('Online lookup disabled in Settings. Local checks remain available.'); return
        source,_=QFileDialog.getOpenFileName(self,'Choose a non-sensitive file for VirusTotal',str(Path.home()))
        if not source: return
        self.launch('Calculating SHA-256 locally…',lambda:checksum_file(source),self.vt_confirm)
    def vt_confirm(self,result):
        digest,_=result; self.last_checksum=digest
        if not self.owner.online_lookup_allowed():
            self.status.setText('Online lookup disabled in Settings. SHA-256 calculated locally.'); return
        self.status.setText('SHA-256 calculated locally • '+digest)
        prompt=('Open the existing VirusTotal report in your browser? Only the SHA-256 is sent by this action, not the file contents. '
                'VirusTotal may record or share queried indicators; your browser also exposes normal connection metadata. '
                'Do not look up private documents, keys or confidential files. An unknown hash is not a clean verdict.\n\nSHA-256: '+digest)
        if QMessageBox.question(self,'Optional online lookup',prompt,QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)==QMessageBox.StandardButton.Yes:
            try:
                opened=webbrowser.open(vt_report_url(digest))
                self.status.setText('Browser requested • VirusTotal results are not imported into ZeroTamper.' if opened else 'Could not open browser. Copy the SHA-256 and look it up manually.')
            except Exception:
                self.status.setText('Could not open browser. Copy the SHA-256 and look it up manually.')
    def copy_checksum(self):
        if self.last_checksum: QApplication.clipboard().setText(self.last_checksum); self.status.setText('SHA-256 copied • '+self.last_checksum)
    def dragEnterEvent(self,event):
        urls=event.mimeData().urls()
        if not self.busy() and len(urls)==1 and urls[0].isLocalFile(): event.acceptProposedAction()
        else: event.ignore()
    def dropEvent(self,event):
        urls=event.mimeData().urls()
        if self.busy() or len(urls)!=1 or not urls[0].isLocalFile(): event.ignore(); return
        path=urls[0].toLocalFile(); p=Path(path)
        if not (p.is_dir() or p.is_file()): event.ignore(); return
        event.acceptProposedAction()
        if p.is_dir(): self.process_folder(path); return
        choices=['Decrypt folder','Decrypt file','Encrypt file','SHA-256 checksum'] if path.endswith('.tar.gz.age') else ['Decrypt file','Decrypt folder','Encrypt file','SHA-256 checksum'] if path.endswith('.age') else ['Encrypt file','SHA-256 checksum','Decrypt file']
        action,ok=QInputDialog.getItem(self,'Dropped file','Choose an action:',choices,0,False)
        if not ok: return
        if action=='SHA-256 checksum': self.process_checksum(path)
        elif action=='Decrypt folder': self.process_restore_folder(path)
        else: self.process_file(path,action=='Encrypt file')
