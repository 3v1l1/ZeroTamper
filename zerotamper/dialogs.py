"""ZeroTamper security and vault dialogs."""

import os
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout,
    QProgressBar, QPushButton, QLineEdit,
)

from .ui_widgets import STYLE, label, panel, Shield
from .workers import LiveAuditWorker
from .live_audit import ENGINES
from .crypto_common import check_passphrase


class LiveAuditDialog(QDialog):
    def __init__(self,parent,engine):
        super().__init__(parent); self.setWindowTitle('ZeroTamper | Audit'); self.setMinimumWidth(530)
        self.row=None; self.error=None; self.audit_finished=False
        layout=QVBoxLayout(self); title=label(ENGINES[engine],'section'); title.setWordWrap(True); layout.addWidget(title); self.status=label('Waiting for authorization or audit completion…','muted'); self.status.setWordWrap(True); layout.addWidget(self.status)
        note=label('The desktop stays unprivileged. The audit can take several minutes. Cancel the desktop authentication prompt if it is still open.','muted'); note.setWordWrap(True); layout.addWidget(note)
        progress=QProgressBar(); progress.setRange(0,0); layout.addWidget(progress)
        self.cancel=QPushButton('Cancel audit'); self.cancel.clicked.connect(self.request_cancel); layout.addWidget(self.cancel)
        self.worker=LiveAuditWorker(engine); self.worker.result.connect(self.got_result); self.worker.failure.connect(self.got_error); self.worker.finished.connect(self.finished_worker)
        QTimer.singleShot(0,self.worker.start)
    def got_result(self,row): self.row=row
    def got_error(self,error): self.error=error
    def request_cancel(self):
        self.worker.requestInterruption(); self.cancel.setEnabled(False); self.status.setText('Cancelling… close the authentication prompt if it is open.')
    def reject(self):
        if self.audit_finished: super().reject()
        else: self.request_cancel()
    def closeEvent(self,event):
        if self.audit_finished: event.accept()
        else: self.request_cancel(); event.ignore()
    def finished_worker(self):
        if self.worker.isInterruptionRequested():
            self.row = None
            if not self.error:
                self.error = 'Audit cancelled.'
        self.audit_finished=True; self.accept()


class PassphraseDialog(QDialog):
    """One themed prompt; secrets are never logged or persisted by this dialog."""
    def __init__(self, parent, encrypt):
        super().__init__(parent)
        self.encrypt = encrypt
        self.setWindowTitle('ZeroTamper Vault | ' + ('Encrypt' if encrypt else 'Decrypt'))
        self.setWindowFlags(Qt.WindowType.Dialog | Qt.WindowType.WindowTitleHint | Qt.WindowType.WindowCloseButtonHint)
        self.setMinimumWidth(510)
        self.setModal(True)
        self.setStyleSheet(STYLE + """
QDialog { background:#07131b; }
QFrame#passpanel { background:#0c202a; border:1px solid #294a57; border-radius:16px; }
QLabel#pass_title { font-size:24px; font-weight:800; color:#efffff; }
QLabel#pass_status { font-size:12px; color:#9db8c5; }
QPushButton#pass_action { background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #75ffe4,stop:1 #15d3a1); color:#04251e; border:1px solid #79ffe1; border-radius:10px; padding:12px 18px; font-weight:800; }
QPushButton#pass_action:hover { background:#8affdf; }
QPushButton#pass_action:disabled { background:#17363b; color:#7d999f; border:1px solid #294a57; }
QPushButton#pass_reveal { background:#102832; color:#9fe9df; padding:10px 12px; }
QPushButton#pass_reveal:checked { background:#17483f; border-color:#2abda6; }
""")
        outer = QVBoxLayout(self); outer.setContentsMargins(16,16,16,16); outer.setSpacing(12)
        hero, h = panel('hero'); row = QHBoxLayout(); row.addWidget(Shield(64)); col = QVBoxLayout(); col.setSpacing(4)
        col.addWidget(label('ZERO TAMPER  /  LOCAL VAULT','eyebrow'))
        col.addWidget(label('Protect your data' if encrypt else 'Unlock your data','pass_title'))
        intro = label('Create a passphrase to encrypt your data.' if encrypt else 'Enter the original passphrase to decrypt your data.','muted'); intro.setWordWrap(True); col.addWidget(intro); row.addLayout(col,1); h.addLayout(row); outer.addWidget(hero)
        fields, f = panel('passpanel'); f.setSpacing(10)
        f.addWidget(label('PASSPHRASE','eyebrow'))
        self.secret = QLineEdit(); self.secret.setEchoMode(QLineEdit.EchoMode.Password); self.secret.setPlaceholderText('Enter passphrase'); self.secret.setMinimumHeight(42)
        self.reveal = QPushButton('Show'); self.reveal.setObjectName('pass_reveal'); self.reveal.setCheckable(True); self.reveal.toggled.connect(self.toggle_reveal)
        self.reveal.setAutoDefault(False); self.reveal.setAccessibleName('Show or hide passphrase')
        entry = QHBoxLayout(); entry.addWidget(self.secret,1); entry.addWidget(self.reveal); f.addLayout(entry)
        self.confirm = None
        if encrypt:
            f.addWidget(label('CONFIRM PASSPHRASE','eyebrow'))
            self.confirm = QLineEdit(); self.confirm.setEchoMode(QLineEdit.EchoMode.Password); self.confirm.setPlaceholderText('Enter the same passphrase again'); self.confirm.setMinimumHeight(42); f.addWidget(self.confirm)
        self.counter = label('','pass_status'); self.counter.setWordWrap(True); f.addWidget(self.counter)
        tip = label('Minimum 12 characters, not 12 words. Prefer several randomly chosen words or a long, unique password. Losing your passphrase may make recovery impossible.' if encrypt else 'Use the exact original passphrase. The new encryption minimum does not apply to existing files.','muted'); tip.setWordWrap(True); f.addWidget(tip)
        outer.addWidget(fields)
        footer = QHBoxLayout(); note = label('Local only · Not saved by ZeroTamper','muted'); note.setWordWrap(True); footer.addWidget(note,1)
        cancel = QPushButton('Cancel'); cancel.setAutoDefault(False); cancel.clicked.connect(self.reject); footer.addWidget(cancel)
        self.action = QPushButton('Encrypt' if encrypt else 'Decrypt'); self.action.setObjectName('pass_action'); self.action.setDefault(True); self.action.clicked.connect(self.accept); footer.addWidget(self.action); outer.addLayout(footer)
        self.secret.textChanged.connect(self.refresh)
        if self.confirm is not None: self.confirm.textChanged.connect(self.refresh)
        self.refresh(); self.secret.setFocus()

    def toggle_reveal(self, show):
        mode = QLineEdit.EchoMode.Normal if show else QLineEdit.EchoMode.Password
        self.secret.setEchoMode(mode)
        if self.confirm is not None: self.confirm.setEchoMode(mode)
        self.reveal.setText('Hide' if show else 'Show')

    def valid(self):
        try:
            check_passphrase(self.secret.text(), self.encrypt)
            if self.confirm is not None and self.secret.text() != self.confirm.text():
                return False, 'Passphrases do not match yet.'
            return True, 'Passphrases match. Ready to encrypt.' if self.encrypt else 'Ready to decrypt.'
        except ValueError as exc:
            return False, str(exc)

    def refresh(self, *_):
        ok, message = self.valid()
        length = len(self.secret.text())
        if self.encrypt: message = f'{length} characters  ·  {message}'
        self.counter.setText(message)
        self.counter.setStyleSheet('color:#61dfc4;' if ok else 'color:#a9c3cf;')
        self.action.setEnabled(ok)

    def accept(self):
        if self.valid()[0]: super().accept()

    def take_secret(self):
        value = self.secret.text()
        self.secret.clear()
        if self.confirm is not None: self.confirm.clear()
        return value

    def reject(self):
        self.secret.clear()
        if self.confirm is not None: self.confirm.clear()
        super().reject()


def restore_destination(parent, name):
    """Validate one new directory name; publication still checks atomically."""
    if not name.strip() or name in ('.', '..') or '/' in name or any(ord(c)<32 or ord(c)==127 for c in name):
        raise ValueError('Enter a valid single folder name.')
    target=Path(parent)/name
    if os.path.lexists(target):
        raise ValueError('That folder or file already exists. Choose a new name.')
    return target


class RestoreFolderDialog(QDialog):
    """Themed destination confirmation; does not create or modify files."""
    def __init__(self, owner, parent, suggested):
        super().__init__(owner)
        self.parent_path=Path(parent)
        self.setWindowTitle('ZeroTamper Vault | Restore folder')
        self.setWindowFlags(Qt.WindowType.Dialog | Qt.WindowType.WindowTitleHint | Qt.WindowType.WindowCloseButtonHint)
        self.setModal(True); self.setMinimumWidth(540)
        self.setStyleSheet(STYLE + """
QDialog { background:#07131b; }
QLabel#restore_title { font-size:24px; font-weight:800; color:#efffff; }
QLabel#destination { background:#081a23; border:1px solid #294a57; border-radius:9px; padding:12px; color:#b7d2df; }
QPushButton#restore_action { background:qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #75ffe4,stop:1 #15d3a1); color:#04251e; border:1px solid #79ffe1; border-radius:10px; padding:12px 18px; font-weight:800; }
QPushButton#restore_action:hover { background:#8affdf; }
QPushButton#restore_action:disabled { background:#17363b; color:#7d999f; border:1px solid #294a57; }
""")
        outer=QVBoxLayout(self); outer.setContentsMargins(16,16,16,16); outer.setSpacing(12)
        hero,h=panel('hero'); row=QHBoxLayout(); row.addWidget(Shield(64)); col=QVBoxLayout(); col.setSpacing(4)
        col.addWidget(label('ZERO TAMPER  /  LOCAL VAULT','eyebrow'))
        col.addWidget(label('Restore your folder','restore_title'))
        intro=label('Choose a new name for your decrypted files.','muted'); intro.setWordWrap(True); col.addWidget(intro); row.addLayout(col,1); h.addLayout(row); outer.addWidget(hero)
        fields,f=panel(); f.setSpacing(10)
        f.addWidget(label('NEW FOLDER NAME','eyebrow'))
        self.name=QLineEdit(suggested); self.name.setMinimumHeight(42); self.name.setPlaceholderText('Enter folder name'); f.addWidget(self.name)
        f.addWidget(label('RESTORE DESTINATION','eyebrow'))
        self.preview=label('','destination'); self.preview.setWordWrap(True); f.addWidget(self.preview)
        self.validation=label('','muted'); self.validation.setWordWrap(True); f.addWidget(self.validation)
        note=label('Existing files and folders will not be replaced. Your encrypted archive remains unchanged.','muted'); note.setWordWrap(True); f.addWidget(note); outer.addWidget(fields)
        footer=QHBoxLayout(); tip=label('Local restore · No overwrite','muted'); tip.setWordWrap(True); footer.addWidget(tip,1)
        cancel=QPushButton('Cancel'); cancel.setAutoDefault(False); cancel.clicked.connect(self.reject); footer.addWidget(cancel)
        self.action=QPushButton('Restore folder'); self.action.setObjectName('restore_action'); self.action.setDefault(True); self.action.clicked.connect(self.accept); footer.addWidget(self.action); outer.addLayout(footer)
        self.name.textChanged.connect(self.refresh); self.refresh(); self.name.setFocus(); self.name.selectAll()

    def refresh(self,*_):
        try:
            target=restore_destination(self.parent_path,self.name.text())
        except ValueError as exc:
            self.preview.setText(str(self.parent_path)); self.validation.setText(str(exc)); self.validation.setStyleSheet('color:#f7c66c;'); self.action.setEnabled(False)
        else:
            self.preview.setText(str(target)); self.validation.setText('New destination selected.'); self.validation.setStyleSheet('color:#61dfc4;'); self.action.setEnabled(True)

    def accept(self):
        try: restore_destination(self.parent_path,self.name.text())
        except ValueError: self.refresh(); return
        super().accept()
