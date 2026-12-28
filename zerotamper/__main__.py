"""ZeroTamper desktop UI. Uses the v0.1 core scanner and a cancellable ClamAV adapter."""
import json
import sys
import platform
import shutil
import os
import re
import subprocess
import tempfile
from pathlib import Path
from PySide6.QtCore import QThread, Signal, Qt, QPointF, QTimer, QSettings
from PySide6.QtGui import QIcon, QColor, QPainter, QPainterPath, QPen, QLinearGradient, QRadialGradient, QPolygonF, QBrush
from PySide6.QtWidgets import (
    QApplication, QWidget, QLabel, QPushButton, QVBoxLayout, QHBoxLayout,
    QCheckBox, QFileDialog, QMessageBox, QTreeWidget, QTreeWidgetItem,
    QPlainTextEdit, QFrame, QProgressBar, QHeaderView, QSplitter, QGraphicsDropShadowEffect, QStackedWidget, QGridLayout, QLineEdit, QComboBox, QInputDialog, QScrollArea, QSizePolicy, QDialog
)
from .scanner import scan, load_baseline, command
from .ui_widgets import (
    STYLE,
    label,
    panel,
    MetricCard,
    Shield,
    Landscape,
)
from .dialogs import (
    LiveAuditDialog,
    PassphraseDialog,
    restore_destination,
    RestoreFolderDialog,
)
from .scan_results import (
    persistence_inventory,
    persistence_result,
    extra_inventory,
    protected_integrity_result,
    collect_startup_persistence,
    baseline_signature_row,
)
from .workers import (
    Worker,
    LiveAuditWorker,
    VaultWorker,
)
from .crypto_common import check_passphrase, protected_output
from .vault_crypto import restore_folder
from .vault_ui import Vault, vt_report_url
from .window import (
    Window, confirm_baseline_candidate,
    COLORS, LABELS, CHECKS,
)
from .vault_crypto import (
    age_command,
    recipient_value,
    native_identity,
    age_output,
    age_public,
    bounded_age_argv,
    run_age_password,
    ensure_regular,
    folder_paths,
    vault_crypt,
    checksum_file,
    protected_age_identity,
    generate_protected_age_identity,
    migrate_age_identity,
    unlocked_age_identity,
    decrypt_with_protected_identity,
    protected_age_public,
)
from .dashboard import Overview, FindingPanel, ScanHistory
from .dashboard_model import counts_for, home_scan_summary, GROUPS, review_overview, STATUS_HELP
from .live_audit import (
    ENGINES, helper_ready, run_audit, rootkit_row,
    collect_protected_inventory,
)
from .protected_integrity import compare_protected_inventory
import webbrowser


from .malware import (
    ScanCancelled,
    malware_targets,
    scan_clamav as _scan_clamav,
)


def scan_clamav(targets, cancelled, progress, timeout=1800, skipped=()):
    """Compatibility wrapper for the standalone malware adapter."""
    return _scan_clamav(
        targets, cancelled, progress,
        timeout=timeout,
        skipped=skipped,
        find_executable=find_executable,
        trusted_popen=trusted_popen,
    )


from .audit_reports import (
    parse_lynis_report,
    read_lynis_report,
    parse_aide_report,
    read_aide_report,
)


# age integration: classic and hybrid post-quantum native identities, no shell or stored passphrases.
from zerotamper.trusted_exec import (
    find_executable, require_executable, trusted_argv,
    trusted_run, trusted_popen,
)


# New v0.5 data helpers. No shell, no plaintext intermediate archive.
import hashlib
import hmac
import stat
import select
import time
import pty
import termios
import contextlib
import ctypes
import tarfile


from .archive import (
    ARCHIVE_MAX_FILE,
    ARCHIVE_MAX_TOTAL,
    ARCHIVE_MAX_ENTRIES,
    ARCHIVE_MAX_DEPTH,
    ARCHIVE_MAX_PATH,
    ARCHIVE_DISK_RESERVE,
    ARCHIVE_MAX_METADATA,
    ARCHIVE_MAX_METADATA_TOTAL,
    ARCHIVE_MAX_METADATA_DEPTH,
    ARCHIVE_MAX_STREAM,
    ARCHIVE_MAX_SECONDS,
    publish_folder,
    BoundedArchiveInfo,
    BoundedArchiveReader,
    bounded_archive,
    extract_private_folder,
    restore_folder as _restore_folder,
)


# Signed baselines: independent Ed25519 trust anchor, never trust a key embedded in a baseline.
import base64

from .baseline_crypto import (
    BASELINE_FORMAT,
    BASELINE_MAX,
    ED25519_SPKI,
    baseline_read,
    openssl_run,
    canonical_baseline,
    parse_baseline,
    public_fingerprint,
    validate_snapshot,
    signing_memory_fd,
    generate_signing_keys,
    migrate_signing_key,
    sign_baseline,
    verify_baseline,
)


if __name__ == '__main__':
    if os.geteuid()==0: sys.exit('Run ZeroTamper as your ordinary desktop user, not root.')
    from . import __version__
    # RC16 is a local test build. A renamed beta must pass the native Qt gate.
    from .qt_release import check_runtime
    try:
        check_runtime()
    except (ValueError, ImportError) as exc:
        if __version__ != '0.9.0rc16':
            sys.exit('Public build blocked: ' + str(exc))
        print('LOCAL EVALUATION | ' + str(exc), file=sys.stderr)
    # Set the desktop identity before Qt initializes its platform integration.
    QApplication.setDesktopFileName('zerotamper')
    app = QApplication(sys.argv)
    app.setApplicationVersion(__version__)
    app.setApplicationName('ZeroTamper')
    icon = Path(__file__).resolve().with_name('zerotamper.svg')
    if icon.is_file():
        app.setWindowIcon(QIcon(str(icon)))
    window = Window(); window.show(); sys.exit(app.exec())
