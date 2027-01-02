"""ZeroTamper main application window."""

import json
import platform
import time
from pathlib import Path

from . import DISPLAY_VERSION, __version__
from PySide6.QtCore import Qt, QTimer, QSettings
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (
    QWidget, QLabel, QPushButton, QVBoxLayout,
    QHBoxLayout, QFileDialog, QMessageBox,
    QTreeWidget, QTreeWidgetItem, QFrame, QProgressBar,
    QHeaderView, QSplitter, QGraphicsDropShadowEffect,
    QStackedWidget, QGridLayout, QLineEdit, QComboBox,
    QInputDialog, QScrollArea, QSizePolicy, QDialog,
)

from .ui_widgets import (
    STYLE, label, panel, MetricCard, Shield, Landscape, SettingsCheckBox,
)
from .dialogs import LiveAuditDialog, PassphraseDialog
from .vault_ui import Vault, report_suggestion
from .workers import Worker
from .malware import DEFAULT_DEEP, DEEP_MINUTES, deep_minutes
from .dashboard import Overview, FindingPanel, ScanHistory
from .dashboard_model import (
    counts_for, home_scan_summary, GROUPS,
    review_overview, STATUS_HELP,
)
from . import live_audit
from .live_audit import ENGINES, helper_ready
from .protected_integrity import compare_protected_inventory
from .trusted_exec import find_executable
from .audit_reports import read_aide_report, read_lynis_report
from .crypto_common import check_passphrase, protected_output
from .baseline_crypto import (
    baseline_read, generate_signing_keys,
    migrate_signing_key, sign_baseline, verify_baseline,
)


COLORS = {'DETECTED':'#fb8495','REVIEW':'#f7c66c','NOT CHECKED':'#a6b7c8',
          'NO CHANGE':'#61dfc4','NO FINDING':'#61dfc4','INFO':'#8fbaf5'}


LABELS = {'DETECTED':'Detection','REVIEW':'Review needed','NOT CHECKED':'Not checked',
          'NO CHANGE':'No change','NO FINDING':'No finding','INFO':'Information'}


CHECKS = [
    ('Device identity','Machine ID hash comparison; not hardware attestation.'),
    ('Administrator protected integrity',
     'Administrator-authorized comparison of protected configuration hashes, ownership and permissions against a signed baseline.'),
    ('Protected file integrity','Selected configuration files and user SSH authorized_keys; reports SHA-256 matches, path changes and incomplete coverage.'),
    ('Privileged local accounts','Local UID 0 account inventory.'),
    ('Secure Boot','Current Secure Boot state; not a bootloader integrity scan.'),
    ('Listening network sockets','Local listening port inventory; not a threat verdict.'),
    ('Mining assessment','Summary of process, connection, CPU, GPU and startup evidence. Check authorization before acting.'),
    ('Cryptocurrency mining indicators','Miner names, Stratum options and active TCP connections of matching processes. Confirm whether mining is authorized.'),
    ('Process CPU activity','Two short CPU samples for context. High CPU alone does not identify a miner.'),
    ('GPU activity','Device-wide utilization from available NVIDIA and AMD drivers. High load alone cannot identify mining.'),
    ('Mining startup indicators','Selected startup files containing miner launch commands. Check whether each entry is enabled and authorized.'),
    ('Enabled services','Compare enabled system services with a trusted baseline.'),
    ('Startup persistence inventory','Selected startup files and link targets compared with a baseline.'),
    ('Connected USB devices','Current USB inventory, not historical access.'),
    ('Recent recorded logins','Recent available login records; inventory only.'),
    ('Package integrity','Deep Scan checks selected installed packages against local package metadata.'),
    ('ClamAV malware scan','Known-malware scan of the selected scope; engine limits apply.'),
    ('Lynis security audit','Imported system-hardening audit, not a malware verdict.'),
    ('AIDE file integrity','Imported AIDE database comparison; scope depends on the source configuration.'),
    ('Rootkit screening','Live screening is disabled in this build.'),
    ('Baseline signature','Ed25519 verification against an independently trusted public key.'),
]


def confirm_baseline_candidate(window, snapshot, *, findings=None):
    from zerotamper.baseline_trust import (
        freshness_warnings,
        replacement_warnings,
        aide_replacement_warnings,
        persistence_replacement_warnings,
    )

    active = getattr(window, 'baseline', None)
    warnings = (
        freshness_warnings(snapshot)
        + replacement_warnings(active, snapshot)
        + aide_replacement_warnings(active, snapshot)
        + persistence_replacement_warnings(active, snapshot)
    )

    if findings is None:
        if not warnings:
            return True
        title = 'Baseline trust warning'
        prompt = 'Accept this baseline anyway?'
    else:
        title = 'Trust this snapshot?'
        prompt = 'Sign this snapshot as a trusted baseline?'
        if snapshot.get('persistence_v2', {}).get('notes', [])[-1:] == ['Additional limitations omitted.']:
            warnings.append('The baseline preserves startup entries, recorded failures and the incomplete '
                            'coverage warning. Scan-only lookup data stays in the report for compatibility.')
        reviews = []
        for row in findings:
            if row['status'] == 'REVIEW':
                name = ' '.join(str(row.get('name') or 'Unnamed check').split())
                name = name.replace('<', '‹').replace('>', '›')
                reviews.append(name[:100])
        if reviews:
            text = '\n'.join('• ' + name for name in reviews[:20])
            if len(reviews) > 20:
                text += f'\n…and {len(reviews) - 20} more. See the scan report.'
            warnings.insert(0, f'REVIEW findings ({len(reviews)})\n' + text)
        warnings.append('Only sign a snapshot from an independently trusted device. Checks may be incomplete.')

    message = (
        '\n\n'.join(warnings)
        + '\n\nA valid signature does not establish freshness '
        'or device safety. Verify the reference independently.'
        + '\n\n' + prompt
    )

    return QMessageBox.question(
        window,
        title,
        message,
        QMessageBox.StandardButton.Yes |
        QMessageBox.StandardButton.No,
        QMessageBox.StandardButton.No
    ) == QMessageBox.StandardButton.Yes


def signing_block(report):
    """Recheck evidence after modal dialogs, before touching the signing key."""
    if report.get('snapshot_failed'):
        return 'Device snapshot collection failed.'
    if report.get('startup_reference_failed'):
        return 'Startup evidence collection failed.'
    if any(row.get('malware_check_failed') for row in report.get('findings', ())):
        return 'The malware check failed.'
    if any(row.get('alert_evidence_failed') for row in report.get('findings', ())):
        return 'ClamAV alert evidence could not be verified.'
    return ''


def signing_explanation(report):
    reason = signing_block(report) if report else ''
    return 'Baseline signing is blocked. ' + reason + ' Run a new scan.' if reason else ''


class Window(QWidget):
    def __init__(self):
        super().__init__(); self.setWindowTitle('ZeroTamper — Device Security')
        self.resize(1240, 820); self.setMinimumSize(960, 720)
        self.baseline = self.report = self.worker = None
        self.scan_history=[]; self.activity=[]; self.home_scan_phase="idle"
        self.settings = QSettings(QSettings.Format.IniFormat, QSettings.Scope.UserScope, "ZeroTamper", "ZeroTamper")
        self.baseline_fingerprint=None; self.baseline_rejected=False; self.signing_private=None
        self.setStyleSheet(STYLE)
        root = QHBoxLayout(self); root.setContentsMargins(0,0,0,0); root.setSpacing(0)
        side=QFrame(); side.setObjectName('sidebar'); side.setFixedWidth(183)
        sl=QVBoxLayout(side); sl.setContentsMargins(12,22,12,15); sl.setSpacing(5)
        logo=Shield(82); sl.addWidget(logo,0,Qt.AlignmentFlag.AlignHCenter)
        brand=QLabel('Zero<span style="color:#39efc1">Tamper</span>'); brand.setObjectName('brand'); brand.setAlignment(Qt.AlignmentFlag.AlignCenter); brand.setStyleSheet('font-size:21px; font-weight:800;'); sl.addWidget(brand)
        tagline=label('Trust nothing.\nVerify everything.','muted'); tagline.setAlignment(Qt.AlignmentFlag.AlignCenter); sl.addWidget(tagline)
        sl.addSpacing(10); sl.addWidget(label('WORKSPACE','eyebrow'))
        self.nav={}
        for name, symbol, action in [('Home','⌂',self.go_home),('Dashboard','▦',self.go_dashboard),('Baseline','▱',self.go_baseline),('Reports','▤',self.go_reports),('Vault','◇',self.go_vault),('Threat Intel','◎',self.go_threat_intel),('Audit','▣',self.import_audit),('Tools','⚒',self.show_tools),('Settings','⚙',self.show_settings),('About','ⓘ',self.show_about)]:
            b=QPushButton(f'{symbol}   {name}'); b.setObjectName('nav'); b.setCursor(Qt.CursorShape.PointingHandCursor); b.setCheckable(name in ('Home','Dashboard','Vault','Settings')); b.setChecked(name=='Home'); b.clicked.connect(action); self.nav[name]=b; sl.addWidget(b)
        sl.addStretch(1); sl.addWidget(Landscape()); ver=label(f'{DISPLAY_VERSION}  •  Local','badge'); ver.setAlignment(Qt.AlignmentFlag.AlignCenter); ver.setWordWrap(True); sl.addWidget(ver); root.addWidget(side)
        # Keep the Home action bar outside the scrolling findings area.
        home_page=QWidget(); home_layout=QVBoxLayout(home_page)
        home_layout.setContentsMargins(0,0,0,0); home_layout.setSpacing(0)
        main=QWidget(); layout=QVBoxLayout(main); layout.setContentsMargins(19,12,19,8); layout.setSpacing(8)
        self.home_content_layout=layout; self._compact_home=None
        self.stack=QStackedWidget(); self.home_scroll=QScrollArea(); self.home_scroll.setWidgetResizable(True); self.home_scroll.setWidget(main)
        home_layout.addWidget(self.home_scroll,1); self.stack.addWidget(home_page); root.addWidget(self.stack,1)
        self.vault=Vault(self); vault_scroll=QScrollArea(); vault_scroll.setWidgetResizable(True); vault_scroll.setWidget(self.vault); self.stack.addWidget(vault_scroll)
        self.home_header=QWidget(); header=QHBoxLayout(self.home_header); header.setContentsMargins(0,0,0,0); header.addWidget(label('WORKSPACE  /  HOME','eyebrow')); header.addStretch(); header.addWidget(label('●  LOCAL SCAN','badge')); layout.addWidget(self.home_header)
        hero, hl=panel('hero'); hl.setContentsMargins(18,12,18,10); top=QHBoxLayout(); top.setSpacing(17)
        self.home_hero_layout=hl; self.home_hero_row=top
        self.shield=Shield(84); top.addWidget(self.shield)
        copy=QVBoxLayout(); copy.setSpacing(5); self.home_hero_copy=copy; self.home_hero_eyebrow=label('DEVICE SECURITY','eyebrow'); copy.addWidget(self.home_hero_eyebrow)
        self.heading=label('Ready to scan','heading'); self.heading.setWordWrap(True); copy.addWidget(self.heading)
        self.status=label('Review your device for suspicious changes and known threats.','muted'); self.status.setWordWrap(True); copy.addWidget(self.status)
        self.baseline_label=label('Baseline: not selected','muted'); copy.addWidget(self.baseline_label)
        try: distro=platform.freedesktop_os_release().get('NAME','Linux')
        except OSError: distro='Linux'
        device=label(f'{distro}  •  {platform.machine()}','badge'); copy.addWidget(device,0,Qt.AlignmentFlag.AlignLeft); top.addLayout(copy,1)
        actions=QVBoxLayout(); actions.setSpacing(9); self.home_hero_actions=actions
        self.scan_button=QPushButton('▶  Scan Device'); self.scan_button.setObjectName('primary'); self.scan_button.setCursor(Qt.CursorShape.PointingHandCursor); self.scan_button.clicked.connect(self.start_scan)
        glow=QGraphicsDropShadowEffect(self.scan_button); glow.setBlurRadius(27); glow.setColor(QColor(37,238,188,115)); glow.setOffset(0,0); self.scan_button.setGraphicsEffect(glow); actions.addWidget(self.scan_button)
        self.cancel_button=QPushButton('■  Cancel Scan'); self.cancel_button.setObjectName('cancelScan'); self.cancel_button.clicked.connect(self.cancel_scan); self.cancel_button.hide(); actions.addWidget(self.cancel_button)
        self.elapsed=label('Elapsed  00:00','badge'); self.elapsed.setAlignment(Qt.AlignmentFlag.AlignCenter); self.elapsed.hide(); actions.addWidget(self.elapsed)
        self.home_dashboard_button=QPushButton('Open dashboard'); self.home_dashboard_button.clicked.connect(self.go_dashboard); actions.addWidget(self.home_dashboard_button)
        top.addLayout(actions); hl.addLayout(top)
        self.scan_timer=QTimer(self); self.scan_timer.setInterval(250); self.scan_timer.timeout.connect(self.update_elapsed)
        self.scan_started=0; self.scan_mode='Quick'; self.custom_target=None; self.cancel_requested=False
        self.progress=QProgressBar(); self.progress.setTextVisible(False); self.progress.setRange(0,0); self.progress.hide(); hl.addWidget(self.progress); layout.addWidget(hero)
        modes,ml=panel(); ml.setContentsMargins(12,9,12,9); ml.setSpacing(7); self.home_modes_layout=ml; self.home_mode_subtitles=[]
        mode_header=QHBoxLayout(); mode_header.addWidget(label('SCAN MODE','eyebrow')); mode_header.addStretch(); self.engine_badge=label('ClamAV available' if find_executable('clamscan') else 'ClamAV not installed','muted'); mode_header.addWidget(self.engine_badge); ml.addLayout(mode_header)
        choices=QHBoxLayout(); choices.setSpacing(7); self.mode_buttons={}
        for name,title,desc in [('Quick','⚡  Quick Scan','Core + targeted malware scan'),('Deep','◇  Deep Scan','Core + packages, home and system files'),('Custom','⌕  Custom Scan','Core + your chosen file or folder')]:
            tile=QWidget(); tile.setObjectName('modeTile'); tc=QVBoxLayout(tile); tc.setContentsMargins(0,0,0,0); tc.setSpacing(4)
            button=QPushButton(title); button.setObjectName('scanMode'); button.setCheckable(True); button.setCursor(Qt.CursorShape.PointingHandCursor); button.setToolTip(desc); button.clicked.connect(lambda checked=False,n=name:self.set_scan_mode(n)); tc.addWidget(button); subtitle=label(desc,'muted'); subtitle.setWordWrap(True); subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter); tc.addWidget(subtitle); self.home_mode_subtitles.append(subtitle); choices.addWidget(tile,1); self.mode_buttons[name]=button
        ml.addLayout(choices)
        scope=QHBoxLayout(); self.scope_label=label('','scanScope'); self.scope_label.setWordWrap(True); scope.addWidget(self.scope_label,1)
        self.pick_file=QPushButton('Choose file'); self.pick_folder=QPushButton('Choose folder'); self.pick_file.clicked.connect(self.choose_scan_file); self.pick_folder.clicked.connect(self.choose_scan_folder); scope.addWidget(self.pick_file); scope.addWidget(self.pick_folder); ml.addLayout(scope); layout.addWidget(modes)
        default_mode = self.settings.value('scan/default_mode', 'Quick', type=str)
        self.set_scan_mode(default_mode if default_mode in self.mode_buttons else 'Quick')
        self.build_home_workspace(layout)
        layout.addStretch(1)
        # Results are built once, on a separate page; no duplicated report state.
        self.dashboard_page=QWidget(); dp=QVBoxLayout(self.dashboard_page); dp.setContentsMargins(0,0,0,0); dp.setSpacing(0)
        dashboard_body=QWidget(); layout=QVBoxLayout(dashboard_body); layout.setContentsMargins(13,9,13,9); layout.setSpacing(7)
        self.dashboard_body_layout=layout
        self.dashboard_scroll=QScrollArea(); self.dashboard_scroll.setWidgetResizable(True); self.dashboard_scroll.setWidget(dashboard_body); dp.addWidget(self.dashboard_scroll,1)
        self.dashboard_caption=label('WORKSPACE  /  DASHBOARD','eyebrow')
        header=QHBoxLayout(); header.addWidget(self.dashboard_caption); header.addStretch()
        self.compact_overview=QWidget()
        chart_actions=QHBoxLayout(self.compact_overview)
        chart_actions.setContentsMargins(0,0,0,0)
        self.chart_button=QPushButton('View charts')
        self.chart_button.clicked.connect(self.open_overview)
        chart_actions.addWidget(self.chart_button)
        header.addWidget(self.compact_overview)
        help_button=QPushButton('Explain statuses'); help_button.clicked.connect(self.show_status_help); header.addWidget(help_button)
        self.dash_scan=QPushButton('Scan controls'); self.dash_scan.clicked.connect(self.go_home); header.addWidget(self.dash_scan)
        self.dash_export=QPushButton('Export report'); self.dash_export.clicked.connect(self.export_report); self.dash_export.setEnabled(False); header.addWidget(self.dash_export); layout.addLayout(header)
        hero,h=panel('hero'); self.dashboard_hero_layout=h; h.setContentsMargins(12,8,12,8); self.dash_heading=label('No current results','heading'); self.dash_heading.setWordWrap(True); h.addWidget(self.dash_heading); self.dash_status=label('Run a scan from Home to start investigating.','muted'); self.dash_status.setWordWrap(True); h.addWidget(self.dash_status); layout.addWidget(hero)
        metrics=QHBoxLayout(); metrics.setSpacing(9); self.metrics={}; self.metric_cards={}; self.home_metric_parts=[]; self.home_metrics_layout=metrics
        for key,text,color,symbol,bg in [('clear','No finding / change','#49eeb9','✓','#0c3a32'),('review','Needs review','#ffce70','!','#37321f'),('detected','Detections','#ff789a','×','#372333'),('unchecked','Not checked','#a6b7c8','○','#25313d'),('info','Information','#7ad5ef','ⓘ','#113442')]:
            card=MetricCard(); card.setObjectName('metric'); card.setCheckable(True)
            card.setAccessibleName('Filter findings: '+text); card.setToolTip('Show '+text.lower()+' only. Click again to show all statuses.')
            card.setCursor(Qt.CursorShape.PointingHandCursor); card.setEnabled(False)
            card.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Preferred)
            c=QVBoxLayout(card); c.setContentsMargins(12,10,12,10)
            border='#'+''.join(f'{int(color[i:i+2],16)//2:02x}' for i in (1,3,5))
            card.setStyleSheet(f'QPushButton#metric {{ background: qlineargradient(x1:0,y1:0,x2:1,y2:1,stop:0 {bg},stop:1 #0d2029); border: 1px solid {border}; border-radius: 13px; padding:0; }} QPushButton#metric:hover, QPushButton#metric:focus {{ border: 1px solid {color}; }} QPushButton#metric:checked {{ border: 2px solid {color}; background:{bg}; }}')
            r=QHBoxLayout(); icon=label(symbol); icon.setAlignment(Qt.AlignmentFlag.AlignCenter); icon.setFixedSize(36,36); icon.setStyleSheet(f'color:{color};font-size:24px;font-weight:800;background:{bg};border-radius:18px;border:1px solid {color};'); r.addWidget(icon)
            col=QVBoxLayout(); col.setSpacing(0); number=label('—'); number.setStyleSheet(f'font-size:27px;font-weight:800;color:{color};'); col.addWidget(number); name=label(text,'muted'); name.setWordWrap(True); col.addWidget(name); r.addLayout(col,1); c.addLayout(r); self.metrics[key]=number; self.home_metric_parts.append((c,icon,number,color,bg)); metrics.addWidget(card,1)
            for child in (icon,number,name): child.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents,True)
            self.metric_cards[key]=card
            card.clicked.connect(lambda checked=False,k=key:self.select_metric(k))
        layout.addLayout(metrics)
        self.chart_row=QWidget(); charts=QHBoxLayout(self.chart_row); charts.setContentsMargins(0,0,0,0); charts.setSpacing(7); self.overview=Overview(); charts.addWidget(self.overview,3); self.history_chart=ScanHistory(); charts.addWidget(self.history_chart,2); layout.addWidget(self.chart_row)
        # The overview already displays completion. Keep the text for accessibility.
        self.compact_coverage=label('No current results','muted')
        self.compact_coverage.setParent(self.compact_overview)
        self.compact_coverage.hide()
        split=QSplitter(Qt.Orientation.Horizontal); split.setChildrenCollapsible(False); split.setMinimumHeight(330); self.home_findings_split=split
        results,rl=panel(); self.home_results_layout=rl; r=QHBoxLayout(); r.addWidget(label('☷  Security Checks','section')); r.addStretch(); r.addWidget(label(f'{len(CHECKS)} checks','badge')); rl.addLayout(r)
        self.results_hint=label('Select a check or run a device scan.','muted'); self.results_hint.setWordWrap(True); rl.addWidget(self.results_hint)
        filters=QHBoxLayout(); self.finding_search=QLineEdit(); self.finding_search.setPlaceholderText('Search checks…'); self.finding_search.setClearButtonEnabled(True); filters.addWidget(self.finding_search,1)
        self.finding_filter=QComboBox(); self.finding_filter.addItems(['All statuses','Needs review','Detections','Not checked','Information','No finding / change']); filters.addWidget(self.finding_filter); rl.addLayout(filters)
        self.tree=QTreeWidget(); self.tree.setHeaderLabels(['Check','Result']); self.tree.setRootIsDecorated(False); self.tree.setAlternatingRowColors(True); self.tree.setUniformRowHeights(True); self.tree.setAllColumnsShowFocus(True)
        self.tree.header().setSectionResizeMode(0,QHeaderView.ResizeMode.Stretch); self.tree.header().setSectionResizeMode(1,QHeaderView.ResizeMode.ResizeToContents); self.tree.currentItemChanged.connect(self.show_detail); self.finding_search.textChanged.connect(self.filter_findings); self.finding_filter.currentIndexChanged.connect(self.filter_findings); rl.addWidget(self.tree,1); split.addWidget(results)
        evidence,el=panel(); self.home_evidence_layout=el; navrow=QHBoxLayout(); navrow.addWidget(label('▤  Finding Details','section')); navrow.addStretch(); self.prev_finding=QPushButton('‹'); self.prev_finding.setAccessibleName('Previous visible finding'); self.prev_finding.setToolTip('Previous visible finding'); self.prev_finding.clicked.connect(lambda:self.step_finding(-1)); navrow.addWidget(self.prev_finding); self.finding_position=label('—','muted'); navrow.addWidget(self.finding_position); self.next_finding=QPushButton('›'); self.next_finding.setAccessibleName('Next visible finding'); self.next_finding.setToolTip('Next visible finding'); self.next_finding.clicked.connect(lambda:self.step_finding(1)); navrow.addWidget(self.next_finding); el.addLayout(navrow); self.detail_title=label('No check selected','resultTitle'); self.detail_title.setWordWrap(True); el.addWidget(self.detail_title)
        self.detail=FindingPanel(); self.prev_finding.setEnabled(False); self.next_finding.setEnabled(False); el.addWidget(self.detail,1); split.addWidget(evidence); split.setStretchFactor(0,1); split.setStretchFactor(1,1); split.setSizes([460,470]); layout.addWidget(split,1)
        follow,fl=panel(); fl.setContentsMargins(10,7,10,7); fl.setSpacing(5)
        r=QHBoxLayout(); r.addWidget(label('Where should I start?','section')); r.addStretch()
        self.dash_priority=QPushButton('Start review'); self.dash_priority.clicked.connect(self.start_guided_review); self.dash_priority.setEnabled(False); r.addWidget(self.dash_priority)
        self.review_button=QPushButton('Review items'); self.review_button.clicked.connect(lambda:self.open_review_queue(False)); self.review_button.setEnabled(False); r.addWidget(self.review_button)
        self.detection_button=QPushButton('Detections'); self.detection_button.clicked.connect(lambda:self.open_review_queue(True)); self.detection_button.setEnabled(False); r.addWidget(self.detection_button)
        show_all=QPushButton('Show all'); show_all.clicked.connect(self.show_all_findings); r.addWidget(show_all); fl.addLayout(r)
        self.review_summary=label('Run a scan from Home to get started.','muted'); self.review_summary.setWordWrap(True); fl.addWidget(self.review_summary); self.dash_guide=self.review_summary; layout.insertWidget(3,follow)
        self.activity_note=label('Session activity: no completed scans.','muted'); self.activity_note.setWordWrap(True); self.activity_note.setContentsMargins(13,4,13,2)
        self.activity_note.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Minimum)
        dp.addWidget(self.activity_note)
        dash_note=label('Local session history only • Review guidance is not automatic remediation.','muted'); dash_note.setWordWrap(True); dash_note.setContentsMargins(13,0,13,6); dp.addWidget(dash_note)
        self.home_footer=QWidget(); self.home_footer.setObjectName('homeFooter')
        footer=QVBoxLayout(self.home_footer); footer.setContentsMargins(19,0,19,9); footer.setSpacing(5)
        tools,tl=panel(); tl.setContentsMargins(12,6,12,6); bar=QHBoxLayout(); bar.addWidget(label('▱  BASELINE & REPORT','eyebrow')); bar.addStretch()
        self.load=QPushButton('Load Baseline'); self.save=QPushButton('+  Create Baseline'); self.export=QPushButton('Export Report'); self.load.clicked.connect(self.load_file); self.save.clicked.connect(self.save_baseline); self.export.clicked.connect(self.export_report)
        for b in (self.load,self.save,self.export): bar.addWidget(b)
        self.save.setEnabled(False); self.export.setEnabled(False); tl.addLayout(bar); footer.addWidget(tools)
        note=label('Read-only checks  •  No telemetry  •  No automatic fixes  |  Ed25519 baselines supported. A clean scan is not proof of security.','muted'); note.setWordWrap(True); footer.addWidget(note)
        home_layout.addWidget(self.home_footer,0)
        self.populate_pending()
        self.build_settings_page()
        self.dashboard_index=self.stack.addWidget(self.dashboard_page)
        self.refresh_workspace()
        self.apply_home_density()

    def resizeEvent(self,event):
        super().resizeEvent(event)
        if hasattr(self,'home_findings_split') and hasattr(self,'home_footer'):
            self.apply_home_density()

    def apply_home_density(self):
        # Logical Qt dimensions, not physical display pixels. Do not shrink fonts.
        compact=self.height()<900 or self.width()<1150
        # Keep inline charts at every size and show the enlargement shortcut in compact mode.
        self.chart_row.setVisible(True)
        self.overview.setVisible(True)
        self.compact_overview.setVisible(compact)
        self.dashboard_caption.setVisible(self.width() >= 1100)
        if self._compact_home==compact: return
        self._compact_home=compact
        self.dashboard_body_layout.setSpacing(4 if compact else 7)
        edge=5 if compact else 9
        self.dashboard_body_layout.setContentsMargins(13,edge,13,edge)
        self.dashboard_hero_layout.setSpacing(3 if compact else 8)
        pad=5 if compact else 8
        self.dashboard_hero_layout.setContentsMargins(12,pad,12,pad)
        self.home_header.setVisible(not compact)
        self.home_hero_eyebrow.setVisible(not compact)
        self.home_content_layout.setContentsMargins(13 if compact else 19,8 if compact else 12,13 if compact else 19,5 if compact else 8)
        self.home_content_layout.setSpacing(5 if compact else 8)
        self.home_hero_layout.setContentsMargins(12,6,12,6) if compact else self.home_hero_layout.setContentsMargins(18,12,18,10)
        self.home_hero_row.setSpacing(10 if compact else 17); self.home_hero_copy.setSpacing(2 if compact else 5); self.home_hero_actions.setSpacing(4 if compact else 9)
        self.shield.setFixedSize(60,60) if compact else self.shield.setFixedSize(84,84)
        self.scan_button.setStyleSheet('padding: 8px 15px;' if compact else '')
        self.elapsed.setStyleSheet('padding: 3px 7px;' if compact else '')
        self.home_modes_layout.setContentsMargins(9,5,9,5) if compact else self.home_modes_layout.setContentsMargins(12,9,12,9)
        self.home_modes_layout.setSpacing(4 if compact else 7)
        for subtitle in self.home_mode_subtitles: subtitle.setVisible(not compact)
        for button in self.mode_buttons.values(): button.setStyleSheet('padding: 6px;' if compact else '')
        self.home_metrics_layout.setSpacing(5 if compact else 9)
        for margins,icon,number,color,bg in self.home_metric_parts:
            margins.setContentsMargins(7,5,7,5) if compact else margins.setContentsMargins(12,10,12,10)
            size=28 if compact else 36; icon.setFixedSize(size,size)
            icon.setStyleSheet(f'color:{color};font-size:24px;font-weight:800;background:{bg};border-radius:{size//2}px;border:1px solid {color};')
        self.home_findings_split.setMinimumHeight(220 if compact else 330)
        for box in (self.home_results_layout,self.home_evidence_layout):
            box.setContentsMargins(9,7,9,7) if compact else box.setContentsMargins(16,14,16,14)
            box.setSpacing(5 if compact else 8)
        self.finding_search.setStyleSheet('padding: 5px;' if compact else '')
        self.tree.setStyleSheet('QTreeWidget::item {padding: 5px 4px;}' if compact else '')
        self.detail.set_compact(compact)
        self.home_content_layout.invalidate()

    def open_overview(self):
        dialog=QDialog(self); dialog.setWindowTitle('ZeroTamper | Security check charts'); dialog.resize(760,440)
        layout=QVBoxLayout(dialog); overview=Overview(); overview.set_rows(self.report['findings'] if self.report is not None else None); layout.addWidget(overview); history=ScanHistory(); history.set_history(self.scan_history); layout.addWidget(history)
        close=QPushButton('Close'); close.clicked.connect(dialog.accept); layout.addWidget(close); dialog.exec()

    def populate_pending(self):
        for name, explanation in CHECKS:
            item=QTreeWidgetItem([name,'○  Pending']); item.setData(0,Qt.ItemDataRole.UserRole,{'name':name,'status':'PENDING','detail':'Not scanned yet.'}); item.setToolTip(0,name); item.setForeground(1,QColor('#9db8c5')); self.tree.addTopLevelItem(item)

    def show_page(self, index, name):
        self.stack.setCurrentIndex(index)
        for key in ('Home','Dashboard','Vault','Settings'):
            self.nav[key].setChecked(key==name)
    def go_home(self):
        self.show_page(0,'Home'); self.refresh_workspace(); self.scan_button.setFocus()
    def go_dashboard(self):
        self.show_page(self.dashboard_index,'Dashboard'); self.refresh_workspace()

    def show_all_findings(self):
        self.finding_search.clear(); self.finding_filter.setCurrentIndex(0); self.filter_findings()

    def start_guided_review(self):
        if self.report is None: return
        c=counts_for(self.report.get("findings",[]))
        self.finding_search.clear(); self.finding_filter.setCurrentIndex(2 if c["detected"] else 1 if c["review"] else 3 if c["unchecked"] else 0); self.filter_findings(); self.dashboard_scroll.ensureWidgetVisible(self.tree)

    def open_review_queue(self, detections=False):
        if self.report is None: return
        self.go_dashboard(); self.finding_search.clear(); self.finding_filter.setCurrentIndex(2 if detections else 1); self.filter_findings(); self.dashboard_scroll.ensureWidgetVisible(self.tree)

    def open_home_filter(self,key):
        if self.report is None: return
        self.go_dashboard(); self.finding_search.clear()
        self.finding_filter.setCurrentIndex(self.METRIC_FILTERS[key]); self.filter_findings()
        self.dashboard_scroll.ensureWidgetVisible(self.tree)

    def refresh_home_scan(self):
        if not hasattr(self,'home_result_title'): return
        data=home_scan_summary(self.report,self.home_scan_phase)
        self.home_result_title.setText(data['title'])
        self.home_result_title.setStyleSheet('font-size:17px;font-weight:750;color:'+data['color']+';')
        self.home_result_message.setText(data['message'])
        self.home_result_time.setText(data['timestamp']); self.home_result_time.setVisible(bool(data['timestamp']))
        c=data['counts']
        for key,(button,number) in self.home_result_cards.items():
            number.setText(str(c[key]) if c is not None else '—'); button.setEnabled(c is not None)
        self.home_next_step.setText(data['next_step']); self.home_next_step.setVisible(bool(data['next_step']))
        self.home_dashboard_button.setText('View scan results' if c is not None else 'Open dashboard')
        self.home_last.setText('Choose an action to expand your security checks or protect data.')

    def build_home_workspace(self,layout):
        tile,t=panel(); t.setContentsMargins(12,8,12,8); t.setSpacing(5)
        head=QHBoxLayout(); self.home_result_title=label('No current scan results','section'); self.home_result_title.setWordWrap(True); head.addWidget(self.home_result_title,1)
        self.home_result_time=label('','muted'); self.home_result_time.setWordWrap(True); head.addWidget(self.home_result_time,0,Qt.AlignmentFlag.AlignRight); t.addLayout(head)
        self.home_result_message=label('','muted'); self.home_result_message.setWordWrap(True); t.addWidget(self.home_result_message)
        cards=QHBoxLayout(); cards.setSpacing(5); self.home_result_cards={}
        short={'clear':'No finding / change','review':'Needs review','detected':'Detections','unchecked':'Not checked','info':'Information'}
        for key,title,color in GROUPS:
            button=MetricCard(); button.setObjectName('homeResultCard'); button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setAccessibleName(title); button.setToolTip('Open Dashboard: '+title); button.clicked.connect(lambda checked=False,k=key:self.open_home_filter(k))
            button.setStyleSheet('QPushButton#homeResultCard {background:#102a33;border:1px solid #345663;border-radius:8px;padding:0;} QPushButton#homeResultCard:hover {border-color:'+color+';} QPushButton#homeResultCard:disabled {background:#10232c;border-color:#253c47;}')
            cell=QVBoxLayout(button); cell.setContentsMargins(5,4,5,4); cell.setSpacing(0)
            number=label('—'); number.setAlignment(Qt.AlignmentFlag.AlignCenter); number.setStyleSheet('font-size:22px;font-weight:800;color:'+color+';'); cell.addWidget(number)
            name=label(short[key],'muted'); name.setWordWrap(True); name.setAlignment(Qt.AlignmentFlag.AlignCenter); cell.addWidget(name)
            for child in (number,name): child.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
            cards.addWidget(button,1); self.home_result_cards[key]=(button,number)
        t.addLayout(cards)
        self.home_next_step=label('','muted'); self.home_next_step.setWordWrap(True); t.addWidget(self.home_next_step); layout.addWidget(tile)
        tile,t=panel(); t.setContentsMargins(12,9,12,9); t.addWidget(label('Device readiness','section'))
        self.readiness={}; grid=QGridLayout(); grid.setHorizontalSpacing(18); grid.setVerticalSpacing(5)
        for i,name in enumerate(('ClamAV','Encryption (age)','Audit helper','AIDE reference','Lynis','Rootkit screening')):
            name_label=label(name); value=label('Checking…','muted'); value.setWordWrap(True); grid.addWidget(name_label,i//2,(i%2)*2); grid.addWidget(value,i//2,(i%2)*2+1); self.readiness[name]=value
        t.addLayout(grid); note=label('Readiness checks show tool presence, not successful audits. Tool availability varies by distribution.','muted'); note.setWordWrap(True); t.addWidget(note); layout.addWidget(tile)
        tile,t=panel(); t.setContentsMargins(12,9,12,9); t.addWidget(label('Your security workspace','section')); self.home_last=label('No completed scan in this session.','muted'); self.home_last.setWordWrap(True); t.addWidget(self.home_last)
        grid=QGridLayout(); grid.setSpacing(7)
        for i,(title,desc,action) in enumerate((('Scanner tools','Inspect installed security utilities.',self.show_tools),('Import audit','Lynis and AIDE reports.',self.import_audit),('Manage baselines','Verify a signed reference.',self.go_baseline),('Protect files','Encrypt, decrypt and verify checksums.',self.go_vault))):
            cell,cl=panel(); cl.setContentsMargins(9,6,9,6); cl.setSpacing(4); b=QPushButton(title); b.clicked.connect(action); cl.addWidget(b); d=label(desc,'muted'); d.setWordWrap(True); cl.addWidget(d); grid.addWidget(cell,i//2,i%2)
        t.addLayout(grid); layout.addWidget(tile)

    def refresh_workspace(self):
        if not hasattr(self,'dash_heading'): return
        def tool(name, privileged=False):
            return 'Found' if find_executable(name) else 'Not found / inaccessible'
        ready={'ClamAV':tool('clamscan'),'Encryption (age)':tool('age'),'Audit helper':'Available' if helper_ready() else 'Not available', 'Lynis':tool('lynis',True),'Rootkit screening':tool('chkrootkit',True)}
        # A root-only database cannot be reliably inspected by the desktop user.
        ready['AIDE reference']='Check via audit' if tool('aide',True)=='Found' else 'AIDE not found / inaccessible'
        if not live_audit.LIVE_AUDITS_ENABLED:
            ready.update({'Audit helper': 'Disabled in this build', 'AIDE reference': 'Import only',
                          'Rootkit screening': 'Disabled in this build'})
        for k,v in ready.items(): self.readiness[k].setText(v)
        self.chart_button.setAccessibleDescription(self.compact_coverage.text())
        self.chart_button.setToolTip(self.compact_coverage.text())
        report=self.report; rows=report['findings'] if report is not None else []; c=counts_for(rows)
        self.dash_heading.setText(self.heading.text() if report is not None else 'No current results')
        from .dashboard_reasons import scan_stop
        if report is None:
            self.dash_status.setText(self.heading.text()+' • '+self.status.text())
        else:
            summary = home_scan_summary(report)
            message = summary['message']
            if report.get('cancelled') is not True:
                stop = scan_stop(rows)
                event = f'ClamAV {stop} · Report' if stop else 'Completed'
                message += f" · {event}: {summary['timestamp']}"
            self.dash_status.setText(message)
        self.dash_export.setEnabled(report is not None and not (self.worker and self.worker.isRunning()))
        self.review_button.setEnabled(bool(c['review'])); self.detection_button.setEnabled(bool(c['detected'])); self.dash_priority.setEnabled(report is not None and bool(c['detected'] or c['review'] or c['unchecked']))
        from .dashboard_reasons import coverage_summary, result_label, incomplete_clamav
        breakdown = coverage_summary(rows)
        hints = []
        for row in rows:
            if incomplete_clamav(row):
                from .dashboard_model import clamav_explanation
                reason = clamav_explanation(row).partition('. ')[0].rstrip('.')
                if not reason or reason == 'Coverage is incomplete':
                    reason = 'Open ClamAV for coverage details'
                hints.append('ClamAV scan incomplete. ' + reason + '.')
            elif row.get('name') == 'ClamAV malware scan' and row.get('status') == 'REVIEW':
                reason = result_label(row, '')
                if reason:
                    hints.append('ClamAV • ' + reason + '. Check automatic updates in Settings.')
        if any(r.get('audit_retry_incomplete') for r in rows):
            hints.append('Audit retry incomplete. Previous results are marked as historical.')
        if breakdown:
            hints.append('Not checked  •  ' + breakdown)
        self.review_summary.setText('\n'.join([review_overview(rows), *hints]))
        self.refresh_home_scan()
        self.history_chart.set_history(self.scan_history)
        self.activity_note.setText('Session activity: '+ '  •  '.join(self.activity[-3:]) if self.activity else 'Session activity: no completed scans.')

    def go_vault(self):
        self.show_page(1,'Vault')
    def go_threat_intel(self):
        self.go_vault(); self.vault.vt_lookup()
    def go_baseline(self):
        self.go_home()
        if not self.load.isEnabled(): return
        dialog=QDialog(self); dialog.setWindowTitle('ZeroTamper | Trusted baselines'); dialog.setMinimumWidth(500)
        layout=QVBoxLayout(dialog); hero,h=panel('hero'); h.addWidget(label('TRUSTED DEVICE / ED25519','eyebrow')); h.addWidget(label('Baseline management','heading')); desc=label('Generate a separate signing key, sign a known-good snapshot, or verify an existing baseline.','muted'); desc.setWordWrap(True); h.addWidget(desc); layout.addWidget(hero)
        for title,action in [('Generate signing key pair',self.generate_baseline_keys),('Protect existing signing key',self.protect_existing_signing_key),('Load signed baseline',self.load_file),('Create signed baseline',self.save_baseline),('Clear selected baseline',self.clear_baseline)]:
            b=QPushButton(title); b.setEnabled(title!='Create signed baseline' or self.save.isEnabled()); b.clicked.connect(lambda checked=False, fn=action: (dialog.accept(),fn())); layout.addWidget(b)
        reason=signing_explanation(self.report)
        if reason:
            blocked=label(reason,'muted'); blocked.setWordWrap(True); layout.addWidget(blocked)
        note=label('Keep the signing private key offline when not in use. Verify the public key fingerprint independently. Do not trust a public key supplied alongside a suspicious baseline.','muted'); note.setWordWrap(True); layout.addWidget(note); dialog.exec()
    def go_reports(self):
        self.go_home()
        if self.export.isEnabled(): self.export_report()
        elif not self.worker or not self.worker.isRunning(): QMessageBox.information(self,'Reports','Run a scan before exporting a report.')
    def import_audit(self):
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self,'Scan running','Finish or cancel the current scan before importing an audit.'); return
        if self.report is None or self.report.get('cancelled') is True:
            self.go_home(); QMessageBox.information(self,'Security audits','Run a Quick Scan first. Then import an audit report.'); return
        dialog=QDialog(self); dialog.setWindowTitle('ZeroTamper | Security audits'); dialog.setMinimumWidth(510)
        layout = QVBoxLayout(dialog)
        hero, h = panel('hero')
        h.addWidget(label('LOCAL / SECURITY AUDITS', 'eyebrow'))
        h.addWidget(label('Security evidence', 'heading'))
        description = ('Live audits require administrator authorization.'
                       if live_audit.LIVE_AUDITS_ENABLED else
                       'Live administrator audits are disabled in this build. '
                       'You can import existing Lynis and AIDE reports.')
        desc = label(description, 'muted')
        desc.setWordWrap(True)
        h.addWidget(desc)
        layout.addWidget(hero)
        if live_audit.LIVE_AUDITS_ENABLED:
            for engine,title,description in [('lynis','Run system audit (Lynis)','System hardening and configuration checks.'),('aide','Run file integrity check (AIDE)','Requires an administrator-initialized dedicated reference.'),('chkrootkit','Run rootkit screening (chkrootkit)','Local indicator checks; review output manually.'),
                                ('integrity','Run Protected Integrity','Compare protected configuration hashes and metadata with a signed baseline.')]:
                tile,t=panel(); b=QPushButton(title); b.clicked.connect(lambda checked=False,name=engine:(dialog.accept(),self.run_live_audit(name))); t.addWidget(b); note=label(description,'muted'); note.setWordWrap(True); t.addWidget(note); layout.addWidget(tile)
            note=label('Live audit helper: '+('available' if helper_ready() else 'not installed / unavailable; see README'),'muted'); layout.addWidget(note)
        for engine,description in [('Lynis','System hardening and configuration recommendations (.dat)'),('AIDE','File integrity comparison against an initialized database (.json)')]:
            tile,t=panel(); b=QPushButton('Import '+engine+' report'); b.clicked.connect(lambda checked=False, name=engine: (dialog.accept(),self.import_audit_file(name))); t.addWidget(b); note=label(description,'muted'); note.setWordWrap(True); t.addWidget(note); layout.addWidget(tile)
        note=label('Imported reports are historical, unsigned evidence, not live checks. Verify their origin and scope independently.','muted'); note.setWordWrap(True); layout.addWidget(note); dialog.exec()
    def run_live_audit(self,engine):
        if not live_audit.LIVE_AUDITS_ENABLED:
            return
        if self.report is None or self.report.get('cancelled') is True or (self.worker and self.worker.isRunning()) or self.vault.busy(): return
        if not helper_ready():
            QMessageBox.warning(self,'Audit unavailable','The administrator helper or pkexec is missing or unsafe. See README.'); return
        if QMessageBox.question(self,'Administrator authorization','Run '+ENGINES[engine]+' with administrator privileges? This invokes the system-installed engine and reads protected system data. No automatic repair, reference update or upload is requested.',QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes: return
        name=ENGINES[engine]
        report=self.report
        previous_row=next((r for r in report['findings'] if r.get('name')==name),None)
        dialog=LiveAuditDialog(self,engine)
        dialog.exec()
        if self.report is not report:
            return

        def attach_result(row):
            if row.get('status') == 'NOT CHECKED' and previous_row:
                old=previous_row.get('previous_audit',previous_row)
                if old.get('status') in ('REVIEW','DETECTED','INFO','NO FINDING','NO CHANGE'):
                    # Retain one original result without chaining failed attempts.
                    alert=old['status'] in ('REVIEW','DETECTED')
                    message=str(row.get('detail') or 'Audit did not complete.')
                    row=dict(row, previous_audit=old, audit_retry_incomplete=True,
                             status=old['status'] if alert else 'NOT CHECKED',
                             detail='Latest audit incomplete. '+message+'\n\n'
                                    +'Previous audit (historical only) • '+old['status']+'\n'
                                    +str(old.get('detail','')))
                    if alert and 'rootkit' in old and 'rootkit' not in row:
                        row['rootkit']=dict(old['rootkit'],historical=True)
            self.attach_audit_row(row)

        # Stale references must never become eligible for signing after a failed retry.

        if engine == 'aide':
            self.report['snapshot'].pop(
                'aide_reference_v1', None
            )

        if engine == 'integrity':
            self.report['snapshot'].pop(
                'protected_integrity_v1', None
            )
            self.report['snapshot'].pop(
                'protected_integrity_collected_at', None
            )

        if dialog.row is None:
            attach_result({'name':name,'status':'NOT CHECKED','detail':dialog.error or 'Audit did not complete.'})
            QMessageBox.warning(self,'Audit not completed',dialog.error or 'No completed evidence.'); return
        if engine == 'integrity':
            try:
                inventory = dialog.row['inventory']
                previous = (self.baseline or {}).get(
                    'protected_integrity_v1'
                )

                row = compare_protected_inventory(
                    inventory, previous
                )

                if 'helper_version' in dialog.row:
                    row['helper_version'] = dialog.row['helper_version']
                row['audit_completed_at'] = (
                    dialog.row['audit_completed_at']
                )

                self.report['snapshot'][
                    'protected_integrity_v1'
                ] = inventory

                self.report['snapshot'][
                    'protected_integrity_collected_at'
                ] = row['audit_completed_at']

            except Exception as exc:
                self.report['snapshot'].pop(
                    'protected_integrity_v1', None
                )
                self.report['snapshot'].pop(
                    'protected_integrity_collected_at', None
                )

                attach_result({
                    'name': name,
                    'status': 'NOT CHECKED',
                    'detail': 'Integrity evidence rejected: ' + str(exc)
                })
                return

            attach_result(row)
        elif engine == 'aide':
            try:
                from zerotamper.aide_reference import (
                    record_live_aide_reference
                )

                row = record_live_aide_reference(
                    self.report['snapshot'],
                    dialog.row,
                    self.baseline,
                    self.baseline_fingerprint
                )

            except Exception as exc:
                self.report['snapshot'].pop(
                    'aide_reference_v1', None
                )

                row = {
                    'name': name,
                    'status': 'NOT CHECKED',
                    'detail': 'AIDE evidence rejected: ' + str(exc)
                }

            attach_result(row)
        else:
            attach_result(dialog.row)
    def import_audit_file(self, engine):
        if self.report is None or self.report.get('cancelled') is True or (self.worker and self.worker.isRunning()): return
        report = self.report
        if engine not in ('AIDE', 'Lynis'):
            return
        filt='AIDE JSON report (*.json);;All files (*)' if engine=='AIDE' else 'Lynis report (*.dat);;All files (*)'
        path,_=QFileDialog.getOpenFileName(self,'Import completed '+engine+' audit',str(Path.home()),filt)
        if not path: return
        try:
            row=read_aide_report(path) if engine=='AIDE' else read_lynis_report(path)
        except (OSError,ValueError) as exc:
            QMessageBox.warning(self,'Audit import failed',str(exc)); return
        if self.report is not report or (self.worker and self.worker.isRunning()):
            return
        # Imports have their own history slot. Never change the live finding or
        # its reference fingerprint using an unsigned, historical report.
        title = 'Imported ' + engine + ' report'
        imported = dict(row, name=title, evidence_origin='historical_import',
                        detail='Imported ' + engine + ' report (unsigned, historical). '
                               'Live audit results are separate.\n\n' + row.get('detail', ''))
        self.attach_audit_row(imported)

    def attach_audit_row(self,row):
        self.report['findings']=[r for r in self.report['findings'] if r['name']!=row['name']]+[row]
        self.go_dashboard(); self.finding_search.clear(); self.finding_filter.setCurrentIndex(0); self.finished_scan(self.report, record_scan=False)
        if row.get('audit_retry_incomplete'):
            self.activity.append(row['name']+' retry incomplete • previous evidence retained')
            self.activity=self.activity[-20:]
            self.refresh_workspace()
        elif row.get('status')!='NOT CHECKED':
            self.activity.append(row['name']+' attached'); self.activity=self.activity[-20:]; self.refresh_workspace()
        for i in range(self.tree.topLevelItemCount()):
            item=self.tree.topLevelItem(i)
            if item.text(0)==row['name']: self.tree.setCurrentItem(item); break

    def show_tools(self):
        text='\n'.join(f'{name}: '+('available' if find_executable(cmd) else 'missing / untrusted / inaccessible') for name,cmd in [('age encryption','age'),('age key generation','age-keygen'),('ClamAV','clamscan'),('Secure Boot utility','mokutil'),('Network inventory','ss'),('Service inventory','systemctl'),('USB inventory','lsusb'),('Login history','last'),('Lynis','lynis'),('AIDE','aide'),('chkrootkit','chkrootkit'),('OpenSSL signing','openssl')]); QMessageBox.information(self,'Scanner tools',text+'\n\nAvailability does not guarantee successful scans. Live administrator audits are disabled in this build. Lynis and AIDE imports remain available.')
    def online_lookup_allowed(self):
        return self.settings.value('privacy/allow_virustotal', True, type=bool)
    def report_directory(self):
        path = Path(self.settings.value('reports/directory', str(Path.home()), type=str))
        return path if path.is_absolute() and path.is_dir() else Path.home()
    def build_settings_page(self):
        page = QWidget(); layout = QVBoxLayout(page)
        layout.setContentsMargins(19,15,19,12); layout.setSpacing(11)
        layout.addWidget(label('WORKSPACE  /  SETTINGS','eyebrow'))
        hero,h=panel('hero'); h.addWidget(label('Settings','heading'))
        note=label('Local preferences apply to your account. ClamAV updates are a separate system-wide setting.','muted'); note.setWordWrap(True); h.addWidget(note); layout.addWidget(hero)
        card,c=panel(); c.addWidget(label('01  •  Startup preferences','section'))
        c.addWidget(label('Default scan mode')); self.pref_scan=QComboBox(); self.pref_scan.setObjectName('defaultScanMode'); self.pref_scan.addItems(['Quick','Deep','Custom']); c.addWidget(self.pref_scan)
        c.addWidget(label('Deep Scan • ClamAV time limit for the next scan'))
        self.pref_deep = QComboBox()
        for minutes in DEEP_MINUTES:
            self.pref_deep.addItem(f'{minutes} minutes' if minutes < 480 else f'{minutes // 60} hours', minutes)
        self.pref_deep.setCurrentIndex(DEEP_MINUTES.index(DEFAULT_DEEP))
        c.addWidget(self.pref_deep)
        self.pref_extended = SettingsCheckBox('Deep Scan • inspect larger files (up to 256 MiB)')
        c.addWidget(self.pref_extended)
        note = label('Allows up to 512 MiB per input including extracted content. May use more memory, disk and time. Other limits still apply.', 'muted')
        note.setWordWrap(True)
        c.addWidget(note)
        c.addWidget(label('Default encryption method')); self.pref_vault=QComboBox(); self.pref_vault.addItems(['Public / private key','Passphrase']); c.addWidget(self.pref_vault)
        note=label('Applied on the next launch. Scans never start automatically; private keys and passphrases are not saved in preferences.','muted'); note.setWordWrap(True); c.addWidget(note); layout.addWidget(card)
        card,c=panel(); c.addWidget(label('02  •  Reports','section')); c.addWidget(label('Default report export folder'))
        row=QHBoxLayout(); self.pref_folder=QLineEdit(); self.pref_folder.setReadOnly(True); row.addWidget(self.pref_folder,1); browse=QPushButton('Choose folder'); browse.clicked.connect(self.choose_report_directory); row.addWidget(browse); c.addLayout(row)
        note=label('Sets the starting folder for plain JSON report exports. You still choose the destination. Exports retain owner-only permissions and overwrite protection.','muted'); note.setWordWrap(True); c.addWidget(note); layout.addWidget(card)
        card,c=panel(); c.addWidget(label('03  •  Privacy','section')); self.pref_online=SettingsCheckBox('Allow optional VirusTotal lookups'); c.addWidget(self.pref_online)
        note=label('Turn off to block VirusTotal lookups from ZeroTamper. When allowed, each browser lookup still requires explicit consent. Local checks remain available.','muted'); note.setWordWrap(True); c.addWidget(note); layout.addWidget(card)
        row=QHBoxLayout(); reset=QPushButton('Restore defaults'); reset.clicked.connect(self.reset_preferences_form); row.addWidget(reset); row.addStretch(); save=QPushButton('Save preferences'); save.setObjectName('savePreferences'); save.clicked.connect(self.save_preferences); row.addWidget(save); layout.addLayout(row)
        self.pref_status=label('Changes take effect only after Save preferences.','muted'); self.pref_status.setWordWrap(True); layout.addWidget(self.pref_status)
        from .clamav_updates import build_controls
        card,c=panel(); c.addWidget(label('04  •  ClamAV automatic updates','section'))
        note=label('FreshClam downloads virus signatures in the background. These controls apply immediately after confirmation, independently of Save preferences. Scans stay local.','muted')
        note.setWordWrap(True); c.addWidget(note)
        self.refresh_updates=build_controls(self,c)
        layout.addWidget(card); layout.addStretch()
        scroll=QScrollArea(); scroll.setWidgetResizable(True); scroll.setWidget(page); self.stack.addWidget(scroll)
    def saved_deep_minutes(self):
        return deep_minutes(self.settings.value('scan/deep_minutes', str(DEFAULT_DEEP)))

    def saved_extended_files(self):
        return self.settings.value('scan/extended_files', 'off') == 'on'

    def show_settings(self):
        self.pref_extended.setChecked(self.saved_extended_files())
        self.pref_deep.setCurrentIndex(DEEP_MINUTES.index(self.saved_deep_minutes()))
        default=self.settings.value('scan/default_mode','Quick',type=str)
        self.pref_scan.setCurrentText(default if default in ('Quick','Deep','Custom') else 'Quick')
        self.pref_vault.setCurrentIndex(1 if self.settings.value('vault/default_mode','Key',type=str)=='Passphrase' else 0)
        self.pref_folder.setText(str(self.report_directory())); self.pref_online.setChecked(self.online_lookup_allowed())
        self.pref_status.setText('Changes take effect only after Save preferences.'); self.show_page(2,'Settings')
        self.refresh_updates()
    def choose_report_directory(self):
        path=QFileDialog.getExistingDirectory(self,'Choose default report export folder',self.pref_folder.text())
        if path: self.pref_folder.setText(path)
    def reset_preferences_form(self):
        self.pref_extended.setChecked(False)
        self.pref_deep.setCurrentIndex(DEEP_MINUTES.index(DEFAULT_DEEP))
        self.pref_scan.setCurrentText('Quick'); self.pref_vault.setCurrentIndex(0); self.pref_folder.setText(str(Path.home())); self.pref_online.setChecked(True)
        self.pref_status.setText('Defaults selected. Click Save preferences to apply.')
    def save_preferences(self):
        path=Path(self.pref_folder.text())
        if not path.is_absolute() or not path.is_dir():
            self.pref_status.setText('Choose an existing report folder.'); return
        self.settings.setValue('scan/extended_files', 'on' if self.pref_extended.isChecked() else 'off')
        self.settings.setValue('scan/deep_minutes', self.pref_deep.currentData())
        self.settings.setValue('scan/default_mode',self.pref_scan.currentText())
        self.settings.setValue('vault/default_mode','Passphrase' if self.pref_vault.currentIndex()==1 else 'Key')
        self.settings.setValue('reports/directory',str(path)); self.settings.setValue('privacy/allow_virustotal',self.pref_online.isChecked()); self.settings.sync()
        if self.settings.status()!=QSettings.Status.NoError:
            self.pref_status.setText('Could not persist preferences. Check access to your settings file.'); return
        if self.scan_mode == 'Deep': self.set_scan_mode('Deep')
        self.pref_status.setText('Preferences saved. Startup defaults apply on the next launch; report folder and privacy apply now.')
    def set_scan_mode(self, mode):
        if self.worker and self.worker.isRunning(): return
        self.scan_mode=mode
        for name,b in self.mode_buttons.items(): b.setChecked(name==mode)
        custom=mode=='Custom'; self.pick_file.setVisible(custom); self.pick_folder.setVisible(custom)
        if mode=='Quick': text='ClamAV • user startup folders, local executables, up to 100 recent files per download folder (7 days)'
        elif mode=='Deep':
            text=f'ClamAV • selected system folders and home • {self.saved_deep_minutes()} min engine limit'
            if self.saved_extended_files():
                text += ' • extended file limits'
        else: text='Core checks + ClamAV • '+(str(self.custom_target) if self.custom_target else 'choose a file or folder')
        self.scope_label.setText(text)
        if hasattr(self,'report') and self.report is not None:
            self.results_hint.setText('Showing previous '+self.report.get('scan_mode','')+' scan • select Scan Again to run the chosen mode.')
    def choose_scan_file(self):
        path,_=QFileDialog.getOpenFileName(self,'Select file to scan',str(Path.home()),'All files (*)')
        if path: self.custom_target=Path(path); self.set_scan_mode('Custom')
    def choose_scan_folder(self):
        path=QFileDialog.getExistingDirectory(self,'Select folder to scan',str(Path.home()))
        if path: self.custom_target=Path(path); self.set_scan_mode('Custom')
    def update_elapsed(self):
        seconds=int(time.monotonic()-self.scan_started); minutes,seconds=divmod(seconds,60)
        self.elapsed.setText(f'Elapsed  {minutes:02d}:{seconds:02d}')
        if (getattr(self, 'engine_started', None) is not None and self.scan_timer.isActive()
                and self.worker and self.worker.isRunning() and not self.cancel_requested):
            elapsed = int(time.monotonic() - self.engine_started)
            phase = getattr(self, "engine_phase", "ClamAV")
            self.status.setText(f'{phase} • {elapsed//60:02d}:{elapsed%60:02d} elapsed • {self.worker.deep_minutes} min limit')

    def cancel_scan(self):
        if self.worker and self.worker.isRunning():
            self.cancel_requested=True; self.worker.requestInterruption(); self.cancel_button.setEnabled(False); self.status.setText('Cancelling safely… current core check may need to finish.')
    def show_scan_stage(self,text):
        if self.scan_mode == 'Deep' and text.startswith('ClamAV • loading'):
            self.engine_started = time.monotonic()
        if self.scan_mode == 'Deep' and text.startswith('ClamAV • phase '):
            self.engine_phase = text
        if not self.cancel_requested: self.status.setText(text)
    def scan_cancelled(self):
        from datetime import datetime, timezone
        from .malware import observed_alerts
        queued = getattr(self, '_late_findings', None)
        self._late_findings = None
        rows = queued if queued is not None else getattr(self.worker, 'cancelled_alerts', ())
        alerts = observed_alerts(rows)
        if alerts:
            names = {r['name'] for r in alerts}
            remaining = [dict(name=name, status='NOT CHECKED',
                              detail='Scan cancelled. No verdict retained.')
                         for name, _ in CHECKS if name not in names]
            partial = dict(app_version=__version__, cancelled=True, coverage_incomplete=True,
                           cancelled_at=datetime.now(timezone.utc).isoformat(),
                           scan_mode=getattr(self.worker, 'mode', self.scan_mode),
                           findings=alerts + remaining, snapshot={},
                           limitations='Scan cancelled. Only detections and review alerts were retained.')
            self.cancel_requested = False
            self.finding_search.clear()
            self.finding_filter.setCurrentIndex(0)
            self.finished_scan(partial, record_scan=False)
            return
        self.home_scan_phase='cancelled'; self.refresh_home_scan()
        self.set_summary('Scan cancelled','No complete report was produced. Run a new scan when ready.','review')
        self.results_hint.setText('Scan cancelled • no completed results')
        for i in range(self.tree.topLevelItemCount()):
            item=self.tree.topLevelItem(i); item.setText(1,'○  Not checked'); item.setData(0,Qt.ItemDataRole.UserRole,{'name':item.text(0),'status':'NOT CHECKED','detail':'Scan cancelled. No completed verdict.'})
        self.filter_findings(); self.show_detail(self.tree.currentItem(),None)
    def show_about(self):
        QMessageBox.information(self,'About ZeroTamper',f'ZeroTamper UI {DISPLAY_VERSION} • release candidate\nTrust nothing. Verify everything.\n\nLocal read-only security checks. No telemetry or automatic remediation. Ed25519 baseline signatures; no hardware attestation or guaranteed full-device coverage. A clean scan is not proof of security.')

    def set_summary(self, heading, status, state='ready'):
        self.heading.setText(heading); self.status.setText(status); self.shield.set_state(state)
        if hasattr(self,'dash_heading') and self.report is None:
            self.dash_heading.setText('No current results'); self.dash_status.setText(heading+' • '+status)
    def reset_results(self):
        self.home_scan_phase="idle"; self.report = None; self.tree.clear(); self.detail.clear(); self.detail_title.setText('Nothing selected'); self.overview.set_rows(None); self.compact_coverage.setText('No current results'); self.finding_search.clear(); self.finding_filter.setCurrentIndex(0)
        self.results_hint.setText('No current scan results.')
        for w in self.metrics.values(): w.setText('—')
        for card in self.metric_cards.values(): card.setChecked(False); card.setEnabled(False)
        self.save.setEnabled(False); self.export.setEnabled(False); self.populate_pending(); self.refresh_workspace()
    def start_scan(self):
        if self.worker and self.worker.isRunning(): return
        target=None
        if self.scan_mode=='Custom':
            if self.custom_target is None:
                self.status.setText('Select a file or folder for Custom Scan.'); return
            target=self.custom_target
        self.reset_results(); self.cancel_requested=False
        for b in (self.scan_button,self.load,self.save,self.export,self.pick_file,self.pick_folder,*self.mode_buttons.values()): b.setEnabled(False)
        self.scan_button.setText('Scanning…'); self.progress.show(); self.cancel_button.setEnabled(True); self.cancel_button.show(); self.elapsed.show(); self.scan_started=time.monotonic(); self.update_elapsed(); self.scan_timer.start()
        self.home_scan_phase="running"; self.refresh_home_scan()
        self.set_summary(self.scan_mode+' scan running','Collecting security evidence…','running')
        self.worker=Worker(self.baseline,target,self.scan_mode,self.baseline_fingerprint,self.baseline_rejected)
        self.worker.deep_minutes = self.saved_deep_minutes()
        self.worker.extended_files = self.scan_mode == 'Deep' and self.saved_extended_files()
        self.engine_started = None
        self.engine_phase = "ClamAV"
        self.worker.progress.connect(self.show_scan_stage); self.worker.result.connect(self.scan_result_ready); self.worker.cancelled.connect(self.scan_cancelled)
        self.worker.failure.connect(self.failed_scan); self.worker.finished.connect(self.enable_controls); self.worker.start()
    def enable_controls(self):
        self.scan_timer.stop(); self.update_elapsed(); self.progress.hide(); self.cancel_button.hide(); self.scan_button.setText('▶  Scan Again')
        for b in (self.scan_button,self.load,self.pick_file,self.pick_folder,*self.mode_buttons.values()): b.setEnabled(True)
        self.save.setEnabled(self.report is not None and not self.report.get('cancelled')
                             and not signing_block(self.report)); self.export.setEnabled(self.report is not None); self.refresh_workspace()
        self.save.setToolTip(signing_explanation(self.report))
    def failed_scan(self, error):
        if self.cancel_requested: self.scan_cancelled(); return
        self.home_scan_phase='failed'; self.refresh_home_scan()
        self.set_summary('Scan failed','No security conclusion could be reached.','failed'); self.detail_title.setText('Scanner error'); self.detail.setPlainText(error)
    def scan_result_ready(self, report):
        # Only a new scan result should navigate. Audit refreshes use finished_scan directly.
        if self.cancel_requested:
            self._late_findings = report['findings']
            self.scan_cancelled()
            return
        from .dashboard_reasons import prepare_audit_rows
        prepare_audit_rows(report['findings'])
        self.finished_scan(report)
        if self.stack.currentIndex() == 0:
            self.go_dashboard()
            self.dashboard_scroll.verticalScrollBar().setValue(0)

    def finished_scan(self, report, record_scan=True):
        if self.cancel_requested: self.scan_cancelled(); return
        self.home_scan_phase='completed'; self.report = report; rows = report['findings']; self.tree.clear()
        count = {s: sum(r['status']==s for r in rows) for s in COLORS}
        self.metrics['clear'].setText(str(count['NO FINDING']+count['NO CHANGE']))
        self.metrics['review'].setText(str(count['REVIEW'])); self.metrics['detected'].setText(str(count['DETECTED']))
        self.metrics['unchecked'].setText(str(count['NOT CHECKED'])); self.metrics['info'].setText(str(count['INFO'])); self.overview.set_rows(rows)
        self.compact_coverage.setText(f"{len(rows)-count['NOT CHECKED']} of {len(rows)} checks with results  •  {count['NOT CHECKED']} not checked")
        status = f"Completed · {report.get('scan_mode','Device')} scan · {count['NOT CHECKED']} not checked · {count['INFO']} informational · {len(rows)} total checks"
        from .dashboard_reasons import incomplete_clamav, scan_stop
        stop = scan_stop(rows)
        if stop:
            status = f'ClamAV scan incomplete • {stop.capitalize()} · ' + status.removeprefix('Completed · ')
        elif any(map(incomplete_clamav, rows)):
            status = 'ClamAV scan incomplete • ' + status
        if report.get('cancelled') is True:
            self.home_scan_phase = 'cancelled'
            self.save.setEnabled(False)
            self.set_summary('Scan cancelled', home_scan_summary(report)['message'],
                             'detected' if count['DETECTED'] else 'review')
        elif count['DETECTED']: self.set_summary('Detections found',status,'detected')
        elif count['REVIEW']: self.set_summary('Review recommended',status,'review')
        elif stop: self.set_summary(f'ClamAV {stop} · incomplete',status,'review')
        elif count['NOT CHECKED'] or count['INFO'] or not rows: self.set_summary('Scan complete · limited coverage',status,'review')
        else: self.set_summary('No findings in completed checks',status,'clear')
        self.results_hint.setText(f"{report.get('scan_mode','Device')} scan · {len(rows)} checks reported · select a row for evidence")
        order = {'DETECTED':0,'REVIEW':1,'NOT CHECKED':2,'INFO':3,'NO CHANGE':4,'NO FINDING':4}
        from .dashboard_reasons import result_label
        for r in sorted(rows,key=lambda r:order.get(r['status'],5)):
            item = QTreeWidgetItem([r['name'], {'DETECTED':'×  ','REVIEW':'!  ','NOT CHECKED':'○  ','INFO':'ⓘ  ','NO CHANGE':'✓  ','NO FINDING':'✓  '}.get(r['status'],'')+result_label(r, LABELS.get(r['status'],r['status']))])
            item.setToolTip(1,result_label(r, LABELS.get(r['status'],r['status'])))
            item.setData(0,Qt.ItemDataRole.UserRole,r); item.setToolTip(0,r['name']); item.setForeground(1,QColor(COLORS.get(r['status'],'#a6b7c8')))
            self.tree.addTopLevelItem(item)
        self.filter_findings()
        if record_scan:
            c=counts_for(rows); self.scan_history.append((report.get('scan_mode','Device'),len(rows)-c['unchecked'],c['review']+c['detected']))
            self.scan_history=self.scan_history[-7:]
            event = f' scan · ClamAV {stop}' if stop else ' scan completed'
            self.activity.append(report.get('scan_mode','Device') + event)
            self.activity=self.activity[-20:]
        self.refresh_workspace()
    METRIC_FILTERS={'clear':5,'review':1,'detected':2,'unchecked':3,'info':4}
    def select_metric(self,key):
        if self.report is None: return
        index=self.METRIC_FILTERS[key]
        target=0 if self.finding_filter.currentIndex()==index else index
        self.finding_search.clear()
        self.finding_filter.setCurrentIndex(target)
        self.filter_findings()
        if self.tree.currentItem() is not None:
            self.tree.scrollToItem(self.tree.currentItem())

    def filter_findings(self, *_):
        active=self.finding_filter.currentIndex()
        for key,card in self.metric_cards.items():
            card.setEnabled(self.report is not None)
            card.setChecked(self.report is not None and active==self.METRIC_FILTERS[key])
        query=self.finding_search.text().strip().casefold()
        wanted=[None,{'REVIEW'},{'DETECTED'},{'NOT CHECKED','PENDING'},{'INFO'},{'NO FINDING','NO CHANGE'}][self.finding_filter.currentIndex()]
        first=None; current=self.tree.currentItem(); shown=0
        for i in range(self.tree.topLevelItemCount()):
            item=self.tree.topLevelItem(i); row=item.data(0,Qt.ItemDataRole.UserRole) or {}
            visible=(not query or query in item.text(0).casefold() or query in item.text(1).casefold()) and (wanted is None or row.get('status') in wanted)
            item.setHidden(not visible)
            if visible:
                shown+=1
                if first is None: first=item
        if first is None:
            self.tree.setCurrentItem(None); self.show_detail(None,None)
            if self.report is not None:
                self.detail_title.setText('No matching findings')
                self.detail.clear()
        elif current is None or current.isHidden():
            self.tree.setCurrentItem(first)
        if self.report is not None:
            total=self.tree.topLevelItemCount()
            mode=self.report.get('scan_mode','Device')
            if self.report.get('cancelled'):
                mode='Cancelled ' + mode
            if active or query:
                self.results_hint.setText(f'{mode} scan · Showing {shown} of {total} checks · {self.finding_filter.currentText()}')
            else:
                self.results_hint.setText(f'{mode} scan · {total} checks reported · select a row for evidence')
        self.refresh_finding_position()
    def visible_findings(self):
        return [self.tree.topLevelItem(i) for i in range(self.tree.topLevelItemCount()) if not self.tree.topLevelItem(i).isHidden()]
    def refresh_finding_position(self):
        if not hasattr(self,'finding_position'): return
        items=self.visible_findings() if self.report is not None else []; current=self.tree.currentItem()
        index=items.index(current) if current in items else -1
        self.finding_position.setText(f'{index+1} / {len(items)}' if index>=0 else '—')
        self.prev_finding.setEnabled(index>0); self.next_finding.setEnabled(0<=index<len(items)-1)
    def step_finding(self,delta):
        if self.report is None: return
        items=self.visible_findings(); current=self.tree.currentItem()
        if current in items and 0<=items.index(current)+delta<len(items):
            item=items[items.index(current)+delta]; self.tree.setCurrentItem(item); self.tree.scrollToItem(item)
    def show_status_help(self):
        d=QDialog(self); d.setWindowTitle('ZeroTamper | Understand results'); d.resize(620,440); l=QVBoxLayout(d)
        for status,title in [('DETECTED','Detection'),('REVIEW','Needs review'),('NOT CHECKED','Not checked'),('INFO','Information'),('NO FINDING','No finding'),('NO CHANGE','No change')]:
            help_text = STATUS_HELP[status]
            if status == 'NOT CHECKED':
                help_text += ' This includes partial checks, missing baselines and pending audits. Open Audit to import Lynis or AIDE reports. Select a row for details.'
            l.addWidget(label(title,'section')); note=label(help_text); note.setWordWrap(True); l.addWidget(note)
        b=QPushButton('Close'); b.clicked.connect(d.accept); l.addWidget(b); d.exec()
    def show_detail(self, item, previous):
        self.refresh_finding_position()
        if not item:
            self.detail_title.setText('Nothing selected'); self.detail.clear(); return
        row=item.data(0,Qt.ItemDataRole.UserRole) or {}
        from .dashboard_reasons import result_label
        reason = result_label(row, '')
        title = item.text(1)
        if row.get('coverage_incomplete') is True and row.get('name') == 'ClamAV malware scan' and row.get('status') in ('DETECTED','REVIEW'):
            title = reason
        elif reason and reason != LABELS.get(row.get('status')):
            title = LABELS.get(row.get('status'), '') + ' • ' + reason
        self.detail_title.setText(item.text(0)+'\n'+title)
        self.detail.show_finding(row,dict(CHECKS).get(item.text(0),''))
    def clear_baseline(self, rejected=False):
        self.baseline=None; self.baseline_fingerprint=None; self.baseline_rejected=rejected
        self.reset_results(); self.baseline_label.setText('Baseline: rejected' if rejected else 'Baseline: not selected')
        self.set_summary('Baseline rejected' if rejected else 'Ready to scan','No trusted baseline selected.','review' if rejected else 'ready')
    def protect_existing_signing_key(self):
        key, _ = QFileDialog.getOpenFileName(
            self, 'Select legacy unencrypted signing key',
            str(Path.home()),
            'PEM (*.pem);;All files (*)'
        )

        if not key:
            return

        target, _ = QFileDialog.getSaveFileName(
            self, 'Save protected signing key',
            str(Path(key).with_suffix('.protected.pem')),
            'PEM (*.pem)',
            options=QFileDialog.Option.DontConfirmOverwrite
        )

        if not target:
            return

        dialog = PassphraseDialog(self, True)
        dialog.setWindowTitle('Protect existing signing key')
        dialog.action.setText('Protect key')

        try:
            if dialog.exec() != QDialog.DialogCode.Accepted:
                return

            password = dialog.take_secret()

            saved, fingerprint = migrate_signing_key(
                key, target, password
            )

            self.signing_private = Path(saved)

            QMessageBox.information(
                self, 'Signing key protected',
                'Encrypted copy saved successfully.\n\n'
                'Public fingerprint preserved:\n'
                + fingerprint +
                '\n\nThe original unencrypted key remains. '
                'Secure it separately after verifying the new copy.'
            )

        except Exception as exc:
            QMessageBox.warning(
                self, 'Migration failed', str(exc)
            )

        finally:
            dialog.deleteLater()

    def generate_baseline_keys(self):
        parent=QFileDialog.getExistingDirectory(self,'Choose signing key storage (prefer trusted removable media)',str(Path.home()))
        if not parent: return
        try:
            password, ok = QInputDialog.getText(
                self, 'Protect signing key',
                'Create a strong passphrase (at least 12 characters):',
                QLineEdit.EchoMode.Password
            )
            if not ok: return

            check_passphrase(password, encrypt=True)

            confirmation, ok = QInputDialog.getText(
                self, 'Confirm passphrase',
                'Enter the same passphrase again:',
                QLineEdit.EchoMode.Password
            )
            if not ok: return
            if password != confirmation:
                raise ValueError('Passphrases do not match.')

            folder,fp=generate_signing_keys(parent,password); self.signing_private=folder/'signing-private.pem'
            QMessageBox.information(self,'Signing keys created',f'New key directory:\n{folder}\n\nPublic key SHA-256:\n{fp}\n\nRecord this fingerprint independently. Back up the private key and keep it offline when not signing. The private key is passphrase-encrypted. Keep its passphrase and backup securely separated.')
        except Exception as exc: QMessageBox.warning(self,'Key generation failed',str(exc))
    def accept_baseline(self,snapshot,fp):
        self.baseline=snapshot; self.baseline_fingerprint=fp; self.baseline_rejected=False
        self.reset_results(); self.baseline_label.setText('Baseline: signature verified • '+fp[:12]+'…'); self.set_summary('Ready to compare','Signature verified. Run a new scan against the selected baseline.')
    def load_file(self):
        path,_=QFileDialog.getOpenFileName(self,'Load signed baseline',str(Path.home()),'JSON (*.json)')
        if not path: return
        key,_=QFileDialog.getOpenFileName(self,'Select independently trusted Ed25519 PUBLIC key',str(Path.home()),'PEM (*.pem);;All files (*)')
        if not key: return
        try:
            snapshot,fp=verify_baseline(baseline_read(path),baseline_read(key,65536))
            if QMessageBox.question(self,'Confirm trusted signing key','Verify this SHA-256 fingerprint against your independent record:\n'+fp+'\n\nDo you trust this public key?',QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)!=QMessageBox.StandardButton.Yes: return
            if not confirm_baseline_candidate(self, snapshot):
                return

            self.accept_baseline(snapshot,fp)
        except Exception as exc:
            if self.baseline is not None and self.baseline_fingerprint:
                QMessageBox.warning(
                    self,
                    'New baseline rejected',
                    str(exc) + '\n\nPreviously verified baseline retained. '
                    'Existing scan results have not been cleared.'
                )
            else:
                self.clear_baseline(True)
                QMessageBox.warning(
                    self, 'Baseline rejected', str(exc)
                )
    def save_baseline(self):
        reason = signing_block(self.report or {})
        if reason:
            QMessageBox.warning(self, 'Baseline unavailable',
                                reason + ' Run a new scan before signing a baseline.')
            return
        if not self.report or self.report.get('cancelled') is True: return
        if any(r['status']=='DETECTED' for r in self.report['findings']):
            QMessageBox.warning(self,'Detections present','Investigate detections and independently establish a trusted state before signing a baseline.'); return
        from copy import deepcopy
        from .persistence import baseline_snapshot
        original = deepcopy(self.report['snapshot'])
        findings = deepcopy(self.report['findings'])
        active = getattr(self, 'baseline', None)
        try:
            candidate = baseline_snapshot(deepcopy(original))
            if not confirm_baseline_candidate(self, candidate, findings=findings):
                return
        except (ValueError, TypeError, KeyError) as exc:
            QMessageBox.warning(self, 'Invalid baseline evidence', str(exc))
            return
        if 'aide_reference_v1' in candidate:
            from zerotamper.aide_reference import (
                validate_aide_baseline_record
            )

            record = validate_aide_baseline_record(
                candidate['aide_reference_v1']
            )

            message = (
                'Include these AIDE reference fingerprints '
                'in your signed baseline?\n\n'
                'Configuration SHA-256:\n'
                + record['reference']['configuration']['sha256']
                + '\n\nDatabase SHA-256:\n'
                + record['reference']['database']['sha256']
                + '\n\nVerify the reference independently. '
                'A successful AIDE check does not establish '
                'that its reference was originally clean.'
            )

            if QMessageBox.question(
                self,
                'Approve AIDE reference',
                message,
                QMessageBox.StandardButton.Yes |
                QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No
            ) != QMessageBox.StandardButton.Yes:
                return

        key,_=QFileDialog.getOpenFileName(self,'Select your trusted Ed25519 PRIVATE signing key',str(self.signing_private or Path.home()),'PEM (*.pem);;All files (*)')
        if not key: return
        path,_=QFileDialog.getSaveFileName(self,'Save signed baseline',str(Path.home()/'zerotamper-baseline.signed.json'),'JSON (*.json)',options=QFileDialog.Option.DontConfirmOverwrite)
        if not path: return
        try:
            password, ok = QInputDialog.getText(
                self, 'Unlock signing key',
                'Enter your signing key passphrase:',
                QLineEdit.EchoMode.Password
            )
            if not ok: return

            if (not self.report or self.report.get('cancelled') or signing_block(self.report)
                    or self.report['snapshot'] != original
                    or baseline_snapshot(original) != candidate
                    or self.report['findings'] != findings
                    or getattr(self, 'baseline', None) is not active):
                raise ValueError('Scan changed. Review the current report before signing.')
            envelope,public=sign_baseline(candidate,key,password)
            raw=json.dumps(envelope,indent=2,ensure_ascii=True,allow_nan=False).encode('utf-8')+b'\n'
            snapshot,fp=verify_baseline(raw,public)
            if snapshot != candidate:
                raise ValueError('Verified snapshot differs from the approved snapshot.')

            protected_output(path,lambda out:out.write(raw))
            self.accept_baseline(snapshot,fp)
            QMessageBox.information(self,'Signed baseline saved','Signature verified against the public key derived from your selected signing key.\nSigner SHA-256:\n'+fp+'\nKeep the public key and baseline on trusted storage.')
        except Exception as exc: QMessageBox.warning(self,'Could not sign baseline',str(exc))
    def export_report(self):
        if not self.report: return
        report = self.report
        prompt = QMessageBox(self)
        prompt.setWindowTitle('Export scan report')
        prompt.setText('This report may identify you and your device.')
        prompt.setInformativeText(
            'It may include a machine ID hash, usernames, file paths, login history '
            'and listening addresses. Anyone who can read an unencrypted JSON file '
            'can see these details. Encrypt the report before sharing or storing it.')
        encrypted = prompt.addButton('Encrypt report (.age)', QMessageBox.ButtonRole.AcceptRole)
        plain = prompt.addButton('Export unencrypted JSON', QMessageBox.ButtonRole.ActionRole)
        cancel = prompt.addButton(QMessageBox.StandardButton.Cancel)
        prompt.setDefaultButton(cancel)
        prompt.setEscapeButton(cancel)
        prompt.exec()
        choice = prompt.clickedButton()
        if self.report is not report:
            return
        if choice is encrypted:
            if self.vault.busy():
                QMessageBox.information(self, 'Vault busy', 'Wait for the current operation to finish, then export again.')
                return
            self.vault.encrypt_report()
            return
        if choice is not plain:
            return
        path,_ = QFileDialog.getSaveFileName(self,'Export report',report_suggestion(self.report_directory(), False),'JSON (*.json)',options=QFileDialog.Option.DontConfirmOverwrite)
        if path and self.report is report:
            try: protected_output(path,lambda out:out.write((json.dumps(report,indent=2,allow_nan=False)+'\n').encode('utf-8')))
            except (OSError, ValueError, TypeError) as exc: QMessageBox.warning(self,'Could not export',str(exc))
    def closeEvent(self,event):
        if getattr(self,'updater_busy',False):
            QMessageBox.information(self,'ClamAV updates','Wait for the service change to finish before closing.')
            event.ignore()
            return
        if self.vault.busy():
            QMessageBox.information(self,'Vault busy','Close the app after the encryption operation completes.'); event.ignore(); return
        if self.worker and self.worker.isRunning():
            QMessageBox.information(self,'Scan running','Close the app after the current scan completes.'); event.ignore()
        else: event.accept()
