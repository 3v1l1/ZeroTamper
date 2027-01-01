"""Qt background workers for security operations."""

import subprocess
from PySide6.QtCore import QThread, Signal

from . import __version__
from .scanner import scan, checked, failed_check
from .dashboard_reasons import PENDING
from .malware import DEFAULT_DEEP, scan_seconds
from .package_finding import collect_package_finding
from .malware import observed_alerts, ScanCancelled, malware_targets, scan_clamav
from .audit_reports import parse_lynis_report, parse_aide_report
from .live_audit import (
    HELPER_VERSION,
    collect_protected_inventory,
    run_audit,
    rootkit_row,
)
from .scan_results import (
    protected_integrity_result,
    collect_startup_persistence,
    extra_inventory,
    baseline_signature_row,
)


class Worker(QThread):
    progress=Signal(str); result=Signal(object); failure=Signal(str); cancelled=Signal()
    def __init__(self, baseline, target, mode, fingerprint=None, rejected=False):
        super().__init__(); self.baseline=baseline; self.target=target; self.mode=mode; self.fingerprint=fingerprint; self.rejected=rejected
    deep_minutes = DEFAULT_DEEP
    extended_files = False
    def check_cancel(self):
        if self.isInterruptionRequested(): raise ScanCancelled()
    def stage(self,text):
        self.check_cancel(); self.progress.emit('Core • '+text)
    def run(self):
        report = None
        self.cancelled_alerts = []
        try:
            self.check_cancel()
            report=scan(self.baseline,self.stage,False)
            rows = report['findings']
            if not report.get('snapshot_failed'):
                integrity = checked('Protected file integrity', protected_integrity_result,
                                    report['snapshot'], self.baseline)
                for i, old in enumerate(rows):
                    if old['name'] == integrity['name']:
                        if old['status'] in ('REVIEW', 'DETECTED') and integrity['status'] == 'NOT CHECKED':
                            old['coverage_incomplete'] = True
                            old['detail'] += '\n' + integrity['detail']
                        else:
                            rows[i] = integrity
                        break
            self.stage('Inspecting startup persistence…')
            try:
                startup = collect_startup_persistence(
                    report['snapshot'], self.baseline, self.fingerprint,
                    self.rejected, self.isInterruptionRequested)
            except ScanCancelled:
                raise
            except Exception as exc:
                report['startup_reference_failed'] = True
                startup = failed_check('Startup persistence inventory', exc)
            if 'persistence_v2' not in report['snapshot']:
                report['startup_reference_failed'] = True
            rows.append(startup)
            self.stage('Collecting USB and login inventory…')
            try:
                rows.extend(extra_inventory())
            except ScanCancelled:
                raise
            except Exception as exc:
                rows.extend(failed_check(name, exc) for name in
                            ('Connected USB devices', 'Recent recorded logins'))
            self.check_cancel()
            if self.mode == 'Deep':
                self.stage('Verifying selected installed packages…')
            rows.append(checked('Package integrity', collect_package_finding,
                                self.mode, self.isInterruptionRequested))
            self.check_cancel()
            targets, skipped = [], []
            try:
                targets, skipped = malware_targets(self.mode, self.target)
                result = scan_clamav(targets, self.isInterruptionRequested, self.progress.emit,
                                     timeout=scan_seconds(self.mode, self.deep_minutes),
                                     skipped=skipped, mode=self.mode, extended_files=self.extended_files)
            except ScanCancelled:
                raise
            except Exception as exc:
                result = failed_check('ClamAV malware scan', exc)
                result['coverage_incomplete'] = True
                result['malware_check_failed'] = True
            rows[:] = [r for r in rows if r['name'] != 'ClamAV malware scan']
            rows.append(result)
            self.check_cancel()
            rows.extend({'name': name, 'status': 'NOT CHECKED', 'detail': detail}
                        for name, detail in PENDING.items())
            rows.append(checked('Baseline signature', baseline_signature_row,
                                self.fingerprint, self.rejected, self.baseline))
            self.check_cancel()
            report['baseline_signer_sha256']=self.fingerprint
            report['app_version'] = __version__
            report['scan_mode']=self.mode; report['completed_at']=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
            report['malware_scope']=[str(p) for p in targets]
            report['malware_scope_notes']=skipped
            report['limitations']='Signed baseline authenticity does not establish device trust; running OS can falsify results. No rollback protection. Malware scanning is limited to selected scope, engine limits and accessible files. Package verification uses selected local package metadata and cannot establish independent authenticity. Optional rootkit screening is limited and separately run; no hardware attestation. Reports may contain local paths and network details.'
            self.result.emit(report)
        except ScanCancelled as exc:
            rows = report['findings'] if report else []
            self.cancelled_alerts = observed_alerts([*rows, *exc.alerts])
            self.cancelled.emit()
        except Exception as exc: self.failure.emit(str(exc))


class LiveAuditWorker(QThread):
    result = Signal(object)
    failure = Signal(str)
    def __init__(self, engine):
        super().__init__(); self.engine=engine
    def run(self):
        try:
            if self.engine == 'integrity':
                inventory = collect_protected_inventory(
                    self.isInterruptionRequested
                )

                if self.isInterruptionRequested():
                    raise ValueError('Audit cancelled.')

                self.result.emit({
                    'inventory': inventory,
                    'helper_version': HELPER_VERSION,
                    'audit_completed_at': __import__('datetime').datetime.now(
                        __import__('datetime').timezone.utc
                    ).isoformat()
                })
                return

            data=run_audit(self.engine,self.isInterruptionRequested)
            if self.engine=='chkrootkit': row=rootkit_row(data)
            else:
                row=parse_lynis_report(data['report']) if self.engine=='lynis' else parse_aide_report(data['report'].encode('utf-8'))
                key='audit' if self.engine=='lynis' else 'aide'
                row[key]['source']='live administrator-authorized run; unsigned'
                if self.engine=='aide':
                    counts=row[key]['counts']; expected=sum(bit for name,bit in [('added',1),('removed',2),('changed',4)] if counts[name])
                    if expected!=data['returncode']: raise ValueError('AIDE exit code does not agree with report.')
                    from .aide_reference import attach_aide_reference
                    attach_aide_reference(row, data.get('reference'))
                    row['detail']=row['detail'].replace('Imported AIDE','Live AIDE',1).replace(' (not a live scan)','').replace('Unsigned historical report; host, scan configuration and reference database are not independently verified.','Unsigned live report; coverage depends on the installed administrator-controlled AIDE configuration. Reference trust is not independently verified.')
                else:
                    row['detail']=row['detail'].replace('Imported Lynis','Live Lynis',1).replace(' (not a live scan)','').replace('Report is unsigned; source, age and host must be independently verified.','Report is unsigned; running OS and audit engine must be trusted.')
                if data.get('stderr'):
                    row['detail']+='\n\nENGINE DIAGNOSTICS\n'+data['stderr'][:4000]
                    row['status']='REVIEW'
            if self.isInterruptionRequested(): raise ValueError('Audit cancelled.')
            row['helper_version'] = HELPER_VERSION
            row['audit_completed_at']=__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat()
            self.result.emit(row)
        except Exception as exc: self.failure.emit(str(exc))


class VaultWorker(QThread):
    cancelled = Signal()
    result = Signal(object); failure = Signal(str)
    def __init__(self, task):
        super().__init__(); self.task = task
    def run(self):
        from .vault_control import VaultCancelled, operation
        try:
            with operation(self.isInterruptionRequested):
                result = self.task()
            # Once publication succeeds, report success even on a late click.
            self.result.emit(result)
        except VaultCancelled:
            self.cancelled.emit()
        except subprocess.TimeoutExpired: self.failure.emit('Operation timed out. No completed output was published.')
        except Exception as exc: self.failure.emit(str(exc))
