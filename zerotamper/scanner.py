"""Read-only, unprivileged Linux checks. No network requests or remediation."""
from __future__ import annotations
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import stat
import subprocess
from datetime import datetime, timezone

VERSION = 1
FILES = ('/etc/passwd', '/etc/group', '/etc/sudoers', '/etc/ssh/sshd_config', '/etc/fstab', '/etc/hosts', '/etc/crontab', '/etc/ld.so.preload')


def finding(name, status, detail):
    return {'name': name, 'status': status, 'detail': detail}


def digest(path):
    try:
        # Nonblocking open prevents a substituted FIFO from hanging a scan.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, 'rb') as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return 'unavailable'
            h = hashlib.sha256()
            for block in iter(lambda: f.read(65536), b''):
                h.update(block)
            return h.hexdigest()
    except FileNotFoundError:
        return 'absent'
    except OSError:
        return 'unavailable'



from zerotamper.trusted_exec import (
    find_executable, trusted_run,
)


def command(args, timeout=12):
    try:
        exe = find_executable(args[0])

        if not exe:
            return None, (
                f'{args[0]}: trusted system executable unavailable.'
            )

        p = trusted_run(
            [exe, *args[1:]],
            capture_output=True,
            text=True,
            errors='replace',
            timeout=timeout
        )

        return p.returncode, (p.stdout + p.stderr).strip()

    except (OSError, ValueError, RuntimeError,
            subprocess.TimeoutExpired) as exc:
        return None, (
            f'Could not complete {args[0]}: '
            f'{type(exc).__name__}'
        )


def snapshot():
    files = {p: digest(p) for p in FILES}
    files[str(Path.home() / '.ssh/authorized_keys')] = digest(Path.home() / '.ssh/authorized_keys')
    # Only enabled system units are recorded, not transient service state.
    code, out = command(['systemctl', 'list-unit-files', '--state=enabled', '--no-legend', '--no-pager', '--plain'])
    services = sorted(line.split()[0] for line in out.splitlines() if len(line.split()) >= 2 and line.split()[1] == 'enabled') if code == 0 else None
    return {'schema': VERSION, 'created': datetime.now(timezone.utc).isoformat(),
            'identity': digest('/etc/machine-id'), 'files': files, 'enabled_services': services}


def load_baseline(path):
    return validate_baseline_data(json.loads(Path(path).read_text()))


def validate_baseline_data(data):
    """Validate the supplied snapshot without reopening it by name."""
    if not isinstance(data, dict) or data.get('schema') != VERSION or not isinstance(data.get('files'), dict) or not isinstance(data.get('identity'), str):
        raise ValueError('Unsupported or invalid baseline format.')
    if not all(isinstance(k, str) and isinstance(v, str) for k, v in data['files'].items()):
        raise ValueError('Invalid file inventory.')
    if data.get('enabled_services') is not None and (not isinstance(data['enabled_services'], list) or not all(isinstance(s, str) for s in data['enabled_services'])):
        raise ValueError('Invalid service inventory.')
    return data


def compare(current, baseline):
    if baseline is None:
        return [finding(n, 'NOT CHECKED', 'No trusted baseline selected. Create one only on a known-good system.') for n in ('Device identity', 'Protected file integrity', 'Enabled services')]
    old, new = baseline['identity'], current['identity']
    if old in ('absent', 'unavailable') or new in ('absent', 'unavailable'):
        ident = finding('Device identity', 'NOT CHECKED', 'Machine ID could not be read.')
    else:
        ident = finding('Device identity', 'NO CHANGE' if old == new else 'REVIEW', 'Machine ID hash matches.' if old == new else 'Machine ID hash changed. Reinstallation or tampering may explain this.')
    changed, unknown = [], []
    for p in sorted(set(current['files']) | set(baseline['files'])):
        a, b = baseline['files'].get(p, 'unavailable'), current['files'].get(p, 'unavailable')
        if 'unavailable' in (a, b): unknown.append(p)
        elif a != b: changed.append(p)
    detail = ('Changed: ' + ', '.join(changed) if changed else 'No differences in comparable files.')
    if unknown: detail += '\nNot comparable: ' + ', '.join(unknown)
    f = finding('Protected file integrity', 'REVIEW' if changed else 'NOT CHECKED' if unknown else 'NO CHANGE', detail)
    a, b = baseline.get('enabled_services'), current.get('enabled_services')
    if a is None or b is None:
        s = finding('Enabled services', 'NOT CHECKED', 'Service inventory unavailable.')
    else:
        added, removed = sorted(set(b)-set(a)), sorted(set(a)-set(b))
        s = finding('Enabled services', 'REVIEW' if added or removed else 'NO CHANGE', 'Added: '+(', '.join(added) or 'none')+'\nRemoved: '+(', '.join(removed) or 'none'))
    return [ident, f, s]



PASSWD_MAX_BYTES = 4 * 1024 * 1024


def privileged_accounts(path='/etc/passwd'):
    """Check local account records without following links or blocking on FIFOs."""
    name = 'Privileged local accounts'
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                return finding(name, 'NOT CHECKED', 'Local account database is not a regular file.')
            raw = stream.read(PASSWD_MAX_BYTES + 1)
    except OSError:
        return finding(name, 'NOT CHECKED', 'Cannot safely read local account database.')

    truncated = len(raw) > PASSWD_MAX_BYTES
    if truncated:
        raw = raw[:PASSWD_MAX_BYTES]
        # An incomplete final record cannot provide a reliable UID.
        raw = raw[:raw.rfind(b'\n') + 1]
    roots = unexpected = malformed = 0
    examples = []
    invalid_examples = []
    seen = set()
    for number, line in enumerate(raw.split(b'\n'), 1):
        if not line:
            continue
        fields = line.split(b':', 7)
        account = fields[0]
        bad = (len(fields) != 7 or not account or account in seen
               or any(ch < 32 or ch == 127 for ch in line))
        # Invalid UTF-8 is evidence requiring review, not an exception that
        # aborts the whole scan. Preserve the original bytes for safe display.
        try:
            line.decode('utf-8')
        except UnicodeError:
            bad = True
        seen.add(account)
        uid = None
        if len(fields) > 2:
            value = fields[2]
            if re.fullmatch(rb'[ \t]*[+-]?[0-9]+[ \t]*', value):
                digits = value.strip().lstrip(b'+-').lstrip(b'0')
                if len(digits) <= 10:
                    uid = int(digits or b'0')
                    if value.strip().startswith(b'-'):
                        uid = -uid
            if (uid is None or not 0 <= uid <= 4294967294
                    or value != str(uid).encode('ascii')):
                bad = True
        else:
            bad = True
        if len(fields) > 3:
            gid = fields[3]
            if not re.fullmatch(rb'(0|[1-9][0-9]{0,9})', gid) or int(gid) > 4294967294:
                bad = True
        if uid == 0:
            if account == b'root':
                roots += 1
            else:
                unexpected += 1
                if len(examples) < 32:
                    examples.append(ascii(account[:200].decode('utf-8', 'surrogateescape')))
        if bad:
            malformed += 1
            if len(invalid_examples) < 16:
                invalid_examples.append(str(number))

    root_problem = roots > 1 or (not truncated and roots != 1)
    if unexpected or malformed or root_problem:
        status = 'REVIEW'
    elif truncated:
        status = 'NOT CHECKED'
    else:
        status = 'NO FINDING'
    detail = f'UID 0 accounts: root records={roots}; additional accounts={unexpected}.'
    if examples:
        detail += '\nAdditional UID 0 account samples: ' + ', '.join(examples)
    if root_problem:
        detail += '\nExpected exactly one root UID 0 record.'
    if malformed:
        detail += f'\nMalformed or noncanonical records: {malformed}. Example line numbers: ' + ', '.join(invalid_examples)
    if truncated:
        detail += '\nAccount inventory exceeded the size limit; coverage incomplete.'
    detail += '\nLocal account database only; NSS/network accounts are not evaluated.'
    return finding(name, status, detail)


def failed_check(name, exc):
    # Exception text may include private file contents or command output.
    return finding(name, 'NOT CHECKED',
                   f'Check failed ({type(exc).__name__}). Coverage is incomplete.')


def checked(name, operation, *args, **kwargs):
    """Isolate a single collector without turning cancellation into a finding."""
    from .malware import ScanCancelled
    try:
        return operation(*args, **kwargs)
    except ScanCancelled:
        raise
    except Exception as exc:
        return failed_check(name, exc)


def _secure_boot():
    code, out = command(['mokutil', '--sb-state'])
    if code == 0 and 'SecureBoot enabled' in out:
        return finding('Secure Boot', 'NO FINDING', out)
    elif code == 0 and 'SecureBoot disabled' in out:
        return finding('Secure Boot', 'REVIEW', out+'\nMay be intentional; not proof of compromise.')
    else:
        return finding('Secure Boot', 'NOT CHECKED', out or 'State unavailable.')


def _sockets():
    code, out = command(['ss', '-lntu'])
    return finding('Listening network sockets', 'INFO' if code == 0 else 'NOT CHECKED', (out or 'No output.')+'\nInventory only; listening sockets are not necessarily malicious.')


def scan(baseline=None, progress=lambda _: None, malware=False, *, cancelled=lambda: False):
    from . import __version__
    from .malware import ScanCancelled, observed_alerts
    rows = []
    notify = progress
    def progress(message):
        try:
            if cancelled():
                raise ScanCancelled()
            notify(message)
        except ScanCancelled as exc:
            exc.alerts = observed_alerts(rows)
            raise
    progress('Collecting device snapshot…')
    snapshot_failed = False
    try:
        snap = snapshot()
        rows.extend(compare(snap, baseline))
    except ScanCancelled:
        raise
    except Exception as exc:
        snap = {}
        snapshot_failed = True
        rows.extend(failed_check(name, exc) for name in
                    ('Device identity', 'Protected file integrity', 'Enabled services'))
    progress('Checking privileged accounts…')
    rows.append(checked('Privileged local accounts', privileged_accounts))
    progress('Checking boot and network…')
    rows.append(checked('Secure Boot', _secure_boot))
    rows.append(checked('Listening network sockets', _sockets))
    from .mining_assessment import Evidence, assessment
    context = Evidence()
    from .mining import mining_result
    progress('Checking for cryptocurrency mining indicators…')
    processes = checked('Cryptocurrency mining indicators', mining_result, context=context)
    rows.append(processes)
    from .mining_cpu import cpu_result
    progress('Sampling process CPU activity…')
    cpu = checked('Process CPU activity', cpu_result, context=context)
    rows.append(cpu)
    from .mining_gpu import gpu_result
    progress('Reading GPU activity…')
    gpu = checked('GPU activity', gpu_result, context=context)
    rows.append(gpu)
    from .mining_startup import startup_result
    progress('Checking startup entries for mining indicators…')
    startup = checked('Mining startup indicators', startup_result, context=context)
    rows.append(startup)
    rows.insert(len(rows)-4, checked('Mining assessment', assessment, processes, cpu, gpu, startup, context))
    progress('Checking malware engine…')
    if not malware:
        rows.append(finding('ClamAV malware scan', 'NOT CHECKED', 'Optional Downloads scan was not selected.'))
    else:
        # Keep the older direct scanner entry point on the same verdict path.
        from .malware import malware_targets, scan_clamav
        def downloads_scan():
            targets, skipped = malware_targets('Custom', Path.home() / 'Downloads')
            return scan_clamav(targets, cancelled, progress,
                               timeout=600, skipped=skipped, mode="Custom")
        rows.append(checked('ClamAV malware scan', downloads_scan))
    return {**({'snapshot_failed': True} if snapshot_failed else {}), 'app_version': __version__, 'scanned_at': datetime.now(timezone.utc).isoformat(), 'findings': rows, 'snapshot': snap, 'limitations': 'Unsigned baseline; running OS can falsify results. No full-device malware scan, rootkit detection or hardware attestation. Reports may contain local paths and network details.'}
