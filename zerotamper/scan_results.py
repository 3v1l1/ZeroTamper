"""Scan evidence collection and result construction."""

import hashlib
import os
import re
import stat
from pathlib import Path

from .malware import ScanCancelled
from .scanner import command, failed_check


def persistence_inventory(home=None, roots=None, cancelled=lambda: False):
    """Bounded, non-recursive inventory of selected startup locations."""
    home = Path.home() if home is None else Path(home)
    roots = roots if roots is not None else [Path('/etc/cron.d'), Path('/etc/systemd/system'), home/'.config/autostart', home/'.config/systemd/user']
    entries, notes = {}, []
    for root in map(Path, roots):
        if cancelled(): raise ScanCancelled()
        try:
            info = root.lstat()
            if not stat.S_ISDIR(info.st_mode) or root.resolve() != root.absolute():
                notes.append(str(root)+': not a plain directory'); continue
            with os.scandir(root) as listing:
                for idx, entry in enumerate(listing):
                    if cancelled(): raise ScanCancelled()
                    if idx >= 256:
                        notes.append(str(root)+': 256-entry limit reached'); break
                    p = Path(entry.path)
                    try:
                        st = p.lstat()
                        if stat.S_ISLNK(st.st_mode):
                            entries[str(p)] = 'link:'+os.readlink(p)
                        elif stat.S_ISREG(st.st_mode):
                            fd = os.open(p, os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
                            with os.fdopen(fd,'rb') as f:
                                before = os.fstat(f.fileno())
                                if not stat.S_ISREG(before.st_mode) or before.st_size > 1048576:
                                    raise ValueError('not a regular file of at most 1 MiB')
                                data = f.read(1048577); after = os.fstat(f.fileno())
                                if len(data)>1048576 or (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                                    raise ValueError('changed during read or too large')
                                entries[str(p)] = 'sha256:'+hashlib.sha256(data).hexdigest()+':mode:'+oct(stat.S_IMODE(before.st_mode))
                        elif not stat.S_ISDIR(st.st_mode):
                            notes.append(str(p)+': special file skipped')
                    except (OSError,ValueError) as exc:
                        notes.append(str(p)+': '+str(exc))
        except FileNotFoundError:
            # A missing directory is a valid empty inventory only if ancestors are accessible.
            if root.is_symlink(): notes.append(str(root)+': symbolic link skipped')
        except (OSError,RuntimeError) as exc:
            notes.append(str(root)+': '+str(exc))
    return {'entries':entries,'notes':notes}


def persistence_result(current, baseline):
    name='Startup persistence inventory'
    scope='Selected top-level cron.d, systemd system/user and desktop autostart entries; not recursive, not a rootkit scan.'
    notes=current['notes']; old=(baseline or {}).get('persistence_v1')
    if not isinstance(old,dict) or not isinstance(old.get('entries'),dict) or not isinstance(old.get('notes'),list):
        status='NOT CHECKED'; detail='No compatible startup baseline. '+str(len(current['entries']))+' entries collected.'
    else:
        a,b=old['entries'],current['entries']; added=sorted(b.keys()-a.keys()); removed=sorted(a.keys()-b.keys()); changed=sorted(k for k in a.keys()&b.keys() if a[k]!=b[k])
        incomplete=bool(notes or old['notes'])
        detail='Added: '+(', '.join(added) or 'none')+'\nRemoved / not observed: '+(', '.join(removed) or 'none')+'\nChanged: '+(', '.join(changed) or 'none')
        status='REVIEW' if added or changed or (removed and not incomplete) else 'NOT CHECKED' if incomplete else 'NO CHANGE'
        if old['notes']: detail+='\nPrevious baseline had incomplete coverage.'
    if notes: detail+='\nCurrent coverage limitations:\n'+'\n'.join(notes)
    return {'name':name,'status':status,'detail':detail+'\n'+scope+'\nChanges can be legitimate.'}


def extra_inventory(command_runner=None):
    if command_runner is None: command_runner=command
    rows=[]
    for name,args,scope in [
        ('Connected USB devices',['lsusb'],'Currently attached USB devices only; no historical USB activity or threat verdict.'),
        ('Recent recorded logins',['last','-n','15','-w'],'Up to 15 records from available login history; missing or altered records and unrecorded access cannot be ruled out.')]:
        try:
            code, out = command_runner(args)
        except ScanCancelled:
            raise
        except Exception as exc:
            rows.append(failed_check(name, exc))
            continue
        rows.append({'name':name,'status':'INFO' if code==0 and out else 'NOT CHECKED','detail':(out or 'No readable output.')[:16000]+'\n'+scope})
    return rows


def protected_integrity_result(current, baseline):
    """Report evidence and coverage independently, preserving signed snapshot schema."""
    name = 'Protected file integrity'
    if baseline is None:
        return {'name': name, 'status': 'NOT CHECKED',
                'detail': 'No trusted baseline selected. Load the original signed baseline with its independently trusted public key, then scan again.'}
    old, new = baseline['files'], current['files']
    paths = sorted(set(old) | set(new))
    matched, absent, changed, skipped, lost = [], [], [], [], []

    def state(value):
        if value == 'absent': return 'absent'
        if isinstance(value, str) and re.fullmatch(r'[0-9a-f]{64}', value): return 'hashed'
        return 'unavailable'

    for path in paths:
        a, b = old.get(path), new.get(path)
        sa, sb = state(a), state(b)
        if sa == 'hashed' and sb == 'unavailable':
            skipped.append(f'{path} — previously hashed, now unverifiable')
            lost.append(path)
        elif 'unavailable' in (sa, sb):
            prior = 'not inventoried' if path not in old else sa
            now = 'not inventoried' if path not in new else sb
            skipped.append(f'{path} — baseline: {prior}; current: {now}')
        elif a == b:
            (absent if sa == 'absent' else matched).append(path)
        else:
            reason = 'created since baseline' if sa == 'absent' else 'missing since baseline' if sb == 'absent' else 'SHA-256 changed'
            changed.append(f'{path} — {reason}')

    compared = len(paths) - len(skipped)
    if changed or lost:
        status, summary = 'REVIEW', 'Files changed or verification was lost. Updates or legitimate edits can also explain changes.'
    elif not compared:
        status, summary = 'NOT CHECKED', 'No protected paths could be compared.'
    elif skipped:
        status, summary = 'NOT CHECKED', 'Partial verification: no changes in comparable paths; some paths remain unverified.'
    elif not matched:
        status, summary = 'NOT CHECKED', 'Only absent paths were compared; no file contents verified.'
    else:
        status, summary = 'NO CHANGE', 'All inventoried paths compared; no changes detected.'
    detail = [summary, '', f'Comparable paths: {compared}/{len(paths)}',
              f'Matching SHA-256 hashes: {len(matched)}', f'Absent in both snapshots: {len(absent)} (presence only)',
              f'Changed paths: {len(changed)}', f'Unverified paths: {len(skipped)}']
    for title, items in [('CHANGED', changed), ('UNVERIFIED', skipped), ('MATCHING HASHES', matched), ('ABSENT IN BOTH', absent)]:
        if items: detail.extend(['', title, *items])
    if skipped:
        detail.extend(['', 'Unavailable paths can result from permissions, symbolic links, or read failures. A missing baseline hash cannot be recovered by rescanning alone. Do not change system permissions or run ZeroTamper as root.'])
    detail.extend(['', 'Only the selected paths are checked. This does not verify file ownership, permissions, firmware, or the trustworthiness of the running OS.'])
    return {'name': name, 'status': status, 'detail': '\n'.join(detail),
            'coverage': {'total': len(paths), 'compared': compared, 'matching_hashes': len(matched),
                         'absent_both': len(absent), 'changed': len(changed), 'unverified': len(skipped), 'lost_verification': len(lost)}}


def collect_startup_persistence(
    snapshot, baseline, fingerprint=None,
    rejected=False, cancelled=lambda: False
):
    from zerotamper.persistence import (
        collect_persistence,
        default_persistence_roots,
        default_persistence_files,
        compare_snapshot_persistence,
        persistence_reference_gate,
        PersistenceCancelled,
    )

    try:
        current = collect_persistence(
            default_persistence_roots(),
            cancelled=cancelled,
            files=default_persistence_files(),
        )
    except PersistenceCancelled as exc:
        raise ScanCancelled() from exc

    snapshot["persistence_v2"] = current

    row = compare_snapshot_persistence(
        snapshot, baseline, fingerprint, rejected
    )

    if (
        baseline is not None
        and "persistence_v1" in baseline
        and "persistence_v2" not in baseline
        and persistence_reference_gate(
            snapshot, baseline, fingerprint, rejected
        ) is None
    ):
        legacy = persistence_inventory(cancelled=cancelled)
        snapshot["persistence_v1"] = legacy

        previous = persistence_result(legacy, baseline)

        row["detail"] += (
            "\n\nLegacy reference comparison: "
            + previous["status"]
            + "\n" + previous["detail"]
        )

        if previous["status"] == "REVIEW":
            row["status"] = "REVIEW"

    return row


def baseline_signature_row(
    fingerprint, rejected=False, snapshot=None
):
    from zerotamper.baseline_trust import freshness_warnings

    if fingerprint:
        warnings = (
            freshness_warnings(snapshot)
            if snapshot is not None else []
        )

        detail = (
            'Ed25519 signature verified against the selected '
            'public key at load or creation.\n'
            'Signer SHA-256: ' + fingerprint + '\n'
        )

        if warnings:
            detail += '\n'.join(warnings) + '\n'

        detail += (
            'This authenticates the snapshot, not device safety '
            'or the original cleanliness of the reference.\n'
            'Freshness depends on the local clock. '
            'No persistent rollback protection.'
        )

        return {
            'name': 'Baseline signature',
            'status': 'REVIEW' if warnings else 'INFO',
            'detail': detail,
        }

    return {
        'name': 'Baseline signature',
        'status': 'REVIEW' if rejected else 'NOT CHECKED',
        'detail': (
            'A baseline was rejected or could not be authenticated; '
            'no baseline comparisons were performed.'
            if rejected else
            'No signed baseline loaded. Create one only from '
            'an independently trusted device.'
        ),
    }
