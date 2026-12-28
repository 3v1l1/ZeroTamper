"""Unprivileged client for the optional administrator-installed audit helper."""
import hashlib
import json, os, re, stat, subprocess, tempfile, time
from pathlib import Path
from zerotamper.protected_integrity import parse_inventory
from zerotamper.trusted_exec import (
    trusted_path, trusted_popen,
)

# Build policy. A leftover installation must never enable privilege prompts.
LIVE_AUDITS_ENABLED = False

HELPER = '/usr/libexec/zerotamper/zerotamper-audit-helper'
PKEXEC = '/usr/bin/pkexec'
ENGINES = {'lynis':'Lynis security audit','aide':'AIDE file integrity','chkrootkit':'Rootkit screening','integrity':'Administrator protected integrity'}

HELPER_VERSION = '0.9.0-rc2.2'
HELPER_SHA256 = 'f7b6827fc000b47d0ce71d682625ab275083d67bfd91a721c1f5a38b2abfe8a4'
HELPER_LIMIT = 256 * 1024


def _matching_helper(path):
    # Check the installed bytes without ever executing a version probe.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, 'rb') as stream:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                or stat.S_IMODE(st.st_mode) != 0o755 or not 0 < st.st_size <= HELPER_LIMIT):
            return False
        raw = stream.read(HELPER_LIMIT + 1)
        after = os.fstat(fd)
        return (len(raw) == st.st_size and st.st_ctime_ns == after.st_ctime_ns
                and hashlib.sha256(raw).hexdigest() == HELPER_SHA256)


def helper_ready():
    if not LIVE_AUDITS_ENABLED:
        return False
    try:
        for path in (Path(HELPER), *Path(HELPER).parents):
            st = path.lstat()
            if st.st_uid or st.st_mode & 0o022 or stat.S_ISLNK(st.st_mode): return False
        trusted_path(PKEXEC)
        trusted_path(HELPER)
        return _matching_helper(HELPER)
    except (OSError, ValueError): return False


AUDIT_CLIENT_TIMEOUT = 720
INTEGRITY_CLIENT_TIMEOUT = 180
AUDIT_CLEANUP_WAIT = 2


def finish_audit_process(process):
    """Request cooperative cancellation, then bounded cleanup."""
    if not process.stdin.closed:
        process.stdin.close()

    try:
        process.wait(timeout=AUDIT_CLEANUP_WAIT)
        return True
    except subprocess.TimeoutExpired:
        pass

    for stop in (process.terminate, process.kill):
        try:
            stop()
        except (PermissionError, ProcessLookupError):
            # An elevated process may not be signalable by this client.
            pass

        try:
            process.wait(timeout=AUDIT_CLEANUP_WAIT)
            return True
        except subprocess.TimeoutExpired:
            continue

    return False


def run_audit(engine, cancelled=lambda:False):
    if engine not in ENGINES: raise ValueError('Unknown audit engine.')
    if not LIVE_AUDITS_ENABLED:
        raise ValueError("Live administrator audits are disabled in this build.")
    if not helper_ready(): raise ValueError('Optional administrator audit helper or pkexec is missing or unsafe, or the installed helper does not match this release. See README.')
    if cancelled(): raise ValueError('Audit cancelled.')
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        p=trusted_popen([PKEXEC,'--disable-internal-agent',HELPER,engine],stdin=subprocess.PIPE,stdout=out,stderr=err,cwd='/')
        deadline = time.monotonic() + (
            INTEGRITY_CLIENT_TIMEOUT
            if engine == 'integrity'
            else AUDIT_CLIENT_TIMEOUT
        )

        try:
            while p.poll() is None:
                if cancelled():
                    raise ValueError(
                        'Audit cancelled. No results imported.'
                    )

                if time.monotonic() >= deadline:
                    raise ValueError(
                        'Authorization or audit timed out. '
                        'No results imported.'
                    )

                time.sleep(.2)

            if cancelled():
                raise ValueError(
                    'Audit cancelled. No results imported.'
                )
        finally:
            if not finish_audit_process(p):
                raise ValueError(
                    'Audit client stopped waiting. '
                    'Administrator process cleanup could not be confirmed. '
                    'Dismiss any remaining authentication prompt. '
                    'No results imported.'
                ) from None
        out.seek(0); raw=out.read(52*1024*1024+1)
        err.seek(0); errors=err.read(4000).decode('utf-8','replace')
        if len(raw)>52*1024*1024: raise ValueError('Audit response exceeded size limit.')
        try: result=json.loads(raw)
        except (ValueError,UnicodeError): raise ValueError('Authorization cancelled, unavailable or audit failed. '+errors[-1000:]) from None
        if not isinstance(result,dict): raise ValueError('Invalid audit response.')
        if p.returncode or 'error' in result: raise ValueError(str(result.get('error','Audit failed.'))[:3000])
        if result.get('helper_version') != HELPER_VERSION:
            raise ValueError('Missing or incompatible helper version. No results imported.')
        if result.get('engine')!=engine or not isinstance(result.get('report'),str): raise ValueError('Invalid audit response.')
        return result


def collect_protected_inventory(cancelled=lambda: False):
    """Request and validate administrator-authorized integrity evidence."""

    result = run_audit('integrity', cancelled)

    if (
        type(result.get('returncode')) is not int
        or result['returncode'] != 0
    ):
        raise ValueError('Protected integrity collection failed.')

    if cancelled():
        raise ValueError('Integrity collection cancelled.')

    inventory = parse_inventory(result['report'])

    if cancelled():
        raise ValueError('Integrity collection cancelled.')

    return inventory


def rootkit_row(result):
    """Conservative interpretation of chkrootkit screening output."""
    raw = result['report']
    lines = []
    indicators = 0
    indicator_samples = []
    path_list_lines = 0
    in_path_listing = False
    skipped = 0
    unknown = 0
    truncated = False

    def inspect_line(line):
        nonlocal indicators
        # Remove negative phrases, not entire lines.
        candidate = re.sub(
            r'\b(?:not infected|no suspicious)\b',
            '', line, flags=re.I
        )

        candidate = re.sub(
            r'\b(?:no|not a|not)\s+packet\s+sniffer\b',
            '', candidate, flags=re.I
        )
        if re.search(
            r'\b(?:infected|warning|suspicious)\b'
            r'|\bpacket\s+sniffer\s*\('
            r'|\bpossible\s+(?:(?!not\b)[\w./+-]+\s+){1,12}installed\b'
            r'|\byou\s+have\s+0*[1-9][0-9]*\s+process(?:es)?\s+hidden\s+for\s+(?:ps|readdir)\s+command\b',
            candidate, re.I
        ):
            indicators += 1
            if len(indicator_samples) < 6:
                indicator_samples.append(line[:240])
            return True
        return False

    for original_line in raw.splitlines():
        line = ''.join(
            c if c.isprintable() else ' '
            for c in original_line
        )

        if len(line) > 1500:
            truncated = True

        lines.append(line[:1500])

        if re.search(
            r'\b(?:not tested|not checked|skipped|not supported|unable to test)\b',
            line, re.I
        ):
            skipped += 1

        if in_path_listing and line.lstrip().startswith('/'):
            path_list_lines += 1
        elif line.strip():
            in_path_listing = False

        # Routine progress headings are not findings.
        if re.fullmatch(
            r'\s*Searching for suspicious files and dirs'
            r'(?:,\s*it may take a while)?[.\s]*',
            line, re.I
        ):
            in_path_listing = True
            continue

        if inspect_line(line):
            continue
        # Restrict fallback to explicit check results, excluding progress and paths.
        if line.lstrip().lower().startswith('checking ') and '...' in line:
            outcome = line.partition('...')[2].strip(' .').lower()
            if outcome and not re.fullmatch(
                r'(?:not (?:infected|found|detected|tested|checked|supported|installed)|'
                r'nothing found|no suspicious (?:files|entries) found|ok|skipped|unable to test)',
                outcome
            ):
                unknown += 1

    for diagnostic in (result.get('stderr') or '').splitlines():
        inspect_line(''.join(c if c.isprintable() else ' ' for c in diagnostic))

    output = '\n'.join(lines)
    truncated = truncated or len(output) > 250000

    detail = [
        'Live chkrootkit screening (selected local checks; NFS skipped).',
        'Review engine output manually; indicators can be false positives.',
        'No result proves absence of rootkits.',
        'A compromised OS can conceal evidence.',
        f'Potential indicator lines: {indicators}',
        f'Reported suspicious path-list lines: {path_list_lines}',
        f'Reported skipped or unsupported check lines: {skipped}',
    ]

    code = result.get('returncode')
    failed = type(code) is not int or code != 0

    if failed:
        detail.append(
            'Engine did not complete successfully. '
            'Partial evidence retained for manual review.'
        )
        if type(code) is int:
            detail.append(f'Engine exit code: {code}')

    incomplete = bool(
        unknown or skipped or failed or truncated or result.get('stderr') or not raw.strip()
    )

    if unknown:
        detail.append(f'Unrecognized check results: {unknown}. Inspect the engine output.')
    if not raw.strip():
        detail.append('Engine returned no screening output.')
    if incomplete:
        detail.append('SCAN COVERAGE: INCOMPLETE')
    if not indicators and not incomplete:
        detail.append('No indicator lines recognized. Listed paths remain available for inspection.')

    if truncated:
        detail.append('Stored engine output was truncated.')

    detail.extend([
        '',
        'ENGINE OUTPUT (first 250 lines)'
    ] + lines[:250])

    if len(lines) > 250:
        detail.append('Further output omitted from display.')

    if result.get('stderr'):
        detail.extend([
            '',
            'ENGINE DIAGNOSTICS',
            result['stderr'][:4000]
        ])

    return {
        'name': ENGINES['chkrootkit'],
        'status': 'REVIEW' if indicators else 'NOT CHECKED' if incomplete else 'INFO',
        'detail': '\n'.join(detail),
        'rootkit': {
            'engine': 'chkrootkit',
            'indicator_count': indicators,
            'indicator_samples': indicator_samples,
            'path_list_line_count': path_list_lines,
            'skipped_count': skipped,
            'unrecognized_count': unknown,
            'returncode': code,
            'coverage_incomplete': incomplete,
            'output': output[:250000],
            'output_truncated': truncated,
            'source': 'live administrator-authorized run'
        }
    }
