"""Validation of restricted protected-system integrity evidence."""

import json
import re

MAX_REPORT = 8 * 1024 * 1024
MAX_FILE_SIZE = 1024 * 1024
MAX_DIRECTORY_ENTRIES = 256
MAX_TOTAL_ENTRIES = 1024

FIXED_FILES = frozenset((
    '/etc/passwd',
    '/etc/group',
    '/etc/sudoers',
    '/etc/ssh/sshd_config',
    '/etc/fstab',
    '/etc/hosts',
    '/etc/crontab',
    '/etc/ld.so.preload',
    '/etc/ld.so.conf',
    '/etc/pam.conf',
    '/etc/profile',
))

FIXED_DIRECTORIES = frozenset((
    '/etc/sudoers.d',
    '/etc/ssh/sshd_config.d',
    '/etc/pam.d',
    '/etc/cron.d',
    '/etc/cron.hourly',
    '/etc/cron.daily',
    '/etc/cron.weekly',
    '/etc/cron.monthly',
    '/etc/profile.d',
    '/etc/ld.so.conf.d',
))


EXTENDED_FILES = FIXED_FILES | frozenset(('/usr/etc/sudoers', '/usr/etc/ssh/sshd_config'))
EXTENDED_DIRECTORIES = FIXED_DIRECTORIES | frozenset(('/usr/etc/sudoers.d', '/usr/etc/ssh/sshd_config.d', '/usr/etc/pam.d', '/usr/lib/pam.d'))


def reject_duplicates(pairs):
    result = {}

    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate integrity field.')

        result[key] = value

    return result


def validate_inventory(data):
    def require(condition, message):
        if not condition:
            raise ValueError(message)

    require(
        isinstance(data, dict)
        and set(data) == {'schema', 'files', 'directories'},
        'Invalid integrity report structure.'
    )

    require(
        type(data['schema']) is int
        and data['schema'] in (1, 2),
        'Unsupported integrity schema.'
    )

    fixed_files = (
        EXTENDED_FILES if data['schema'] == 2
        else FIXED_FILES
    )

    fixed_directories = (
        EXTENDED_DIRECTORIES if data['schema'] == 2
        else FIXED_DIRECTORIES
    )

    files = data['files']
    directories = data['directories']

    require(
        isinstance(files, dict)
        and isinstance(directories, dict),
        'Invalid inventory containers.'
    )

    require(
        set(directories) == fixed_directories,
        'Unexpected directory scope.'
    )

    require(
        fixed_files <= set(files),
        'Required system paths missing.'
    )

    require(
        len(files) <= len(fixed_files) + MAX_TOTAL_ENTRIES,
        'Too many integrity entries.'
    )

    counts = {path: 0 for path in fixed_directories}

    for state in directories.values():
        require(
            state in ('complete', 'partial',
                      'absent', 'unavailable'),
            'Invalid directory coverage.'
        )

    for path, record in files.items():
        require(isinstance(path, str), 'Invalid path.')

        parent, _, name = path.rpartition('/')

        if path not in fixed_files:
            require(
                parent in fixed_directories
                and name not in ('', '.', '..')
                and len(name) <= 255
                and all(
                    32 <= ord(c) != 127
                    and not 0xD800 <= ord(c) <= 0xDFFF
                    for c in name
                ),
                'Path outside permitted inventory scope.'
            )

            counts[parent] += 1

            require(
                counts[parent] <= MAX_DIRECTORY_ENTRIES,
                'Directory entry limit exceeded.'
            )

            require(
                directories[parent] in ('complete', 'partial'),
                'Inconsistent directory inventory.'
            )

        require(
            isinstance(record, dict),
            'Invalid file metadata.'
        )

        state = record.get('state')

        require(
            state in ('hashed', 'absent', 'unavailable'),
            'Invalid file state.'
        )

        if state == 'hashed':
            require(
                set(record) == {
                    'state', 'sha256', 'uid',
                    'gid', 'mode', 'size'
                },
                'Invalid hashed-file metadata.'
            )

            require(
                isinstance(record['sha256'], str)
                and re.fullmatch(
                    r'[0-9a-f]{64}', record['sha256']
                ),
                'Invalid SHA-256 hash.'
            )

            for field, maximum in (
                ('uid', 2**32 - 1),
                ('gid', 2**32 - 1),
                ('mode', 0o7777),
                ('size', MAX_FILE_SIZE),
            ):
                require(
                    type(record[field]) is int
                    and 0 <= record[field] <= maximum,
                    'Invalid numeric file metadata.'
                )

            require(
                record['uid'] == 0
                and not record['mode'] & 0o022,
                'Unsafe protected-file metadata.'
            )

        else:
            require(
                set(record) == {'state'},
                'Unexpected metadata for unavailable file.'
            )

        if path not in fixed_files:
            require(
                directories[parent] != 'complete'
                or state == 'hashed',
                'Incomplete directory marked complete.'
            )

    return data


def parse_inventory(raw):
    if not isinstance(raw, str) or len(raw) > MAX_REPORT:
        raise ValueError('Invalid integrity response size.')

    if len(raw.encode('utf-8')) > MAX_REPORT:
        raise ValueError('Integrity response exceeds size limit.')

    try:
        data = json.loads(
            raw,
            object_pairs_hook=reject_duplicates
        )
    except (ValueError, RecursionError):
        raise ValueError(
            'Malformed integrity response.'
        ) from None

    return validate_inventory(data)


def compare_protected_inventory(current, baseline):
    name = 'Administrator protected integrity'

    def row(status, detail, **extra):
        return {
            'name': name,
            'status': status,
            'detail': detail,
            **extra,
        }

    if current is None:
        return row(
            'NOT CHECKED',
            'No administrator-authorized inventory collected.'
        )

    validate_inventory(current)

    if baseline is None:
        return row(
            'NOT CHECKED',
            'No expanded protected inventory in the trusted '
            'baseline. Current evidence can be included in a '
            'new signed baseline after independent verification.',
            protected_collection={
                'hashed': sum(
                    r['state'] == 'hashed'
                    for r in current['files'].values()
                ),
                'unavailable': sum(
                    r['state'] == 'unavailable'
                    for r in current['files'].values()
                ),
                'absent': sum(
                    r['state'] == 'absent'
                    for r in current['files'].values()
                ),
                'incomplete_directories': sum(
                    s in ('partial', 'unavailable')
                    for s in current['directories'].values()
                ),
            }
        )

    validate_inventory(baseline)

    old = baseline['files']
    new = current['files']

    changed = []
    matched = []
    absent = []
    unknown = []
    directory_changes = []
    incomplete = []

    def record(inventory, path):
        if path in inventory['files']:
            return inventory['files'][path]

        parent = path.rpartition('/')[0]

        if inventory['directories'].get(parent) in (
            'complete', 'absent'
        ):
            return {'state': 'absent'}

        return {'state': 'unavailable'}

    # Partial snapshots still establish evidence for individual hashed
    # children. Missing evidence under a gap does not establish removal.
    lost_parents = {
        path.rpartition('/')[0] for path, item in old.items()
        if item['state'] == 'hashed' and path not in new
    }

    for directory in sorted(
        set(baseline['directories'])
        | set(current['directories'])
    ):
        a = baseline['directories'].get(
            directory, 'not inventoried'
        )
        b = current['directories'].get(
            directory, 'not inventoried'
        )

        if a not in ('complete', 'absent') or b not in (
            'complete', 'absent'
        ):
            incomplete.append(
                f'{directory}: baseline={a}; current={b}'
            )

        if (b in ('unavailable', 'partial') and
                (a == 'complete' or (a == 'partial' and directory in lost_parents))):
            directory_changes.append(directory + ': verification lost (' + b + ')')
        elif a == 'absent' and b in ('complete', 'partial'):
            directory_changes.append(directory + ': created')

        elif b == 'absent' and a in ('complete', 'partial'):
            directory_changes.append(directory + ': removed')

    for path in sorted(set(old) | set(new)):
        a = record(baseline, path)
        b = record(current, path)

        # Only explicit records can show lost verification. A missing
        # entry under partial coverage is not evidence of a change.
        if (path in new and b['state'] == 'unavailable'
                and a['state'] in ('hashed', 'absent')):
            reason = (
                'previously hashed, now unverifiable'
                if a['state'] == 'hashed'
                else 'previously absent, now unverifiable'
            )
            changed.append(f'{path}: {reason} (contents unknown)')
            continue

        if 'unavailable' in (a['state'], b['state']):
            unknown.append(path)
            continue

        if a['state'] != b['state']:
            reason = (
                'created' if a['state'] == 'absent'
                else 'removed'
            )
            changed.append(f'{path}: {reason}')
            continue

        if a['state'] == 'absent':
            absent.append(path)
            continue

        differences = [
            label for field, label in (
                ('sha256', 'content hash'),
                ('uid', 'owner'),
                ('gid', 'group'),
                ('mode', 'permissions'),
                ('size', 'size'),
            )
            if a[field] != b[field]
        ]

        if differences:
            changed.append(
                path + ': ' + ', '.join(differences)
            )
        else:
            matched.append(path)

    if changed or directory_changes:
        status = 'REVIEW'
        summary = ('Protected directory verification was lost.' if any('verification lost' in s for s in directory_changes) else 'Protected configuration changes detected.')

    elif not matched:
        status = 'NOT CHECKED'
        summary = 'No matching file contents verified.'

    elif unknown or incomplete:
        status = 'NOT CHECKED'
        summary = 'Partial verification; some evidence unavailable.'

    else:
        status = 'NO CHANGE'
        summary = 'No changes in the protected inventory.'

    detail = [
        summary,
        '',
        f'Matching files: {len(matched)}',
        f'Changed files: {len(changed)}',
        f'Unverified files: {len(unknown)}',
        f'Absent in both: {len(absent)}',
        f'Directory changes or lost coverage: {len(directory_changes)}',
        f'Incomplete directories: {len(incomplete)}',
    ]

    for heading, entries in (
        ('CHANGED FILES', changed),
        ('DIRECTORY CHANGES', directory_changes),
        ('UNVERIFIED FILES', unknown),
        ('INCOMPLETE DIRECTORIES', incomplete),
        ('MATCHING FILES', matched),
    ):
        if entries:
            detail.extend(['', heading, *entries])

    detail.extend([
        '',
        'Legitimate updates can also cause changes.',
        'Only fixed configuration paths are covered.',
        'Unsafe ownership, permissions and symbolic links '
        'may prevent verification.',
        'A compromised operating system can falsify evidence.',
    ])

    return row(
        status,
        '\n'.join(detail),
        protected_coverage={
            'matched': len(matched),
            'changed': len(changed),
            'unverified': len(unknown),
            'absent': len(absent),
            'directory_changes': len(directory_changes),
            'incomplete_directories': len(incomplete),
        }
    )
