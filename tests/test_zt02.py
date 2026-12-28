'''ZT-02: explicit verification changes vs missing scan coverage.'''
import copy
import os
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import protected_integrity as pi

helper = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                            'admin/zerotamper-audit-helper'))
cron = '/etc/cron.d'
entry = cron + '/example'
fixed = '/etc/sudoers'
hashed = dict(state='hashed', sha256='a'*64, uid=0, gid=0, mode=0o600, size=1)


def inventory():
    return dict(schema=2,
                directories=dict.fromkeys(pi.EXTENDED_DIRECTORIES, 'complete'),
                files={p: {'state': 'absent'} for p in pi.EXTENDED_FILES})


class VerificationChanges(unittest.TestCase):
    def setUp(self):
        self.old = inventory()
        self.old['files'][fixed] = hashed.copy()
        self.new = copy.deepcopy(self.old)

    def check_result(self, path, changed):
        row = pi.compare_protected_inventory(self.new, self.old)
        self.assertEqual(row['protected_coverage']['changed'], int(changed))
        self.assertEqual(row['protected_coverage']['unverified'], int(not changed))
        if changed:
            self.assertEqual(row['status'], 'REVIEW')
            section = row['detail'].split('CHANGED FILES\n')[1].split('\n\n')[0]
            self.assertIn(path + ': ', section)
            self.assertIn('unverifiable', section)
        else:
            self.assertIn('UNVERIFIED FILES\n' + path, row['detail'])

    def unsafe(self, kind, path):
        with tempfile.TemporaryDirectory() as temp:
            f = Path(temp) / 'sample'
            f.write_bytes(b'x')
            f.chmod(0o600)
            if kind == 'symlink':
                f.rename(f.with_name('target'))
                f.symlink_to('target')
            elif kind == 'hardlink':
                os.link(f, f.with_name('other'))
            elif kind == 'oversize':
                os.truncate(f, helper['INTEGRITY_FILE_LIMIT'] + 1)
            elif kind == 'writable':
                f.chmod(0o666)
            # Simulate root ownership only, retaining real file type, mode and links.
            real_stat = os.fstat
            def owned(fd):
                fields = list(real_stat(fd))
                fields[4] = 0
                return os.stat_result(fields)
            fd = os.open(temp, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with patch.object(os, 'fstat', owned):
                    result = helper['integrity_hash_at'](
                        fd, f.name, [helper['INTEGRITY_TOTAL_LIMIT']], require_root=True)
            finally:
                os.close(fd)
        self.assertEqual(result, {'state': 'unavailable'})
        if path == entry:
            self.new['directories'][cron] = 'partial'
        self.new['files'][path] = result
        self.check_result(path, True)

    def test_new_symlink(self): self.unsafe('symlink', entry)
    def test_new_writable(self): self.unsafe('writable', entry)
    def test_new_hardlink(self): self.unsafe('hardlink', entry)
    def test_new_oversize(self): self.unsafe('oversize', entry)
    def test_replaced_symlink(self): self.unsafe('symlink', fixed)
    def test_replaced_writable(self): self.unsafe('writable', fixed)
    def test_replaced_hardlink(self): self.unsafe('hardlink', fixed)
    def test_replaced_oversize(self): self.unsafe('oversize', fixed)

    def test_incomplete_current(self):
        self.old['files'][entry] = hashed.copy()
        self.new['directories'][cron] = 'partial'
        self.check_result(entry, False)

    def test_incomplete_baseline(self):
        self.old['directories'][cron] = 'partial'
        self.new['directories'][cron] = 'partial'
        self.new['files'][entry] = dict(state='unavailable')
        self.check_result(entry, False)

    def test_still_unavailable(self):
        for inv in (self.old, self.new):
            inv['files'][fixed] = dict(state='unavailable')
        self.check_result(fixed, False)

    def test_absent_fixed(self):
        self.old['files'][fixed] = dict(state='absent')
        self.new['files'][fixed] = dict(state='unavailable')
        self.check_result(fixed, True)
