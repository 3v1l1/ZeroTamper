"""Regression checks for RC4 audit N1 and N2."""
import copy
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from zerotamper import persistence as p, protected_integrity as pi


class Startup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve() / 'auto: start'
        self.root.mkdir()
        self.item = self.root / 'entry'
        self.item.touch()

    def outcome(self, old, now):
        return p.compare_persistence(now, {'persistence_v2': old})['status']

    def test_configured_fifo(self):
        old = p.collect_persistence([], files=[self.item])
        self.item.unlink()
        os.mkfifo(self.item)
        self.assertEqual(self.outcome(old, p.collect_persistence([], files=[self.item])), 'REVIEW')

    def test_configured_directory(self):
        old = p.collect_persistence([], files=[self.item])
        self.item.unlink()
        self.item.mkdir()
        self.assertEqual(self.outcome(old, p.collect_persistence([], files=[self.item])), 'REVIEW')

    def test_child_fifo(self):
        old = p.collect_persistence([self.root])
        self.item.unlink()
        os.mkfifo(self.item)
        self.assertEqual(self.outcome(old, p.collect_persistence([self.root])), 'REVIEW')

    def test_linked_root(self):
        old = p.collect_persistence([self.root])
        other = self.root.rename(self.root.with_name('other'))
        self.root.symlink_to(other)
        now = p.collect_persistence([self.root])
        self.assertFalse(now['entries'])
        self.assertEqual(self.outcome(old, now), 'REVIEW')
        self.assertEqual(self.outcome(now, now), 'NOT CHECKED')

    def test_denied_subdir(self):
        (self.root / 'blocked').mkdir()
        old = p.collect_persistence([self.root])
        real = os.open
        def limited(name, *args, **kwargs):
            if name == 'blocked':
                raise PermissionError('denied')
            return real(name, *args, **kwargs)
        with patch.object(os, 'open', limited):
            now = p.collect_persistence([self.root])
        self.assertEqual(self.outcome(old, now), 'REVIEW')
        self.assertEqual(self.outcome(now, now), 'NOT CHECKED')

    def test_repeated_listing_failure(self):
        old = p.collect_persistence([self.root])
        with patch.object(os, 'scandir', side_effect=PermissionError('denied')):
            now = p.collect_persistence([self.root])
        self.assertEqual(self.outcome(old, now), 'REVIEW')
        self.assertEqual(self.outcome(now, now), 'NOT CHECKED')

    def test_budget(self):
        old = p.collect_persistence([self.root])
        with patch.object(p, 'MAX_DEPTH', 0):
            now = p.collect_persistence([self.root])
        self.assertEqual(self.outcome(old, now), 'NOT CHECKED')


class Protected(unittest.TestCase):
    def setUp(self):
        self.directory = '/etc/sudoers.d'
        self.child = self.directory + '/test'
        self.now = dict(schema=1, files={k: dict(state='absent') for k in pi.FIXED_FILES},
                        directories=dict.fromkeys(pi.FIXED_DIRECTORIES, 'complete'))
        self.now['directories'][self.directory] = 'partial'
        self.old = copy.deepcopy(self.now)
        self.old['files'][self.child] = dict(state='hashed', sha256='b'*64,
                                              uid=0, gid=0, mode=0o600, size=1)

    def check_loss(self):
        row = pi.compare_protected_inventory(self.now, self.old)
        self.assertEqual(row['status'], 'REVIEW')
        self.assertIn('verification lost', row['detail'])
        self.assertEqual(row['protected_coverage']['changed'], 0)
        self.assertEqual(row['protected_coverage']['unverified'], 1)

    def test_partial_to_unavailable(self):
        self.now['directories'][self.directory] = 'unavailable'
        self.check_loss()

    def test_partial_to_partial_missing_child(self):
        self.check_loss()

    def test_unchanged_partial(self):
        self.assertEqual(pi.compare_protected_inventory(self.old, self.old)['status'], 'NOT CHECKED')

    def test_no_verified_child(self):
        del self.old['files'][self.child]
        self.now['directories'][self.directory] = 'unavailable'
        self.assertEqual(pi.compare_protected_inventory(self.now, self.old)['status'], 'NOT CHECKED')
