"""Quick Scan selection, reporting and coverage regression checks."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import malware as m


class QuickDownloads(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.d = self.home / 'Downloads'
        self.d.mkdir()

    def select(self):
        return m.malware_targets('Quick', home=self.home)

    def test_preserved_timestamp(self):
        p = self.d / 'new'
        p.touch()
        os.utime(p, (100, 100))
        self.assertIn(p, self.select()[0])

    def test_both_old(self):
        (self.d / 'old').touch()
        with patch.object(m.time, 'time', return_value=time.time()+8*86400):
            targets, notes = self.select()
        self.assertEqual(targets, [])
        self.assertIn('Older than 7 days: 1', ' '.join(notes))

    def test_newest_hundred(self):
        now = time.time()
        for n in range(107):
            p = self.d / str(n)
            p.touch()
            os.utime(p, (now, now+600+n))
        targets, notes = self.select()
        self.assertEqual([p.name for p in targets], [str(i) for i in range(106, 6, -1)])
        self.assertIn('Beyond newest 100: 7', ' '.join(notes))

    def test_nonregular(self):
        (self.d / 'link').symlink_to(self.home)
        (self.d / 'sub').mkdir()
        (self.d / 'sub' / 'nested').touch()
        os.mkfifo(self.d / 'pipe')
        targets, notes = self.select()
        self.assertFalse(targets)
        self.assertIn('3 skipped', ' '.join(notes))

    def test_symlink_directory(self):
        self.d.rmdir()
        self.d.symlink_to(self.home)
        targets, notes = self.select()
        self.assertFalse(targets)
        self.assertIn('symbolic link', ' '.join(notes))

    def test_empty_folder(self):
        self.assertEqual(self.select(), ([], []))

    def test_directory_unreadable(self):
        with patch.object(m.os, 'scandir', side_effect=PermissionError()):
            targets, notes = self.select()
        self.assertFalse(targets)
        self.assertIn('Unable to finish', ' '.join(notes))

    def test_replaced_download(self):
        p = self.d / 'swapped'
        p.mkdir()
        with patch.object(m, '_quick_downloads', return_value=[p]):
            targets, notes = self.select()
        self.assertFalse(targets)
        self.assertIn('changed', ' '.join(notes))

    def report(self, error=False):
        (self.d / 'recent').touch()
        (self.d / 'folder').mkdir()
        targets, notes = self.select()
        if error:
            notes.append('Permission denied')
        def launch(args, **kwargs):
            return subprocess.Popen([sys.executable, '-c',
                'print("----------- SCAN SUMMARY -----------"); print("Scanned files: 1"); print("Infected files: 0")'], **kwargs)
        with patch('zerotamper.clamav_freshness.probe_database_freshness',
                   return_value=('fresh', 'Fresh')):
            return m.scan_clamav(targets, lambda: False, lambda _: None,
                                 skipped=notes, find_executable=lambda _: '/usr/bin/clamscan',
                                 trusted_popen=launch)

    def test_planned_scope_visible(self):
        row = self.report()
        self.assertEqual(row['status'], 'NO FINDING')
        self.assertIn('1 skipped', row['detail'])

    def test_failure_still_incomplete(self):
        row = self.report(True)
        self.assertEqual(row['status'], 'NOT CHECKED')
        self.assertIn('Permission denied', row['detail'])
