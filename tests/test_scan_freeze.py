"""Regression checks for Deep Scan coverage, timeout presentation and aliases."""
import errno
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from zerotamper import malware
from zerotamper.dashboard_reasons import coverage_summary, result_label, incomplete_clamav


class DirectoryGaps(unittest.TestCase):
    def scan(self, errors, ambiguous=False):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            normal = root / 'ordinary.txt'
            normal.touch()
            paths = [normal]
            if ambiguous:
                other = root / 'split\n/example.txt'
                other.parent.mkdir()
                other.touch()
                paths.append(other)
            denied = {root / str(i): err for i, err in enumerate(errors)}
            for directory in denied:
                directory.mkdir()
            real_open = os.open

            def open_dir(path, flags, *args, **kwargs):
                if flags & os.O_DIRECTORY and Path(path) in denied:
                    raise OSError(denied[Path(path)], 'test directory gap')
                return real_open(path, flags, *args, **kwargs)

            def launch(args, **kwargs):
                script = ("import sys; [print(p + ': Marker FOUND') for p in sys.argv[1:]];"
                          "print('Scanned files: 2'); print('Infected files:',len(sys.argv)-1);sys.exit(1)")
                return subprocess.Popen([sys.executable, '-c', script, *paths], **kwargs)

            with patch('os.open', open_dir), patch(
                    'zerotamper.clamav_freshness.probe_database_freshness', return_value=('fresh', 'ok')):
                row = malware.scan_clamav([root], lambda: False, lambda _: None, 60, mode='Custom',
                                          find_executable=lambda _: 'clamscan', trusted_popen=launch)
            self.assertEqual(row['status'], 'DETECTED')
            self.assertTrue(row['coverage_incomplete'])
            self.assertTrue(row['clamav_run']['walk_incomplete'])
            self.assertTrue(row['clamav_run']['signature_alert'])
            return row

    def test_permission_denials_keep_unverified_sample(self):
        row = self.scan([errno.EACCES, errno.EPERM] * 6)
        self.assertIn('Unverified path', row['alert_examples'][0])
        self.assertIn('ordinary.txt', row['alert_examples'][0])
        self.assertFalse(row['clamav_run']['malformed_output'])

    def test_mixed_gap_withholds_even_after_sample_limit(self):
        row = self.scan([errno.EACCES] * 12 + [errno.EIO])
        self.assertNotIn('ordinary.txt', row['detail'])
        self.assertTrue(row['alert_path_withheld'])

    def test_permission_gap_does_not_restore_split_names(self):
        row = self.scan([errno.EACCES], ambiguous=True)
        self.assertIn('ordinary.txt', row['alert_examples'][0])
        self.assertIn('filename unavailable', row['alert_examples'][1])
        self.assertNotIn('/example.txt', row['detail'])


class TimeoutPresentation(unittest.TestCase):
    def test_timeout_without_alert(self):
        row = dict(name='ClamAV malware scan', status='NOT CHECKED', coverage_incomplete=True,
                   clamav_run={'outcome': 'timeout'})
        self.assertEqual(result_label(row, 'Not checked'), 'Timed out • incomplete')
        from zerotamper.dashboard_model import home_scan_summary
        self.assertIn('timed out', home_scan_summary({'findings': [row]})['title'])
        self.assertTrue(incomplete_clamav(row))
        self.assertEqual(coverage_summary([row]), '1 timed out')
        self.assertEqual(result_label(dict(row, status='DETECTED'), ''), 'Detection • incomplete')
        self.assertEqual(result_label(dict(row, status='REVIEW'), ''), 'Review • incomplete')
        self.assertFalse(incomplete_clamav(dict(row, clamav_run={'outcome': 'engine_error'})))


class SystemAliases(unittest.TestCase):
    def test_already_selected_bin_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            for name in ('home', 'etc', 'usr/bin', 'usr/local', 'opt'):
                (root / name).mkdir(parents=True)
            alias = root / 'usr/sbin'
            alias.symlink_to('bin')
            (root / 'sbin').symlink_to('usr/sbin')
            targets, gaps = malware.malware_targets('Deep', home=root/'home', system_root=root)
            self.assertEqual(gaps, [])
            self.assertEqual(targets.count(root/'usr/bin'), 1)
            self.assertNotIn(alias, targets)
            alias.unlink()
            alias.symlink_to('../etc')
            _, gaps = malware.malware_targets('Deep', home=root/'home', system_root=root)
            self.assertTrue(any(str(alias) in line for line in gaps))
