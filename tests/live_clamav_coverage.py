"""Explicit local integration tests using only isolated folders and a harmless marker."""
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import malware
MARKER = b'harmless zerotamper coverage marker\n'
FRESH = patch('zerotamper.clamav_freshness.probe_database_freshness', lambda exe: ('fresh', 'ok'))


class RealEngine(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()
        self.db = self.base / 't.hdb'
        self.db.write_text(f'{hashlib.md5(MARKER).hexdigest()}:{len(MARKER)}:ZT.Marker\n')
        self.root = self.base / 'root'
        self.root.mkdir()

    def scan(self, mode="Custom", extended_files=False):
        def launch(args, **kw):
            i = args.index('--')
            self.scratch = Path(next(a.split('=', 1)[1] for a in args[:i] if a.startswith('--tempdir=')))
            return malware._launch_scanner([*args[:i], '-d', str(self.db), *args[i:]], **kw)
        with FRESH:
            return malware.scan_clamav([self.root], lambda: False, lambda _: None, 60, mode=mode, extended_files=extended_files,
                                       find_executable=shutil.which, trusted_popen=launch)

    @unittest.skipIf(os.geteuid() == 0, 'requires unprivileged directory access')
    def test_unreadable_sibling_keeps_labelled_path(self):
        (self.root / 'ordinary.txt').write_bytes(MARKER)
        closed = self.root / 'restricted'
        closed.mkdir(mode=0)
        self.addCleanup(closed.chmod, 0o700)
        result = self.scan()
        self.assertEqual(result['status'], 'DETECTED')
        self.assertTrue(result['coverage_incomplete'])
        self.assertTrue(result['clamav_run']['walk_incomplete'])
        self.assertIn('Unverified path', result['alert_examples'][0])
        self.assertIn('ordinary.txt', result['alert_examples'][0])

    @unittest.skipIf(os.geteuid() == 0, 'requires unprivileged directory access')
    def test_twenty_markers_beside_denied_directory(self):
        closed = self.root / 'restricted'
        closed.mkdir(mode=0)
        self.addCleanup(closed.chmod, 0o700)
        for i in range(20):
            (self.root / f'marker-{i}.txt').write_bytes(MARKER)
        result = self.scan()
        self.assertEqual(result['status'], 'DETECTED')
        self.assertTrue(result['coverage_incomplete'])
        self.assertIn('Raw output withheld', result['detail'])
        self.assertEqual(result['alert_record_counts']['signature'], 20)
        self.assertEqual(len(result['alert_examples']), 3)
        for i in range(20):
            self.assertIn(f'marker-{i}.txt', result['detail'])

    def test_unusual_filename_retains_detection(self):
        (self.root / 'marker\n').write_bytes(MARKER)
        result = self.scan()
        self.assertEqual(result['status'], 'DETECTED')
        self.assertTrue(result['clamav_run']['signature_alert'])
        self.assertIn('ZT.Marker', str(result['alert_examples']))

    def test_embedded_newline_is_not_attributed(self):
        for name, fragment in [('invo\nice.pdf', 'ice.pdf'), ('x\n/usr/bin/bash', '/usr/bin/bash')]:
            with self.subTest(name=name):
                shutil.rmtree(self.root)
                marker = self.root / name
                marker.parent.mkdir(parents=True)
                marker.write_bytes(MARKER)
                result = self.scan()
                self.assertEqual(result['status'], 'DETECTED')
                self.assertTrue(result['coverage_incomplete'])
                alert, = result['alert_examples']
                self.assertTrue(alert.startswith("'[filename unavailable]': 'ZT.Marker"), alert)
                self.assertNotIn(fragment, result['detail'])

    def test_deep_directories(self):
        for depth in (14, 15, 25, 40):
            with self.subTest(depth):
                shutil.rmtree(self.root)
                folder = self.root.joinpath(*['d'] * depth)
                folder.mkdir(parents=True)
                (folder / 'm').write_bytes(MARKER)
                self.assertEqual(self.scan()['status'], 'DETECTED')

    @unittest.skipIf(os.geteuid() == 0, 'root ignores permissions')
    def test_unsearchable_is_incomplete(self):
        (self.root / 'ok').write_text('1')
        (self.root / 'x').mkdir()
        (self.root / 'x/m').write_bytes(MARKER)
        (self.root / 'x').chmod(0o600)
        self.addCleanup((self.root / 'x').chmod, 0o700)
        result = self.scan()
        self.assertEqual((result['status'], result['coverage_incomplete']), ('NOT CHECKED', True))

    def test_extended_file_marker(self):
        # A local, harmless full-file hash beyond the usual 100 MiB limit.
        path = self.root / 'large.bin'
        with path.open('wb') as stream:
            stream.seek(101 * 1024 * 1024)
            stream.write(MARKER)
        with path.open('rb') as stream:
            digest = hashlib.file_digest(stream, 'md5').hexdigest()
        self.db.write_text(f'{digest}:{path.stat().st_size}:ZT.LargeMarker\n')
        result = self.scan(mode='Deep', extended_files=True)
        self.assertEqual(result['status'], 'DETECTED', result['detail'])
        self.assertTrue(result['clamav_run']['extended_files'])
        self.assertFalse(self.scratch.exists())

    def test_clean_tree_stays_complete(self):
        (self.root / 'ok').write_text('1')
        result = self.scan()
        self.assertEqual((result['status'], result['coverage_incomplete']), ('NO FINDING', False))



@unittest.skipUnless(os.environ.get('ZEROTAMPER_BTRFS_DIR'), 'native Btrfs test requires an explicit scratch parent')
class BtrfsEngine(unittest.TestCase):
    setUp = RealEngine.setUp
    scan = RealEngine.scan
    def test_btrfs_subvolume_and_snapshot(self):
        root = Path(tempfile.mkdtemp(dir=os.environ['ZEROTAMPER_BTRFS_DIR'])).resolve()
        self.addCleanup(root.rmdir)
        self.root = root
        for path in (root / 'a', root / 'a/b'):
            subprocess.run(['btrfs', '-q', 'subvolume', 'create', str(path)], check=True)
            self.addCleanup(subprocess.run, ['btrfs', 'subvolume', 'delete', str(path)], check=True)
        (root / 'a/b/m').write_bytes(MARKER)
        (root / 'a/direct').write_bytes(MARKER)
        subprocess.run(['btrfs', '-q', 'subvolume', 'snapshot', str(root / 'a'), str(root / 'snap')], check=True)
        self.addCleanup(subprocess.run, ['btrfs', 'subvolume', 'delete', str(root / 'snap')], check=True)
        result = self.scan()
        self.assertEqual(result['status'], 'DETECTED')
        self.assertEqual(result['clamav_metrics']['Infected files'], 3)
