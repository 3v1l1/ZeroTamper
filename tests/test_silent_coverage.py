import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import coverage_walk, malware, mining_startup
from zerotamper.dashboard_model import clamav_explanation, package_dashboard_view
from zerotamper.dpkg_integrity import parse_dpkg_verification
from zerotamper.package_finding import package_finding
from zerotamper.package_scan import collect_package_integrity
from zerotamper.window import signing_block, signing_explanation

MARKER = b'harmless zerotamper coverage marker\n'
FRESH = patch('zerotamper.clamav_freshness.probe_database_freshness', lambda exe: ('fresh', 'ok'))
CLEAN = 'echo "----------- SCAN SUMMARY -----------"; echo "Scanned files: 1"; echo "Infected files: 0"'


class Cancel(Exception):
    pass


def walk(root, **kw):
    args = dict(cancelled=lambda: False, deadline=time.monotonic() + 30, cancel_error=Cancel)
    args.update(kw)
    return coverage_walk.walk_coverage([root], args.pop('excluded', []), args.pop('is_btrfs', lambda p: False), **args)


class Walk(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

    def test_subvolume_discovery_and_cap(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock
        # Simulate the parent on another device and a child subvolume root.
        child = self.root / 'child'
        child.mkdir()
        parent = self.root.stat()
        entry = MagicMock(name='subvolume')
        entry.name = child.name
        entry.is_dir.return_value = True
        entry.stat.return_value = SimpleNamespace(st_dev=parent.st_dev + 1, st_ino=256)
        listing = MagicMock()
        listing.__enter__.return_value = [entry]
        scandir = os.scandir
        fstat = os.fstat

        def fake_scan(fd):
            return listing if fstat(fd).st_ino == parent.st_ino else scandir(fd)

        def fake_stat(fd):
            return parent if fstat(fd).st_ino == parent.st_ino else entry.stat.return_value

        with patch.object(os, 'scandir', fake_scan), patch.object(os, 'fstat', fake_stat):
            self.assertEqual(walk(self.root, is_btrfs=lambda _: True), ([str(child)], 0, []))
            self.assertEqual(walk(self.root)[1], 1)
            with patch.object(coverage_walk, 'SUBVOLUME_LIMIT', 0):
                extra, gaps, _ = walk(self.root, is_btrfs=lambda _: True)
                self.assertEqual((extra, gaps), ([], 1))

    def test_plain_tree_has_no_gaps(self):
        (self.root / 'a/b').mkdir(parents=True)
        self.assertEqual(walk(self.root), ([], 0, []))

    @unittest.skipIf(os.geteuid() == 0, 'root ignores permissions')
    def test_not_searchable(self):
        (self.root / 'x').mkdir()
        (self.root / 'x/f').write_text('1')
        (self.root / 'x').chmod(0o600)
        self.addCleanup((self.root / 'x').chmod, 0o700)
        self.assertEqual(walk(self.root)[1], 1)

    def test_long_path(self):
        (self.root / 'f').write_text('1')
        with patch.object(coverage_walk, 'PATH_LIMIT', len(str(self.root)) + 2):
            self.assertIn('too long', walk(self.root)[2][0])

    def test_cancel_and_deadline(self):
        with self.assertRaises(Cancel):
            walk(self.root, cancelled=lambda: True)
        self.assertIn('time limit', walk(self.root, deadline=0)[2][0])

    def test_excluded_mount_is_not_touched(self):
        (self.root / 'm/inner').mkdir(parents=True)
        self.assertEqual(walk(self.root, excluded=[str(self.root / 'm')]), ([], 0, []))

    def test_missing_target_left_to_engine(self):
        self.assertEqual(walk(self.root / 'absent'), ([], 0, []))


class Partial(unittest.TestCase):
    def text(self, status):
        row = dict(status=status, coverage_incomplete=True, detail='', clamav_run=dict(
            outcome='timeout', partial_counts=dict(phases=['1 of 2 · System'], scanned_files=5,
                                                   infected_files=0, reported_errors=0)))
        return clamav_explanation(row)

    def test_hits_hidden_only_beside_alert(self):
        self.assertNotIn('engine hits', self.text('DETECTED'))
        self.assertIn('engine hits 0', self.text('NOT CHECKED'))


class Debian(unittest.TestCase):
    def view(self, output=b'', missing=0):
        def verify(name, **kw):
            result = parse_dpkg_verification(name, 0, output)
            result['coverage'] = dict(digest_eligible=2, digest_algorithm='MD5', scope='x',
                                      missing_checksums=missing)
            result['limitations'].append('Listed regular files without a checksum (excluding conffiles): 0 of 2.')
            return result
        report = collect_package_integrity('dpkg', lambda **kw: dict(
            packages=['bash'], limitations=[], unavailable_tools=[], ownership={}), verify)
        report['distribution'] = 'debian'
        return package_dashboard_view(package_finding(report))['summary']

    def test_wording(self):
        self.assertIn('No content differences', self.view())
        self.assertIn('no checksum', self.view(missing=1))
        self.assertNotIn('No content differences', self.view(b'??????????? /usr/bin/x\n'))


class Signing(unittest.TestCase):
    def test_explanation(self):
        self.assertEqual(signing_explanation({'findings': []}), '')
        self.assertEqual(signing_explanation(None), '')
        report = {'startup_reference_failed': True}
        self.assertIn(signing_block(report), signing_explanation(report))


class Mining(unittest.TestCase):
    def test_launches(self):
        for line in (b'nice -n 19 xmrig', b'nice -n19 xmrig', b'ionice -c 3 xmrig', b'sudo -u nobody xmrig',
                     b'sudo -Eu nobody xmrig', b'timeout -s KILL 1h xmrig', b'env -u A B=1 xmrig',
                     b'exec -a name xmrig', b'sudo -- xmrig', b'sh -c "nice -n 5 xmrig"'):
            with self.subTest(line):
                self.assertEqual(mining_startup.command_evidence(line), 'miner command')

    def test_lookups_and_mentions(self):
        for line in (b'command -v xmrig', b'command -V xmrig', b'sudo -l xmrig', b'ionice -p 12',
                     b'echo xmrig', b'grep xmrig log', b'timeout 5 echo xmrig', b'which xmrig'):
            with self.subTest(line):
                self.assertIsNone(mining_startup.command_evidence(line))

    def test_unparsed_line_is_incomplete(self):
        self.assertEqual(mining_startup.inspect_text(b'xmrig "open\n', 'shell'), (None, True))
        self.assertEqual(mining_startup.inspect_text(b'echo ok # xmrig\n', 'shell'), (None, False))

    def test_locations_cover_persistence_shell_files(self):
        home = Path('/home/u')
        found = {str(base / name) for base, kind, name in mining_startup.locations(home) if name}
        for name in ('.xprofile', '.bash_login', '.xsession', '.zlogin', '.ssh/rc', '.config/fish/config.fish'):
            self.assertIn(str(home / name), found)

    def test_anacron(self):
        self.assertEqual(mining_startup.inspect_text(b'1 5 job nice xmrig\n', 'anacron')[0][1], 'miner command')


class MountChange(unittest.TestCase):
    def test_new_mount_marks_incomplete(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name).resolve()
        base = [('1', '/', 'ext4')]
        for after, incomplete in (
            (base, False),
            (base + [('2', str(root), 'ext4')], True),
            (base + [('2', str(root.parent), 'ext4')], True),
            (base + [('2', str(root / 'new'), 'nfs')], True),
            (base + [('2', str(root.parent / 'elsewhere'), 'ext4')], False),
            (None, True),
        ):
            with FRESH, patch.object(malware, '_mount_table', side_effect=[base, after]):
                result = malware.scan_clamav(
                    [root], lambda: False, lambda _: None, 30, find_executable=lambda _: '/x',
                    trusted_popen=lambda a, **kw: subprocess.Popen(['/bin/sh', '-c', CLEAN], **kw))
            self.assertEqual(result['coverage_incomplete'], incomplete)
            self.assertEqual(result['status'], 'NOT CHECKED' if incomplete else 'NO FINDING')

    def test_phase_inheritance(self):
        roots = list(map(Path, ['/etc', '/tmp', '/home/u']))
        extra = ['/tmp/a', '/tmp/a/b', '/etc/sub', '/home/u/nested']
        phases = malware._phase_targets(roots, extra)
        self.assertEqual(phases, [[roots[0], Path(extra[2])],
                                  [roots[1], Path(extra[0]), Path(extra[1])],
                                  [roots[2], Path(extra[3])]])
        self.assertEqual(malware._phase_targets([roots[1]], extra[:2]),
                         [[roots[1], Path(extra[0]), Path(extra[1])]])

    def test_pending_limit(self):
        with tempfile.TemporaryDirectory() as d, patch.object(coverage_walk, 'PENDING_LIMIT', 1):
            for name in ('a', 'b'):
                (Path(d) / name).mkdir()
            self.assertEqual(walk(d)[1], 1)

    def test_depth_flag_and_mount_change_preserve_alert(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            base = [('1', '/', 'ext4')]
            def launch(args, **kw):
                self.assertIn('--max-dir-recursion=4096', args)
                self.assertIn('--cross-fs=no', args)
                return subprocess.Popen(['/bin/sh', '-c', 'echo "/marker: Test.Marker FOUND"; ' + CLEAN], **kw)
            with FRESH, patch.object(malware, '_mount_table', side_effect=[base, base + [('2', d, 'ext4')]]):
                row = malware.scan_clamav([root], lambda: False, lambda _: None, 30,
                                          find_executable=lambda _: '/x', trusted_popen=launch)
            self.assertTrue(row['coverage_incomplete'])
            self.assertEqual(row['status'], 'DETECTED')


if __name__ == '__main__':
    unittest.main()
