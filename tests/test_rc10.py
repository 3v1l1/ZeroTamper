"""RC10 coverage and presentation regressions, using synthetic data only."""
import contextlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zerotamper import persistence as p, malware as m
from zerotamper.dashboard_model import beginner_view, finding_view
from zerotamper.dashboard_reasons import result_label


class OverflowTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.noise = self.root/'first'
        self.noise.mkdir()
        self.watched = self.root/'last'
        self.watched.mkdir()
        self.item = self.watched/'startup'
        self.item.write_text('sample')
        self.baseline = {'persistence_v2': self.collect()}
        for i in range(p.MAX_NOTES+2):
            os.mkfifo(self.noise/str(i))

    def collect(self):
        return json.loads(json.dumps(p.collect_persistence([self.noise,self.watched])))

    def status(self, current):
        return p.compare_persistence(current,self.baseline)['status']

    def test_missing_elsewhere(self):
        self.item.unlink()
        current = self.collect()
        self.assertEqual(self.status(current),'REVIEW')
        self.assertEqual(len(current['overflow_gaps']),2)

    def test_legacy_uncertain(self):
        self.item.unlink()
        current = self.collect()
        current.pop('overflow_gaps')
        self.assertEqual(self.status(current),'NOT CHECKED')

    def test_bounded(self):
        self.item.unlink()
        with patch.object(p,'MAX_GAP_BYTES',1):
            current = self.collect()
            self.assertNotIn('overflow_gaps',current)
            self.assertEqual(self.status(current),'REVIEW')
            self.assertIn(p.GAP_LIMIT,current['notes'])

    def test_subtree_gap(self):
        with patch.object(p,'MAX_DEPTH',0), patch.object(p,'MAX_NOTES',1):
            current = self.collect()
            self.assertIn(str(self.watched),current['overflow_gaps'])
            self.assertEqual(self.status(current),'NOT CHECKED')

    def test_invalid_scope(self):
        current = self.collect()
        for invalid in ([],['/outside'],[None],['../bad'],[str(self.root)]):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                p.validate_persistence_inventory(dict(current,overflow_gaps=invalid))

    def test_no_false_review(self):
        self.assertEqual(self.status(self.collect()),'NOT CHECKED')

    def test_global_timeout(self):
        real=p.open_directory
        def interrupt(path):
            if path==self.watched:
                raise p.InventoryLimit('time budget')
            return real(path)
        with patch.object(p,'open_directory',interrupt):
            current=self.collect()
        self.assertNotIn('overflow_gaps',current)
        self.assertEqual(self.status(current),'NOT CHECKED')


class ScanTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.item = self.root/'sample.iso'
        self.item.write_bytes(b'example')

    def scan(self, mode, data=b'', timed=False):
        def capture(child,output,cancelled,timeout):
            output.write(data)
            if timed:
                return -15,m.TIME_LIMIT
            output.write(b'----------- SCAN SUMMARY -----------\nScanned files: 1\nInfected files: 0\nTotal errors: 1\n')
            return 2,None
        with (patch.object(m,'_capture_clamav',capture),
              patch('zerotamper.clamav_freshness.probe_database_freshness',return_value=('fresh','fresh')),
              patch.object(m.Path,'read_text',return_value='1 0 0:1 / / rw - ext4 /dev/mock rw')):
            return m.scan_clamav([self.item],lambda:False,lambda _:None,mode=mode,timeout=1800,
                find_executable=lambda _:'mock',trusted_popen=lambda *a,**kw:contextlib.nullcontext())

    def test_extended_limits_require_explicit_deep_opt_in(self):
        def capture(child, output, cancelled, timeout):
            output.write(b'----------- SCAN SUMMARY -----------\nScanned files: 1\nInfected files: 0\n')
            return 0, None

        for mode, setting in [('Deep', True), ('Deep', False), ('Deep', 'on'),
                              ('Quick', True), ('Custom', True)]:
            calls = []
            def launch(args, **kwargs):
                calls.append(args[:args.index('--')])
                return contextlib.nullcontext()

            with (self.subTest(mode=mode, setting=setting),
                  patch.object(m, '_capture_clamav', capture),
                  patch('zerotamper.clamav_freshness.probe_database_freshness', return_value=('fresh','fresh'))):
                targets = [self.item, self.root/'second'] if mode == 'Deep' else [self.item]
                targets[-1].touch()
                row = m.scan_clamav(targets, lambda: False, lambda _: None, mode=mode,
                                    extended_files=setting, find_executable=lambda _: 'mock', trusted_popen=launch)
                enabled = mode == 'Deep' and setting is True
                self.assertEqual(len(calls), len(targets))
                for args in calls:
                    self.assertEqual('--max-filesize=256M' in args, enabled)
                    self.assertEqual('--max-scansize=512M' in args, enabled)
                    self.assertIn('--alert-exceeds-max=yes', args)
                self.assertEqual(row['clamav_run'].get('extended_files', False), enabled)
                self.assertEqual('256 MiB' in row['detail'], enabled)

    def test_same_timeout(self):
        for mode in ('Quick','Custom','Deep',None):
            row=self.scan(mode,timed=True)
            self.assertEqual('Deep Scan' in beginner_view(row)['action'],mode=='Deep')
            self.assertEqual(row['clamav_run']['scan_mode'],mode or 'Unknown')

    def test_deep_linux_phase_order(self):
        # Build a fixture, then use Linux absolute paths for the real phase classifier.
        for directory in ('tmp', 'var/tmp', 'home/example', 'etc', 'usr/bin', 'usr/sbin',
                          'usr/local', 'opt', 'usr/lib', 'boot', 'usr/share'):
            (self.root / directory).mkdir(parents=True)
        targets, skipped = m.malware_targets('Deep', home=self.root/'home/example', system_root=self.root)
        self.assertFalse(skipped)
        linux = [Path('/') / target.relative_to(self.root) for target in targets]
        phases = m._phase_targets(linux, ['/usr/lib/snapshot', '/home/example/data'])
        self.assertEqual([[str(path) for path in group] for group in phases], [
            ['/etc', '/usr/bin', '/usr/sbin'],
            ['/tmp', '/var/tmp'],
            ['/usr/local', '/opt', '/usr/lib', '/boot', '/usr/share', '/home/example',
             '/usr/lib/snapshot', '/home/example/data'],
        ])

    def test_order(self):
        for directory in ('tmp','var/tmp','home','etc','usr/bin','usr/sbin','usr/local','opt'):
            (self.root/directory).mkdir(parents=True)
        targets,skipped=m.malware_targets('Deep',home=self.root/'home',system_root=self.root)
        self.assertEqual(targets[:2],[self.root/'tmp',self.root/'var/tmp'])
        self.assertEqual(targets[-1], self.root/'home')
        self.assertEqual(len(targets), 8)
        self.assertLess(targets.index(self.root/'opt'), targets.index(self.root/'home'))
        self.assertFalse(skipped)

    def limit(self):
        return os.fsencode(self.item)+b': Heuristics.Limits.Exceeded.MaxFileSize FOUND\n'

    def test_limit_details(self):
        row=self.scan('Quick',self.limit())
        self.assertEqual(row['status'],'REVIEW')
        self.assertEqual(result_label(row,''),'Review • not fully scanned')
        self.assertNotIn('sample.iso',json.dumps(row['clamav_run']))
        for model in (beginner_view,finding_view):
            evidence=' '.join(model(row)['evidence'])
            self.assertIn('sample.iso',evidence)
            self.assertIn('7 bytes',evidence)
        self.assertIn('signed checksum',beginner_view(row)['action'])

    def test_signature_priority(self):
        row=self.scan('Custom',self.limit()+b'/path: Test.Signature FOUND\n')
        self.assertEqual(row['status'],'DETECTED')
        self.assertIn('Detection',result_label(row,''))
        self.assertNotIn('checksum',beginner_view(row)['action'])

    def test_untrusted_example(self):
        with patch.object(m.os,'lstat',wraps=os.lstat) as inspect:
            row=self.scan('Deep',b'/private/foo\x1b: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n'*9)
        self.assertFalse(any('foo' in str(c) for c in inspect.call_args_list))
        self.assertEqual(len(row['oversized_examples']),5)
        sample=row['oversized_examples'][0]
        self.assertNotIn('\x1b',sample['name'])
        self.assertIsNone(sample['bytes_before_scan'])
