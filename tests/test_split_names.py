import subprocess, sys, tempfile, unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import malware
from zerotamper.dashboard_model import beginner_view, finding_view

# Stand-in engine: reports each file holding the marker as "<raw path>: <signature> FOUND".
ENGINE = r'''
import os, sys
hits = 0
for target in sys.argv[sys.argv.index('--') + 1:]:
    found = [target] if os.path.isfile(target) else [
        os.path.join(b, f) for b, _, fs in os.walk(target) for f in fs]
    for path in found:
        if b'zt-marker' in open(path, 'rb').read():
            hits += 1
            sys.stdout.buffer.write(os.fsencode(path) + b': ZT.Marker FOUND\n')
print('----------- SCAN SUMMARY -----------\nScanned files: 1\nInfected files: %d' % hits)
sys.exit(bool(hits))
'''


class SplitNames(unittest.TestCase):
    def check(self, make_name, file_target=False, expected_alerts=1):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            sample = root / make_name(root)
            sample.parent.mkdir(parents=True, exist_ok=True)
            sample.write_bytes(b'zt-marker')

            def launch(args, **kw):
                return subprocess.Popen([sys.executable, '-c', ENGINE, *args[1:]], **kw)

            with patch('zerotamper.clamav_freshness.probe_database_freshness',
                       lambda exe: ('fresh', 'ok')):
                row = malware.scan_clamav(
                    [sample if file_target else root], lambda: False, lambda _: None, 60,
                    mode='Custom', find_executable=lambda _: 'clamscan', trusted_popen=launch)
            self.assertEqual(row['status'], 'DETECTED')
            self.assertTrue(row['coverage_incomplete'])
            self.assertEqual(row['alert_examples'],
                             ["'[filename unavailable]': 'ZT.Marker' FOUND"] * expected_alerts)

            for view in (beginner_view(row), finding_view(row)):
                self.assertIn('filename unavailable', str(view['evidence']))
                self.assertIn('independently', view['action'])
            self.assertNotIn('/usr/bin/bash: ZT.Marker', row['detail'])

    def test_interrupted_walk_does_not_trust_absolute_fragment(self):
        with patch.object(malware, 'walk_coverage', return_value=([], 1, [])):
            self.check(lambda root: 'x\n/usr/bin/bash')

    def test_bounded_fragment_tracking(self):
        with patch.object(malware, 'MAX_SPLIT_TAILS', 0):
            self.check(lambda root: 'x\n/usr/bin/bash')

    def test_oversized_name_is_withheld(self):
        import io
        parsed = malware._scan_clamav_evidence(io.BytesIO(
            b'/d/big\nholiday-video.mp4: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n'))
        self.assertEqual(parsed[5]['oversized'], ['[filename unavailable]'])
        self.assertTrue(parsed[2] and parsed[4])

    def test_unrelated_normal_alert_keeps_its_path(self):
        import io
        parsed = malware._scan_clamav_evidence(io.BytesIO(
            b'/d/normal: ZT.Marker FOUND\n/usr/bin/bash: ZT.Marker FOUND\n'), {'/usr/bin/bash'})
        first, second = parsed[5]['signature']
        self.assertIn('/d/normal', first)
        self.assertIn('filename unavailable', second)

    def test_late_file_keeps_detection_without_confirming_path(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()

            def launch(args, **kw):
                # The coverage walk has finished by the time the engine starts.
                (root / 'late.txt').write_bytes(b'zt-marker')
                return subprocess.Popen([sys.executable, '-c', ENGINE, *args[1:]], **kw)

            with patch('zerotamper.clamav_freshness.probe_database_freshness',
                       return_value=('fresh', 'ok')):
                row = malware.scan_clamav(
                    [root], lambda: False, lambda _: None, 60,
                    mode='Custom', find_executable=lambda _: 'clamscan', trusted_popen=launch)
            self.assertEqual(row['status'], 'DETECTED')
            self.assertTrue(row['clamav_run']['signature_alert'])
            sample, = row['alert_examples']
            self.assertTrue(sample.startswith('Unverified path'))
            self.assertIn('late.txt', sample)
            self.assertIn('ZT.Marker', sample)
            self.assertIn(sample, row['detail'])
            for view in (beginner_view(row), finding_view(row)):
                self.assertIn(sample, view['evidence'])
                self.assertIn('independently', view['action'])

    def test_trailing_newline(self):
        self.check(lambda root: 'marker\n')

    def test_embedded_newline(self):
        self.check(lambda root: 'invoice\n.pdf')

    def test_directory_newline_forging_an_absolute_path(self):
        self.check(lambda root: 'x\n/usr/bin/bash')

    def test_split_alert_with_trailing_carriage_return(self):
        self.check(lambda root: "folder\n/example/report: ZT.Marker FOUND\r\nmarker",
                   expected_alerts=2)

    def test_file_target(self):
        self.check(lambda root: 'big\nholiday.mp4', file_target=True)
