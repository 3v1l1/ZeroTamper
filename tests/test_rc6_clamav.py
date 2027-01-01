"""RC6 diagnostics, without live user data or a running malware engine."""
import contextlib
import json
import unittest
from unittest.mock import patch
from zerotamper import malware as m
from zerotamper.dashboard_model import beginner_view, finding_view

LIMIT = b'/private/file: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n'
HIT = b'/private/file: Test.Signature FOUND\n'
SUMMARY = b'----------- SCAN SUMMARY -----------\nScanned files: 4\nInfected files: 0\n'


def scan(data, code=0, failure=None):
    def capture(child, stream, cancel, timeout):
        stream.write(data)
        return code, failure
    with (patch.object(m, '_capture_clamav', capture),
          patch('zerotamper.clamav_freshness.probe_database_freshness',return_value=('fresh','fresh')),
          patch.object(m.Path, 'read_text',return_value='1 0 0:1 / / rw - ext4 /dev/mock rw')):
        return m.scan_clamav([m.Path('/home/example')],lambda:False,lambda _:None,
            timeout=m.scan_seconds('Deep'),find_executable=lambda _: 'mock',
            trusted_popen=lambda *a,**kw:contextlib.nullcontext())


class ScanTests(unittest.TestCase):
    def test_default(self):
        self.assertEqual(m.scan_seconds('Deep'),7200)
        self.assertEqual(m.scan_seconds('Custom'),1800)
        self.assertEqual(m.scan_seconds('Quick'),300)

    def test_safe_choices(self):
        for minutes in [30,60,120,240,480,720]:
            self.assertEqual(m.scan_seconds('Deep',str(minutes)),minutes*60)
        for bad in [None,0,-1,'abc',481,721,999999]:
            self.assertEqual(m.scan_seconds('Deep',bad),7200)

    def test_reproduced_timeout(self):
        row=scan(LIMIT+b'WARNING: skipped\n',-15,m.TIME_LIMIT)
        run=row['clamav_run']
        self.assertEqual((row['status'],run['outcome']),('REVIEW','timeout'))
        self.assertTrue(row['coverage_incomplete'])
        self.assertTrue(run['warnings_or_errors'])
        self.assertFalse(run['signature_alert'])
        self.assertNotIn('/private',json.dumps(run,allow_nan=False))
        self.assertNotIn('Scanned files',row['clamav_metrics'])
        for view in (beginner_view, finding_view):
            self.assertIn('time limit',view(row)['summary'])
            self.assertIn('file size',view(row)['summary'])

    def test_timeout_no_alert(self):
        row=scan(b'',-15,m.TIME_LIMIT)
        self.assertEqual(row['status'],'NOT CHECKED')
        self.assertIn('time limit',beginner_view(row)['summary'])

    def test_preserve_signature(self):
        row=scan(HIT+LIMIT,-15,m.TIME_LIMIT)
        self.assertEqual(row['status'],'DETECTED')
        self.assertIn('signature detection',beginner_view(row)['summary'])

    def test_preserve_heuristic(self):
        row=scan(b'/tmp/sample: Heuristics.Encrypted.Zip FOUND\n'+LIMIT,1)
        self.assertTrue(row['clamav_run']['heuristic_alert'])
        self.assertIn('heuristic',beginner_view(row)['summary'])

    def test_limit_after_successful_summary(self):
        row=scan(LIMIT+SUMMARY.replace(b'files: 0',b'files: 1'),1)
        self.assertEqual(row['clamav_run']['outcome'],'finished')
        self.assertTrue(row['coverage_incomplete'])
        self.assertEqual(row['status'],'REVIEW')
        self.assertNotIn('infected file',beginner_view(row)['summary'])

    def test_summary_missing(self):
        self.assertEqual(scan(b'')['clamav_run']['outcome'],'summary_missing')

    def test_error(self):
        self.assertEqual(scan(SUMMARY,2)['clamav_run']['outcome'],'engine_error')

    def test_success(self):
        row=scan(SUMMARY)
        self.assertEqual(row['status'],'NO FINDING')
        self.assertEqual(row['clamav_run']['outcome'],'finished')
        self.assertFalse(row['coverage_incomplete'])
