"""Reproduce ClamAV 1.5.5 single-file output and filtered multi-file counts."""
import unittest
from test_rc6_clamav import scan, HIT, LIMIT, SUMMARY
from zerotamper.dashboard_model import beginner_view, finding_view

ERROR = b'/private/file: Virus(es) detected ERROR\n'
ZERO = SUMMARY.replace(b'files: 4', b'files: 0') + b'Total errors: 1\nData scanned: 0 B\nData read: 405.00 MiB (ratio 0.00:1)\n'
QUICK = SUMMARY.replace(b'files: 4', b'files: 103') + b'Total errors: 1\n'


class SizeReporting(unittest.TestCase):
    def test_iso(self):
        row = scan(LIMIT + ERROR + ZERO, 2)
        self.assertEqual(row['status'], 'REVIEW')
        self.assertTrue(row['coverage_incomplete'])
        self.assertIn('Virus(es) detected ERROR', row['detail'])
        self.assertFalse(row['clamav_run']['signature_alert'])
        for view in (beginner_view, finding_view):
            summary = view(row)['summary']
            self.assertIn('zero files scanned', summary)
            self.assertIn('1 error', summary)
            self.assertIn('too large', summary)

    def test_filtered_output(self):
        row = scan(LIMIT + QUICK, 2)
        self.assertEqual(row['clamav_run']['diagnostic_lines'], {})
        self.assertEqual(row['status'], 'REVIEW')
        summary = beginner_view(row)['summary']
        self.assertIn('can cause', summary)
        self.assertNotIn('zero files', summary)

    def test_additional_error(self):
        row = scan(LIMIT + b'/private/other: Permission denied ERROR\n' + QUICK, 2)
        self.assertEqual(row['clamav_run']['diagnostic_lines']['access'], 1)
        self.assertIn('other causes', finding_view(row)['summary'])
        self.assertIn('access=1', row['detail'])

    def test_detection_first(self):
        row = scan(HIT + LIMIT + ERROR + QUICK, 2)
        self.assertEqual(row['status'], 'DETECTED')
        self.assertIn('signature detection', beginner_view(row)['summary'])
        self.assertNotIn('can cause', beginner_view(row)['summary'])

    def test_unexplained_count(self):
        row = scan(LIMIT + QUICK.replace(b'Infected files: 0', b'Infected files: 1'), 2)
        self.assertNotIn('can cause', beginner_view(row)['summary'])
