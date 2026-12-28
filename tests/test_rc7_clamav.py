"""Finished scans with per-file errors must never become clean results."""
import unittest
from zerotamper import malware
from zerotamper.dashboard_model import beginner_view, finding_view
from test_rc6_clamav import scan, HIT, LIMIT, SUMMARY

ERRORS = SUMMARY + b'Total errors: 2\n'
EMPTY = ERRORS.replace(b'Scanned files: 4', b'Scanned files: 0')


class CompletionTests(unittest.TestCase):
    def check_finished(self, data, status):
        row = scan(data, 2)
        self.assertEqual(row['status'], status)
        self.assertEqual(row['clamav_run']['outcome'], 'finished_with_errors')
        self.assertTrue(row['coverage_incomplete'])
        self.assertNotIn('did not complete successfully', row['detail'])
        for view in (beginner_view, finding_view):
            self.assertIn('finished with errors', view(row)['summary'])
            self.assertEqual(dict(view(row)['stats'])['Scanner errors'], '2')
        return row

    def test_unreadable_only(self):
        self.check_finished(EMPTY, 'NOT CHECKED')

    def test_oversized_only(self):
        self.check_finished(LIMIT + EMPTY, 'REVIEW')

    def test_mixed(self):
        self.check_finished(ERRORS, 'NOT CHECKED')

    def test_detection_retained(self):
        row = self.check_finished(HIT + ERRORS, 'DETECTED')
        self.assertIn('signature detection', beginner_view(row)['summary'])

    def test_missing_or_ambiguous_counts(self):
        for data in (SUMMARY, ERRORS.replace(b'Total errors: 2', b'Total errors: 0'),
                     ERRORS.replace(b'Scanned files: 4\n', b''),
                     ERRORS.replace(b'Infected files: 0\n', b''),
                     ERRORS+b'Total errors: 1\n', ERRORS+b'unfinished'):
            with self.subTest(data=data):
                row=scan(data, 2)
                self.assertEqual(row['clamav_run']['outcome'], 'engine_error')
                self.assertTrue(row['coverage_incomplete'])

    def test_timeout_has_priority(self):
        row = scan(ERRORS, 2, malware.TIME_LIMIT)
        self.assertEqual(row['clamav_run']['outcome'], 'timeout')
        self.assertNotIn('finished with errors', row['detail'])

    def test_unexpected_exit(self):
        self.assertEqual(scan(ERRORS, -15)['clamav_run']['outcome'], 'engine_error')

    def test_existing_exit_one_contract(self):
        row = scan(LIMIT + ERRORS, 1)
        self.assertEqual(row['clamav_run']['outcome'], 'finished')
        self.assertTrue(row['coverage_incomplete'])
        self.assertEqual(row['status'], 'REVIEW')
