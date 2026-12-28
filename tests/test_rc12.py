"""Mixed alerts must identify the flagged file in both dashboard views."""
import json
import unittest
from test_rc6_clamav import scan, SUMMARY
from zerotamper.dashboard_model import beginner_view, finding_view

BIG = b'/private/big.iso: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n'
SIG = b'/private/bad.bin: Test.Signature FOUND\n'
HEUR = b'/private/check.pdf: Heuristics.TestMarker FOUND\n'


class MixedAlerts(unittest.TestCase):
    def check(self, row, *names):
        self.assertTrue(row['coverage_incomplete'])
        for view in (beginner_view, finding_view):
            shown = '\n'.join(view(row)['evidence'])
            self.assertIn('big.iso', shown)
            for name in names:
                self.assertIn(name, shown)
                self.assertLess(shown.index(name), shown.index('big.iso'))
                self.assertNotIn(name, json.dumps(row['clamav_run']))

    def test_signature_and_limit(self):
        for data in (BIG + SIG, SIG + BIG):
            row = scan(data + SUMMARY, 1)
            self.assertEqual(row['status'], 'DETECTED')
            self.check(row, 'bad.bin', 'Test.Signature')

    def test_heuristic_and_limit(self):
        row = scan(BIG + HEUR + SUMMARY, 1)
        self.assertEqual(row['status'], 'REVIEW')
        self.check(row, 'check.pdf', 'Heuristics.TestMarker')

    def test_both_alert_types_and_error(self):
        row = scan(BIG + SIG*12 + HEUR + SUMMARY + b'Total errors: 1\n', 2)
        self.assertEqual(row['status'], 'DETECTED')
        self.check(row, 'bad.bin', 'Test.Signature', 'check.pdf', 'Heuristics.TestMarker')

    def test_old_report(self):
        row = scan(BIG + SIG + SUMMARY, 1)
        row.pop('alert_examples')
        self.check(row, 'bad.bin', 'Test.Signature')

    def test_long_directory(self):
        row = scan(BIG + b'/private/' + b'x/'*180 + SIG + SUMMARY, 1)
        self.check(row, 'bad.bin', 'Test.Signature')
