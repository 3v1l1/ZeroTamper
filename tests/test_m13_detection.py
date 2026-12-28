"""Regression tests for ZT-01 and ZT-08; synthetic output, no malware."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import malware, scanner


class ClamAVDetectionTests(unittest.TestCase):
    def run_engine(self, source, timeout=5, capture_limit=None):
        def launch(args, **kwargs):
            return subprocess.Popen([sys.executable, '-c', source], **kwargs)
        with tempfile.TemporaryDirectory() as directory, patch(
            'zerotamper.clamav_freshness.probe_database_freshness',
            return_value=('fresh', 'Signature freshness: FRESH'),
        ), patch.object(malware, 'CLAMAV_OUTPUT_LIMIT',
                        capture_limit or malware.CLAMAV_OUTPUT_LIMIT):
            return malware.scan_clamav(
                [Path(directory)], lambda: False, lambda _: None,
                timeout=timeout, find_executable=lambda _: '/usr/bin/clamscan',
                trusted_popen=launch,
            )

    def test_hit_then_timeout(self):
        row = self.run_engine(
            "import os,time; os.write(1,b'/sample: Test.Signature FOUND\\n'); time.sleep(60)",
            timeout=1.5,
        )
        self.assertEqual(row['status'], 'DETECTED')
        self.assertIn('Test.Signature', row['detail'])
        self.assertIn('time limit', row['detail'])
        self.assertIn('SCAN COVERAGE: INCOMPLETE', row['detail'])

    def test_no_hit_then_timeout(self):
        row = self.run_engine('import time; time.sleep(60)', timeout=.5)
        self.assertEqual(row['status'], 'NOT CHECKED')
        self.assertIn('time limit', row['detail'])

    def test_early_hit_survives_display_truncation(self):
        row = self.run_engine(
            "import sys; sys.stdout.write('/early: Test.Early FOUND\\n' + "
            "'WARNING: sample diagnostic\\n'*20000); sys.exit(2)"
        )
        self.assertEqual(row['status'], 'DETECTED')
        self.assertIn('Test.Early', row['detail'])
        self.assertIn('Display truncated', row['detail'])

    def test_early_heuristic_survives_display_truncation(self):
        row = self.run_engine(
            "import sys; sys.stdout.write('/early: Heuristics.Encrypted.Zip FOUND\\n' + "
            "'WARNING: sample diagnostic\\n'*20000); sys.exit(2)"
        )
        self.assertEqual(row['status'], 'REVIEW')
        self.assertIn('Heuristics.Encrypted.Zip', row['detail'])

    def test_hit_survives_capture_ceiling(self):
        row = self.run_engine(
            "import os; os.write(1,b'/early: Test.Capped FOUND\\n'); "
            "os.write(1,b'WARNING: bounded\\n'*50000)",
            capture_limit=32768,
        )
        self.assertEqual(row['status'], 'DETECTED')
        self.assertIn('Test.Capped', row['detail'])
        self.assertIn('output ceiling', row['detail'])

    def test_capture_ceiling_without_hit_is_incomplete(self):
        row = self.run_engine(
            "import os; os.write(1,b'ordinary output\\n'*50000)",
            capture_limit=32768,
        )
        self.assertEqual(row['status'], 'NOT CHECKED')
        self.assertIn('SCAN COVERAGE: INCOMPLETE', row['detail'])

    def test_overlong_line_cannot_hide_prior_hit(self):
        row = self.run_engine(
            "import sys; sys.stdout.write('/early: Test.BeforeLong FOUND\\n' + "
            "'a'*70000 + '\\nScanned files: 2\\nInfected files: 0\\n')"
        )
        self.assertEqual(row['status'], 'DETECTED')
        self.assertIn('oversized scanner output', row['detail'])

    def test_incomplete_record_cannot_be_clean(self):
        row = self.run_engine(
            "import sys; sys.stdout.write('Scanned files: 2\\nInfected files: 0\\npartial record')"
        )
        self.assertEqual(row['status'], 'NOT CHECKED')

    def test_normal_clean_report(self):
        row = self.run_engine(
            "print('----------- SCAN SUMMARY -----------\\nScanned files: 2\\nInfected files: 0\\nTotal errors: 0')"
        )
        self.assertEqual(row['status'], 'NO FINDING')

    def test_positive_summary_without_signature_requires_review(self):
        row = self.run_engine(
            "print('----------- SCAN SUMMARY -----------\\nScanned files: 2\\nInfected files: 1'); raise SystemExit(2)"
        )
        self.assertEqual(row['status'], 'REVIEW')


class PrivilegedAccountsTests(unittest.TestCase):
    ROOT = b'root:x:0:0:root:/root:/bin/sh\n'

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / 'passwd'

    def check(self, raw):
        self.path.write_bytes(raw)
        return scanner.privileged_accounts(self.path)

    def test_normal_root_and_user(self):
        row = self.check(self.ROOT + b'user:x:1000:1000::/home/user:/bin/sh\n')
        self.assertEqual(row['status'], 'NO FINDING')

    def test_numeric_uid_zero_variants(self):
        for uid in (b'0', b'00', b'+0', b'-0', b' 0', b'0 ', b'0'*5000):
            with self.subTest(uid=uid[:20]):
                row = self.check(self.ROOT + b'extra:x:' + uid + b':0::/root:/bin/sh\n')
                self.assertEqual(row['status'], 'REVIEW')
                self.assertIn('additional accounts=1', row['detail'])
                self.assertIn('extra', row['detail'])

    def test_non_utf8_account_is_review_not_exception(self):
        row = self.check(self.ROOT + b'bad\xff:x:0:0::/root:/bin/sh\n')
        self.assertEqual(row['status'], 'REVIEW')
        self.assertIn('additional accounts=1', row['detail'])
        self.assertIn('Malformed', row['detail'])

    def test_malformed_records_require_review(self):
        for record in (b'broken\n', b'user:x:nope:1000::/home/user:/bin/sh\n',
                       b'user:x:1000:nope::/home/user:/bin/sh\n',
                       b'user:x:4294967295:1000::/home/user:/bin/sh\n'):
            with self.subTest(record=record):
                self.assertEqual(self.check(self.ROOT + record)['status'], 'REVIEW')

    def test_missing_or_duplicate_root(self):
        for raw in (b'user:x:1000:1000::/home/user:/bin/sh\n', self.ROOT*2):
            self.assertEqual(self.check(raw)['status'], 'REVIEW')

    def test_symlink_rejected(self):
        target = self.path.with_name('target')
        target.write_bytes(self.ROOT)
        self.path.symlink_to(target)
        self.assertEqual(scanner.privileged_accounts(self.path)['status'], 'NOT CHECKED')

    def test_fifo_rejected_without_blocking(self):
        os.mkfifo(self.path)
        self.assertEqual(scanner.privileged_accounts(self.path)['status'], 'NOT CHECKED')

    def test_oversized_inventory_cannot_be_clean(self):
        with patch.object(scanner, 'PASSWD_MAX_BYTES', len(self.ROOT)):
            row = self.check(self.ROOT + b'x'*100)
        self.assertEqual(row['status'], 'NOT CHECKED')
        self.assertIn('coverage incomplete', row['detail'])

    def test_oversized_inventory_preserves_known_finding(self):
        prefix = self.ROOT + b'extra:x:00:0::/root:/bin/sh\n'
        with patch.object(scanner, 'PASSWD_MAX_BYTES', len(prefix)):
            row = self.check(prefix + b'x'*100)
        self.assertEqual(row['status'], 'REVIEW')
        self.assertIn('additional accounts=1', row['detail'])
        self.assertIn('coverage incomplete', row['detail'])

    def test_scan_uses_hardened_accounts_check(self):
        result = scanner.finding('Privileged local accounts', 'REVIEW', 'fixture')
        snap = {'identity':'absent', 'files':{}, 'enabled_services':None}
        with patch.object(scanner, 'snapshot', return_value=snap), patch.object(
            scanner, 'command', return_value=(None, 'unavailable')
        ), patch.object(scanner, 'privileged_accounts', return_value=result) as check:
            report = scanner.scan()
        check.assert_called_once_with()
        self.assertIn(result, report['findings'])


if __name__ == '__main__':
    unittest.main()
