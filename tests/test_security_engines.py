import copy
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from zerotamper import __main__ as app


class AuditParserTests(unittest.TestCase):

    LYNIS = (
        "lynis_version=3.1.7\n"
        "report_datetime_start=2026-12-21T01:00:00\n"
        "report_datetime_end=2026-12-21T01:05:00\n"
        "lynis_tests_done=250\n"
        "hardening_index=85\n"
        "hostname=test-device\n"
    )

    def aide_report(self, changed=False):
        return {
            "aide_version": "0.19.2",
            "outline": (
                "AIDE found differences between database and filesystem!!"
                if changed else
                "AIDE found NO differences between database and filesystem. Looks okay!!"
            ),
            "start_time": "2026-12-21 01:00:00",
            "end_time": "2026-12-21 01:00:10",
            "run_time_seconds": 10,
            "number_of_entries": {
                "total": 100,
                "added": 0,
                "removed": 0,
                "changed": int(changed),
            },
        }

    def parse_aide(self, report):
        return app.parse_aide_report(
            json.dumps(report).encode("utf-8")
        )

    def test_lynis_valid_report(self):
        row = app.parse_lynis_report(self.LYNIS)

        self.assertEqual(row["status"], "INFO")
        self.assertEqual(row["audit"]["hardening_index"], 85)
        self.assertEqual(row["audit"]["tests"], 250)
        self.assertIn("unsigned", row["audit"]["source"])

    def test_lynis_findings_require_review(self):
        row = app.parse_lynis_report(
            self.LYNIS +
            "warning[]=TEST-0001|Test warning\n"
            "suggestion[]=TEST-0002|Test suggestion\n"
        )

        self.assertEqual(row["status"], "REVIEW")
        self.assertEqual(len(row["audit"]["warnings"]), 1)
        self.assertEqual(len(row["audit"]["suggestions"]), 1)

    def test_lynis_invalid_reports_rejected(self):
        reports = [
            "",
            self.LYNIS.replace("hardening_index=85", ""),
            self.LYNIS.replace("hardening_index=85",
                               "hardening_index=101"),
            self.LYNIS.replace("lynis_tests_done=250",
                               "lynis_tests_done=0"),
            self.LYNIS.replace("T01:05:00", "T00:05:00"),
            self.LYNIS + "hardening_index=99\n",
        ]

        for report in reports:
            with self.subTest(report=report):
                with self.assertRaises(ValueError):
                    app.parse_lynis_report(report)

    def test_aide_unchanged_report(self):
        row = self.parse_aide(self.aide_report())

        self.assertEqual(row["status"], "INFO")
        self.assertEqual(
            row["aide"]["counts"],
            {"added": 0, "removed": 0, "changed": 0}
        )

    def test_aide_changed_report(self):
        report = self.aide_report(changed=True)
        report["changed"] = ["/etc/example.conf"]

        row = self.parse_aide(report)

        self.assertEqual(row["status"], "REVIEW")
        self.assertEqual(row["aide"]["counts"]["changed"], 1)
        self.assertIn("/etc/example.conf", row["detail"])

    def test_aide_invalid_reports_rejected(self):
        cases = []

        report = self.aide_report()
        report["aide_version"] = "0.18"
        cases.append(report)

        report = self.aide_report()
        report["new_database"] = {}
        cases.append(report)

        report = self.aide_report()
        report["number_of_entries"]["total"] = -1
        cases.append(report)

        report = self.aide_report()
        report["number_of_entries"]["total"] = True
        cases.append(report)

        report = self.aide_report()
        report["number_of_entries"]["changed"] = 1
        cases.append(report)

        report = self.aide_report(changed=True)
        report["changed"] = []
        cases.append(report)

        for report in cases:
            with self.subTest(report=report):
                with self.assertRaises(ValueError):
                    self.parse_aide(report)

    def test_aide_malformed_json_rejected(self):
        for raw in (
            b'{"broken":',
            b'{"aide_version":"0.19","aide_version":"0.18"}',
            b'{"number_of_entries":NaN}',
            b'\xff',
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    app.parse_aide_report(raw)


class ClamAVTests(unittest.TestCase):

    CLEAN = (
        "----------- SCAN SUMMARY -----------\nScanned files: 5\n"
        "Infected files: 0\n"
        "Total errors: 0\n"
    )

    def scan(self, output, code=0, skipped=(), freshness="fresh"):
        # Real bounded pipe transport, synthetic scanner output only.
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / 'scanner-output.bin'
            fixture.write_bytes(output.encode('utf-8'))

            def fake_popen(args, **kwargs):
                return subprocess.Popen(
                    [sys.executable, '-c',
                     'import sys; sys.stdout.buffer.write(open(sys.argv[1], "rb").read()); '
                     'sys.stdout.buffer.flush(); sys.exit(int(sys.argv[2]))',
                     str(fixture), str(code)],
                    **kwargs,
                )

            with patch.object(
                app, "find_executable",
                return_value="/usr/bin/clamscan"
            ), patch.object(
                app, "trusted_popen",
                side_effect=fake_popen
            ), patch(
                "zerotamper.clamav_freshness.probe_database_freshness",
                return_value=(freshness, "Signature freshness: " + freshness.upper())
            ):
                return app.scan_clamav(
                    [Path(directory)],
                    lambda: False,
                    lambda _: None,
                    skipped=skipped,
                )

    def test_complete_clean_scan(self):
        row = self.scan(self.CLEAN)
        self.assertEqual(row["status"], "NO FINDING")

    def test_outdated_signatures_require_review(self):
        for state in ("aging", "stale", "unverified"):
            with self.subTest(state=state):
                row = self.scan(self.CLEAN, freshness=state)
                self.assertEqual(row["status"], "REVIEW")

    def test_stale_signatures_preserve_detection(self):
        row = self.scan(
            "/tmp/test: Win.Test.EICAR_HDB-1 FOUND\n",
            code=1,
            freshness="stale"
        )
        self.assertEqual(row["status"], "DETECTED")

    def test_stale_incomplete_scan_not_clean(self):
        row = self.scan(
            self.CLEAN,
            skipped=("Target inaccessible",),
            freshness="stale"
        )
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_signature_detection(self):
        row = self.scan(
            "/tmp/test: Win.Test.EICAR_HDB-1 FOUND\n"
            "----------- SCAN SUMMARY -----------\nScanned files: 1\n"
            "Infected files: 1\n",
            code=1,
        )
        self.assertEqual(row["status"], "DETECTED")

    def test_heuristic_alerts_require_review(self):
        for signature in (
            "Heuristics.Limits.Exceeded.MaxFileSize",
            "Heuristics.Encrypted.Zip",
        ):
            with self.subTest(signature=signature):
                row = self.scan(
                    f"/tmp/test: {signature} FOUND\n",
                    code=1,
                )
                self.assertEqual(row["status"], "REVIEW")

    def test_incomplete_scans_not_reported_clean(self):
        cases = [
            (self.CLEAN, 2, ()),
            ("", 0, ()),
            ("----------- SCAN SUMMARY -----------\nScanned files: 0\nInfected files: 0\n", 0, ()),
            (self.CLEAN + "WARNING: unreadable file\n", 0, ()),
            (self.CLEAN + "ERROR: access denied\n", 0, ()),
            (self.CLEAN, 0, ("Target skipped",)),
            (self.CLEAN * 20000, 0, ()),
        ]

        for output, code, skipped in cases:
            with self.subTest(code=code, skipped=skipped,
                              size=len(output)):
                row = self.scan(output, code, skipped)
                self.assertEqual(row["status"], "NOT CHECKED")

    def test_coverage_error_count(self):
        row = self.scan(
            self.CLEAN.replace(
                "Total errors: 0", "Total errors: 2"
            )
        )
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn("SCAN COVERAGE: INCOMPLETE", row["detail"])
        self.assertIn("Scanner errors: 2", row["detail"])

    def test_coverage_skipped_paths(self):
        row = self.scan(
            self.CLEAN,
            skipped=("Permission denied",)
        )
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn("SCAN COVERAGE: INCOMPLETE", row["detail"])

    def test_coverage_engine_limits(self):
        row = self.scan(
            "/tmp/test: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n",
            code=1
        )
        self.assertEqual(row["status"], "REVIEW")
        self.assertIn("SCAN COVERAGE: INCOMPLETE", row["detail"])

    def test_coverage_detection_priority(self):
        row = self.scan(
            "/tmp/test: Eicar-Test-Signature FOUND\n"
            "Total errors: 2\n",
            code=1
        )
        self.assertEqual(row["status"], "DETECTED")
        self.assertIn("SCAN COVERAGE: INCOMPLETE", row["detail"])

    def test_coverage_failed_engine(self):
        row = self.scan(self.CLEAN, code=2)
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn("SCAN COVERAGE: INCOMPLETE", row["detail"])

    def test_missing_engine(self):
        with patch.object(app, "find_executable",
                          return_value=None):
            row = app.scan_clamav(
                [Path("/tmp")],
                lambda: False,
                lambda _: None,
            )
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_cancelled_before_launch(self):
        with patch.object(
            app, "find_executable",
            return_value="/usr/bin/clamscan"
        ), patch.object(app, "trusted_popen") as launch:

            with self.assertRaises(app.ScanCancelled):
                app.scan_clamav(
                    [Path("/tmp")],
                    lambda: True,
                    lambda _: None,
                )

            launch.assert_not_called()


class ScanScopeTests(unittest.TestCase):

    def test_custom_scope_boundaries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            file = root / "test.txt"
            file.write_text("test")

            link = root / "link"
            link.symlink_to(file)

            targets, _ = app.malware_targets("Custom", file)
            self.assertEqual(targets, [file])

            for path in (link, Path("/"), Path("/proc"),
                         Path("/sys"), Path("/dev")):
                with self.subTest(path=path):
                    targets, skipped = app.malware_targets(
                        "Custom", path
                    )
                    self.assertEqual(targets, [])
                    self.assertTrue(skipped)

    def test_quick_scan_recent_downloads(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory).resolve()
            downloads = home / "Downloads"
            downloads.mkdir()

            recent = downloads / "recent.txt"
            recent.write_text("recent")

            old = downloads / "old.txt"
            old.write_text("old")

            timestamp = time.time() - 10 * 86400
            os.utime(old, (timestamp, timestamp))

            link = downloads / "link.txt"
            link.symlink_to(recent)

            targets, _ = app.malware_targets(
                "Quick", home=home
            )

            self.assertIn(recent, targets)
            self.assertIn(old, targets)  # Recent ctime despite preserved mtime.
            self.assertNotIn(link, targets)


if __name__ == "__main__":
    unittest.main()
