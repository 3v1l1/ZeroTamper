import unittest
from unittest.mock import patch

from zerotamper import package_finding as finding
from zerotamper.malware import ScanCancelled


def report(status="NO FINDING"):
    return {
        "distribution": "opensuse-tumbleweed",
        "engine": "rpm",
        "status": status,
        "selected_packages": ["rpm"],
        "attempted_packages": 1,
        "no_finding_packages": int(status == "NO FINDING"),
        "review_packages": int(status == "REVIEW"),
        "incomplete_packages": int(status == "NOT CHECKED"),
        "modified_records": int(status == "REVIEW"),
        "missing_records": 0,
        "unverifiable_records": 0,
        "digest_eligible_records": 10,
        "not_attempted": [],
        "unavailable_tools": [],
        "limitations": [],
        "results": [],
    }


class PackageFindingTests(unittest.TestCase):

    def test_clean_finding(self):
        data = report()
        row = finding.package_finding(data)

        self.assertEqual(row["name"], "Package integrity")
        self.assertEqual(row["status"], "NO FINDING")
        self.assertIs(row["package_integrity"], data)
        self.assertIn("Digest-eligible records: 10", row["detail"])

    def test_review_preserved(self):
        row = finding.package_finding(report("REVIEW"))
        self.assertEqual(row["status"], "REVIEW")

    def test_incomplete_preserved(self):
        row = finding.package_finding(report("NOT CHECKED"))
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_unknown_digest_coverage(self):
        data = report("NOT CHECKED")
        data["digest_eligible_records"] = None

        row = finding.package_finding(data)

        self.assertIn(
            "Digest-eligible records: Unknown", row["detail"]
        )

    def test_evidence_included(self):
        data = report("REVIEW")
        data["results"] = [{
            "package": "rpm",
            "status": "REVIEW",
            "evidence": [{
                "path": "/usr/bin/rpm",
                "changed": ["digest"],
                "unavailable": [],
                "missing": False,
            }],
        }]

        row = finding.package_finding(data)

        self.assertIn("/usr/bin/rpm", row["detail"])
        self.assertIn("changed: digest", row["detail"])

    def test_quick_does_not_execute_backend(self):
        with patch.object(
            finding, "scan_installed_packages"
        ) as runner:
            row = finding.collect_package_finding("Quick")

        runner.assert_not_called()
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_custom_does_not_execute_backend(self):
        with patch.object(
            finding, "scan_installed_packages"
        ) as runner:
            row = finding.collect_package_finding("Custom")

        runner.assert_not_called()
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_deep_executes_backend(self):
        with patch.object(
            finding, "scan_installed_packages",
            return_value=report(),
        ) as runner:
            row = finding.collect_package_finding("Deep")

        runner.assert_called_once()
        self.assertEqual(row["status"], "NO FINDING")

    def test_cancellation_before_execution(self):
        with self.assertRaises(ScanCancelled):
            finding.collect_package_finding(
                "Deep", cancelled=lambda: True
            )

    def test_cancellation_propagates(self):
        with patch.object(
            finding, "scan_installed_packages",
            side_effect=ScanCancelled,
        ):
            with self.assertRaises(ScanCancelled):
                finding.collect_package_finding("Deep")

    def test_backend_failure(self):
        with patch.object(
            finding, "scan_installed_packages",
            side_effect=ValueError("Database unavailable"),
        ):
            row = finding.collect_package_finding("Deep")

        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn("Database unavailable", row["detail"])

    def test_scope_warning(self):
        row = finding.package_finding(report())

        self.assertIn("not a malware verdict", row["detail"])
        self.assertIn("local package database", row["detail"])


if __name__ == "__main__":
    unittest.main()
