import unittest
from copy import deepcopy

from zerotamper.dashboard_model import (
    finding_view,
    beginner_view,
    package_dashboard_view,
)


def fixture():
    return {
        "name": "Package integrity",
        "status": "NOT CHECKED",
        "detail": "Some package attributes were unavailable.",
        "package_integrity": {
            "schema": 1,
            "status": "NOT CHECKED",
            "complete": False,
            "selected_packages": ["rpm", "openssh-server"],
            "attempted_packages": 2,
            "no_finding_packages": 1,
            "review_packages": 0,
            "incomplete_packages": 1,
            "coverage_reported_packages": 2,
            "digest_eligible_records": 208,
            "modified_records": 0,
            "missing_records": 0,
            "unverifiable_records": 2,
        },
    }


class PackageDashboardTests(unittest.TestCase):

    def test_partial_coverage(self):
        view = finding_view(fixture())

        self.assertIn("incomplete", view["summary"])

        stats = dict(view["stats"])

        self.assertEqual(stats["Packages evaluated"], "2/2")
        self.assertEqual(stats["Incomplete packages"], "1")
        self.assertEqual(stats["Unverifiable records"], "2")

    def test_beginner_metrics_match_technical(self):
        row = fixture()

        self.assertEqual(
            beginner_view(row)["stats"],
            finding_view(row)["stats"],
        )

        self.assertIn(
            "incomplete", beginner_view(row)["verdict"]
        )

    def test_unknown_digest_coverage(self):
        row = fixture()
        row["package_integrity"]["digest_eligible_records"] = None

        self.assertEqual(
            dict(finding_view(row)["stats"])["Digest-eligible records"],
            "Unknown",
        )

    def test_reported_difference(self):
        row = fixture()
        row["status"] = "REVIEW"

        row["package_integrity"].update(
            status="REVIEW",
            review_packages=1,
            modified_records=1,
        )

        view = finding_view(row)

        self.assertIn("require review", view["summary"])
        self.assertIn("incomplete", view["summary"])

    def test_complete_no_finding(self):
        row = fixture()
        row["status"] = "NO FINDING"

        row["package_integrity"].update(
            status="NO FINDING",
            complete=True,
            no_finding_packages=2,
            incomplete_packages=0,
            unverifiable_records=0,
        )

        self.assertIn(
            "No findings", finding_view(row)["summary"]
        )

    def test_invalid_metrics_rejected(self):
        row = fixture()
        row["package_integrity"]["attempted_packages"] = 100

        self.assertIsNone(package_dashboard_view(row))

    def test_boolean_counter_rejected(self):
        row = fixture()
        row["package_integrity"]["attempted_packages"] = True

        self.assertIsNone(package_dashboard_view(row))

    def test_missing_structured_metrics(self):
        row = {
            "name": "Package integrity",
            "status": "NOT CHECKED",
            "detail": "Package verification is included in Deep Scan only.",
        }

        self.assertIsNone(package_dashboard_view(row))
        self.assertIn(
            "Deep Scan", finding_view(row)["action"]
        )

    def test_no_packages_attempted(self):
        row = fixture()

        row["package_integrity"].update(
            attempted_packages=0,
            no_finding_packages=0,
            incomplete_packages=0,
            coverage_reported_packages=0,
            digest_eligible_records=None,
            unverifiable_records=0,
        )

        view = finding_view(row)

        self.assertIn("unavailable", view["summary"])
        self.assertEqual(
            dict(view["stats"])["Reported changes"],
            "Unknown",
        )

    def test_no_report_mutation(self):
        row = fixture()
        original = deepcopy(row)

        finding_view(row)
        beginner_view(row)

        self.assertEqual(row, original)


if __name__ == "__main__":
    unittest.main()
