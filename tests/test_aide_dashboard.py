import copy
import unittest

from zerotamper.dashboard_model import (
    finding_view,
    beginner_view
)


class AIDEDashboardTests(unittest.TestCase):

    def setUp(self):
        self.row = {
            "name": "AIDE file integrity",
            "status": "INFO",
            "detail": "Live AIDE check",
            "aide": {
                "total": 100,
                "counts": {
                    "added": 0,
                    "removed": 0,
                    "changed": 0
                },
                "sample_paths": {},
                "source": "live administrator-authorized run; unsigned",
                "reference_trust": "unverified",
                "reference": {
                    "configuration": {
                        "sha256": "a" * 64,
                        "size": 232
                    },
                    "database": {
                        "sha256": "b" * 64,
                        "size": 306
                    }
                }
            }
        }

    def test_technical_reference_fingerprints(self):
        view = finding_view(self.row)
        evidence = "\n".join(view["evidence"])

        self.assertIn("a" * 64, evidence)
        self.assertIn("b" * 64, evidence)
        self.assertIn("306 bytes", evidence)

        self.assertEqual(
            dict(view["stats"])["Reference trust"],
            "Unverified"
        )

    def test_beginner_reference_explanation(self):
        view = beginner_view(self.row)

        self.assertIn(
            "not independently verified",
            str(view)
        )

    def test_legacy_report_without_fingerprints(self):
        del self.row["aide"]["reference"]

        view = finding_view(self.row)

        self.assertIn(
            "Valid reference fingerprints are unavailable.",
            view["evidence"]
        )

    def test_invalid_fingerprint_not_displayed(self):
        self.row["aide"]["reference"]["database"]["sha256"] = "invalid"

        view = finding_view(self.row)

        self.assertIn(
            "Valid reference fingerprints are unavailable.",
            view["evidence"]
        )

        self.assertNotIn(
            "Database SHA-256: invalid",
            view["evidence"]
        )

    def test_unverified_reference_cannot_claim_trust(self):
        self.row["aide"]["reference_trust"] = "verified"

        view = finding_view(self.row)

        self.assertEqual(
            dict(view["stats"])["Reference trust"],
            "Unverified"
        )

    def comparison(self, state, changed=None):
        self.row["aide"]["baseline_comparison"] = {
            "state": state,
            "changed": [] if changed is None else changed
        }

        return dict(finding_view(self.row)["stats"])[
            "Signed reference comparison"
        ]

    def test_signed_reference_match(self):
        self.assertEqual(
            self.comparison("match"),
            "Matches signed baseline"
        )

        self.assertIn(
            "Matches signed baseline",
            str(beginner_view(self.row))
        )

    def test_signed_reference_mismatches(self):
        for changed in (
            ["configuration"],
            ["database"],
            ["configuration", "database"]
        ):
            with self.subTest(changed=changed):
                self.assertEqual(
                    self.comparison("mismatch", changed),
                    "Mismatch: " + ", ".join(changed)
                )

    def test_signed_reference_device_mismatch(self):
        self.assertEqual(
            self.comparison("device_mismatch"),
            "Device identity mismatch"
        )

    def test_malformed_comparison_rejected(self):
        for state, changed in (
            ("match", ["database"]),
            ("mismatch", []),
            ("mismatch", ["unknown"]),
            ("unknown", []),
            (None, []),
            ("match", "invalid")
        ):
            with self.subTest(state=state, changed=changed):
                self.assertEqual(
                    self.comparison(state, changed),
                    "Not verified"
                )

    def test_imported_report_cannot_claim_match(self):
        self.row["aide"]["source"] = "manual import; unsigned"

        self.assertEqual(
            self.comparison("match"),
            "Not verified"
        )

    def test_invalid_reference_hides_comparison(self):
        self.row["aide"]["baseline_comparison"] = {
            "state": "match",
            "changed": []
        }

        self.row["aide"]["reference"]["database"]["sha256"] = "invalid"

        stats = dict(finding_view(self.row)["stats"])

        self.assertNotIn(
            "Signed reference comparison", stats
        )

    def test_dashboard_preserves_original_evidence(self):
        original = copy.deepcopy(self.row)

        finding_view(self.row)
        beginner_view(self.row)

        self.assertEqual(self.row, original)


if __name__ == "__main__":
    unittest.main()
