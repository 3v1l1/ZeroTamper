import copy
import unittest

from zerotamper.aide_reference import record_live_aide_reference


class AIDELiveReferenceTests(unittest.TestCase):

    def setUp(self):
        self.reference = {
            "configuration": {
                "sha256": "a" * 64,
                "size": 1024
            },
            "database": {
                "sha256": "b" * 64,
                "size": 4096
            }
        }

        self.snapshot = {
            "identity": "c" * 64
        }

        self.row = {
            "name": "AIDE file integrity",
            "status": "INFO",
            "detail": "Completed live AIDE check",
            "audit_completed_at": "2026-12-23T00:00:00+00:00",
            "aide": {
                "source": "live administrator-authorized run; unsigned",
                "reference": copy.deepcopy(self.reference),
                "counts": {
                    "added": 0,
                    "removed": 0,
                    "changed": 0
                }
            }
        }

        self.baseline = {
            "identity": self.snapshot["identity"],
            "aide_reference_v1": {
                "reference": copy.deepcopy(self.reference),
                "collected_at": self.row["audit_completed_at"]
            }
        }

    def process(self, baseline=None, fingerprint=None):
        return record_live_aide_reference(
            self.snapshot,
            self.row,
            baseline,
            fingerprint
        )

    def test_clean_live_reference_eligible(self):
        self.process()

        self.assertIn("aide_reference_v1", self.snapshot)
        self.assertEqual(
            self.row["aide"]["baseline_comparison"]["state"],
            "unverified"
        )

    def test_authenticated_reference_match(self):
        self.process(self.baseline, "d" * 64)

        self.assertEqual(
            self.row["aide"]["baseline_comparison"]["state"],
            "match"
        )
        self.assertIn("aide_reference_v1", self.snapshot)

    def test_reference_mismatch_excluded(self):
        self.row["aide"]["reference"]["database"]["sha256"] = "e" * 64

        self.process(self.baseline, "d" * 64)

        self.assertEqual(self.row["status"], "REVIEW")
        self.assertEqual(
            self.row["aide"]["baseline_comparison"]["state"],
            "mismatch"
        )
        self.assertNotIn("aide_reference_v1", self.snapshot)

    def test_device_mismatch_excluded(self):
        self.snapshot["identity"] = "0" * 64

        self.process(self.baseline, "d" * 64)

        self.assertEqual(self.row["status"], "REVIEW")
        self.assertNotIn("aide_reference_v1", self.snapshot)

    def test_unsigned_baseline_not_authenticated(self):
        self.process(self.baseline)

        self.assertEqual(
            self.row["aide"]["baseline_comparison"]["state"],
            "unverified"
        )

    def test_imported_evidence_rejected(self):
        self.row["aide"]["source"] = "manual import; unsigned"

        with self.assertRaises(ValueError):
            self.process()

        self.assertNotIn("aide_reference_v1", self.snapshot)

    def test_changed_files_excluded(self):
        self.row["aide"]["counts"]["changed"] = 1
        self.row["status"] = "REVIEW"

        self.process()

        self.assertNotIn("aide_reference_v1", self.snapshot)

    def test_diagnostics_review_excluded(self):
        self.row["status"] = "REVIEW"
        self.row["detail"] += "\nENGINE DIAGNOSTICS"

        self.process()

        self.assertNotIn("aide_reference_v1", self.snapshot)

    def test_invalid_counts_excluded(self):
        self.row["aide"]["counts"]["changed"] = False

        self.process()

        self.assertNotIn("aide_reference_v1", self.snapshot)

    def test_invalid_evidence_clears_stale_reference(self):
        self.snapshot["aide_reference_v1"] = copy.deepcopy(
            self.baseline["aide_reference_v1"]
        )

        self.row["aide"]["reference"] = None

        with self.assertRaises(ValueError):
            self.process()

        self.assertNotIn("aide_reference_v1", self.snapshot)


if __name__ == "__main__":
    unittest.main()
