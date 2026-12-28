import copy
import unittest

from zerotamper.live_audit import rootkit_row
from zerotamper.dashboard_model import finding_view


class RootkitDashboardTests(unittest.TestCase):

    def test_structured_metrics(self):
        row = rootkit_row({
            "report": (
                "Checking ls... INFECTED\n"
                "Checking ps... not tested\n"
                "Checking netstat... skipped"
            ),
            "returncode": 2
        })

        view = finding_view(row)
        stats = dict(view["stats"])

        self.assertEqual(stats["Indicator lines"], "1")
        self.assertEqual(stats["Skipped check lines"], "2")
        self.assertEqual(stats["Engine exit code"], "2")
        self.assertIn(
            "Screening coverage is incomplete.",
            view["summary"]
        )

    def test_progress_heading_not_indicator(self):
        row = rootkit_row({
            "report": (
                "Searching for suspicious files and dirs...\n"
                "/usr/lib/.build-id\n"
                "Checking ls... not infected"
            ),
            "returncode": 0
        })

        view = finding_view(row)

        self.assertEqual(
            dict(view["stats"])["Indicator lines"], "0"
        )
        self.assertIn(
            "/usr/lib/.build-id", view["evidence"]
        )
        self.assertNotIn(
            "Searching for suspicious files and dirs...",
            view["evidence"]
        )

    def test_legacy_metadata_unknown(self):
        row = {
            "name": "Rootkit screening",
            "status": "REVIEW",
            "detail": "Older report",
            "rootkit": {
                "engine": "chkrootkit",
                "indicator_count": 0,
                "output": "Checking ls... not infected"
            }
        }

        view = finding_view(row)
        stats = dict(view["stats"])

        self.assertEqual(stats["Skipped check lines"], "Unknown")
        self.assertEqual(stats["Engine exit code"], "Unknown")
        self.assertIn(
            "Older report: coverage metadata unavailable.",
            view["evidence"]
        )

    def test_zero_indicators_are_informational(self):
        row = rootkit_row({
            "report": "Checking ls... not infected",
            "returncode": 0
        })

        view = finding_view(row)

        self.assertEqual(row["status"], "INFO")
        self.assertFalse(row["rootkit"]["coverage_incomplete"])
        self.assertIn("Manual review", view["summary"])
        self.assertIn("cannot prove absence", view["why"])

    def test_dashboard_preserves_original_evidence(self):
        row = rootkit_row({
            "report": "WARNING: unexpected file",
            "returncode": 2,
            "stderr": "Permission denied"
        })

        before = copy.deepcopy(row)
        view = finding_view(row)

        self.assertEqual(row, before)
        self.assertIn(
            "WARNING: unexpected file", view["evidence"]
        )
        self.assertIn(
            "Engine exit code: 2. Partial evidence retained.",
            view["evidence"]
        )


if __name__ == "__main__":
    unittest.main()
