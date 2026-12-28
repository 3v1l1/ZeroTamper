import tempfile
import unittest

from pathlib import Path
from copy import deepcopy

from zerotamper.persistence import (
    collect_persistence,
    compare_persistence,
    compare_snapshot_persistence,
)

from zerotamper.dashboard_model import (
    finding_view,
    beginner_view,
    persistence_dashboard_view,
)


class PersistenceDashboardTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.root = Path(temp.name).resolve()
        self.file = self.root / "example.service"
        self.file.write_text("original")

        self.old = collect_persistence([self.root])
        self.baseline = {"persistence_v2": self.old}

    def row(self):
        return compare_persistence(
            collect_persistence([self.root]),
            self.baseline,
        )

    def test_unknown_comparison_counts(self):
        row = compare_persistence(self.old, None)
        stats = dict(finding_view(row)["stats"])

        self.assertEqual(stats["Changed"], "Unknown")
        self.assertEqual(
            stats["Added / newly observed"], "Unknown"
        )

    def test_complete_unchanged_comparison(self):
        row = self.row()
        view = finding_view(row)

        self.assertEqual(row["status"], "NO CHANGE")
        self.assertEqual(dict(view["stats"])["Changed"], "0")
        self.assertIn("No changes", view["summary"])

    def test_incomplete_unchanged_comparison(self):
        current = deepcopy(self.old)
        current["notes"].append("Permission denied")

        row = compare_persistence(current, self.baseline)
        view = finding_view(row)

        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn("incomplete", view["summary"])
        self.assertEqual(
            dict(view["stats"])["Coverage limitations"], "1"
        )

    def test_modified_file(self):
        self.file.write_text("modified")

        row = self.row()
        view = finding_view(row)

        self.assertEqual(row["status"], "REVIEW")
        self.assertEqual(dict(view["stats"])["Changed"], "1")
        self.assertIn("require review", view["summary"])

    def test_beginner_and_technical_metrics_match(self):
        row = self.row()

        self.assertEqual(
            finding_view(row)["stats"],
            beginner_view(row)["stats"]
        )

    def test_device_mismatch_counts_unknown(self):
        row = compare_snapshot_persistence(
            {
                "identity": "a" * 64,
                "persistence_v2": self.old,
            },
            {
                "identity": "b" * 64,
                "persistence_v2": self.old,
            },
            "c" * 64,
        )

        view = finding_view(row)

        self.assertEqual(row["status"], "REVIEW")
        self.assertEqual(dict(view["stats"])["Changed"], "Unknown")

    def test_invalid_metrics_rejected(self):
        for value in (-1, True, "161", 999999):
            with self.subTest(value=value):
                row = self.row()
                row["persistence"]["observed"] = value

                self.assertIsNone(
                    persistence_dashboard_view(row)
                )

    def test_legacy_report_supported(self):
        row = {
            "name": "Startup persistence inventory",
            "status": "NO CHANGE",
            "detail": "Legacy persistence inventory",
        }

        self.assertIsNone(persistence_dashboard_view(row))
        self.assertIsInstance(finding_view(row), dict)
        self.assertIsInstance(beginner_view(row), dict)

    def test_no_false_safety_claim(self):
        view = finding_view(self.row())

        self.assertIn("do not prove", view["why"])


if __name__ == "__main__":
    unittest.main()
