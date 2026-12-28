import tempfile
import unittest

from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

from zerotamper import __main__ as app
from zerotamper import persistence as p

from zerotamper import scan_results as _scan_results_module


class PersistenceIntegrationTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.root = Path(temp.name).resolve()
        self.file = self.root / "example.service"
        self.file.write_text("original")

        self.enterContext(patch.object(
            p, "default_persistence_roots",
            return_value=[self.root]
        ))

        self.enterContext(patch.object(
            p, "default_persistence_files",
            return_value=[]
        ))

        self.snapshot = {"identity": "a" * 64}

        self.baseline = {
            "identity": "a" * 64,
            "persistence_v2": p.collect_persistence(
                [self.root]
            )
        }

        self.fingerprint = "b" * 64

    def collect(self, baseline, rejected=False):
        return app.collect_startup_persistence(
            self.snapshot, baseline,
            self.fingerprint, rejected
        )

    def test_no_baseline(self):
        row = self.collect(None)

        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn("persistence_v2", self.snapshot)

        p.validate_persistence_inventory(
            self.snapshot["persistence_v2"]
        )

    def test_compatible_reference(self):
        row = self.collect(self.baseline)
        self.assertEqual(row["status"], "NO CHANGE")

    def test_modified_startup_file(self):
        self.file.write_text("modified")

        row = self.collect(self.baseline)
        self.assertEqual(row["status"], "REVIEW")

    def test_incomplete_reference(self):
        self.baseline["persistence_v2"]["notes"].append(
            "Permission denied"
        )

        row = self.collect(self.baseline)
        self.assertEqual(row["status"], "NOT CHECKED")

    def legacy_reference(self):
        return {
            "identity": "a" * 64,
            "persistence_v1": {
                "entries": {"example.service": "original"},
                "notes": []
            }
        }

    def test_legacy_unchanged(self):
        baseline = self.legacy_reference()

        with patch.object(
            _scan_results_module, "persistence_inventory",
            return_value=deepcopy(baseline["persistence_v1"])
        ):
            row = self.collect(baseline)

        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn("persistence_v1", self.snapshot)
        self.assertIn("persistence_v2", self.snapshot)

        self.assertIn(
            "\n\nLegacy reference comparison: NO CHANGE",
            row["detail"]
        )

    def test_legacy_change_preserves_warning(self):
        baseline = self.legacy_reference()

        with patch.object(
            _scan_results_module, "persistence_inventory",
            return_value={
                "entries": {"example.service": "modified"},
                "notes": []
            }
        ):
            row = self.collect(baseline)

        self.assertEqual(row["status"], "REVIEW")

    def test_rejected_legacy_reference(self):
        with patch.object(
            _scan_results_module, "persistence_inventory"
        ) as legacy:
            row = self.collect(
                self.legacy_reference(), rejected=True
            )

        legacy.assert_not_called()
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_different_device(self):
        self.baseline["identity"] = "c" * 64

        row = self.collect(self.baseline)

        self.assertEqual(row["status"], "REVIEW")
        self.assertIn("not compared", row["detail"])

    def test_v2_cancellation(self):
        with self.assertRaises(app.ScanCancelled):
            app.collect_startup_persistence(
                self.snapshot, None,
                cancelled=lambda: True
            )

    def test_legacy_cancellation(self):
        with patch.object(
            _scan_results_module, "persistence_inventory",
            side_effect=app.ScanCancelled
        ):
            with self.assertRaises(app.ScanCancelled):
                self.collect(self.legacy_reference())


if __name__ == "__main__":
    unittest.main()
