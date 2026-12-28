import copy
import unittest

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from zerotamper import __main__ as app
from zerotamper.baseline_trust import aide_replacement_warnings


class AIDEBaselineTrustTests(unittest.TestCase):

    def setUp(self):
        stamp = datetime.now(timezone.utc).isoformat()

        self.baseline = {
            "created": stamp,
            "identity": "c" * 64,
            "aide_reference_v1": {
                "collected_at": stamp,
                "reference": {
                    "configuration": {
                        "sha256": "a" * 64,
                        "size": 1024
                    },
                    "database": {
                        "sha256": "b" * 64,
                        "size": 4096
                    }
                }
            }
        }

    def test_legacy_baseline_compatible(self):
        legacy = {"created": self.baseline["created"]}

        self.assertEqual(
            aide_replacement_warnings(
                legacy, self.baseline
            ), []
        )

        self.assertEqual(
            aide_replacement_warnings(
                None, self.baseline
            ), []
        )

    def test_reference_downgrade_warning(self):
        candidate = copy.deepcopy(self.baseline)
        del candidate["aide_reference_v1"]

        warnings = aide_replacement_warnings(
            self.baseline, candidate
        )

        self.assertIn("downgrade", " ".join(warnings))

    def test_reference_replacement_warning(self):
        for name in ("configuration", "database"):
            with self.subTest(name=name):
                candidate = copy.deepcopy(self.baseline)

                candidate["aide_reference_v1"][
                    "reference"
                ][name]["sha256"] = "d" * 64

                warnings = aide_replacement_warnings(
                    self.baseline, candidate
                )

                self.assertIn(
                    "replacement", " ".join(warnings)
                )

    def test_matching_reference_no_warning(self):
        candidate = copy.deepcopy(self.baseline)

        self.assertEqual(
            aide_replacement_warnings(
                self.baseline, candidate
            ), []
        )

    def test_invalid_reference_rejected(self):
        candidate = copy.deepcopy(self.baseline)

        candidate["aide_reference_v1"][
            "reference"
        ]["database"]["sha256"] = "invalid"

        with self.assertRaises(ValueError):
            aide_replacement_warnings(
                self.baseline, candidate
            )

    def test_downgrade_declined(self):
        candidate = copy.deepcopy(self.baseline)
        del candidate["aide_reference_v1"]

        window = SimpleNamespace(
            baseline=self.baseline
        )

        no = app.QMessageBox.StandardButton.No

        with patch.object(
            app.QMessageBox, "question",
            return_value=no
        ) as question:

            self.assertFalse(
                app.confirm_baseline_candidate(
                    window, candidate
                )
            )

            self.assertEqual(
                question.call_args.args[-1], no
            )

    def test_enrollment_declined_before_key_selection(self):
        window = SimpleNamespace(
            report={
                "snapshot": self.baseline,
                "findings": []
            }
        )

        yes = app.QMessageBox.StandardButton.Yes
        no = app.QMessageBox.StandardButton.No

        with (
            patch.object(
                app.QMessageBox, "question",
                side_effect=[yes, no]
            ) as question,
            patch.object(
                app.QFileDialog, "getOpenFileName"
            ) as select_key
        ):
            app.Window.save_baseline(window)

            self.assertEqual(question.call_count, 2)
            self.assertEqual(
                question.call_args.args[-1], no
            )
            select_key.assert_not_called()


if __name__ == "__main__":
    unittest.main()
