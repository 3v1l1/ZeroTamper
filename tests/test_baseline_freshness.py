import unittest

from datetime import datetime, timezone, timedelta
from unittest.mock import Mock, patch

from zerotamper import __main__ as app
from zerotamper.baseline_trust import (
    baseline_timestamp,
    freshness_warnings,
    replacement_warnings,
)

from zerotamper import window as _window_module


class BaselineFreshnessTests(unittest.TestCase):

    NOW = datetime(2026, 12, 22, tzinfo=timezone.utc)

    def snapshot(self, days=0, seconds=0):
        stamp = self.NOW + timedelta(
            days=days, seconds=seconds
        )
        return {
            "created": stamp.isoformat(),
            "identity": "a" * 64,
        }

    def test_fresh_baseline(self):
        self.assertEqual(
            freshness_warnings(
                self.snapshot(days=-30), self.NOW
            ),
            []
        )

    def test_exact_age_boundary(self):
        self.assertEqual(
            freshness_warnings(
                self.snapshot(days=-90), self.NOW
            ),
            []
        )

    def test_stale_baseline(self):
        warnings = freshness_warnings(
            self.snapshot(days=-91), self.NOW
        )
        self.assertIn("older than 90 days", warnings[0])

    def test_clock_tolerance(self):
        self.assertEqual(
            freshness_warnings(
                self.snapshot(seconds=300), self.NOW
            ),
            []
        )

    def test_future_baseline(self):
        warnings = freshness_warnings(
            self.snapshot(seconds=301), self.NOW
        )
        self.assertIn("future-dated", warnings[0])

    def test_invalid_timestamps(self):
        for value in (
            None,
            123,
            "",
            "invalid",
            "2026-12-22T00:00:00",
            "x" * 65,
        ):
            with self.subTest(value=value):
                snapshot = {"created": value}

                self.assertIsNone(
                    baseline_timestamp(snapshot)
                )

                self.assertTrue(
                    freshness_warnings(snapshot, self.NOW)
                )

    def test_timezone_normalization(self):
        snapshot = {
            "created": "2026-12-22T05:30:00+05:30"
        }

        self.assertEqual(
            baseline_timestamp(snapshot), self.NOW
        )

    def test_older_reference_warning(self):
        warnings = replacement_warnings(
            self.snapshot(),
            self.snapshot(days=-1)
        )

        self.assertIn("Possible rollback", warnings[0])

    def test_newer_reference_allowed(self):
        self.assertEqual(
            replacement_warnings(
                self.snapshot(days=-1),
                self.snapshot()
            ),
            []
        )

    def test_same_timestamp_conflict(self):
        original = self.snapshot()
        candidate = dict(original, identity="b" * 64)

        warnings = replacement_warnings(
            original, candidate
        )

        self.assertIn("Reference conflict", warnings[0])

    def test_identical_reference_allowed(self):
        snapshot = self.snapshot()

        self.assertEqual(
            replacement_warnings(snapshot, dict(snapshot)),
            []
        )

    def test_verified_signature_is_informational(self):
        snapshot = {
            "created": datetime.now(
                timezone.utc
            ).isoformat()
        }

        row = app.baseline_signature_row(
            "a" * 64, False, snapshot
        )

        self.assertEqual(row["status"], "INFO")

    def test_stale_signature_requires_review(self):
        row = app.baseline_signature_row(
            "a" * 64,
            False,
            {"created": "2000-01-01T00:00:00+00:00"}
        )

        self.assertEqual(row["status"], "REVIEW")
        self.assertIn("older than", row["detail"])

    def test_declined_rollback_confirmation(self):
        window = Mock()
        window.baseline = self.snapshot()

        buttons = app.QMessageBox.StandardButton

        with patch.object(_window_module, "QMessageBox") as box:
            box.StandardButton = buttons
            box.question.return_value = buttons.No

            accepted = app.confirm_baseline_candidate(
                window,
                self.snapshot(days=-1)
            )

            self.assertFalse(accepted)

            args = box.question.call_args.args

            self.assertIn("Possible rollback", args[2])
            self.assertEqual(args[-1], buttons.No)

    def test_accepted_rollback_confirmation(self):
        window = Mock()
        window.baseline = self.snapshot()

        buttons = app.QMessageBox.StandardButton

        with patch.object(_window_module, "QMessageBox") as box:
            box.StandardButton = buttons
            box.question.return_value = buttons.Yes

            self.assertTrue(
                app.confirm_baseline_candidate(
                    window,
                    self.snapshot(days=-1)
                )
            )


if __name__ == "__main__":
    unittest.main()
