import copy
import unittest

from types import SimpleNamespace
from unittest.mock import Mock, patch

import zerotamper.__main__ as app

from test_integrity_baseline import fixture

from zerotamper import workers as _workers_module

from zerotamper import window as _window_module


Window = next(
    cls for cls in vars(app).values()
    if isinstance(cls, type)
    and "run_live_audit" in vars(cls)
)


@patch("zerotamper.live_audit.LIVE_AUDITS_ENABLED", True)
class IntegrityGuiTests(unittest.TestCase):

    def setUp(self):
        self.inventory = fixture()
        self.stamp = "2026-12-22T00:30:00+00:00"

        self.window = SimpleNamespace(
            report={
                "snapshot": {
                    "protected_integrity_v1":
                        copy.deepcopy(self.inventory),
                    "protected_integrity_collected_at":
                        self.stamp,
                },
                "findings": [],
            },
            baseline={
                "protected_integrity_v1":
                    copy.deepcopy(self.inventory)
            },
            worker=None,
            vault=Mock(),
            attach_audit_row=Mock(),
        )

        self.window.vault.busy.return_value = False

    def run_audit(self, row, error=None, authorize=True):
        dialog = Mock()
        dialog.row = row
        dialog.error = error

        answer = (
            app.QMessageBox.StandardButton.Yes
            if authorize
            else app.QMessageBox.StandardButton.No
        )

        with (
            patch.object(
                _window_module, "helper_ready", return_value=True
            ),
            patch.object(
                app.QMessageBox, "question",
                return_value=answer
            ),
            patch.object(
                app.QMessageBox, "warning"
            ),
            patch.object(
                _window_module, "LiveAuditDialog",
                return_value=dialog
            ) as launch,
        ):
            Window.run_live_audit(
                self.window, "integrity"
            )

            if authorize:
                launch.assert_called_once()
            else:
                launch.assert_not_called()

    def test_successful_collection(self):
        self.run_audit({
            "inventory": self.inventory,
            "audit_completed_at": self.stamp,
        })

        snapshot = self.window.report["snapshot"]

        self.assertEqual(
            snapshot["protected_integrity_v1"],
            self.inventory
        )

        self.assertEqual(
            snapshot["protected_integrity_collected_at"],
            self.stamp
        )

        row = (
            self.window.attach_audit_row
            .call_args.args[0]
        )

        self.assertEqual(row["status"], "NO CHANGE")

    def test_cancelled_collection_clears_stale_evidence(self):
        self.run_audit(None, "Audit cancelled.")

        snapshot = self.window.report["snapshot"]

        self.assertNotIn(
            "protected_integrity_v1", snapshot
        )

        self.assertNotIn(
            "protected_integrity_collected_at", snapshot
        )

        row = (
            self.window.attach_audit_row
            .call_args.args[0]
        )

        self.assertEqual(row["status"], "NOT CHECKED")

    def test_denied_authorization_preserves_evidence(self):
        before = copy.deepcopy(
            self.window.report
        )

        self.run_audit(None, authorize=False)

        self.assertEqual(
            self.window.report, before
        )

        self.window.attach_audit_row.assert_not_called()

    def test_invalid_inventory_not_attached(self):
        self.run_audit({
            "inventory": {},
            "audit_completed_at": self.stamp,
        })

        self.assertNotIn(
            "protected_integrity_v1",
            self.window.report["snapshot"]
        )

        row = (
            self.window.attach_audit_row
            .call_args.args[0]
        )

        self.assertEqual(row["status"], "NOT CHECKED")

    def test_worker_collects_inventory(self):
        worker = app.LiveAuditWorker("integrity")

        results = []
        failures = []

        worker.result.connect(results.append)
        worker.failure.connect(failures.append)

        with patch.object(
            _workers_module, "collect_protected_inventory",
            return_value=self.inventory
        ):
            worker.run()

        self.assertEqual(failures, [])
        self.assertEqual(len(results), 1)
        self.assertEqual(
            results[0]["inventory"],
            self.inventory
        )


if __name__ == "__main__":
    unittest.main()
