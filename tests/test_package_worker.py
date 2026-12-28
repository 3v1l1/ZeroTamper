"""Package integrity integration with the Qt scan worker."""

import unittest
from unittest.mock import Mock, patch

from zerotamper import workers
from zerotamper import package_finding
from zerotamper.malware import ScanCancelled


def finding(name, status="INFO"):
    return {
        "name": name,
        "status": status,
        "detail": "Test evidence.",
    }


def package_report():
    return {
        "distribution": "opensuse-tumbleweed",
        "engine": "rpm",
        "status": "NOT CHECKED",
        "selected_packages": ["rpm", "openssh-server"],
        "attempted_packages": 2,
        "no_finding_packages": 1,
        "review_packages": 0,
        "incomplete_packages": 1,
        "modified_records": 0,
        "missing_records": 0,
        "unverifiable_records": 2,
        "digest_eligible_records": 208,
        "not_attempted": [],
        "unavailable_tools": [],
        "limitations": [],
        "results": [],
    }


class PackageWorkerTests(unittest.TestCase):

    def setUp(self):
        self.enterContext(
            patch.multiple(
                workers,
                scan=Mock(side_effect=lambda *a, **kw: {
                    "snapshot": {"schema": 1},
                    "findings": [
                        finding("Protected file integrity")
                    ],
                }),
                protected_integrity_result=Mock(
                    return_value=finding(
                        "Protected file integrity"
                    )
                ),
                collect_startup_persistence=Mock(
                    return_value=finding(
                        "Startup persistence inventory"
                    )
                ),
                extra_inventory=Mock(return_value=[]),
                malware_targets=Mock(return_value=([], [])),
                scan_clamav=Mock(
                    return_value=finding("ClamAV malware scan")
                ),
                baseline_signature_row=Mock(
                    return_value=finding("Baseline signature")
                ),
            )
        )

        self.backend = self.enterContext(
            patch.object(
                package_finding,
                "scan_installed_packages",
                side_effect=lambda **kw: package_report(),
            )
        )

    def run_worker(self, mode):
        worker = workers.Worker(None, None, mode)

        results = []
        failures = []
        cancellations = []

        worker.result.connect(lambda value: results.append(value))
        worker.failure.connect(lambda value: failures.append(value))
        worker.cancelled.connect(lambda: cancellations.append(True))

        # Run synchronously to test worker orchestration
        # without launching actual system security checks.
        worker.run()

        return results, failures, cancellations

    def get_package_row(self, results):
        self.assertEqual(len(results), 1)

        rows = [
            row for row in results[0]["findings"]
            if row["name"] == "Package integrity"
        ]

        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_deep_scan_includes_package_verification(self):
        results, failures, cancellations = self.run_worker("Deep")

        self.assertEqual(failures, [])
        self.assertEqual(cancellations, [])
        self.backend.assert_called_once()

        row = self.get_package_row(results)

        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertEqual(
            row["package_integrity"]["attempted_packages"], 2
        )

        self.assertEqual(
            results[0]["snapshot"], {"schema": 1}
        )

    def test_quick_scan_skips_package_backend(self):
        results, failures, cancellations = self.run_worker("Quick")

        self.backend.assert_not_called()
        self.assertEqual(failures, [])
        self.assertEqual(cancellations, [])

        row = self.get_package_row(results)

        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertNotIn("package_integrity", row)

    def test_custom_scan_skips_package_backend(self):
        results, failures, cancellations = self.run_worker("Custom")

        self.backend.assert_not_called()
        self.assertEqual(failures, [])
        self.assertEqual(cancellations, [])

        row = self.get_package_row(results)

        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertNotIn("package_integrity", row)

    def test_backend_failure_does_not_abort_scan(self):
        self.backend.side_effect = ValueError(
            "Package database unavailable"
        )

        results, failures, cancellations = self.run_worker("Deep")

        self.assertEqual(failures, [])
        self.assertEqual(cancellations, [])

        row = self.get_package_row(results)

        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn(
            "Package database unavailable", row["detail"]
        )

        workers.scan_clamav.assert_called_once()

    def test_cancellation_stops_remaining_scan(self):
        self.backend.side_effect = ScanCancelled

        results, failures, cancellations = self.run_worker("Deep")

        self.assertEqual(results, [])
        self.assertEqual(failures, [])
        self.assertEqual(cancellations, [True])

        workers.scan_clamav.assert_not_called()


if __name__ == "__main__":
    unittest.main()
