import unittest
from unittest.mock import Mock, patch

from zerotamper import package_scan as scan
from zerotamper.malware import ScanCancelled
from zerotamper.package_integrity import parse_rpm_verification


class PackageScanTests(unittest.TestCase):

    def setUp(self):
        self.selection = {
            "packages": ["rpm", "sudo"],
            "limitations": [],
            "unavailable_tools": [],
            "ownership": {},
        }

        self.select = Mock(return_value=self.selection)
        self.verify = Mock(side_effect=self.clean)

    def clean(self, package, **kwargs):
        result = parse_rpm_verification(package, 0, b"")
        result["coverage"] = {"digest_eligible": 10}
        return result

    def collect(self, **kwargs):
        return scan.collect_package_integrity(
            "rpm", self.select, self.verify, **kwargs
        )

    def test_complete_scope(self):
        result = self.collect()
        self.assertEqual(result["status"], "NO FINDING")
        self.assertTrue(result["complete"])
        self.assertEqual(result["attempted_packages"], 2)
        self.assertEqual(result["no_finding_packages"], 2)
        self.assertEqual(result["digest_eligible_records"], 20)

    def test_incomplete_scope(self):
        self.verify.side_effect = lambda name, **kw: (
            parse_rpm_verification(
                name, 1, b"..?......  c /etc/example\n"
            )
        )

        result = self.collect()
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["unverifiable_records"], 2)
        self.assertFalse(result["complete"])
        self.assertIsNone(result["digest_eligible_records"])

    def test_review_takes_priority(self):
        self.verify.side_effect = [
            parse_rpm_verification(
                "rpm", 1, b"..5......    /usr/bin/rpm\n"
            ),
            parse_rpm_verification(
                "sudo", 1, b"..?......    /usr/bin/sudo\n"
            ),
        ]

        result = self.collect()

        self.assertEqual(result["status"], "REVIEW")
        self.assertFalse(result["complete"])
        self.assertEqual(result["modified_records"], 1)
        self.assertEqual(result["review_packages"], 1)

    def test_selection_failure(self):
        self.select.side_effect = ValueError("Database error")
        result = self.collect()
        self.assertEqual(result["status"], "NOT CHECKED")
        self.verify.assert_not_called()

    def test_unavailable_tool(self):
        self.selection["unavailable_tools"] = ["ssh"]
        result = self.collect()
        self.assertEqual(result["status"], "NO FINDING")
        self.assertEqual(result["unavailable_tools"], ["ssh"])
        self.assertTrue(result["complete"])

    def test_empty_selection(self):
        self.selection["packages"] = []
        result = self.collect()
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertFalse(result["complete"])

    def test_package_failure_preserves_other_results(self):
        self.verify.side_effect = [
            ValueError("Failed"),
            self.clean("sudo"),
        ]

        result = self.collect()
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["attempted_packages"], 2)
        self.assertEqual(result["no_finding_packages"], 1)

    def test_cancellation_propagates(self):
        self.verify.side_effect = ScanCancelled

        with self.assertRaises(ScanCancelled):
            self.collect()

    def test_budget_preserves_partial_results(self):
        with patch.object(
            scan.time, "monotonic",
            side_effect=[0, 1, 61],
        ):
            result = self.collect()

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["attempted_packages"], 1)
        self.assertEqual(result["not_attempted"], ["sudo"])

    def test_scope_limit(self):
        self.selection["packages"] = [
            f"package{i}"
            for i in range(scan.MAX_PACKAGES + 1)
        ]

        result = self.collect()
        self.assertEqual(result["status"], "NOT CHECKED")
        self.verify.assert_not_called()


if __name__ == "__main__":
    unittest.main()
