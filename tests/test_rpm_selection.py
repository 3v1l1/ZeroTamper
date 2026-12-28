import unittest
from unittest.mock import patch

from zerotamper import rpm_adapter as adapter
from zerotamper.package_exec import PackageExecution
from zerotamper.malware import ScanCancelled


class RPMSelectionTests(unittest.TestCase):

    def setUp(self):
        self.discovery = self.enterContext(
            patch.object(
                adapter,
                "find_executable",
                return_value="/usr/bin/openssl",
            )
        )

        self.runner = self.enterContext(
            patch.object(adapter, "_run_rpm")
        )

        self.runner.return_value = PackageExecution(
            0, b"openssl-3\n", b"", False, ""
        )

    def test_actual_package_owner(self):
        self.assertEqual(
            adapter.rpm_package_owners("openssl"),
            ("openssl-3",),
        )

        self.assertEqual(
            self.runner.call_args.args[0],
            [
                "-qf", "--qf", "%{NAME}\n",
                "--", "/usr/bin/openssl",
            ]
        )

    def test_duplicate_owners(self):
        self.runner.return_value = PackageExecution(
            0, b"openssl-3\nopenssl-3\n", b"", False, ""
        )

        self.assertEqual(
            adapter.rpm_package_owners("openssl"),
            ("openssl-3",),
        )

    def test_unavailable_executable(self):
        self.discovery.return_value = None

        self.assertEqual(
            adapter.rpm_package_owners("openssl"), ()
        )

        self.runner.assert_not_called()

    def test_invalid_owner(self):
        self.runner.return_value = PackageExecution(
            0, b"--all\n", b"", False, ""
        )

        with self.assertRaises(ValueError):
            adapter.rpm_package_owners("openssl")

    def test_incomplete_owner_output(self):
        self.runner.return_value = PackageExecution(
            0, b"openssl-3", b"", False, ""
        )

        with self.assertRaises(ValueError):
            adapter.rpm_package_owners("openssl")

    def test_failed_query(self):
        self.runner.return_value = PackageExecution(
            1, b"", b"database error\n", False, ""
        )

        with self.assertRaises(ValueError):
            adapter.rpm_package_owners("openssl")

    def test_owner_limit(self):
        self.runner.return_value = PackageExecution(
            0, b"a\nb\nc\nd\n", b"", False, ""
        )

        with self.assertRaises(ValueError):
            adapter.rpm_package_owners("openssl")

    def test_cancelled_query(self):
        with self.assertRaises(ScanCancelled):
            adapter.rpm_package_owners(
                "openssl", cancelled=lambda: True
            )

        self.runner.assert_not_called()

    def test_selection_deduplicated(self):
        with patch.object(
            adapter,
            "rpm_package_owners",
            return_value=("openssl-3",),
        ):
            result = adapter.select_rpm_packages()

        self.assertEqual(
            result["packages"],
            sorted(
                set(adapter.CORE_PACKAGES)
                | {"openssl-3"}
            ),
        )

        self.assertEqual(result["limitations"], [])

    def test_selection_preserves_query_failure(self):
        with patch.object(
            adapter,
            "rpm_package_owners",
            side_effect=ValueError("Query failed"),
        ):
            result = adapter.select_rpm_packages()

        self.assertEqual(
            result["packages"],
            sorted(adapter.CORE_PACKAGES),
        )

        self.assertEqual(
            len(result["limitations"]),
            len(adapter.SECURITY_TOOLS),
        )

    def test_selection_records_unavailable_tools(self):
        with patch.object(
            adapter,
            "rpm_package_owners",
            return_value=(),
        ):
            result = adapter.select_rpm_packages()

        self.assertEqual(
            result["unavailable_tools"],
            list(adapter.SECURITY_TOOLS),
        )


if __name__ == "__main__":
    unittest.main()
