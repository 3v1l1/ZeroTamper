import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import rpm_adapter as adapter
from zerotamper.package_exec import PackageExecution
from zerotamper.malware import ScanCancelled


class RPMAdapterTests(unittest.TestCase):

    def setUp(self):
        self.enterContext(
            patch.object(
                adapter,
                "require_executable",
                side_effect=lambda name: "/usr/bin/" + name,
            )
        )

        self.options = self.enterContext(
            patch.object(
                adapter,
                "rpm_system_options",
                return_value=[
                    "--noplugins",
                    "--dbpath", adapter.DATABASE,
                ],
            )
        )

        self.runner = self.enterContext(
            patch.object(adapter, "run_bounded")
        )

        self.runner.return_value = PackageExecution(
            0, b"", b"", False, ""
        )

    def test_clean_package(self):
        result = adapter.verify_rpm_package("rpm")
        self.assertEqual(result["status"], "NO FINDING")

    def test_fixed_verification_arguments(self):
        adapter.verify_rpm_package("rpm")

        args = self.runner.call_args.args[0]

        self.assertEqual(args[:2], ["/usr/bin/env", "-i"])
        self.assertIn("--noplugins", args)

        self.assertEqual(
            args[-5:],
            ["-V", "--noscripts", "--nodeps", "--", "rpm"]
        )

    def test_private_home_removed(self):
        homes = []

        def inspect(args, **kwargs):
            home = Path(next(
                value[5:] for value in args
                if value.startswith("HOME=")
            ))

            self.assertTrue(home.is_dir())
            self.assertEqual(home.stat().st_mode & 0o777, 0o700)
            self.assertTrue((home / ".config").is_dir())

            self.assertIn(
                "XDG_CONFIG_HOME=" + str(home / ".config"),
                args,
            )

            homes.append(home)

            return PackageExecution(
                0, b"", b"", False, ""
            )

        self.runner.side_effect = inspect

        adapter.verify_rpm_package("rpm")

        self.assertEqual(len(homes), 1)
        self.assertFalse(homes[0].exists())

    def test_unsafe_configuration_prevents_execution(self):
        self.options.side_effect = ValueError(
            "Unsafe RPM configuration."
        )

        result = adapter.verify_rpm_package("rpm")

        self.assertEqual(result["status"], "NOT CHECKED")
        self.runner.assert_not_called()

    def test_invalid_package_rejected(self):
        with self.assertRaises(ValueError):
            adapter.verify_rpm_package("--all")

        self.runner.assert_not_called()

    def test_cancellation_before_launch(self):
        with self.assertRaises(ScanCancelled):
            adapter.verify_rpm_package(
                "rpm", cancelled=lambda: True
            )

        self.runner.assert_not_called()

    def test_cancellation_propagates(self):
        self.runner.side_effect = ScanCancelled

        with self.assertRaises(ScanCancelled):
            adapter.verify_rpm_package("rpm")

    def test_timeout_is_incomplete(self):
        self.runner.return_value = PackageExecution(
            -9, b"", b"", True,
            "Package verification timed out."
        )

        result = adapter.verify_rpm_package("rpm")

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertFalse(result["complete"])
        self.assertIn(
            "Package verification timed out.",
            result["limitations"],
        )

    def test_permission_failure_is_not_detection(self):
        self.runner.return_value = PackageExecution(
            1,
            b"..?......  c /usr/etc/ssh/sshd_config\n",
            b"", False, "",
        )

        result = adapter.verify_rpm_package("openssh-server")

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["unverifiable_files"], 1)


if __name__ == "__main__":
    unittest.main()
