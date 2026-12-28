import unittest
from unittest.mock import patch

from zerotamper import package_platform as platform
from zerotamper import package_scan as scan
from zerotamper.malware import ScanCancelled


class DistributionTests(unittest.TestCase):

    def test_tumbleweed(self):
        self.assertEqual(
            platform.parse_distribution_id(
                b'NAME="openSUSE Tumbleweed"\n'
                b'ID="opensuse-tumbleweed"\n'
            ),
            "opensuse-tumbleweed",
        )

    def test_unquoted_id(self):
        self.assertEqual(
            platform.parse_distribution_id(b"ID=debian\n"),
            "debian",
        )

    def test_duplicate_id_rejected(self):
        with self.assertRaises(ValueError):
            platform.parse_distribution_id(
                b"ID=arch\nID=debian\n"
            )

    def test_shell_expression_rejected(self):
        with self.assertRaises(ValueError):
            platform.parse_distribution_id(
                b'ID="$(echo debian)"\n'
            )

    def test_missing_id(self):
        with self.assertRaises(ValueError):
            platform.parse_distribution_id(
                b"ID_LIKE=debian\n"
            )

    def test_oversized_release(self):
        with self.assertRaises(ValueError):
            platform.parse_distribution_id(
                b"x" * (platform.MAX_RELEASE_SIZE + 1)
            )

    def test_null_byte_rejected(self):
        with self.assertRaises(ValueError):
            platform.parse_distribution_id(
                b"ID=debian\x00\n"
            )

    def test_rpm_profile(self):
        self.assertEqual(
            platform.distribution_profile(
                "opensuse-tumbleweed"
            ),
            ("rpm", True),
        )

    def test_debian_profiles(self):
        for name in (
            "debian", "ubuntu", "linuxmint",
            "lmde", "kali", "zorin", "pop",
        ):
            with self.subTest(name=name):
                self.assertEqual(
                    platform.distribution_profile(name),
                    ("dpkg", True),
                )

    def test_arch_profiles(self):
        for name in ("arch", "manjaro", "endeavouros"):
            with self.subTest(name=name):
                self.assertEqual(
                    platform.distribution_profile(name),
                    ("pacman", True),
                )

    def test_pending_rpm_profiles(self):
        for name in ("fedora", "rhel", "opensuse-leap"):
            with self.subTest(name=name):
                self.assertEqual(
                    platform.distribution_profile(name),
                    ("rpm", False),
                )

    def test_unknown_distribution(self):
        self.assertEqual(
            platform.distribution_profile("unknown"),
            ("unsupported", False),
        )


class DispatchTests(unittest.TestCase):

    def test_backend_selection(self):
        cases = (
            ("opensuse-tumbleweed", "scan_rpm_packages"),
            ("linuxmint", "scan_dpkg_packages"),
            ("arch", "scan_pacman_packages"),
        )

        for distribution, backend in cases:
            with self.subTest(distribution=distribution):
                with (
                    patch.object(
                        platform, "read_distribution_id",
                        return_value=distribution,
                    ),
                    patch.object(
                        scan, backend,
                        return_value={"status": "NO FINDING"},
                    ) as runner,
                ):
                    result = scan.scan_installed_packages()

                runner.assert_called_once()

                self.assertEqual(
                    result["distribution"], distribution
                )

    def test_fedora_does_not_use_suse_profile(self):
        with (
            patch.object(
                platform, "read_distribution_id",
                return_value="fedora",
            ),
            patch.object(scan, "scan_rpm_packages") as runner,
        ):
            result = scan.scan_installed_packages()

        runner.assert_not_called()

        self.assertEqual(result["engine"], "rpm")
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_detection_failure(self):
        with patch.object(
            platform, "read_distribution_id",
            side_effect=OSError("Unavailable"),
        ):
            result = scan.scan_installed_packages()

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["attempted_packages"], 0)

    def test_unknown_distribution(self):
        with patch.object(
            platform, "read_distribution_id",
            return_value="unknown",
        ):
            result = scan.scan_installed_packages()

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["attempted_packages"], 0)

    def test_cancellation(self):
        with self.assertRaises(ScanCancelled):
            scan.scan_installed_packages(
                cancelled=lambda: True
            )


if __name__ == "__main__":
    unittest.main()
