import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import dpkg_adapter as adapter
from zerotamper.package_exec import PackageExecution
from zerotamper.malware import ScanCancelled


def output(data=b"", code=0, error=b""):
    return PackageExecution(
        code, data, error, False, ""
    )


STATUS = output(
    b"libc6:amd64\tamd64\tinstalled\tok\n"
)

MD5 = output(
    b"a" * 32 + b"  usr/lib/libc.so.6\n"
)


class DebianAdapterTests(unittest.TestCase):

    def setUp(self):
        self.runner = self.enterContext(
            patch.object(adapter, "_run_dpkg")
        )

        self.metadata = self.enterContext(
            patch.object(
                adapter,
                "validate_package_metadata",
                return_value=True,
            )
        )

        self.runner.side_effect = [
            STATUS, output(), MD5, output(b"/usr/lib/libc.so.6\n"), output(b"\n")
        ]

    def test_clean_with_coverage(self):
        result = adapter.verify_dpkg_package(
            "libc6:amd64"
        )
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertFalse(result["complete"])
        self.assertEqual(
            result["coverage"]["digest_eligible"], 1
        )

    def test_fixed_verify_arguments(self):
        adapter.verify_dpkg_package("libc6")

        args = self.runner.call_args_list[1].args

        self.assertEqual(
            args,
            (
                "dpkg",
                [
                    "--verify-format=rpm",
                    "--verify",
                    "--", "libc6:amd64",
                ],
            )
        )

    def test_missing_metadata(self):
        self.metadata.return_value = False

        self.runner.side_effect = [
            STATUS, output(), output(b"/usr/lib/libc.so.6\n"), output(b"\n")
        ]

        result = adapter.verify_dpkg_package("libc6")

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["coverage"]["digest_eligible"], 0)

    def test_difference_survives_missing_metadata(self):
        self.metadata.return_value = False

        self.runner.side_effect = [
            STATUS,
            output(
                b"??5??????   /usr/lib/libc.so.6\n"
            ),
            output(b"/usr/lib/libc.so.6\n"), output(b"\n"),
        ]

        result = adapter.verify_dpkg_package("libc6")

        self.assertEqual(result["status"], "REVIEW")
        self.assertFalse(result["complete"])

    def test_uninstalled_package(self):
        self.runner.side_effect = [
            output(
                b"libc6:amd64\tamd64\tconfig-files\tok\n"
            )
        ]

        result = adapter.verify_dpkg_package("libc6")

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(self.runner.call_count, 1)

    def test_wrong_package_identity(self):
        self.runner.side_effect = [
            output(b"sudo\tamd64\tinstalled\tok\n")
        ]

        result = adapter.verify_dpkg_package("libc6")

        self.assertEqual(result["status"], "NOT CHECKED")

    def test_ambiguous_package_identity(self):
        self.runner.side_effect = [
            output(STATUS.stdout * 2)
        ]

        result = adapter.verify_dpkg_package("libc6")

        self.assertEqual(result["status"], "NOT CHECKED")

    def test_unsafe_metadata_blocks_verification(self):
        self.metadata.side_effect = ValueError(
            "Unsafe metadata path."
        )

        result = adapter.verify_dpkg_package("libc6")

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(self.runner.call_count, 1)

    def test_metadata_query_failure(self):
        self.runner.side_effect = [
            STATUS,
            output(),
            output(code=2, error=b"metadata error\n"),
        ]

        result = adapter.verify_dpkg_package("libc6")

        self.assertEqual(result["status"], "NOT CHECKED")

    def test_cancelled(self):
        with self.assertRaises(ScanCancelled):
            adapter.verify_dpkg_package(
                "libc6", cancelled=lambda: True
            )

        self.runner.assert_not_called()

    def test_invalid_package(self):
        with self.assertRaises(ValueError):
            adapter.verify_dpkg_package("--all")

        self.runner.assert_not_called()


class DebianExecutionTests(unittest.TestCase):

    def test_private_home_and_fixed_database(self):
        homes = []

        def inspect(args, **kwargs):
            home = Path(next(
                value[5:] for value in args
                if value.startswith("HOME=")
            ))

            homes.append(home)

            self.assertTrue(home.is_dir())
            self.assertEqual(
                home.stat().st_mode & 0o777, 0o700
            )
            self.assertIn("--root=/", args)
            self.assertIn(
                "--admindir=/var/lib/dpkg", args
            )
            self.assertEqual(
                args[:2], ["/usr/bin/env", "-i"]
            )

            return output()

        with (
            patch.object(
                adapter, "validate_dpkg_paths"
            ),
            patch.object(
                adapter, "require_executable",
                side_effect=lambda name: "/usr/bin/" + name,
            ),
            patch.object(
                adapter, "run_bounded",
                side_effect=inspect,
            ),
        ):
            adapter._run_dpkg(
                "dpkg", ["--verify", "--", "sudo"]
            )

        self.assertEqual(len(homes), 1)
        self.assertFalse(homes[0].exists())

    def test_configuration_failure_blocks_execution(self):
        with (
            patch.object(
                adapter, "require_executable",
                side_effect=lambda name: "/usr/bin/" + name,
            ),
            patch.object(
                adapter, "validate_dpkg_paths",
                side_effect=ValueError("Unsafe config"),
            ),
            patch.object(adapter, "run_bounded") as run,
        ):
            with self.assertRaises(ValueError):
                adapter._run_dpkg(
                    "dpkg", ["--verify", "--", "sudo"]
                )

            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
