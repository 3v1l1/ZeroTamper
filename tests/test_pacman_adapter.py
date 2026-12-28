import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import pacman_adapter as adapter
from zerotamper.package_exec import PackageExecution
from zerotamper.malware import ScanCancelled


def output(data=b"", code=0, error=b""):
    return PackageExecution(
        code, data, error, False, ""
    )


VERSION = output(b"sudo 1.9.17-1\n")

CLEAN = output(
    b"sudo: 100 total files, 0 altered files\n"
)


class PacmanAdapterTests(unittest.TestCase):

    def setUp(self):
        self.runner = self.enterContext(
            patch.object(adapter, "_run_pacman")
        )

        self.metadata = self.enterContext(
            patch.object(
                adapter, "validate_package_metadata"
            )
        )

        self.runner.side_effect = [VERSION, CLEAN]

    def test_clean_metadata_unknown_digest_coverage(self):
        result = adapter.verify_pacman_package("sudo")

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertFalse(result["complete"])
        self.assertIsNone(result["coverage"])
        self.assertEqual(result["reported_total_files"], 100)

    def test_difference_preserved(self):
        self.runner.side_effect = [
            VERSION,
            output(
                b"sudo: 100 total files, 1 altered file\n",
                1,
                b"warning: sudo: /usr/bin/sudo "
                b"(Size mismatch)\n",
            ),
        ]

        result = adapter.verify_pacman_package("sudo")

        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(result["modified_files"], 1)

    def test_fixed_verification_operation(self):
        adapter.verify_pacman_package("sudo")

        self.assertEqual(
            self.runner.call_args_list[1].args,
            ("-Qkk", "sudo"),
        )

    def test_invalid_version(self):
        self.runner.side_effect = [
            output(b"sudo ../../invalid\n")
        ]

        result = adapter.verify_pacman_package("sudo")
        self.assertEqual(result["status"], "NOT CHECKED")
        self.metadata.assert_not_called()

    def test_missing_mtree_blocks_verification(self):
        self.metadata.side_effect = FileNotFoundError("mtree")

        result = adapter.verify_pacman_package("sudo")
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(self.runner.call_count, 1)

    def test_cancellation(self):
        with self.assertRaises(ScanCancelled):
            adapter.verify_pacman_package(
                "sudo", cancelled=lambda: True
            )

        self.runner.assert_not_called()

    def test_invalid_package(self):
        with self.assertRaises(ValueError):
            adapter.verify_pacman_package("--all")

        self.runner.assert_not_called()

    def test_package_ownership(self):
        self.runner.side_effect = None
        self.runner.return_value = output(b"openssh\n")

        with patch.object(
            adapter, "find_executable",
            return_value="/usr/bin/ssh",
        ):
            self.assertEqual(
                adapter.pacman_package_owners("ssh"),
                ("openssh",),
            )

        self.assertEqual(
            self.runner.call_args.args,
            ("-Qqo", "/usr/bin/ssh"),
        )

    def test_invalid_owner(self):
        self.runner.side_effect = None
        self.runner.return_value = output(b"--all\n")

        with patch.object(
            adapter, "find_executable",
            return_value="/usr/bin/ssh",
        ):
            with self.assertRaises(ValueError):
                adapter.pacman_package_owners("ssh")

    def test_selection_deduplicated(self):
        with patch.object(
            adapter, "pacman_package_owners",
            return_value=("openssh",),
        ):
            result = adapter.select_pacman_packages()

        self.assertEqual(
            result["packages"],
            sorted(
                set(adapter.CORE_PACKAGES) | {"openssh"}
            ),
        )

    def test_selection_preserves_failures(self):
        with patch.object(
            adapter, "pacman_package_owners",
            side_effect=ValueError("Query failed"),
        ):
            result = adapter.select_pacman_packages()

        self.assertEqual(
            len(result["limitations"]),
            len(adapter.SECURITY_TOOLS),
        )


class PacmanExecutionTests(unittest.TestCase):

    def test_mutating_operation_rejected(self):
        with patch.object(adapter, "run_bounded") as run:
            with self.assertRaises(ValueError):
                adapter._run_pacman("-S", "sudo")

            run.assert_not_called()

    def test_private_configuration(self):
        configurations = []

        def inspect(args, **kwargs):
            config = Path(
                args[args.index("--config") + 1]
            )

            configurations.append(config)

            self.assertEqual(
                config.read_text(), "[options]\n"
            )
            self.assertEqual(
                config.stat().st_mode & 0o777, 0o600
            )
            self.assertEqual(
                args[args.index("--dbpath") + 1],
                adapter.DATABASE,
            )
            self.assertEqual(
                args[-3:], ["-Qkk", "--", "sudo"]
            )

            return CLEAN

        with (
            patch.object(
                adapter, "validate_pacman_paths"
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
            adapter._run_pacman("-Qkk", "sudo")

        self.assertEqual(len(configurations), 1)
        self.assertFalse(configurations[0].exists())


if __name__ == "__main__":
    unittest.main()
