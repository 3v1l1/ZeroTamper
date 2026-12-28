import unittest
from unittest.mock import patch

from zerotamper import dpkg_selection as selection
from zerotamper.package_exec import PackageExecution
from zerotamper.malware import ScanCancelled


def output(data=b"", code=0, error=b""):
    return PackageExecution(
        code, data, error, False, ""
    )


def missing(path):
    return output(
        code=1,
        error=(
            "dpkg-query: no path found matching pattern "
            + path + "\n"
        ).encode(),
    )


class DebianSelectionTests(unittest.TestCase):

    def setUp(self):
        self.discovery = self.enterContext(
            patch.object(
                selection,
                "find_executable",
                return_value="/usr/bin/ssh",
            )
        )

        self.runner = self.enterContext(
            patch.object(selection, "_run_dpkg")
        )

        self.real_alias = selection.merged_usr_alias
        self.alias = self.enterContext(
            patch.object(
                selection, "merged_usr_alias",
                return_value=None,
            )
        )

        self.runner.return_value = output(
            b"openssh-client: /usr/bin/ssh\n"
        )

    def test_exact_owner(self):
        self.assertEqual(
            selection.dpkg_package_owners("ssh"),
            ("openssh-client",),
        )

    def test_multiarch_owner(self):
        self.runner.return_value = output(
            b"example:amd64: /usr/bin/ssh\n"
        )

        self.assertEqual(
            selection.dpkg_package_owners("ssh"),
            ("example:amd64",),
        )

    def test_multiple_owners(self):
        self.runner.return_value = output(
            b"example, openssh-client: /usr/bin/ssh\n"
        )

        self.assertEqual(
            selection.dpkg_package_owners("ssh"),
            ("example", "openssh-client"),
        )

    def test_merged_usr_fallback(self):
        self.alias.return_value = "/bin/ssh"

        self.runner.side_effect = [
            missing("/usr/bin/ssh"),
            output(b"openssh-client: /bin/ssh\n"),
        ]

        self.assertEqual(
            selection.dpkg_package_owners("ssh"),
            ("openssh-client",),
        )

        self.assertEqual(self.runner.call_count, 2)

    def test_wrong_path_rejected(self):
        self.runner.return_value = output(
            b"openssh-client: /usr/bin/other\n"
        )

        with self.assertRaises(ValueError):
            selection.dpkg_package_owners("ssh")

    def test_diversion_rejected(self):
        self.runner.return_value = output(
            b"diversion by example from: /usr/bin/ssh\n"
        )

        with self.assertRaises(ValueError):
            selection.dpkg_package_owners("ssh")

    def test_unowned_executable(self):
        self.runner.return_value = missing("/usr/bin/ssh")

        with self.assertRaises(ValueError):
            selection.dpkg_package_owners("ssh")

    def test_unavailable_executable(self):
        self.discovery.return_value = None

        self.assertEqual(
            selection.dpkg_package_owners("ssh"), ()
        )

        self.runner.assert_not_called()

    def test_cancellation(self):
        with self.assertRaises(ScanCancelled):
            selection.dpkg_package_owners(
                "ssh", cancelled=lambda: True
            )

        self.runner.assert_not_called()

    def test_database_error(self):
        self.runner.return_value = output(
            code=2, error=b"database error\n"
        )

        with self.assertRaises(ValueError):
            selection.dpkg_package_owners("ssh")

    def test_selection_deduplicates(self):
        with patch.object(
            selection,
            "dpkg_package_owners",
            return_value=("openssh-client",),
        ):
            result = selection.select_dpkg_packages()

        self.assertEqual(
            result["packages"],
            sorted(
                set(selection.CORE_PACKAGES)
                | {"openssh-client"}
            ),
        )

    def test_selection_preserves_failures(self):
        with patch.object(
            selection,
            "dpkg_package_owners",
            side_effect=ValueError("Query failed"),
        ):
            result = selection.select_dpkg_packages()

        self.assertEqual(
            len(result["limitations"]),
            len(selection.SECURITY_TOOLS),
        )

    def test_alias_requires_same_file(self):
        with patch.object(
            selection.os.path, "samefile",
            return_value=False,
        ):
            self.assertIsNone(
                self.real_alias("/usr/bin/ssh")
            )

    def test_alias_same_file(self):
        with patch.object(
            selection.os.path, "samefile",
            return_value=True,
        ):
            self.assertEqual(
                self.real_alias("/usr/bin/ssh"),
                "/bin/ssh",
            )


if __name__ == "__main__":
    unittest.main()
