import os
import stat
import tempfile
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from zerotamper import rpm_adapter as adapter


class SystemPathTests(unittest.TestCase):

    def check_fixture(self, mode, uid=0):
        def fake_stat(path):
            if str(path) in ("/", "/rpm-fixture"):
                return SimpleNamespace(
                    st_mode=stat.S_IFDIR | 0o755,
                    st_uid=0,
                    st_gid=0,
                )

            return SimpleNamespace(
                st_mode=mode,
                st_uid=uid,
                st_gid=0,
            )

        with patch.object(
            Path, "lstat", autospec=True,
            side_effect=fake_stat
        ):
            return adapter.check_system_path(
                "/rpm-fixture/config"
            )

    def test_root_owned_configuration(self):
        self.assertTrue(
            self.check_fixture(stat.S_IFREG | 0o644)
        )

    def test_user_owned_configuration(self):
        with self.assertRaises((OSError, ValueError)):
            self.check_fixture(
                stat.S_IFREG | 0o644, uid=1000
            )

    def test_group_writable_configuration(self):
        with self.assertRaises((OSError, ValueError)):
            self.check_fixture(stat.S_IFREG | 0o664)

    def test_world_writable_configuration(self):
        with self.assertRaises((OSError, ValueError)):
            self.check_fixture(stat.S_IFREG | 0o666)

    def test_configuration_symlink(self):
        with self.assertRaises(ValueError):
            self.check_fixture(stat.S_IFLNK | 0o777)

    def test_configuration_fifo(self):
        with self.assertRaises(ValueError):
            self.check_fixture(stat.S_IFIFO | 0o600)

    def test_relative_path_rejected(self):
        with self.assertRaises(ValueError):
            adapter.check_system_path("relative/config")


class DatabasePathTests(unittest.TestCase):

    def setUp(self):
        directory = self.enterContext(
            tempfile.TemporaryDirectory(dir="/tmp")
        )

        self.root = Path(directory) / "rpm"
        self.root.mkdir()

        self.enterContext(
            patch.object(
                adapter, "DATABASE", str(self.root)
            )
        )

        # Ownership enforcement is tested separately above.
        # Allow these disposable, user-owned fixtures.
        self.enterContext(
            patch.object(adapter, "check_permissions")
        )

    def test_valid_database_tree(self):
        (self.root / "Packages.db").touch()
        nested = self.root / "pubkeys"
        nested.mkdir()
        (nested / "example").touch()

        self.assertEqual(
            adapter.validate_rpm_database(), 3
        )

    def test_empty_database(self):
        with self.assertRaises(ValueError):
            adapter.validate_rpm_database()

    def test_database_symlink_rejected(self):
        (self.root / "Packages.db").symlink_to(
            "/etc/passwd"
        )

        with self.assertRaises(ValueError):
            adapter.validate_rpm_database()

    def test_database_fifo_rejected(self):
        os.mkfifo(self.root / "unexpected")

        with self.assertRaises(ValueError):
            adapter.validate_rpm_database()

    def test_database_entry_limit(self):
        for index in range(4):
            (self.root / str(index)).touch()

        with patch.object(
            adapter, "MAX_DATABASE_ENTRIES", 3
        ):
            with self.assertRaises(ValueError):
                adapter.validate_rpm_database()

    def test_database_depth_limit(self):
        (self.root / "a" / "b").mkdir(parents=True)

        with patch.object(
            adapter, "MAX_DATABASE_DEPTH", 1
        ):
            with self.assertRaises(ValueError):
                adapter.validate_rpm_database()


if __name__ == "__main__":
    unittest.main()
