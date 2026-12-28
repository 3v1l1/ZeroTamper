import os
import hashlib
import tempfile
import unittest
import importlib.machinery
import importlib.util

from pathlib import Path
from unittest.mock import patch


loader = importlib.machinery.SourceFileLoader(
    "zt_integrity_helper",
    str(
        Path(__file__).resolve().parents[1]
        / "admin/zerotamper-audit-helper"
    )
)

spec = importlib.util.spec_from_loader(
    loader.name, loader
)

helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)


class ProtectedHashTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.root = Path(temp.name)

        self.fd = os.open(
            self.root,
            os.O_RDONLY | os.O_DIRECTORY
        )

        self.addCleanup(os.close, self.fd)

        self.budget = [
            helper.INTEGRITY_TOTAL_LIMIT
        ]

        self.payload = b"ZeroTamper H2 test"

        self.file = self.root / "config"
        self.file.write_bytes(self.payload)
        self.file.chmod(0o600)

    def check(self, name, **kwargs):
        return helper.integrity_hash_at(
            self.fd, name, self.budget, **kwargs
        )

    def test_hash_and_metadata(self):
        result = self.check("config")

        self.assertEqual(result["state"], "hashed")

        self.assertEqual(
            result["sha256"],
            hashlib.sha256(self.payload).hexdigest()
        )

        self.assertEqual(result["mode"], 0o600)
        self.assertEqual(result["uid"], os.getuid())
        self.assertEqual(result["gid"], self.file.stat().st_gid)
        self.assertEqual(result["size"], len(self.payload))

    def test_missing_file(self):
        self.assertEqual(
            self.check("missing")["state"],
            "absent"
        )

    def test_symlink_rejected(self):
        (self.root / "link").symlink_to(self.file)

        self.assertEqual(
            self.check("link")["state"],
            "unavailable"
        )

    def test_fifo_rejected(self):
        os.mkfifo(self.root / "fifo")

        self.assertEqual(
            self.check("fifo")["state"],
            "unavailable"
        )

    def test_directory_rejected(self):
        (self.root / "directory").mkdir()

        self.assertEqual(
            self.check("directory")["state"],
            "unavailable"
        )

    def test_oversized_file_rejected(self):
        with (self.root / "large").open("wb") as f:
            f.truncate(helper.INTEGRITY_FILE_LIMIT + 1)

        self.assertEqual(
            self.check("large")["state"],
            "unavailable"
        )

    def test_budget_enforced(self):
        self.budget[0] = 0

        self.assertEqual(
            self.check("config")["state"],
            "unavailable"
        )

    def test_hardlink_rejected_in_protected_mode(self):
        os.link(self.file, self.root / "hardlink")

        self.assertEqual(
            self.check(
                "hardlink", require_root=True
            )["state"],
            "unavailable"
        )

    @unittest.skipIf(
        os.getuid() == 0,
        "Requires an ordinary user"
    )
    def test_nonroot_file_rejected(self):
        self.assertEqual(
            self.check(
                "config", require_root=True
            )["state"],
            "unavailable"
        )

    def test_relative_directory_rejected(self):
        with self.assertRaises(ValueError):
            helper.integrity_open_directory("etc")

    def test_unsafe_directory_rejected(self):
        self.root.chmod(0o777)

        with self.assertRaises((OSError, ValueError)):
            helper.integrity_open_directory(self.root)


class ProtectedInventoryTests(unittest.TestCase):

    def test_cancelled_collection(self):
        with self.assertRaisesRegex(
            ValueError, "cancelled"
        ):
            helper.protected_inventory(
                lambda: True
            )

    def test_directory_entry_limit(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)

            for name in ("one", "two", "three"):
                (root / name).write_text(name)

            def open_fixture(path):
                return os.open(
                    path,
                    os.O_RDONLY | os.O_DIRECTORY
                )

            with (
                patch.object(
                    helper, "INTEGRITY_FILES", ()
                ),
                patch.object(
                    helper, "INTEGRITY_DIRECTORIES",
                    (str(root),)
                ),
                patch.object(
                    helper,
                    "INTEGRITY_DIRECTORY_LIMIT", 2
                ),
                patch.object(
                    helper, "integrity_open_directory",
                    side_effect=open_fixture
                ),
                patch.object(
                    helper, "integrity_hash_at"
                ) as hash_file,
            ):
                result = helper.protected_inventory()

            self.assertEqual(
                result["directories"][str(root)],
                "partial"
            )

            self.assertEqual(result["files"], {})
            hash_file.assert_not_called()


if __name__ == "__main__":
    unittest.main()
