import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from zerotamper.__main__ import (
    persistence_inventory,
    persistence_result,
    ScanCancelled,
)


class PersistenceSecurityTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory(
            prefix="zt-persistence-test-"
        )
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()

        self.startup = self.root / "startup"
        self.startup.mkdir()

    def inventory(self):
        return persistence_inventory(
            roots=[self.startup]
        )

    def test_file_hash_and_permissions(self):
        file = self.startup / "example.service"
        file.write_bytes(b"test service")
        file.chmod(0o600)

        expected = hashlib.sha256(
            b"test service"
        ).hexdigest()

        result = self.inventory()

        self.assertEqual(
            result["entries"][str(file)],
            f"sha256:{expected}:mode:0o600"
        )
        self.assertEqual(result["notes"], [])

        file.chmod(0o644)
        modified = self.inventory()

        self.assertNotEqual(
            result["entries"][str(file)],
            modified["entries"][str(file)]
        )

    def test_symlink_and_nonrecursive_inventory(self):
        link = self.startup / "example.service"
        link.symlink_to("/nonexistent/test.service")

        nested = self.startup / "nested"
        nested.mkdir()
        (nested / "test.service").write_text("test")

        result = self.inventory()

        self.assertEqual(
            result["entries"],
            {str(link): "link:/nonexistent/test.service"}
        )

    def test_symlink_root_rejected(self):
        link = self.root / "linked-startup"
        link.symlink_to(self.startup)

        result = persistence_inventory(roots=[link])

        self.assertEqual(result["entries"], {})
        self.assertTrue(result["notes"])

    def test_special_and_oversized_files_skipped(self):
        fifo = self.startup / "pipe"
        os.mkfifo(fifo)

        large = self.startup / "large.service"
        with large.open("wb") as f:
            f.truncate(1048577)

        result = self.inventory()

        self.assertEqual(result["entries"], {})
        self.assertEqual(len(result["notes"]), 2)

    def test_inventory_entry_limit(self):
        for index in range(257):
            file = self.startup / f"entry-{index}"
            file.write_text("test")

        result = self.inventory()

        self.assertEqual(len(result["entries"]), 256)
        self.assertTrue(
            any("256-entry limit" in note
                for note in result["notes"])
        )

    def test_cancellation(self):
        with self.assertRaises(ScanCancelled):
            persistence_inventory(
                roots=[self.startup],
                cancelled=lambda: True,
            )

    def test_missing_baseline_not_checked(self):
        result = persistence_result(
            self.inventory(), None
        )

        self.assertEqual(
            result["status"], "NOT CHECKED"
        )

    def test_unchanged_inventory(self):
        file = self.startup / "example.service"
        file.write_text("unchanged")

        baseline = {
            "persistence_v1": self.inventory()
        }

        result = persistence_result(
            self.inventory(), baseline
        )

        self.assertEqual(result["status"], "NO CHANGE")

    def test_added_removed_and_modified_entries(self):
        modified = self.startup / "modified.service"
        removed = self.startup / "removed.service"
        added = self.startup / "added.service"

        modified.write_text("original")
        removed.write_text("original")

        baseline = {
            "persistence_v1": self.inventory()
        }

        modified.write_text("modified")
        removed.unlink()
        added.write_text("new")

        result = persistence_result(
            self.inventory(), baseline
        )

        self.assertEqual(result["status"], "REVIEW")

        self.assertIn(
            f"Added: {added}", result["detail"]
        )
        self.assertIn(
            f"Removed / not observed: {removed}",
            result["detail"]
        )
        self.assertIn(
            f"Changed: {modified}", result["detail"]
        )

    def test_incomplete_coverage_not_reported_clean(self):
        old = {
            "entries": {"example.service": "original"},
            "notes": [],
        }

        current = {
            "entries": {},
            "notes": ["Permission denied"],
        }

        result = persistence_result(
            current, {"persistence_v1": old}
        )

        self.assertEqual(
            result["status"], "NOT CHECKED"
        )

        self.assertIn(
            "Current coverage limitations",
            result["detail"]
        )

        old["notes"] = ["Previous scan incomplete"]
        current["notes"] = []

        result = persistence_result(
            current, {"persistence_v1": old}
        )

        self.assertEqual(
            result["status"], "NOT CHECKED"
        )

    def test_confirmed_changes_with_incomplete_coverage(self):
        old = {
            "entries": {"example.service": "original"},
            "notes": [],
        }

        for entries in (
            {"example.service": "modified"},
            {
                "example.service": "original",
                "added.service": "new",
            },
        ):
            with self.subTest(entries=entries):
                current = {
                    "entries": entries,
                    "notes": ["Some files unavailable"],
                }

                result = persistence_result(
                    current, {"persistence_v1": old}
                )

                self.assertEqual(
                    result["status"], "REVIEW"
                )


if __name__ == "__main__":
    unittest.main()
