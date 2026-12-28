import hashlib
import os
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch
from zerotamper import persistence as p


class PersistenceFileTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.file = self.root / ".zshrc"

    def collect(self):
        return p.collect_persistence(
            [], files=[self.file]
        )

    def test_individual_file_hash(self):
        content = b"test configuration"
        self.file.write_bytes(content)

        result = self.collect()
        entry = result["entries"][str(self.file)]

        self.assertEqual(
            entry["sha256"],
            hashlib.sha256(content).hexdigest()
        )
        self.assertEqual(entry["type"], "file")
        self.assertEqual(result["notes"], [])

    def test_missing_file_creation(self):
        before = self.collect()

        self.assertEqual(before["entries"], {})
        self.assertEqual(before["notes"], [])
        self.assertEqual(
            before["files"], [str(self.file)]
        )

        self.file.write_text("new configuration")
        after = self.collect()

        self.assertIn(
            str(self.file), after["entries"]
        )

    def test_unselected_sibling_not_scanned(self):
        self.file.write_text("selected")
        sibling = self.root / "private.txt"
        sibling.write_text("not selected")

        result = self.collect()

        self.assertEqual(
            set(result["entries"]), {str(self.file)}
        )

    def test_individual_symlink_not_followed(self):
        target = self.root / "target"
        target.write_text("private")
        self.file.symlink_to(target)

        entry = self.collect()["entries"][str(self.file)]

        self.assertEqual(entry["type"], "link")
        self.assertEqual(entry["target"], str(target))
        self.assertNotIn("sha256", entry)

    def test_special_file_rejected(self):
        os.mkfifo(self.file)

        result = self.collect()

        self.assertEqual(result["entries"], {})
        self.assertTrue(result["notes"])

    def test_oversized_file_metadata_only(self):
        with self.file.open("wb") as f:
            f.truncate(p.MAX_FILE + 1)

        result = self.collect()
        self.assertEqual(result["entries"][str(self.file)]["size"],p.MAX_FILE+1)
        self.assertNotIn("sha256",result["entries"][str(self.file)])
        self.assertTrue(result["notes"])

    def test_symlink_parent_rejected(self):
        real = self.root / "real"
        real.mkdir()
        (real / "startup").write_text("test")

        alias = self.root / "alias"
        alias.symlink_to(real)

        result = p.collect_persistence(
            [], files=[alias / "startup"]
        )

        self.assertEqual(result["entries"], {})
        self.assertTrue(result["notes"])

    def test_parent_replacement_detected(self):
        parent = self.root / "config"
        parent.mkdir()

        self.file = parent / "startup"
        self.file.write_text("original")

        real_open = p.open_directory
        calls = 0

        def replace_parent(path):
            nonlocal calls
            calls += 1

            if calls == 2:
                parent.rename(self.root / "previous")
                parent.mkdir()
                self.file.write_text("replacement")

            return real_open(path)

        with patch.object(
            p, "open_directory",
            side_effect=replace_parent
        ):
            result = self.collect()

        self.assertEqual(result["entries"], {})
        self.assertTrue(any(
            "parent replaced" in note
            for note in result["notes"]
        ))


if __name__ == "__main__":
    unittest.main()
