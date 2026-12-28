import os
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch
from zerotamper import persistence as p


class PersistenceRaceTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.base = Path(temp.name).resolve()
        self.root = self.base / "startup"
        self.root.mkdir()

    def test_root_replacement_detected(self):
        (self.root / "example.service").write_text("original")

        real_open = p.open_directory
        calls = 0

        def replace_root(path):
            nonlocal calls
            calls += 1

            if calls == 2:
                self.root.rename(self.base / "previous")
                self.root.mkdir()

            return real_open(path)

        with patch.object(
            p, "open_directory",
            side_effect=replace_root
        ):
            result = p.collect_persistence([self.root])

        self.assertTrue(any(
            "Root directory replaced" in note
            for note in result["notes"]
        ))

    def test_nested_directory_replacement_detected(self):
        nested = self.root / "example.service.d"
        nested.mkdir()

        (nested / "override.conf").write_text("original")

        real_read = os.read
        replaced = False

        def replace_directory(fd, size):
            nonlocal replaced

            data = real_read(fd, size)

            if data and not replaced:
                replaced = True
                nested.rename(self.base / "previous")
                nested.mkdir()

            return data

        with patch.object(
            p.os, "read",
            side_effect=replace_directory
        ):
            result = p.collect_persistence([self.root])

        self.assertTrue(replaced)
        self.assertTrue(any(
            "Directory replaced during traversal" in note
            for note in result["notes"]
        ))

    def test_file_replacement_detected(self):
        file = self.root / "example.service"
        file.write_text("original")

        real_read = os.read
        replaced = False

        def replace_file(fd, size):
            nonlocal replaced

            data = real_read(fd, size)

            if data and not replaced:
                replaced = True
                file.rename(self.base / "previous.service")
                file.write_text("modified")

            return data

        with patch.object(
            p.os, "read",
            side_effect=replace_file
        ):
            result = p.collect_persistence([self.root])

        self.assertTrue(replaced)
        self.assertNotIn(str(file), result["entries"])

        self.assertTrue(any(
            "File changed during reading" in note
            for note in result["notes"]
        ))


if __name__ == "__main__":
    unittest.main()
