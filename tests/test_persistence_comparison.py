import tempfile
import unittest

from copy import deepcopy
from pathlib import Path
from zerotamper import persistence as p


class PersistenceComparisonTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.root = Path(temp.name).resolve()
        self.file = self.root / "example.service"
        self.file.write_text("original")

        self.old = self.collect()
        self.baseline = {"persistence_v2": self.old}

    def collect(self):
        return p.collect_persistence([self.root])

    def status(self, current):
        return p.compare_persistence(
            current, self.baseline
        )["status"]

    def test_valid_inventory(self):
        p.validate_persistence_inventory(self.old)

    def test_invalid_schema(self):
        for value in (True, 1, 3, "2", None):
            with self.subTest(value=value):
                candidate = deepcopy(self.old)
                candidate["schema"] = value

                with self.assertRaises(ValueError):
                    p.validate_persistence_inventory(candidate)

    def test_invalid_hash(self):
        candidate = deepcopy(self.old)
        candidate["entries"][str(self.file)]["sha256"] = "invalid"

        with self.assertRaises(ValueError):
            p.validate_persistence_inventory(candidate)

    def test_invalid_ownership(self):
        for value in (-1, True, "0", 2**32):
            with self.subTest(value=value):
                candidate = deepcopy(self.old)
                candidate["entries"][str(self.file)]["uid"] = value

                with self.assertRaises(ValueError):
                    p.validate_persistence_inventory(candidate)

    def test_out_of_scope_entry(self):
        candidate = deepcopy(self.old)
        candidate["entries"]["/outside-scope"] = deepcopy(
            candidate["entries"][str(self.file)]
        )

        with self.assertRaises(ValueError):
            p.validate_persistence_inventory(candidate)

    def test_duplicate_scope(self):
        candidate = deepcopy(self.old)
        candidate["roots"].append(str(self.root))

        with self.assertRaises(ValueError):
            p.validate_persistence_inventory(candidate)

    def test_invalid_notes(self):
        candidate = deepcopy(self.old)
        candidate["notes"] = [123]

        with self.assertRaises(ValueError):
            p.validate_persistence_inventory(candidate)

    def test_missing_baseline(self):
        result = p.compare_persistence(self.old, None)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_legacy_baseline(self):
        result = p.compare_persistence(
            self.old, {"persistence_v1": {}}
        )

        self.assertEqual(result["status"], "NOT CHECKED")

    def test_unchanged(self):
        self.assertEqual(self.status(self.collect()), "NO CHANGE")

    def test_modified(self):
        self.file.write_text("modified")
        self.assertEqual(self.status(self.collect()), "REVIEW")

    def test_added(self):
        (self.root / "new.timer").write_text("new")
        self.assertEqual(self.status(self.collect()), "REVIEW")

    def test_removed(self):
        self.file.unlink()
        self.assertEqual(self.status(self.collect()), "REVIEW")

    def test_incomplete_removal(self):
        self.file.unlink()
        current = self.collect()
        current["notes"].append("Permission denied")

        self.assertEqual(self.status(current), "NOT CHECKED")

    def test_modified_with_incomplete_coverage(self):
        self.file.write_text("modified")
        current = self.collect()
        current["notes"].append("Permission denied")

        self.assertEqual(self.status(current), "REVIEW")

    def test_incomplete_previous_reference(self):
        self.old["notes"].append("Previous coverage incomplete")

        self.assertEqual(
            self.status(self.collect()), "NOT CHECKED"
        )

    def test_scope_mismatch(self):
        current = p.collect_persistence([])
        self.assertEqual(self.status(current), "NOT CHECKED")

    def test_invalid_reference(self):
        self.old["schema"] = 999
        self.assertEqual(
            self.status(self.collect()), "NOT CHECKED"
        )


if __name__ == "__main__":
    unittest.main()
