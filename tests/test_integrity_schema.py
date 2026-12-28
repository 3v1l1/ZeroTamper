import copy
import unittest

from test_integrity_baseline import fixture

from zerotamper.protected_integrity import (
    FIXED_FILES,
    FIXED_DIRECTORIES,
    EXTENDED_FILES,
    EXTENDED_DIRECTORIES,
    validate_inventory,
    compare_protected_inventory,
)


def expanded_fixture():
    data = fixture()
    data["schema"] = 2

    for path in EXTENDED_FILES - FIXED_FILES:
        data["files"][path] = {"state": "absent"}

    for path in EXTENDED_DIRECTORIES - FIXED_DIRECTORIES:
        data["directories"][path] = "absent"

    data["files"]["/usr/etc/sudoers"] = copy.deepcopy(
        data["files"]["/etc/passwd"]
    )

    return data


class IntegritySchemaTests(unittest.TestCase):

    def test_legacy_schema_valid(self):
        data = fixture()
        self.assertEqual(validate_inventory(data), data)

    def test_expanded_schema_valid(self):
        data = expanded_fixture()
        self.assertEqual(validate_inventory(data), data)

    def test_new_scope_not_reported_as_tampering(self):
        result = compare_protected_inventory(
            expanded_fixture(), fixture()
        )

        coverage = result["protected_coverage"]

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(coverage["changed"], 0)
        self.assertEqual(coverage["directory_changes"], 0)
        self.assertGreater(coverage["unverified"], 0)

    def test_older_inventory_not_reported_as_removal(self):
        result = compare_protected_inventory(
            fixture(), expanded_fixture()
        )

        self.assertEqual(
            result["protected_coverage"]["changed"], 0
        )

        self.assertEqual(result["status"], "NOT CHECKED")

    def test_expanded_inventory_unchanged(self):
        data = expanded_fixture()

        result = compare_protected_inventory(
            copy.deepcopy(data), data
        )

        self.assertEqual(result["status"], "NO CHANGE")

    def test_vendor_configuration_change(self):
        old = expanded_fixture()
        new = copy.deepcopy(old)

        new["files"]["/usr/etc/sudoers"]["sha256"] = "b" * 64

        result = compare_protected_inventory(new, old)

        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(
            result["protected_coverage"]["changed"], 1
        )

        self.assertIn(
            "/usr/etc/sudoers: content hash",
            result["detail"]
        )

    def test_missing_extended_path_rejected(self):
        data = expanded_fixture()
        data["files"].pop("/usr/etc/sudoers")

        with self.assertRaises(ValueError):
            validate_inventory(data)

    def test_unknown_schema_rejected(self):
        data = expanded_fixture()
        data["schema"] = 3

        with self.assertRaises(ValueError):
            validate_inventory(data)


if __name__ == "__main__":
    unittest.main()
