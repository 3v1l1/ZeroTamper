import copy
import unittest

from zerotamper.aide_reference import attach_aide_reference


class AIDEReferenceTests(unittest.TestCase):

    def setUp(self):
        self.row = {
            "status": "INFO",
            "detail": "AIDE test report",
            "aide": {}
        }

        self.reference = {
            "configuration": {
                "sha256": "a" * 64,
                "size": 232
            },
            "database": {
                "sha256": "b" * 64,
                "size": 306
            }
        }

    def test_valid_reference(self):
        result = attach_aide_reference(
            self.row, self.reference
        )

        self.assertEqual(
            result["aide"]["reference"], self.reference
        )
        self.assertEqual(
            result["aide"]["reference_trust"], "unverified"
        )
        self.assertIn("a" * 64, result["detail"])
        self.assertIn("b" * 64, result["detail"])
        self.assertEqual(result["status"], "INFO")

    def test_missing_reference_rejected(self):
        for value in (None, {}, [], "reference"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    attach_aide_reference(self.row, value)

    def test_missing_database_rejected(self):
        del self.reference["database"]

        with self.assertRaises(ValueError):
            attach_aide_reference(self.row, self.reference)

    def test_unexpected_fields_rejected(self):
        self.reference["database"]["trusted"] = True

        with self.assertRaises(ValueError):
            attach_aide_reference(self.row, self.reference)

    def test_invalid_digests_rejected(self):
        for digest in (
            "", "a" * 63, "a" * 65,
            "z" * 64, "A" * 64, None, 123
        ):
            with self.subTest(digest=digest):
                self.reference["database"]["sha256"] = digest

                with self.assertRaises(ValueError):
                    attach_aide_reference(
                        self.row, self.reference
                    )

    def test_invalid_sizes_rejected(self):
        for name, limit in (
            ("configuration", 1024 * 1024),
            ("database", 256 * 1024 * 1024)
        ):
            for size in (0, -1, True, "306", 1.5, limit + 1):
                with self.subTest(name=name, size=size):
                    reference = copy.deepcopy(self.reference)
                    reference[name]["size"] = size

                    with self.assertRaises(ValueError):
                        attach_aide_reference(
                            self.row, reference
                        )

    def test_rejection_preserves_original_report(self):
        original = copy.deepcopy(self.row)
        self.reference["database"]["sha256"] = "invalid"

        with self.assertRaises(ValueError):
            attach_aide_reference(self.row, self.reference)

        self.assertEqual(self.row, original)

    def test_reference_metadata_is_copied(self):
        attach_aide_reference(self.row, self.reference)

        self.reference["database"]["sha256"] = "c" * 64

        self.assertEqual(
            self.row["aide"]["reference"]["database"]["sha256"],
            "b" * 64
        )


if __name__ == "__main__":
    unittest.main()
