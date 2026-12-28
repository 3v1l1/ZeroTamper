import unittest
from unittest.mock import patch

from zerotamper import rpm_coverage as coverage
from zerotamper.package_integrity import parse_rpm_verification
from zerotamper.malware import ScanCancelled


HEADER = b"PACKAGE\trpm\n"
DIGEST = b"a" * 64

REGULAR = (
    b"FILE\t33188\t1\t0\t0\t" + DIGEST + b"\n"
)

OPTIONAL = (
    b"FILE\t33188\t1\t64\t0\t" + DIGEST + b"\n"
)

EXCLUDED = (
    b"FILE\t33188\t0\t0\t0\t" + DIGEST + b"\n"
)


class CoverageTests(unittest.TestCase):

    def test_eligible_regular_file(self):
        result = coverage.parse_coverage(
            "rpm", HEADER + REGULAR
        )
        self.assertEqual(result["digest_eligible"], 1)

    def test_optional_file(self):
        result = coverage.parse_coverage(
            "rpm", HEADER + OPTIONAL
        )
        self.assertEqual(result["optional_regular"], 1)
        self.assertEqual(result["digest_eligible"], 0)

    def test_excluded_file(self):
        result = coverage.parse_coverage(
            "rpm", HEADER + EXCLUDED
        )
        self.assertEqual(result["excluded_regular"], 1)

    def test_empty_file_inventory(self):
        result = coverage.parse_coverage("rpm", HEADER)
        self.assertEqual(result["digest_eligible"], 0)

    def test_wrong_package(self):
        with self.assertRaises(ValueError):
            coverage.parse_coverage(
                "sudo", HEADER + REGULAR
            )

    def test_truncated_metadata(self):
        with self.assertRaises(ValueError):
            coverage.parse_coverage(
                "rpm", HEADER + REGULAR[:-1]
            )

    def test_unknown_metadata(self):
        with self.assertRaises(ValueError):
            coverage.parse_coverage(
                "rpm", HEADER + b"unknown\n"
            )

    def test_multiple_package_headers(self):
        result = coverage.parse_coverage(
            "rpm", (HEADER + REGULAR) * 2
        )
        self.assertEqual(result["package_headers"], 2)
        self.assertEqual(result["digest_eligible"], 2)


class CombinedCoverageTests(unittest.TestCase):

    def combine(self, code, output, metadata):
        result = parse_rpm_verification(
            "rpm", code, output
        )

        with (
            patch.object(
                coverage, "verify_rpm_package",
                return_value=result,
            ),
            patch.object(
                coverage, "rpm_package_coverage",
                return_value=metadata,
            ),
        ):
            return coverage.verify_rpm_with_coverage("rpm")

    def test_meaningful_coverage(self):
        metadata = coverage.parse_coverage(
            "rpm", HEADER + REGULAR
        )
        result = self.combine(0, b"", metadata)
        self.assertEqual(result["status"], "NO FINDING")

    def test_no_digest_coverage(self):
        metadata = coverage.parse_coverage("rpm", HEADER)
        result = self.combine(0, b"", metadata)

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertFalse(result["complete"])

    def test_excluded_regular_file(self):
        metadata = coverage.parse_coverage(
            "rpm", HEADER + REGULAR + EXCLUDED
        )
        result = self.combine(0, b"", metadata)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_difference_survives_missing_coverage(self):
        metadata = coverage.parse_coverage("rpm", HEADER)

        result = self.combine(
            1, b"..5......    /usr/bin/rpm\n", metadata
        )

        self.assertEqual(result["status"], "REVIEW")
        self.assertFalse(result["complete"])

    def test_coverage_query_failure(self):
        result = parse_rpm_verification("rpm", 0, b"")

        with (
            patch.object(
                coverage, "verify_rpm_package",
                return_value=result,
            ),
            patch.object(
                coverage, "rpm_package_coverage",
                side_effect=ValueError("Query failed"),
            ),
        ):
            combined = coverage.verify_rpm_with_coverage("rpm")

        self.assertEqual(combined["status"], "NOT CHECKED")
        self.assertIsNone(combined["coverage"])

    def test_cancellation_propagates(self):
        with (
            patch.object(
                coverage, "verify_rpm_package",
                return_value=parse_rpm_verification(
                    "rpm", 0, b""
                ),
            ),
            patch.object(
                coverage, "rpm_package_coverage",
                side_effect=ScanCancelled,
            ),
        ):
            with self.assertRaises(ScanCancelled):
                coverage.verify_rpm_with_coverage("rpm")


if __name__ == "__main__":
    unittest.main()
