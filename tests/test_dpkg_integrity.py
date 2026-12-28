import unittest

from zerotamper.dpkg_integrity import (
    parse_dpkg_verification,
    parse_md5_coverage,
)

from zerotamper.package_integrity import OUTPUT_LIMIT


class DebianVerificationTests(unittest.TestCase):

    def parse(self, output=b"", code=0, error=b"", **kwargs):
        return parse_dpkg_verification(
            "libc6:amd64", code, output, error, **kwargs
        )

    def test_clean(self):
        result = self.parse()
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertFalse(result["complete"])

    def test_digest_mismatch(self):
        result = self.parse(
            b"??5??????   /usr/bin/example\n"
        )
        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(result["modified_files"], 1)

        # Unsupported attributes are not failed checks.
        self.assertEqual(result["unverifiable_files"], 0)
        self.assertFalse(result["complete"])

    def test_configuration_change(self):
        result = self.parse(
            b"??5?????? c /etc/example.conf\n"
        )
        self.assertEqual(result["evidence"][0]["file_type"], "c")

    def test_file_type_change(self):
        result = self.parse(
            b"?M???????   /usr/bin/example\n"
        )
        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(
            result["evidence"][0]["changed"], ["file_type"]
        )

    def test_missing_file(self):
        result = self.parse(
            b"missing   /usr/bin/example\n"
        )
        self.assertEqual(result["missing_files"], 1)
        self.assertEqual(result["status"], "REVIEW")

    def test_missing_with_enoent(self):
        result = self.parse(
            b"missing   /usr/bin/example "
            b"(No such file or directory)\n"
        )
        self.assertEqual(result["missing_files"], 1)

    def test_permission_failure(self):
        result = self.parse(
            b"missing   /etc/example (Permission denied)\n"
        )
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["missing_files"], 0)
        self.assertEqual(result["unverifiable_files"], 1)

    def test_diagnostics(self):
        result = self.parse(error=b"dpkg error\n")
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_unknown_output(self):
        result = self.parse(b"Unexpected result\n")
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_execution_failure(self):
        result = self.parse(code=2)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_difference_survives_execution_failure(self):
        result = self.parse(
            b"??5??????   /usr/bin/example\n",
            code=2,
        )
        self.assertEqual(result["status"], "REVIEW")
        self.assertFalse(result["complete"])

    def test_truncated_line(self):
        result = self.parse(b"??5??????   /usr/bin/example")
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["modified_files"], 0)

    def test_output_limit(self):
        result = self.parse(b" " * OUTPUT_LIMIT)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_invalid_package(self):
        with self.assertRaises(ValueError):
            parse_dpkg_verification("--all", 0, b"")


class DebianCoverageTests(unittest.TestCase):

    def test_valid_metadata(self):
        output = (
            b"a" * 32 + b"  usr/bin/example\n"
            + b"b" * 32 + b"  usr/share/doc/example\n"
        )
        result = parse_md5_coverage(output)
        self.assertEqual(result["digest_eligible"], 2)
        self.assertEqual(result["digest_algorithm"], "MD5")

    def test_empty_metadata(self):
        self.assertEqual(
            parse_md5_coverage(b"")["digest_eligible"], 0
        )

    def test_invalid_digest(self):
        with self.assertRaises(ValueError):
            parse_md5_coverage(b"invalid  usr/bin/example\n")

    def test_absolute_path(self):
        with self.assertRaises(ValueError):
            parse_md5_coverage(
                b"a" * 32 + b"  /usr/bin/example\n"
            )

    def test_path_traversal(self):
        with self.assertRaises(ValueError):
            parse_md5_coverage(
                b"a" * 32 + b"  ../example\n"
            )

    def test_duplicate_metadata(self):
        line = b"a" * 32 + b"  usr/bin/example\n"

        with self.assertRaises(ValueError):
            parse_md5_coverage(line * 2)


if __name__ == "__main__":
    unittest.main()
