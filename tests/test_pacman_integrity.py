import unittest

from zerotamper.pacman_integrity import (
    parse_pacman_verification,
)
from zerotamper.package_integrity import (
    OUTPUT_LIMIT,
    EVIDENCE_LIMIT,
)


class PacmanVerificationTests(unittest.TestCase):

    def parse(self, code=0, out=b"", err=b"", **kwargs):
        return parse_pacman_verification(
            "sudo", code, out, err, **kwargs
        )

    def test_clean(self):
        result = self.parse(
            out=b"sudo: 100 total files, 0 altered files\n"
        )
        self.assertEqual(result["status"], "NO FINDING")
        self.assertTrue(result["complete"])
        self.assertEqual(result["reported_total_files"], 100)
        self.assertIsNone(result["coverage"])

    def test_checksum_difference(self):
        result = self.parse(
            1,
            b"sudo: 100 total files, 1 altered file\n",
            b"warning: sudo: /usr/bin/sudo "
            b"(SHA256 checksum mismatch)\n",
        )

        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(result["modified_files"], 1)

    def test_same_file_not_double_counted(self):
        result = self.parse(
            1,
            b"sudo: 100 total files, 1 altered file\n",
            b"warning: sudo: /usr/bin/sudo (Size mismatch)\n"
            b"warning: sudo: /usr/bin/sudo "
            b"(SHA256 checksum mismatch)\n",
        )

        self.assertEqual(result["modified_files"], 1)
        self.assertEqual(
            result["evidence"][0]["changed"],
            ["size", "sha256"]
        )

    def test_backup_file_difference(self):
        result = self.parse(
            0,
            b"backup file: sudo: /etc/sudoers "
            b"(SHA256 checksum mismatch)\n"
            b"sudo: 100 total files, 0 altered files\n",
        )

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["modified_files"], 0)
        self.assertEqual(result["configuration_files"], 1)
        self.assertEqual(
            result["evidence"][0]["file_type"], "backup"
        )

    def test_missing_file(self):
        result = self.parse(
            1,
            b"sudo: 100 total files, 1 altered file\n",
            b"warning: sudo: /usr/bin/sudo "
            b"(No such file or directory)\n",
        )

        self.assertEqual(result["missing_files"], 1)
        self.assertEqual(result["status"], "REVIEW")

    def test_unreadable_file(self):
        result = self.parse(
            1,
            b"sudo: 100 total files, 1 altered file\n",
            b"warning: sudo: /etc/sudoers "
            b"(failed to calculate SHA256 checksum)\n",
        )

        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["modified_files"], 0)
        self.assertEqual(result["unverifiable_files"], 1)

    def test_missing_summary(self):
        result = self.parse()
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_empty_scope(self):
        result = self.parse(
            out=b"sudo: 0 total files, 0 altered files\n"
        )
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_unknown_warning(self):
        result = self.parse(
            0,
            b"sudo: 100 total files, 0 altered files\n",
            b"warning: unexpected database problem\n",
        )
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_unexplained_alterations(self):
        result = self.parse(
            1,
            b"sudo: 100 total files, 3 altered files\n",
        )
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_known_difference_survives_engine_failure(self):
        result = self.parse(
            2,
            err=b"warning: sudo: /usr/bin/sudo "
                b"(Size mismatch)\n",
            incomplete=True,
        )
        self.assertEqual(result["status"], "REVIEW")
        self.assertFalse(result["complete"])

    def test_wrong_package(self):
        result = self.parse(
            out=b"other: 100 total files, 0 altered files\n"
        )
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_truncated_evidence(self):
        result = self.parse(
            err=b"warning: sudo: /usr/bin/sudo (Size mismatch)"
        )
        self.assertEqual(result["modified_files"], 0)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_output_limit(self):
        result = self.parse(out=b" " * OUTPUT_LIMIT)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_evidence_limit(self):
        count = EVIDENCE_LIMIT + 20

        warnings = b"".join(
            f"warning: sudo: /usr/bin/test{i} "
            f"(Size mismatch)\n".encode()
            for i in range(count)
        )

        result = self.parse(
            1,
            f"sudo: 200 total files, {count} altered files\n".encode(),
            warnings,
        )

        self.assertEqual(result["modified_files"], count)
        self.assertEqual(len(result["evidence"]), EVIDENCE_LIMIT)
        self.assertTrue(result["evidence_truncated"])

    def test_invalid_package(self):
        with self.assertRaises(ValueError):
            parse_pacman_verification("--all", 0, b"")


if __name__ == "__main__":
    unittest.main()
