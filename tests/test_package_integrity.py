import unittest

from zerotamper.package_integrity import (
    EVIDENCE_LIMIT,
    OUTPUT_LIMIT,
    parse_rpm_verification,
)


class RPMVerificationTests(unittest.TestCase):

    def parse(self, code=0, output=b"", error=b"", **kwargs):
        return parse_rpm_verification(
            "openssh-server",
            code, output, error, **kwargs
        )

    def test_clean(self):
        result = self.parse()
        self.assertEqual(result["status"], "NO FINDING")
        self.assertTrue(result["complete"])

    def test_digest_mismatch(self):
        result = self.parse(1, b"..5......    /usr/bin/ssh\n")
        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(result["modified_files"], 1)
        self.assertEqual(
            result["evidence"][0]["changed"], ["digest"]
        )

    def test_all_attributes(self):
        result = self.parse(
            1, b"SM5DLUGTP    /usr/bin/example\n"
        )
        self.assertEqual(
            len(result["evidence"][0]["changed"]), 9
        )

    def test_configuration_file(self):
        result = self.parse(
            1, b"..5....T.  c /etc/example.conf\n"
        )
        self.assertEqual(
            result["evidence"][0]["file_type"], "c"
        )
        self.assertEqual(result["status"], "REVIEW")

    def test_real_ssh_permission_output(self):
        result = self.parse(
            1,
            b"..?......  c /usr/etc/ssh/sshd_config\n"
            b"..?......  c /usr/etc/ssh/sshd_config.d/"
            b"40-suse-crypto-policies.conf\n"
        )
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["unverifiable_files"], 2)
        self.assertEqual(result["modified_files"], 0)
        self.assertFalse(result["complete"])

    def test_mixed_difference_and_unavailable(self):
        result = self.parse(
            1, b".M?......    /usr/bin/example\n"
        )
        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(result["modified_files"], 1)
        self.assertEqual(result["unverifiable_files"], 1)
        self.assertFalse(result["complete"])

    def test_missing_file(self):
        result = self.parse(
            1, b"missing     /usr/bin/example\n"
        )
        self.assertEqual(result["missing_files"], 1)
        self.assertEqual(result["status"], "REVIEW")

    def test_missing_configuration_file(self):
        result = self.parse(
            1, b"missing   c /etc/example.conf\n"
        )
        self.assertEqual(result["missing_files"], 1)
        self.assertEqual(
            result["evidence"][0]["file_type"], "c"
        )

    def test_missing_with_access_error(self):
        result = self.parse(
            1, b"missing     /etc/example (Permission denied)\n"
        )
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["missing_files"], 0)
        self.assertEqual(result["unverifiable_files"], 1)

    def test_unknown_output(self):
        result = self.parse(0, b"Unexpected engine output\n")
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertEqual(result["unrecognized_lines"], 1)

    def test_wrong_flag_position(self):
        result = self.parse(1, b"5........    /usr/bin/test\n")
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_engine_failure(self):
        result = self.parse(2)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_exit_one_without_evidence(self):
        result = self.parse(1)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_diagnostics_prevent_clean_result(self):
        result = self.parse(0, error=b"database error\n")
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_incomplete_execution(self):
        result = self.parse(0, incomplete=True)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_known_difference_survives_engine_failure(self):
        result = self.parse(
            2, b"..5......    /usr/bin/test\n"
        )
        self.assertEqual(result["status"], "REVIEW")
        self.assertFalse(result["complete"])

    def test_conflicting_exit_status(self):
        result = self.parse(
            0, b"..5......    /usr/bin/test\n"
        )
        self.assertEqual(result["status"], "REVIEW")
        self.assertFalse(result["complete"])

    def test_control_character_rejected(self):
        result = self.parse(
            1, b"..5......    /usr/bin/\x1btest\n"
        )
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_invalid_utf8(self):
        result = self.parse(
            1, b"..5......    /usr/bin/\xff\n"
        )
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_truncated_line(self):
        result = self.parse(
            1, b"..5......    /usr/bin/test"
        )
        self.assertFalse(result["complete"])

    def test_output_limit(self):
        result = self.parse(0, b" " * OUTPUT_LIMIT)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_evidence_limit(self):
        output = b"".join(
            f"..5......    /usr/bin/test{i}\n".encode()
            for i in range(EVIDENCE_LIMIT + 20)
        )
        result = self.parse(1, output)
        self.assertEqual(
            result["modified_files"], EVIDENCE_LIMIT + 20
        )
        self.assertEqual(
            len(result["evidence"]), EVIDENCE_LIMIT
        )
        self.assertTrue(result["evidence_truncated"])

    def test_partial_record_not_counted(self):
        result = self.parse(
            1, b"..5......    /usr/bin/partial"
        )
        self.assertEqual(result["modified_files"], 0)
        self.assertEqual(result["status"], "NOT CHECKED")

    def test_mixed_evidence_not_double_counted(self):
        output = b"".join(
            f".M?......    /usr/bin/test{i}".encode() + bytes([10])
            for i in range(EVIDENCE_LIMIT)
        )
        result = self.parse(1, output)
        self.assertEqual(
            len(result["evidence"]), EVIDENCE_LIMIT
        )
        self.assertFalse(result["evidence_truncated"])

    def test_invalid_package_names(self):
        for name in ("--all", "../rpm", "", "rpm;test"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    parse_rpm_verification(name, 0, b"")


if __name__ == "__main__":
    unittest.main()
