import unittest

from zerotamper.live_audit import rootkit_row


class RootkitParserTests(unittest.TestCase):

    def parse(self, report, stderr=""):
        return rootkit_row({
            "report": report,
            "stderr": stderr,
            "returncode": 0
        })

    def test_routine_headings_not_indicators(self):
        for heading in (
            "Searching for suspicious files and dirs...",
            "Searching for suspicious files and dirs, it may take a while...",
        ):
            with self.subTest(heading=heading):
                row = self.parse(heading)
                self.assertEqual(
                    row["rootkit"]["indicator_count"], 0
                )

    def test_negative_findings(self):
        row = self.parse(
            "Checking ls... not infected\n"
            "No suspicious files found"
        )
        self.assertEqual(
            row["rootkit"]["indicator_count"], 0
        )
        self.assertEqual(row["status"], "INFO")

    def test_mixed_negative_and_warning(self):
        row = self.parse(
            "Checking ls... not infected; WARNING: unusual path"
        )
        self.assertEqual(
            row["rootkit"]["indicator_count"], 1
        )

    def test_positive_indicators_preserved(self):
        row = self.parse(
            "Checking binary... INFECTED\n"
            "WARNING: unexpected file\n"
            "Suspicious directory detected"
        )
        self.assertEqual(
            row["rootkit"]["indicator_count"], 3
        )
        self.assertEqual(row["status"], "REVIEW")

    def test_skipped_checks_reported(self):
        row = self.parse(
            "Checking a... not tested\n"
            "Checking b... skipped\n"
            "Checking c... not supported\n"
            "Checking d... unable to test"
        )
        self.assertIn(
            "Reported skipped or unsupported check lines: 4",
            row["detail"]
        )
        self.assertIn(
            "SCAN COVERAGE: INCOMPLETE",
            row["detail"]
        )

    def test_long_line_truncation(self):
        row = self.parse("x" * 1600 + " INFECTED")

        self.assertTrue(
            row["rootkit"]["output_truncated"]
        )
        self.assertEqual(
            row["rootkit"]["indicator_count"], 1
        )
        self.assertLessEqual(
            len(row["rootkit"]["output"]), 1500
        )

    def test_total_output_truncation(self):
        row = self.parse(("x" * 1000 + "\n") * 300)

        self.assertTrue(
            row["rootkit"]["output_truncated"]
        )
        self.assertLessEqual(
            len(row["rootkit"]["output"]), 250000
        )

    def test_partial_engine_result_requires_review(self):
        row = rootkit_row({
            "report": "Checking binary... INFECTED",
            "stderr": "Permission denied",
            "returncode": 2
        })

        self.assertEqual(row["status"], "REVIEW")
        self.assertEqual(row["rootkit"]["indicator_count"], 1)
        self.assertIn("Engine exit code: 2", row["detail"])
        self.assertIn("Partial evidence retained", row["detail"])
        self.assertIn("SCAN COVERAGE: INCOMPLETE", row["detail"])

    def test_failed_engine_without_indicators(self):
        row = rootkit_row({
            "report": "Checking binary... not infected",
            "returncode": 2
        })

        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertEqual(row["rootkit"]["indicator_count"], 0)
        self.assertIn("SCAN COVERAGE: INCOMPLETE", row["detail"])

    def test_engine_diagnostics_preserved(self):
        row = self.parse(
            "Checking ls... not infected",
            stderr="Permission denied"
        )
        self.assertIn("ENGINE DIAGNOSTICS", row["detail"])
        self.assertIn("Permission denied", row["detail"])
        self.assertEqual(row["status"], "NOT CHECKED")


if __name__ == "__main__":
    unittest.main()
