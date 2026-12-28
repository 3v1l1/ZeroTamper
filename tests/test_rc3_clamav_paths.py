"""Keep ClamAV FOUND record data separate from scanner diagnostics."""
import unittest
from test_r1_coverage import scan
from zerotamper.dashboard_reasons import result_label


class ClamAVPaths(unittest.TestCase):
    def check(self, output, incomplete=False, status="DETECTED", **kwargs):
        row = scan(output, **kwargs)
        self.assertEqual(row["status"], status)
        self.assertIs(row["coverage_incomplete"], incomplete)
        self.assertEqual("SCAN COVERAGE: INCOMPLETE" in row["detail"], incomplete)
        return row

    def test_error_in_parent(self):
        row = self.check(b"/tmp/errors/report: Test.Signature FOUND\nTotal errors: 0\n")
        self.assertEqual(result_label(row, "Detection"), "Detection")

    def test_warning_in_filename(self):
        self.check(b"/home/user/WARNING.txt: Test.Signature FOUND\r\n")

    def test_colon_in_path(self):
        self.check(b"/tmp/warning: error: Test.Signature FOUND\n")

    def test_signature_label(self):
        self.check(b"/tmp/file: Test.Error.Warning FOUND\n")

    def test_heuristic(self):
        self.check(b"/tmp/error: Heuristics.Encrypted.Zip FOUND\n", status="REVIEW")

    def test_limit_still_incomplete(self):
        self.check(b"/warning: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n", True, "REVIEW")

    def test_separate_diagnostics(self):
        hit = b"/error.log: Test.Signature FOUND\n"
        for diagnostic in (b"ERROR: Access denied\n", b"WARNING: data unavailable\n",
                           b"Total errors: 2\n", b"/other: permission denied ERROR\n"):
            for data in (hit + diagnostic, diagnostic + hit):
                with self.subTest(output=data):
                    self.check(data, True)

    def test_explicit_diagnostic_prefix(self):
        self.check(b"LibClamAV Warning: example: Test.Signature FOUND\n", True)

    def test_interrupted(self):
        self.check(b"/warning: Test.Signature FOUND\n", True, code=None, failure="timeout")

    def test_malformed_record(self):
        self.check(b"/ok: Test.Signature FOUND\nwarning FOUND\n", True)
