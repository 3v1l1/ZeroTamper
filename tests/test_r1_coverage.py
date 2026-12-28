"""Synthetic ClamAV results, including alerts from unfinished scans."""
import json
import unittest
from unittest.mock import patch
from zerotamper import malware
from zerotamper.dashboard_reasons import result_label


def scan(output, code=1, failure=None):
    def capture(child, stream, cancelled, timeout):
        stream.write(output)
        return code, failure
    with patch("zerotamper.clamav_freshness.probe_database_freshness",return_value=("fresh","Fresh")), \
         patch.object(malware,"_capture_clamav",side_effect=capture), patch("subprocess.Popen") as launch:
        return malware.scan_clamav(["/sample"],lambda:False,lambda _:None,
            find_executable=lambda _: "/usr/bin/clamscan", trusted_popen=launch)

class Coverage(unittest.TestCase):
    def check(self, output, status, label, **kwargs):
        row=scan(output, **kwargs)
        self.assertEqual(row["status"],status)
        self.assertIs(json.loads(json.dumps(row))["coverage_incomplete"],True)
        self.assertIn("SCAN COVERAGE: INCOMPLETE",row["detail"])
        self.assertEqual(result_label(row,""),label)

    def test_timeout(self):
        self.check(b"/sample: Test.Signature FOUND\n","DETECTED","Detection • incomplete",code=None,failure="timeout")

    def test_heuristic_error(self):
        self.check(b"/sample: Heuristics.Encrypted.Zip FOUND\nTotal errors: 1\n","REVIEW","Review • incomplete")

    def test_limit(self):
        self.check(b"/sample: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n","REVIEW","Review • incomplete")

    def test_complete_hit(self):
        row=scan(b"/sample: Test.Signature FOUND\nScanned files: 1\nInfected files: 1\n")
        self.assertIs(row["coverage_incomplete"],False)
        self.assertEqual(result_label(row,"Detection"),"Detection")

    def test_no_engine(self):
        row=malware.scan_clamav([],lambda:False,lambda _:None,find_executable=lambda _:None)
        self.assertEqual(row["status"],"NOT CHECKED")
        self.assertIs(row["coverage_incomplete"],True)

    def test_untrusted_text(self):
        row=dict(name="ClamAV malware scan",status="REVIEW",detail="SCAN COVERAGE: INCOMPLETE")
        self.assertEqual(result_label(row,"Review"),"Review")
