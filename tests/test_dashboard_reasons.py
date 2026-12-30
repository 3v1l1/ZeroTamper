import subprocess
import sys
import unittest
from unittest.mock import patch
from zerotamper import malware
from zerotamper.dashboard_reasons import coverage_summary, result_label


def item(name,detail,status="NOT CHECKED"):
    return dict(name=name,status=status,detail=detail)


class Reasons(unittest.TestCase):
    def test_baseline(self):
        r=item("Device identity","No trusted baseline selected. Load a trusted copy.")
        self.assertEqual(result_label(r,""),"Needs baseline")
        self.assertEqual(r["status"],"NOT CHECKED")

    def test_baseline_rejected(self):
        self.assertEqual(result_label(item("Baseline signature","A baseline was rejected","REVIEW"),"Review needed"),"Review needed")

    def test_unreadable(self):
        self.assertEqual(result_label(item("Device identity","Machine ID could not be read."),""),"Not checked")

    def test_admin(self):
        self.assertEqual(result_label(item("Administrator protected integrity","No administrator-authorized inventory collected."),""),"Audit required")

    def test_pending_audit(self):
        self.assertEqual(result_label(item("Lynis security audit","Not run."),""),"Audit required")

    def test_audit_error(self):
        self.assertEqual(result_label(item("AIDE file integrity","Audit failed."),""),"Not checked")

    def test_deep(self):
        self.assertEqual(result_label(item("Package integrity","Package integrity verification is included in Deep Scan only."),""),"Deep Scan only")

    def test_partial(self):
        self.assertEqual(result_label(item("Cryptocurrency mining indicators","Partial process check. Matches: 0"),""),"Partial check")

    def test_startup(self):
        self.assertEqual(result_label(item("Mining startup indicators","Files examined: 3. Matches: 0."),""),"Partial check")
        self.assertEqual(result_label(item("Mining startup indicators","Files examined: 0. Matches: 0."),""),"Not checked")

    def test_breakdown(self):
        rows=[item("Enabled services","No trusted baseline selected."),item("Other","Unavailable"),
              item("Lynis security audit","Not run."),item("Other","OK","INFO")]
        self.assertEqual(coverage_summary(rows),"1 needs a baseline  ·  1 requires Audit  ·  1 other")
        self.assertEqual(coverage_summary([]),"")

    def test_scope_text_not_used(self):
        r=item("ClamAV malware scan","Scan summary\nScope:\nReview needed. Stale signatures.","REVIEW")
        self.assertEqual(result_label(r,"Review needed"),"Review needed")

    def run_scan(self,level,hit=False):
        def launch(args,**kwargs):
            output="/fixture: Win.Test.EICAR_HDB-1 FOUND\n----------- SCAN SUMMARY -----------\nScanned files: 1\nInfected files: 1" if hit else "----------- SCAN SUMMARY -----------\nScanned files: 1\nInfected files: 0"
            return subprocess.Popen([sys.executable,"-c",f"print({output!r}); raise SystemExit({int(hit)})"],**kwargs)
        with patch("zerotamper.clamav_freshness.probe_database_freshness",return_value=(level,"test database")):
            from pathlib import Path
            return malware.scan_clamav([Path("/tmp/test")],lambda:False,lambda _:None,
                        find_executable=lambda _: "/usr/bin/clamscan",trusted_popen=launch)

    def test_freshness_reasons(self):
        for level in ("aging","stale","unverified"):
            r=self.run_scan(level)
            self.assertEqual(r["status"],"REVIEW")
            self.assertEqual(result_label(r,""),level.capitalize()+" signatures")
            self.assertIn("Infected files: 0",r["detail"])

    def test_real_alert_priority(self):
        r=self.run_scan("aging",True)
        self.assertEqual(r["status"],"DETECTED")
        self.assertEqual(result_label(r,"Detection"),"Detection")

    def test_fresh(self):
        self.assertEqual(self.run_scan("fresh")["status"],"NO FINDING")
