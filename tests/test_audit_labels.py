"""Dashboard labels for worker placeholders and other unavailable checks."""
import unittest
from zerotamper.dashboard_reasons import coverage_summary, result_label

def row(name, detail, status="NOT CHECKED"):
    return dict(name=name,detail=detail,status=status)

def defaults():
    return [
        row("Lynis security audit","No audit run or imported for this report. Use Audit to run Lynis or import a report."),
        row("AIDE file integrity","No AIDE check run or imported for this report. Use Audit to check against a separately initialized reference database or import JSON."),
        row("Rootkit screening","Run optional chkrootkit screening from Audit."),
        row("Administrator protected integrity","Optional administrator-authorized check. Run Protected Integrity from Audit."),
    ]


class AuditLabels(unittest.TestCase):
    def test_worker_defaults(self):
        self.assertEqual([result_label(x,"") for x in defaults()],["Audit required"]*4)

    def test_rollup(self):
        rows=defaults()+[row("GPU activity","No device available.")]
        self.assertEqual(coverage_summary(rows),"4 require Audit  ·  1 other (GPU activity)")
        self.assertTrue(all(x["status"]=="NOT CHECKED" for x in rows))

    def test_failed_attempt(self):
        for r in defaults():
            r["detail"]+="\nAuthorization failed."
            self.assertEqual(result_label(r,""),"Not checked")

    def test_no_override(self):
        for status in ("REVIEW","DETECTED","INFO","NO FINDING","NO CHANGE"):
            rows=defaults()
            for r in rows:
                r["status"]=status
                self.assertEqual(result_label(r,"original"),"original")
            self.assertEqual(coverage_summary(rows),"")

    def test_unmatched_name(self):
        r=defaults()[0]
        r["name"]="AIDE file integrity"
        self.assertEqual(result_label(r,""),"Not checked")

    def test_name_only(self):
        summary=coverage_summary([row("Recent recorded logins","sensitive"),row("<b>secret</b>","private")])
        self.assertIn("Recent recorded logins",summary)
        for value in ("sensitive","private","secret"):
            self.assertNotIn(value,summary)

    def test_limit(self):
        rows=defaults()
        for r in rows:
            r["detail"]="Unavailable"
        self.assertIn("4 other",coverage_summary(rows))
        self.assertIn("+1 more",coverage_summary(rows))

    def test_thirteen(self):
        rows=defaults()+[row("Connected USB devices","Unknown")]
        rows += [row(x,"No trusted baseline selected.") for x in (
            "Device identity","Protected file integrity","Enabled services","Startup persistence inventory","Baseline signature")]
        rows += [row("Package integrity","Package integrity verification is included in Deep Scan only."),
                 row("Cryptocurrency mining indicators","Partial process check. Summary"),
                 row("Mining startup indicators","Files examined: 8. Matches: 0.")]
        self.assertEqual(coverage_summary(rows),"5 need a baseline  ·  1 Deep Scan only  ·  4 require Audit  ·  2 partial  ·  1 other (Connected USB devices)")

    def test_pending_instructions(self):
        from zerotamper.dashboard_reasons import prepare_audit_rows
        rows=defaults()
        prepare_audit_rows(rows)
        for r,tool in zip(rows,("Lynis","AIDE","chkrootkit","Protected Integrity")):
            if tool in ("Lynis", "AIDE"):
                self.assertIn("Open Audit to import", r["detail"])
            else:
                self.assertIn("disabled", r["detail"])
                self.assertNotIn("Open Audit", r["detail"])
            self.assertIn(tool,r["detail"])
            self.assertNotIn("optional",r["detail"].lower())
            self.assertEqual(r["status"],"NOT CHECKED")
        self.assertEqual(coverage_summary(rows),"2 require Audit  ·  2 disabled")

    def test_repeat(self):
        from zerotamper.dashboard_reasons import prepare_audit_rows
        rows=defaults()
        prepare_audit_rows(rows)
        snapshot=[r.copy() for r in rows]
        prepare_audit_rows(rows)
        self.assertEqual(rows,snapshot)

    def test_attempt_explanations(self):
        from zerotamper.dashboard_reasons import prepare_audit_rows
        for detail in ("Not run. Authorization failed.","Not run because cancelled.","No AIDE report loaded. Invalid file."):
            rows=[row(r["name"],detail) for r in defaults()]
            prepare_audit_rows(rows)
            for r in rows:
                self.assertEqual(r["detail"],detail)
                self.assertEqual(result_label(r,""),"Not checked")

    def test_preserve_evidence(self):
        from zerotamper.dashboard_reasons import prepare_audit_rows
        for status in ("DETECTED","REVIEW","NO CHANGE","INFO","NO FINDING"):
            rows=defaults()
            for r in rows:
                r["status"]=status
            snapshot=[r.copy() for r in rows]
            prepare_audit_rows(rows)
            self.assertEqual(rows,snapshot)
