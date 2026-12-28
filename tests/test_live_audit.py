import importlib.machinery
import importlib.util
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper.live_audit import rootkit_row, run_audit

loader=importlib.machinery.SourceFileLoader('audit_helper',str(Path(__file__).resolve().parents[1]/'admin/zerotamper-audit-helper'))
spec=importlib.util.spec_from_loader(loader.name,loader)
helper=importlib.util.module_from_spec(spec); loader.exec_module(helper)

@patch("zerotamper.live_audit.LIVE_AUDITS_ENABLED", True)
class LiveAuditTests(unittest.TestCase):
    def test_unknown_engine(self):
        with self.assertRaises(ValueError): run_audit('shell')
        with self.assertRaises(ValueError): helper.commands('shell',Path('/tmp'))
    def test_missing_helper(self):
        with patch('zerotamper.live_audit.helper_ready',return_value=False):
            with self.assertRaisesRegex(ValueError,'missing or unsafe'): run_audit('lynis')
    def test_cancel_before_launch(self):
        with patch('zerotamper.live_audit.helper_ready',return_value=True):
            with self.assertRaisesRegex(ValueError,'cancelled'): run_audit('lynis',lambda:True)
    def test_fixed_commands(self):
        with patch.object(helper,'executable',side_effect=lambda x:'/usr/bin/'+x), patch.object(helper,'trusted'):
            self.assertEqual(helper.commands('chkrootkit',Path('/run/private')),['/usr/bin/chkrootkit','-n','-p',helper.PATH])
            self.assertEqual(helper.commands('aide',Path('/run/private')),['/usr/bin/aide','--config=/etc/zerotamper-aide.conf','--check'])
            self.assertIn('/run/private/report.dat',helper.commands('lynis',Path('/run/private')))
    def test_rootkit_indicators(self):
        row=rootkit_row({'report':'Checking x... not infected\nChecking y... INFECTED\nWARNING: unusual path'})
        self.assertEqual(row['status'],'REVIEW'); self.assertEqual(row['rootkit']['indicator_count'],2)
    def test_rootkit_no_clear_verdict(self):
        row=rootkit_row({'report':'Checking x... not infected\nChecking y... not tested'})
        self.assertEqual(row['status'],'NOT CHECKED'); self.assertEqual(row['rootkit']['indicator_count'],0)
    def test_bounded_read(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'r'; p.write_text('abc'); self.assertEqual(helper.read_bounded(p),'abc')
            q=Path(d)/'link'; q.symlink_to(p)
            with self.assertRaises(OSError): helper.read_bounded(q)
            with patch.object(helper,'LIMIT',2):
                with self.assertRaises(ValueError): helper.read_bounded(p)

if __name__=='__main__': unittest.main()
