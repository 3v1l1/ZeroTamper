import unittest
import tempfile
from pathlib import Path
from zerotamper.scanner import digest, compare, load_baseline

class ScannerTests(unittest.TestCase):
    def test_hash(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)/'file'
            self.assertEqual(digest(p),'absent')
            p.write_text('before'); old = digest(p)
            p.write_text('after'); self.assertNotEqual(old,digest(p))
            link=Path(d)/'link'; link.symlink_to(p)
            self.assertEqual(digest(link),'unavailable')
    def test_compare(self):
        a={'identity':'abc','files':{'x':'old'},'enabled_services':['a']}
        b={'identity':'abc','files':{'x':'new'},'enabled_services':['a','b']}
        self.assertEqual([r['status'] for r in compare(b,a)],['NO CHANGE','REVIEW','REVIEW'])
        self.assertEqual([r['status'] for r in compare(a,None)],['NOT CHECKED']*3)
    def test_incomplete(self):
        a={'identity':'absent','files':{'x':'unavailable'},'enabled_services':None}
        self.assertEqual([r['status'] for r in compare(a,a)],['NOT CHECKED']*3)
    def test_reject_bad_baseline(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'baseline.json'; p.write_text('{}')
            with self.assertRaises(ValueError): load_baseline(p)

if __name__=='__main__': unittest.main()
