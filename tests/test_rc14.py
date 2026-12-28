"""RC14 regression checks using isolated inventory and scanner fixtures."""
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch
from zerotamper import malware as m, persistence as p
from zerotamper.dashboard_model import beginner_view, finding_view
from test_rc6_clamav import scan, LIMIT, SUMMARY, HIT
import test_rc13


class Alerts(unittest.TestCase):
    def test_keep_filename(self):
        for sig in (b'Test.Signature', b'Heuristics.Marker'):
            for limit in (LIMIT, LIMIT.replace(b'MaxFileSize', b'MaxRecursion')):
                path = b'/private/' + b'folder/' * 220 + b'evil.bin'
                row = scan(limit + path + b': ' + sig + b' FOUND\n' + SUMMARY, 1)
                for model in (beginner_view,finding_view):
                    line = model(row)['evidence'][0]
                    self.assertIn('evil.bin',line)
                    self.assertIn(sig.decode(),line)
                    self.assertIn('/private/',line)
                    self.assertLess(len(line),800)

    def test_access(self):
        for error in (b'Permission denied', b"Can't open", b'Read error', b''):
            diagnostic = b'/path: '+error+b' ERROR\n' if error else b''
            row = scan(LIMIT+diagnostic+SUMMARY+b'Total errors: 1\n',2)
            for model in (beginner_view,finding_view):
                self.assertEqual('file access or read problems' in model(row)['summary'],bool(error))
                self.assertTrue(row['coverage_incomplete'])

    def test_recursion(self):
        row = scan(LIMIT.replace(b'MaxFileSize', b'MaxRecursion')+SUMMARY,1)
        action = beginner_view(row)['action']
        self.assertIn('inspection depth',action)
        self.assertNotIn('checksum',action)
        self.assertNotIn('file size',action)


class Phases(unittest.TestCase):
    def test_partition(self):
        targets = list(map(Path, ['/tmp','/var/tmp','/home/example','/etc','/usr/bin','/usr/sbin','/usr/lib']))
        groups = m._deep_phases(targets)
        self.assertEqual(groups, [targets[3:6],targets[:2],[targets[2],targets[6]]])
        self.assertCountEqual(sum(groups,[]),targets)
        self.assertEqual(len(m._deep_phases([Path('/scope')/str(i) for i in range(20)])),3)

    def test_carry_forward(self):
        engine = test_rc13.Scheduler()
        groups = [[Path('/etc'),Path('/usr/bin')],[Path('/tmp')],[Path('/home/test')]]
        with patch.object(m,'_deep_phases',return_value=groups):
            row = engine.scan([(b'',-15,m.TIME_LIMIT,30),(SUMMARY,0,None,5),(HIT+SUMMARY,1,None,1)])
        self.assertEqual([t for _,t in engine.calls],[30,30,55])
        self.assertEqual(engine.calls[0][0][-2:],['/etc','/usr/bin'])
        self.assertEqual(row['status'],'DETECTED')
        self.assertTrue(row['coverage_incomplete'])
        self.assertEqual(row['clamav_run']['timed_out_phases'],1)
        self.assertEqual(row['clamav_metrics'],{})


class Index(unittest.TestCase):
    def test_nested(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve()
            noise=root/'a'
            deep=noise/('a'*215)/('b'*215)/('c'*215)/('d'*215)/('e'*240)
            deep.mkdir(parents=True)
            other=root/'z'
            other.mkdir()
            target=other/'entry'
            target.write_text('sample')
            for i in range(328):
                os.mkfifo(deep/('x'*220+str(i)))
            old=p.collect_persistence([noise,other])
            self.assertIn('overflow_gap_ids',old)
            baseline={'persistence_v2':old}
            steady=p.compare_persistence(old,baseline)
            target.unlink()
            row=p.compare_persistence(p.collect_persistence([noise,other]),baseline)
            self.assertEqual(row['status'],'REVIEW')
            for model in (beginner_view,finding_view):
                self.assertIn('not observed: 1',model(row)['summary'])
                self.assertNotIn('not observed: 1',model(steady)['summary'])
