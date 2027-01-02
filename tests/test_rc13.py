"""RC13 scheduling and bounded startup comparison tests. No live system scan."""
import contextlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from zerotamper import malware as m, persistence as p
from zerotamper.dashboard_model import beginner_view
from test_rc6_clamav import SUMMARY, HIT, LIMIT


class StartupBudget(unittest.TestCase):
    def test_actual_index_exhaustion(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            noise = root / 'a'
            watch = root / 'b'
            noise.mkdir()
            watch.mkdir()
            file = watch / 'entry'
            file.write_text('sample')
            for i in range(1200):
                os.mkfifo(noise / ('x'*234 + str(i)))
            def collect():
                return p.collect_persistence([noise, watch])
            old = collect()
            self.assertIn('overflow_gap_ids',old)
            self.assertNotIn('overflow_gaps', old)
            baseline = {'persistence_v2':old}
            self.assertEqual(p.compare_persistence(old, baseline)['status'], 'NOT CHECKED')
            file.unlink()
            row = p.compare_persistence(collect(), baseline)
            self.assertEqual(row['status'], 'REVIEW')
            self.assertIn('outside recorded coverage gaps',row['detail'])
            self.assertIn('compact index',beginner_view(row)['summary'])
            self.assertIn(str(file), row['detail'])


class Scheduler(unittest.TestCase):
    def scan(self, events, mode='Deep', stop=None):
        self.calls = []
        now = [0]
        targets = [Path('/scope') / str(i) for i in range(len(events))]
        def launch(args, **kwargs):
            return contextlib.nullcontext(args)
        def capture(args, out, cancel, timeout):
            data, code, problem, elapsed = events[len(self.calls)]
            self.calls.append((args, timeout))
            now[0] += elapsed
            out.write(data)
            return code, problem
        with (patch.object(m, '_capture_clamav', capture),
              patch('zerotamper.clamav_freshness.probe_database_freshness',return_value=('fresh','fresh')),
              patch.object(m.Path,'read_text',return_value='1 0 0:1 / / rw - ext4 /dev/mock rw'),
              patch.object(m.time,'monotonic',side_effect=lambda: now[0])):
            return m.scan_clamav(targets,lambda:len(self.calls)==stop,lambda _:None,
                timeout=90,mode=mode,find_executable=lambda _:'mock',trusted_popen=launch)

    def test_reallocate(self):
        r = self.scan([(SUMMARY,0,None,10)]*3)
        self.assertEqual([n for a,n in self.calls],[30,40,70])
        self.assertEqual(r['clamav_metrics']['Scanned files'],12)
        self.assertEqual(r['status'],'NO FINDING')
        for i,(args,n) in enumerate(self.calls):
            self.assertEqual(args[args.index('--')+1:],[f'/scope/{i}'])
            self.assertIn('--cross-fs=no',args)

    def test_first_timeout_then_detection(self):
        r = self.scan([(b'partial',-15,m.TIME_LIMIT,45),(HIT+SUMMARY,1,None,1)])
        self.assertEqual(r['status'],'DETECTED')
        self.assertTrue(r['coverage_incomplete'])
        self.assertEqual(r['clamav_run']['timed_out_phases'],1)
        self.assertEqual(r['clamav_metrics'],{})
        self.assertIn('Test.Signature',r['detail'])
        self.assertIn('time limit',beginner_view(r)['summary'])

    def test_timeout_no_clean(self):
        r = self.scan([(b'',-15,m.TIME_LIMIT,45),(SUMMARY,0,None,1)])
        self.assertEqual(r['status'],'NOT CHECKED')
        self.assertEqual(len(self.calls),2)

    def test_global_deadline(self):
        r = self.scan([(HIT,-15,m.TIME_LIMIT,91),(SUMMARY,0,None,1)])
        self.assertEqual(len(self.calls),1)
        self.assertEqual(r['status'],'DETECTED')
        self.assertEqual(r['clamav_run']['unstarted_phases'],1)

    def test_cancel_retains_detection(self):
        with self.assertRaises(m.ScanCancelled) as caught:
            self.scan([(HIT+SUMMARY,1,None,1),(SUMMARY,0,None,1)],stop=1)
        self.assertEqual(caught.exception.alerts[0]['status'],'DETECTED')
        self.assertEqual(len(self.calls),1)

    def test_missing_summary(self):
        r = self.scan([(b'',0,None,0),(SUMMARY,0,None,1)])
        self.assertTrue(r['coverage_incomplete'])
        self.assertEqual(r['status'],'NOT CHECKED')

    def test_shared_output_limit(self):
        with patch.object(m,'CLAMAV_OUTPUT_LIMIT',len(SUMMARY)*2):
            r = self.scan([(SUMMARY,0,None,1)]*3)
        self.assertEqual(len(self.calls),2)
        self.assertEqual(r['clamav_run']['outcome'],'output_limit')
        self.assertTrue(r['coverage_incomplete'])

    def test_error_and_limit(self):
        r = self.scan([(LIMIT+SUMMARY+b'Total errors: 1\n',2,None,1),(SUMMARY,0,None,1)])
        self.assertEqual(r['clamav_metrics']['Total errors'],1)
        self.assertEqual(r['clamav_run']['phase_errors'], {'1 of 2 · Other locations': 1})
        self.assertIn('Reported scanner errors in phase 1 of 2 · Other locations: 1', r['detail'])
        self.assertEqual(r['status'],'REVIEW')
        self.assertTrue(r['coverage_incomplete'])

    def test_quick_and_custom_unchanged(self):
        for mode in ('Quick','Custom'):
            self.scan([(SUMMARY,0,None,1)]*2, mode)
            self.assertEqual(len(self.calls),1)
            self.assertEqual(self.calls[0][1],90)

    def test_subprocess_timeout_continues(self):
        import subprocess
        import sys
        def launch(args, **kw):
            command = ('import time; time.sleep(15)' if args[-1]=='/scope/slow'
                       else 'import sys; sys.stdout.buffer.write('+repr(HIT+SUMMARY)+'); sys.exit(1)')
            return subprocess.Popen([sys.executable,'-I','-c',command], **kw)
        with (patch('zerotamper.clamav_freshness.probe_database_freshness',return_value=('fresh','fresh')),
              patch.object(m.Path,'read_text',return_value='1 0 0:1 / / rw - ext4 /dev/mock rw')):
            r = m.scan_clamav([Path('/scope/slow'),Path('/scope/second')],lambda:False,lambda _:None,
                timeout=4,mode='Deep',find_executable=lambda _:'mock',trusted_popen=launch)
        self.assertEqual(r['status'],'DETECTED')
        self.assertEqual(r['clamav_run']['timed_out_phases'],1)
        self.assertEqual(r['clamav_run']['phase_exit_codes'][-1],1)
        self.assertIn('Test.Signature',r['detail'])
