"""Exercise scanner lifecycle with a local Python stand-in, without ClamAV."""
from pathlib import Path
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from zerotamper import malware

STUB = """
import os, sys, signal, time
from pathlib import Path
ready=Path(sys.argv[1])
pid=os.fork()
if pid==0:
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    os.write(1,b'/sample: Test.Signature FOUND\\n')
    ready.write_text(str(os.getpid()))
    time.sleep(8)
    os._exit(0)
while not ready.exists():
    time.sleep(.005)
if sys.argv[2]=='exit':
    os._exit(0)
if sys.argv[2]=='limit':
    os.write(1,b'x'*65536)
time.sleep(8)
"""

def stopped(pid):
    try:
        return Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()[0] in ('Z','X')
    except (FileNotFoundError, ProcessLookupError):
        return True

class Cleanup(unittest.TestCase):
    def exercise(self, mode):
        with tempfile.TemporaryDirectory() as tmp, patch(
            'zerotamper.clamav_freshness.probe_database_freshness',return_value=('fresh','Fresh')
        ), patch.object(malware,'CLAMAV_OUTPUT_LIMIT',4096):
            ready=Path(tmp)/'ready'
            outside = Path(tmp)/'keep'
            outside.write_text('untouched')
            def launch(args, **kwargs):
                self.assertTrue(kwargs.get('start_new_session'))
                options = args[:args.index('--')]
                self.scratch = Path(next(a.split('=', 1)[1] for a in options if a.startswith('--tempdir=')))
                self.assertEqual(self.scratch.stat().st_mode & 0o777, 0o700)
                self.assertIn('--exclude-dir=^' + re.escape(str(self.scratch)) + '/?$', options)
                (self.scratch/'extracted').write_bytes(b'partial')
                (self.scratch/'outside').symlink_to(tmp)
                child=subprocess.Popen([sys.executable,'-c',STUB,str(ready),mode],**kwargs)
                self.leader=child
                return child
            def run():
                return malware.scan_clamav([Path(tmp)],lambda: mode=='cancel' and ready.exists(),
                    lambda _:None,timeout=1.5 if mode=='timeout' else 4,
                    find_executable=lambda _: '/usr/bin/clamscan',trusted_popen=launch)
            if mode=='cancel':
                with self.assertRaises(malware.ScanCancelled) as caught:
                    run()
                alert, = caught.exception.alerts
                self.assertEqual(alert['status'], 'DETECTED')
                self.assertTrue(alert['coverage_incomplete'])
                self.assertIn('Test.Signature', alert['detail'])
                self.assertIn('cancelled', alert['detail'])
            else:
                row=run()
                self.assertEqual(row['status'],'DETECTED')
                self.assertTrue(row['coverage_incomplete'])
                self.assertIn('Test.Signature',row['detail'])
                self.assertIn({'limit':'ceiling','timeout':'time limit','exit':'remained open'}[mode],row['detail'])
            self.assertFalse(self.scratch.exists())
            self.assertEqual(outside.read_text(), 'untouched')
            self.assertIsNotNone(self.leader.returncode)
            pid=int(ready.read_text())
            deadline=time.monotonic()+1
            while not stopped(pid) and time.monotonic()<deadline:
                time.sleep(.01)
            self.assertTrue(stopped(pid),'scanner descendant still running')

    def test_timeout(self): self.exercise('timeout')
    def test_cancel(self): self.exercise('cancel')
    def test_ceiling(self): self.exercise('limit')
    def test_leader_exits_first(self): self.exercise('exit')

    def test_cleanup_failure_preserves_evidence(self):
        from test_rc6_clamav import scan, HIT, SUMMARY
        for data, code, expected in [(SUMMARY, 0, 'REVIEW'), (HIT + SUMMARY, 1, 'DETECTED')]:
            with self.subTest(code=code), tempfile.TemporaryDirectory() as parent:
                private = Path(parent)/'private'
                private.mkdir()
                with patch.object(malware.tempfile, 'mkdtemp', return_value=str(private)), \
                     patch.object(malware.shutil, 'rmtree', side_effect=PermissionError):
                    row = scan(data, code)
                self.assertEqual(row['status'], expected)
                self.assertTrue(row['coverage_incomplete'])
                self.assertIn('temporary cleanup', row['detail'])

    def test_replaced_directory_is_left_alone(self):
        from test_rc6_clamav import SUMMARY
        with tempfile.TemporaryDirectory() as root:
            private = Path(root)/'private'
            private.mkdir()
            def capture(child, output, cancelled, timeout):
                private.rename(Path(root)/'original')
                private.mkdir()
                (private/'keep').touch()
                output.write(SUMMARY)
                return 0, None
            with (patch.object(malware.tempfile, 'mkdtemp', return_value=str(private)),
                  patch.object(malware, '_capture_clamav', capture),
                  patch('zerotamper.clamav_freshness.probe_database_freshness', return_value=('fresh', 'Fresh'))):
                from contextlib import nullcontext
                row = malware.scan_clamav([Path(root)], lambda: False, lambda _: None,
                                          find_executable=lambda _: 'mock', trusted_popen=lambda *a, **k: nullcontext())
            self.assertTrue((private/'keep').exists())
            self.assertEqual(row['status'], 'REVIEW')
            self.assertIn('temporary cleanup', row['detail'])

    def test_launch_failure_removes_private_directory(self):
        def launch(args, **kwargs):
            self.scratch = Path(next(a.split('=', 1)[1] for a in args if a.startswith('--tempdir=')))
            (self.scratch/'leftover').touch()
            raise OSError('launch failed')
        with tempfile.TemporaryDirectory() as root, patch(
            'zerotamper.clamav_freshness.probe_database_freshness', return_value=('fresh', 'Fresh')
        ):
            result = malware.scan_clamav([Path(root)], lambda: False, lambda _: None,
                                         find_executable=lambda _: 'mock', trusted_popen=launch)
            self.assertTrue(result['coverage_incomplete'])
            self.assertFalse(self.scratch.exists())

    def test_shared_group_never_signalled(self):
        with subprocess.Popen([sys.executable,'-c','import time;time.sleep(5)']) as child, \
             patch.object(os,'killpg') as group:
            malware._stop_clamav(child)
            group.assert_not_called()
            self.assertIsNotNone(child.returncode)


class ParentDeath(unittest.TestCase):
    def test_guard_validates_inner_executable(self):
        with (patch.object(malware, '_default_find_executable', return_value='/usr/bin/setpriv'),
              patch.object(malware, 'trusted_argv', side_effect=ValueError),
              patch.object(malware, '_default_trusted_popen') as launch):
            with self.assertRaises(ValueError):
                malware._launch_scanner(['/untrusted/clamscan'])
            launch.assert_not_called()

    def test_without_setpriv(self):
        with (patch.object(malware, '_default_find_executable', return_value=None),
              patch.object(malware, '_default_trusted_popen') as launch):
            malware._launch_scanner(['clamscan'], start_new_session=True)
            launch.assert_called_once_with(['clamscan'], start_new_session=True)

    def test_engine_stops_after_parent_killed(self):
        if not all(malware._default_find_executable(n) for n in ('sleep', 'setpriv')):
            self.skipTest('requires trusted system sleep and setpriv')
        script = """
import subprocess
from zerotamper.malware import _launch_scanner
child = _launch_scanner(['sleep', '10'], start_new_session=True,
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(child.pid, flush=True)
child.wait()
"""
        with subprocess.Popen([sys.executable, '-B', '-c', script], stdout=subprocess.PIPE) as parent:
            try:
                pid = int(parent.stdout.readline())
                for _ in range(200):
                    if Path('/proc', str(pid), 'comm').read_text().strip() == 'sleep':
                        break
                    time.sleep(.01)
                else:
                    self.fail('guard did not exec sleep')
            finally:
                parent.kill()
                parent.wait()
            for _ in range(200):
                if stopped(pid):
                    return
                time.sleep(.01)
            self.fail('scanner survived the parent')
