"""Exercise scanner lifecycle with a local Python stand-in, without ClamAV."""
from pathlib import Path
import os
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
            def launch(args, **kwargs):
                self.assertTrue(kwargs.get('start_new_session'))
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

    def test_shared_group_never_signalled(self):
        with subprocess.Popen([sys.executable,'-c','import time;time.sleep(5)']) as child, \
             patch.object(os,'killpg') as group:
            malware._stop_clamav(child)
            group.assert_not_called()
            self.assertIsNotNone(child.returncode)
