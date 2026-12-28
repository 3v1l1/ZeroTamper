"""Vault input handling and isolated archive process lifecycle."""
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from zerotamper import vault_crypto as v

class VaultCleanup(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.src=self.root/'input'
        self.src.write_bytes(b'abc')
        self.out=self.root/'out'

    def test_digest(self):
        self.assertEqual(v.checksum_file(self.src)[0],
            'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad')

    def test_symlink(self):
        link=self.root/'link'
        link.symlink_to(self.src)
        with patch.object(v,'trusted_run') as tool:
            for call in (lambda:v.checksum_file(link),lambda:v.native_identity(link),
                         lambda:v.age_output([],self.out,source=link),
                         lambda:v.vault_crypt([],self.out,source=link)):
                with self.assertRaises(ValueError):
                    call()
                self.assertFalse(self.out.exists())
            tool.assert_not_called()

    def test_fifo(self):
        fifo=self.root/'fifo'
        os.mkfifo(fifo)
        with self.assertRaises(ValueError),v._regular_input(fifo):
            self.fail()

    def test_swap(self):
        original=os.open
        def swap(path,flags):
            self.assertTrue(flags & os.O_NOFOLLOW)
            self.assertTrue(flags & os.O_NONBLOCK)
            path.rename(self.root/'old')
            path.write_bytes(b'different')
            return original(path,flags)
        with patch.object(os,'open',side_effect=swap),self.assertRaises(ValueError):
            v.checksum_file(self.src)

    def test_identity_handle(self):
        sample=b'AGE-SECRET-KEY-1'+b'A'*58+b'\n'
        self.src.write_bytes(sample)
        self.src.chmod(0o600)
        def derive(args,**kwargs):
            self.src.rename(self.root/'previous')
            self.src.write_bytes(b'replacement')
            self.assertEqual(Path(args[-1]).read_bytes(),sample)
            self.assertEqual(args[-1],'/proc/self/fd/'+str(kwargs['pass_fds'][0]))
            return subprocess.CompletedProcess(args,0,stdout=b'age1'+b'a'*58)
        with patch.object(v,'age_command',return_value='age-keygen'),patch.object(v,'trusted_run',side_effect=derive):
            self.assertEqual(v.age_public(self.src),'age1'+'a'*58)

    def test_identity_mode(self):
        self.src.chmod(0o644)
        with self.assertRaises(ValueError):
            v.native_identity(self.src)

    def test_timeout(self):
        with subprocess.Popen([sys.executable,'-c','import time;time.sleep(5)'],start_new_session=True) as p:
            try:
                with self.assertRaises(TimeoutError):
                    v._finish_archive(p,timeout=0)
            finally:
                v._stop_archive(p)
            self.assertIsNotNone(p.returncode)

    def test_no_shared_group_signal(self):
        with subprocess.Popen([sys.executable,'-c','import time;time.sleep(5)']) as p, patch.object(os,'killpg') as kill:
            v._stop_archive(p)
            kill.assert_not_called()

    def test_compressor_cleanup(self):
        code="""import os,signal,time
if os.fork()==0:
    signal.signal(signal.SIGTERM,signal.SIG_IGN)
    print(os.getpid(),flush=True)
    time.sleep(8)
else:
    os._exit(2)
"""
        with subprocess.Popen([sys.executable,'-c',code],stdout=subprocess.PIPE,start_new_session=True) as p:
            try:
                pid=int(p.stdout.readline())
                with self.assertRaises(RuntimeError):
                    v._finish_archive(p)
            finally:
                v._stop_archive(p)
            self.assertEqual(p.returncode,2)
            for _ in range(100):
                try:
                    if Path('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()[0] in ('Z','X'):
                        return
                except (FileNotFoundError,ProcessLookupError):
                    return
                time.sleep(.01)
            self.fail('compressor still running')

    def test_age_failure(self):
        folder=self.root/'folder'
        folder.mkdir()
        (folder/'data').write_bytes(b'example')
        def launch(args,**kw):
            self.assertTrue(kw['start_new_session'])
            self.proc=subprocess.Popen([sys.executable,'-c','import time;time.sleep(6)'],**kw)
            return self.proc
        with patch.object(v,'age_command',return_value='tar'),patch.object(v,'trusted_popen',side_effect=launch), \
             patch.object(v,'bounded_age_argv',return_value=[]),patch.object(v,'trusted_run',side_effect=RuntimeError('consumer failed')), \
             self.assertRaisesRegex(RuntimeError,'consumer failed'):
            v.vault_crypt([],self.out,folder=folder)
        self.assertFalse(self.out.exists())
        self.assertIsNotNone(self.proc.returncode)
