"""Nonprivileged helper checks with isolated file and resource stand-ins."""
import hashlib
import io
import runpy
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

api=runpy.run_path(str(Path(__file__).resolve().parents[1]/'admin/zerotamper-audit-helper'))
fingerprint=api['fingerprint_aide_file']
globals_=fingerprint.__globals__
resource=api['resource']
MIB=1024*1024

class Limits(unittest.TestCase):
    def fingerprint(self,cancel):
        data=b'x'*(MIB+1)
        f=io.BytesIO(data)
        f.fileno=lambda:42
        self.stream=f
        info=SimpleNamespace(st_mode=0o100600,st_uid=0,st_dev=1,st_ino=1,st_size=len(data),
                             st_mtime_ns=1,st_ctime_ns=1,st_gid=0,st_nlink=1)
        with patch.dict(globals_,trusted=str),patch.object(api['os'],'open',return_value=42), \
             patch.object(api['os'],'fdopen',return_value=f),patch.object(api['os'],'fstat',return_value=info), \
             patch.object(Path,'lstat',return_value=info):
            return fingerprint('/test',2*MIB,cancel)

    def test_cancel_before_open(self):
        with patch.dict(globals_,trusted=Mock(side_effect=AssertionError)), self.assertRaisesRegex(ValueError,'cancelled'):
            fingerprint('/test',1,lambda:True)

    def test_cancel_between_chunks(self):
        seen=[]
        def cancel():
            seen.append(self.stream.tell())
            return seen[-1]>=MIB
        with self.assertRaisesRegex(ValueError,'cancelled'):
            self.fingerprint(cancel)
        self.assertEqual(seen[-1],MIB)
        self.assertTrue(self.stream.closed)

    def test_success(self):
        result=self.fingerprint(lambda:False)
        self.assertEqual(result['sha256'],hashlib.sha256(b'x'*(MIB+1)).hexdigest())
        self.assertEqual(result['size'],MIB+1)

    def test_live_callback(self):
        fn=Mock(return_value={})
        with patch.dict(globals_,fingerprint_aide_file=fn):
            api['aide_reference_state']()
        self.assertEqual(fn.call_count,2)
        for call in fn.call_args_list:
            self.assertIs(call.args[2],api['cancelled'])

    def limit(self,pair,expected):
        with patch.object(resource,'getrlimit',return_value=pair),patch.object(resource,'setrlimit') as setter:
            if expected is None:
                with self.assertRaisesRegex(ValueError,'too low'):
                    api['limit_audit_files']()
                setter.assert_not_called()
            else:
                api['limit_audit_files']()
                setter.assert_called_once_with(resource.RLIMIT_FSIZE,(expected,expected))

    def test_unlimited(self):
        self.limit((resource.RLIM_INFINITY,)*2,16*MIB)

    def test_stricter_soft(self):
        self.limit((10*MIB,resource.RLIM_INFINITY),10*MIB)

    def test_stricter_hard(self):
        self.limit((12*MIB,12*MIB),12*MIB)

    def test_no_headroom(self):
        self.limit((8*MIB,16*MIB),None)
