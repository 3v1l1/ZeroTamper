"""Verification must use sealed inputs and the in-memory snapshot."""
import base64
import fcntl
import os
import unittest
from unittest.mock import patch

from zerotamper import baseline_crypto as b


class VerificationMemory(unittest.TestCase):
    def setUp(self):
        self.snapshot = dict(schema=1, created="2026-12-26T00:00:00Z", identity="a"*64,
                             files={}, enabled_services=[])
        self.body = dict(format=b.BASELINE_FORMAT, algorithm="Ed25519",
                         signer_sha256="a"*64, snapshot=self.snapshot)
        self.sig = b"s"*64
        self.raw = b.canonical_baseline(dict(self.body,
                   signature=base64.b64encode(self.sig).decode("ascii")))
        self.key = b"test public key"
        fp = patch.object(b, "public_fingerprint", return_value=self.body["signer_sha256"])
        fp.start()
        self.addCleanup(fp.stop)

    def test_seals_and_closure(self):
        with b._verification_fd(b"fixture") as fd:
            seals = fcntl.fcntl(fd, fcntl.F_GET_SEALS)
            for flag in (fcntl.F_SEAL_SEAL, fcntl.F_SEAL_GROW, fcntl.F_SEAL_SHRINK, fcntl.F_SEAL_WRITE):
                self.assertTrue(seals & flag)
            self.assertEqual(os.read(fd, 7), b"fixture")
            self.assertFalse(os.get_inheritable(fd))
        with self.assertRaises(OSError):
            os.fstat(fd)

    def test_exact_inputs_no_disk(self):
        def verify(*args, pass_fds):
            self.assertEqual(len(set(pass_fds)), 3)
            for option, fd, data in zip(("-inkey", "-in", "-sigfile"), pass_fds,
                                        (self.key, b.canonical_baseline(self.body), self.sig)):
                self.assertEqual(args[args.index(option)+1], f"/proc/self/fd/{fd}")
                self.assertEqual(os.read(fd, len(data)+1), data)
        with patch.object(b.tempfile, "TemporaryDirectory", side_effect=AssertionError), \
                patch.object(b, "openssl_run", side_effect=verify) as run:
            self.assertEqual(b.verify_baseline(self.raw,self.key)[0], self.snapshot)
            run.assert_called_once()

    def test_setup_interrupted(self):
        create = os.memfd_create
        opened = []
        def allocate(*args):
            if opened:
                raise OSError("unavailable")
            opened.append(create(*args))
            return opened[0]
        with patch.object(os, "memfd_create", side_effect=allocate), \
                patch.object(b, "openssl_run") as run, self.assertRaises(OSError):
            b.verify_baseline(self.raw,self.key)
        run.assert_not_called()
        with self.assertRaises(OSError):
            os.fstat(opened[0])

    def test_seal_failure(self):
        with patch.object(fcntl, "fcntl", side_effect=OSError), \
                patch.object(b, "openssl_run") as run, self.assertRaises(OSError):
            b.verify_baseline(self.raw,self.key)
        run.assert_not_called()

    def test_readback_mismatch(self):
        with patch.object(os, "pread", return_value=b"unexpected"), \
                patch.object(b, "openssl_run") as run, self.assertRaises(ValueError):
            b.verify_baseline(self.raw,self.key)
        run.assert_not_called()

    def test_short_write(self):
        write = os.write
        with patch.object(os, "write", side_effect=lambda fd,data:write(fd,data[:2])):
            with b._verification_fd(b"sample") as fd:
                self.assertEqual(os.read(fd, 10), b"sample")

    def test_openssl_failure_closes_all(self):
        with patch.object(b, "openssl_run", side_effect=ValueError) as run, \
                self.assertRaisesRegex(ValueError, "Signature verification failed"):
            b.verify_baseline(self.raw,self.key)
        for fd in run.call_args.kwargs["pass_fds"]:
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_invalid_snapshot_rejected_in_memory(self):
        with patch.object(b.tempfile, "TemporaryDirectory", side_effect=AssertionError), \
                self.assertRaisesRegex(ValueError, "Invalid file inventory"):
            b.validate_snapshot(dict(self.snapshot, files={"file": 10}))
