"""ZT-11 release consistency and pre-authorization checks. No root or pkexec."""
import hashlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from zerotamper import live_audit as client

ROOT = Path(__file__).resolve().parents[1]
ADMIN = ROOT / "admin"
SOURCE = ADMIN / "zerotamper-audit-helper"


@patch("zerotamper.live_audit.LIVE_AUDITS_ENABLED", True)
class ReleaseChecks(unittest.TestCase):
    def test_client_pin(self):
        self.assertEqual(hashlib.sha256(SOURCE.read_bytes()).hexdigest(), client.HELPER_SHA256)
        self.assertIn("HELPER_VERSION = " + repr(client.HELPER_VERSION), SOURCE.read_text())

    def test_manifest(self):
        expected = "".join(hashlib.sha256(p.read_bytes()).hexdigest() + "  " + p.name + "\n"
                           for p in (SOURCE, ADMIN / "zerotamper-aide.conf"))
        self.assertEqual((ADMIN / "HELPER-SHA256SUMS").read_bytes(), expected.encode())

    def test_installation_pin(self):
        digest = hashlib.sha256((ADMIN / "HELPER-SHA256SUMS").read_bytes()).hexdigest()
        self.assertIn("docs/HELPER-REFERENCE.md", (ROOT / "README.md").read_text())
        readme = (ROOT / "docs" / "HELPER-REFERENCE.md").read_text()
        self.assertIn(digest, readme)
        self.assertIn("openssl pkeyutl -verify", readme)
        self.assertNotIn("0755 admin/zerotamper-audit-helper", readme)

    def check_file(self, data, **attrs):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "helper"
            path.write_bytes(data)
            values = dict(st_uid=0, st_mode=stat.S_IFREG | 0o755, st_nlink=1,
                          st_size=len(data), st_ctime_ns=1)
            values.update(attrs)
            with patch.object(os, "fstat", return_value=SimpleNamespace(**values)):
                return client._matching_helper(path)

    def test_matching_bytes(self):
        self.assertTrue(self.check_file(SOURCE.read_bytes()))

    def test_modified_same_length(self):
        self.assertFalse(self.check_file(SOURCE.read_bytes()[:-1] + b"!"))

    def test_old_version(self):
        raw = SOURCE.read_bytes().replace(client.HELPER_VERSION.encode(), b"older")
        self.assertFalse(self.check_file(raw))

    def test_insecure_file(self):
        for attrs in (dict(st_uid=1000), dict(st_nlink=2),
                      dict(st_mode=stat.S_IFREG | 0o777), dict(st_size=client.HELPER_LIMIT+1)):
            with self.subTest(attrs=attrs):
                self.assertFalse(self.check_file(SOURCE.read_bytes(), **attrs))

    def test_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            alias = Path(tmp) / "alias"
            alias.symlink_to(SOURCE)
            with self.assertRaises(OSError):
                client._matching_helper(alias)

    def test_mismatch_prevents_authorization(self):
        fake = SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=0)
        with patch.object(Path, "lstat", return_value=fake), \
             patch.object(client, "trusted_path"), \
             patch.object(client, "_matching_helper", return_value=False) as check, \
             patch.object(client, "trusted_popen") as launch:
            with self.assertRaisesRegex(ValueError, "does not match"):
                client.run_audit("integrity")
            check.assert_called_once_with(client.HELPER)
            launch.assert_not_called()

    def response(self, **fields):
        child = Mock()
        child.stdin = io.BytesIO()
        child.returncode = 0
        child.poll.return_value = 0
        def launch(args, **kwargs):
            kwargs["stdout"].write(json.dumps(dict(engine="integrity", report="{}", **fields)).encode())
            return child
        with patch.object(client, "helper_ready", return_value=True), \
             patch.object(client, "trusted_popen", side_effect=launch):
            return client.run_audit("integrity")

    def test_missing_version(self):
        with self.assertRaisesRegex(ValueError, "version"):
            self.response()

    def test_wrong_version(self):
        for version in (None, True, "0.0", 1):
            with self.subTest(version=version), self.assertRaisesRegex(ValueError, "version"):
                self.response(helper_version=version)

    def test_matching_version(self):
        self.assertEqual(self.response(helper_version=client.HELPER_VERSION)["report"], "{}")
