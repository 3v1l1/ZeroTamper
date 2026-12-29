import os
import tempfile
import unittest
from age_support import require_age
from pathlib import Path
from unittest.mock import patch

import zerotamper.__main__ as app

from zerotamper.scanner import command
from zerotamper.trusted_exec import (
    trusted_run,
    trusted_popen,
    SYSTEM_PATH,
)

from zerotamper import vault_crypto as _vault_module


class ExecutionSecurityTests(unittest.TestCase):

    def test_real_child_environment(self):
        unsafe = {
            "PATH": "/tmp/untrusted",
            "LD_PRELOAD": "/tmp/fake.so",
            "PYTHONPATH": "/tmp/fake-python",
            "OPENSSL_CONF": "/tmp/fake-config",
            "TAR_OPTIONS": "--unsafe-option",
            "BASH_ENV": "/tmp/fake-startup",
        }

        with patch.dict(os.environ, unsafe):
            result = trusted_run(
                ["env"],
                capture_output=True,
                text=True,
                timeout=10,
                check=True
            )

        env = dict(
            line.split("=", 1)
            for line in result.stdout.splitlines()
        )

        self.assertEqual(env["PATH"], SYSTEM_PATH)

        for name in unsafe:
            if name != "PATH":
                self.assertNotIn(name, env)

    def test_real_path_hijacking_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / "true"

            fake.write_text("#!/bin/sh\nexit 99\n")
            fake.chmod(0o755)

            with patch.dict(os.environ, {"PATH": directory}):
                result = trusted_run(
                    ["true"], timeout=10
                )

                code, _ = command(["true"])

            self.assertEqual(result.returncode, 0)
            self.assertEqual(code, 0)

    def test_untrusted_absolute_executable_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / "engine"

            fake.write_text("#!/bin/sh\nexit 0\n")
            fake.chmod(0o755)

            for launch in (trusted_run, trusted_popen):
                with self.assertRaises(ValueError):
                    launch([str(fake)])

    def test_shell_execution_rejected(self):
        for launch in (trusted_run, trusted_popen):
            with self.assertRaises(ValueError):
                launch(["true"], shell=True)

    def test_executable_override_rejected(self):
        for launch in (trusted_run, trusted_popen):
            with self.assertRaises(ValueError):
                launch(["true"], executable="/bin/sh")

    def test_caller_environment_override_rejected(self):
        result = trusted_run(
            ["env"],
            env={"ZT_UNSAFE_TEST": "present"},
            capture_output=True,
            text=True,
            check=True,
            timeout=10
        )

        self.assertNotIn(
            "ZT_UNSAFE_TEST=", result.stdout
        )


class IdentityInputTests(unittest.TestCase):
    def test_identity_inputs_without_engine(self):
        with tempfile.TemporaryDirectory() as tmp:
            identity = Path(tmp) / "identity"
            identity.write_bytes(b"plaintext")
            identity.chmod(0o600)
            with self.assertRaises(ValueError):
                app.protected_age_identity(identity)
            identity.write_bytes(b"age-encryption.org/v1\n")
            link = Path(tmp) / "linked"
            link.symlink_to(identity)
            with self.assertRaises((ValueError, OSError)):
                app.protected_age_identity(link)


class IdentityExecutionSecurityTests(unittest.TestCase):

    password = "Disposable-H3-Test-2026"

    @classmethod
    def setUpClass(cls):
        require_age("age", "age-keygen")
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)

        cls.root = Path(temp.name)
        cls.identity = cls.root / "original.age"

        _, cls.public = app.generate_protected_age_identity(
            cls.identity, cls.password, classic=True
        )

        cls.age = app.age_command("age")
        cls.payload = b"ZeroTamper H3 security test"

        cls.encrypted = cls.root / "data.age"

        app.vault_crypt(
            [cls.age, "-r", cls.public],
            cls.encrypted,
            payload=cls.payload
        )

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def decrypt(self, identity, target):
        return app.vault_crypt(
            [self.age, "-d", "-i", str(identity)],
            target,
            source=self.encrypted,
            password=self.password,
            encrypt=False
        )

    def test_identity_substitution_after_read(self):
        selected = self.work / "selected.age"
        selected.write_bytes(self.identity.read_bytes())
        selected.chmod(0o600)

        original_reader = app.protected_age_identity

        def replace_after_read(path):
            raw = original_reader(path)

            selected.unlink()
            selected.write_bytes(b"Substituted identity")
            selected.chmod(0o600)

            return raw

        restored = self.work / "restored.txt"

        with patch.object(
            _vault_module, "protected_age_identity",
            side_effect=replace_after_read
        ):
            self.decrypt(selected, restored)

        self.assertEqual(
            restored.read_bytes(), self.payload
        )

        self.assertEqual(
            selected.read_bytes(),
            b"Substituted identity"
        )

    def test_unencrypted_identity_rejected(self):
        legacy = self.work / "legacy.txt"

        with app.unlocked_age_identity(
            self.identity, self.password
        ) as unlocked:
            legacy.write_bytes(unlocked.read())

        legacy.chmod(0o600)
        target = self.work / "rejected.txt"

        with self.assertRaises(ValueError):
            self.decrypt(legacy, target)

        self.assertFalse(target.exists())

    def test_invalid_encrypted_identity_rejected(self):
        invalid = self.work / "invalid.age"

        app.vault_crypt(
            [self.age, "-p"],
            invalid,
            payload=b"Not a native private identity",
            password=self.password
        )

        target = self.work / "rejected.txt"

        with self.assertRaises(ValueError):
            self.decrypt(invalid, target)

        self.assertFalse(target.exists())

    def test_symlink_identity_rejected(self):
        link = self.work / "linked.age"
        link.symlink_to(self.identity)

        target = self.work / "rejected.txt"

        with self.assertRaises((OSError, ValueError)):
            self.decrypt(link, target)

        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
