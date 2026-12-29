import resource
import subprocess
import tempfile
import unittest
from age_support import require_age

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from zerotamper import __main__ as app

from zerotamper import vault_crypto as _vault_crypto_module


class DecryptionLimitTests(unittest.TestCase):

    PASSWORD = "ZeroTamper-Test-Only-2026"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.root = Path(temp.name)
        self.payload = b"ZeroTamper test data\n" * 512

        self.before = resource.getrlimit(
            resource.RLIMIT_FSIZE
        )

    @property
    def age(self):
        require_age("age")
        return app.age_command("age")

    def check_cleanup(self, output):
        self.assertFalse(output.exists())

        self.assertEqual(
            list(self.root.glob(".zerotamper-*")),
            []
        )

        self.assertEqual(
            resource.getrlimit(resource.RLIMIT_FSIZE),
            self.before
        )

    def check_decryption(
        self, encrypted, args, password=None
    ):
        rejected = self.root / "rejected"

        with self.assertRaises((RuntimeError, ValueError)):
            app.vault_crypt(
                args, rejected,
                source=encrypted,
                password=password,
                encrypt=False,
                output_limit=1024
            )

        self.check_cleanup(rejected)

        accepted = self.root / "accepted"

        app.vault_crypt(
            args, accepted,
            source=encrypted,
            password=password,
            encrypt=False,
            output_limit=len(self.payload)
        )

        self.assertEqual(
            accepted.read_bytes(),
            self.payload
        )

    def test_passphrase_output_limit(self):
        encrypted = self.root / "data.age"

        app.vault_crypt(
            [self.age, "-p"], encrypted,
            payload=self.payload,
            password=self.PASSWORD
        )

        self.check_decryption(
            encrypted,
            [self.age, "-d"],
            self.PASSWORD
        )

    def create_identity(self):
        identity = self.root / "identity.txt"
        require_age("age-keygen")
        keygen = app.age_command("age-keygen")

        app.trusted_run(
            [keygen, "-o", str(identity)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=30
        )

        identity.chmod(0o600)

        public = app.trusted_run(
            [keygen, "-y", str(identity)],
            capture_output=True,
            text=True,
            check=True,
            timeout=30
        ).stdout.strip()

        return identity, public

    def encrypt_for_identity(self, public):
        encrypted = self.root / "data.age"

        app.vault_crypt(
            [self.age, "-r", public],
            encrypted,
            payload=self.payload
        )

        return encrypted

    def test_native_identity_output_limit(self):
        identity, public = self.create_identity()
        encrypted = self.encrypt_for_identity(public)

        self.check_decryption(
            encrypted,
            [self.age, "-d", "-i", str(identity)]
        )

    def test_protected_identity_output_limit(self):
        identity, public = self.create_identity()
        protected = self.root / "identity.protected.age"

        app.vault_crypt(
            [self.age, "-p"],
            protected,
            source=identity,
            password=self.PASSWORD
        )

        identity.unlink()

        encrypted = self.encrypt_for_identity(public)

        self.check_decryption(
            encrypted,
            [self.age, "-d", "-i", str(protected)],
            self.PASSWORD
        )

    def test_real_encrypted_folder_roundtrip(self):
        folder = self.root / "original"
        folder.mkdir()

        sub = folder / "documents"
        sub.mkdir()

        (sub / "test.txt").write_bytes(self.payload)
        (folder / "empty").mkdir()
        (folder / "empty.txt").touch()

        encrypted = self.root / "folder.age"

        app.vault_crypt(
            [self.age, "-p"],
            encrypted,
            folder=folder,
            password=self.PASSWORD
        )

        restored = self.root / "restored"

        app.restore_folder(
            [self.age, "-d"],
            restored,
            source=encrypted,
            password=self.PASSWORD
        )

        self.assertEqual(
            (restored / "documents/test.txt").read_bytes(),
            self.payload
        )

        self.assertTrue(
            (restored / "empty").is_dir()
        )

        self.assertEqual(
            (restored / "empty.txt").stat().st_size,
            0
        )

        self.assertEqual(
            restored.stat().st_mode & 0o777,
            0o700
        )

        self.assertEqual(
            list(self.root.glob(".zerotamper-*")),
            []
        )

    def test_insufficient_disk_rejected_before_decryption(self):
        target = self.root / "restored"

        with (
            patch.object(
                app.shutil,
                "disk_usage",
                return_value=SimpleNamespace(free=0)
            ),
            patch.object(_vault_crypto_module, "vault_crypt") as decrypt,
        ):
            with self.assertRaisesRegex(
                ValueError, "Insufficient disk space"
            ):
                app.restore_folder(
                    ["/unused", "-d"],
                    target,
                    source=self.root / "unused.age"
                )

            decrypt.assert_not_called()

        self.check_cleanup(target)


if __name__ == "__main__":
    unittest.main()
