import subprocess
import tempfile
import unittest
from age_support import require_age
from pathlib import Path

from zerotamper.__main__ import (
    age_command,
    age_public,
    native_identity,
    vault_crypt,
    restore_folder,
    check_passphrase,
)


class VaultFixtures:
    def setUp(self):
        temp = tempfile.TemporaryDirectory(
            prefix="zt-vault-data-"
        )
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

        self.original = self.root / "original.txt"
        self.original.write_bytes(
            b"ZeroTamper encryption regression test\n"
        )

        self.encrypted = self.root / "encrypted.age"
        self.restored = self.root / "restored.txt"

        self.password = "Disposable-test-passphrase-123"



    def assert_no_output(self):
        self.assertFalse(self.restored.exists())
        self.assertEqual(
            list(self.root.glob(".zerotamper-*")), []
        )

class VaultValidation(VaultFixtures, unittest.TestCase):
    def test_short_passphrase_rejected(self):
        with self.assertRaises(ValueError):
            check_passphrase("short", encrypt=True)

    def test_control_characters_rejected(self):
        with self.assertRaises(ValueError):
            check_passphrase("invalid\npassword")

    def test_insecure_identity_permissions_rejected(self):
        identity = self.root / "insecure.txt"
        identity.write_bytes(b"AGE-SECRET-KEY-1" + b"A" * 58 + b"\n")
        identity.chmod(0o644)

        with self.assertRaises(ValueError):
            native_identity(identity)

    def test_encryption_does_not_overwrite(self):
        self.encrypted.write_bytes(b"preserve me")

        with self.assertRaises(FileExistsError):
            vault_crypt(["/unused", "-p"], self.encrypted, source=self.original, password=self.password)

        self.assertEqual(
            self.encrypted.read_bytes(),
            b"preserve me"
        )




class VaultCryptoTests(VaultFixtures, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_age("age", "age-keygen")
        temp = tempfile.TemporaryDirectory(
            prefix="zt-vault-test-"
        )
        cls.addClassCleanup(temp.cleanup)
        cls.keys = Path(temp.name)

        cls.age = age_command("age")
        cls.keygen = age_command("age-keygen")

        cls.identity = cls.keys / "identity.txt"
        cls.wrong_identity = cls.keys / "wrong.txt"

        for key in (cls.identity, cls.wrong_identity):
            subprocess.run(
                [cls.keygen, "-o", str(key)],
                capture_output=True,
                check=True,
                timeout=30,
            )
            key.chmod(0o600)

        cls.recipient = age_public(cls.identity)

    def encrypt_key(self):
        vault_crypt(
            [self.age, "-r", self.recipient],
            self.encrypted,
            source=self.original,
        )

    def decrypt_key(self, identity):
        vault_crypt(
            [self.age, "-d", "-i", str(identity)],
            self.restored,
            source=self.encrypted,
            encrypt=False,
        )

    def test_key_encryption_roundtrip(self):
        self.encrypt_key()
        self.decrypt_key(self.identity)

        self.assertEqual(
            self.original.read_bytes(),
            self.restored.read_bytes()
        )

        self.assertNotEqual(
            self.original.read_bytes(),
            self.encrypted.read_bytes()
        )

        self.assertEqual(
            self.encrypted.stat().st_mode & 0o777,
            0o600
        )

        self.assertEqual(
            self.restored.stat().st_mode & 0o777,
            0o600
        )

    def test_wrong_identity_rejected(self):
        self.encrypt_key()

        with self.assertRaises(RuntimeError):
            self.decrypt_key(self.wrong_identity)

        self.assert_no_output()

    def test_corrupted_ciphertext_rejected(self):
        self.encrypt_key()

        data = bytearray(self.encrypted.read_bytes())
        data[-1] ^= 1
        self.encrypted.write_bytes(data)

        with self.assertRaises(RuntimeError):
            self.decrypt_key(self.identity)

        self.assert_no_output()

    def test_truncated_ciphertext_rejected(self):
        self.encrypt_key()

        data = self.encrypted.read_bytes()
        self.encrypted.write_bytes(data[:-16])

        with self.assertRaises(RuntimeError):
            self.decrypt_key(self.identity)

        self.assert_no_output()

    def test_folder_encryption_roundtrip(self):
        folder = self.root / "folder"
        folder.mkdir()
        (folder / "subfolder").mkdir()

        (folder / "file.txt").write_bytes(b"file one")
        (folder / "subfolder/data.txt").write_bytes(
            b"file two"
        )

        vault_crypt(
            [self.age, "-r", self.recipient],
            self.encrypted,
            folder=folder,
        )

        restored = self.root / "restored-folder"

        restore_folder(
            [self.age, "-d", "-i", str(self.identity)],
            restored,
            source=self.encrypted,
        )

        for file in folder.rglob("*"):
            if file.is_file():
                relative = file.relative_to(folder)

                self.assertEqual(
                    file.read_bytes(),
                    (restored / relative).read_bytes()
                )

    def test_report_payload_roundtrip(self):
        payload = b'{"test":"ZeroTamper report"}'

        vault_crypt(
            [self.age, "-r", self.recipient],
            self.encrypted,
            payload=payload,
        )

        self.decrypt_key(self.identity)

        self.assertEqual(
            self.restored.read_bytes(), payload
        )



class PassphraseTests(VaultFixtures, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        require_age("age")
        cls.age = age_command("age")

    def test_passphrase_roundtrip(self):
        vault_crypt(
            [self.age, "-p"],
            self.encrypted,
            source=self.original,
            password=self.password,
        )

        vault_crypt(
            [self.age, "-d"],
            self.restored,
            source=self.encrypted,
            password=self.password,
            encrypt=False,
        )

        self.assertEqual(
            self.original.read_bytes(),
            self.restored.read_bytes()
        )

    def test_wrong_passphrase_rejected(self):
        vault_crypt(
            [self.age, "-p"],
            self.encrypted,
            source=self.original,
            password=self.password,
        )

        with self.assertRaises(RuntimeError):
            vault_crypt(
                [self.age, "-d"],
                self.restored,
                source=self.encrypted,
                password="Incorrect-test-passphrase",
                encrypt=False,
            )

        self.assert_no_output()


if __name__ == "__main__":
    unittest.main()
