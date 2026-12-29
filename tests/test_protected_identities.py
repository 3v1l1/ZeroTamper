import tempfile
import unittest
from age_support import require_age
from pathlib import Path

from zerotamper.__main__ import (
    age_command,
    generate_protected_age_identity,
    protected_age_identity,
    protected_age_public,
    vault_crypt,
    restore_folder,
)


from zerotamper.trusted_exec import trusted_run


def pq_available():
    result = trusted_run([age_command("age-keygen"), "--help"],
                         capture_output=True, timeout=15)
    usage = result.stdout + result.stderr
    if result.returncode not in (0, 1) or b"Usage:" not in usage or b"age-keygen" not in usage:
        raise RuntimeError("Could not read age-keygen usage")
    return b"-pq" in usage


class IdentityCases:

    password = "Disposable-Identity-Test-2026"

    @classmethod
    def setUpClass(cls):
        require_age("age", "age-keygen")
        temp = tempfile.TemporaryDirectory(
            prefix="zt-protected-identity-"
        )
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)
        cls.age = age_command("age")
        path = cls.root / f"{cls.kind}.age"
        saved, cls.public = generate_protected_age_identity(
            path, cls.password, classic=cls.kind == "classic"
        )
        cls.path = Path(saved)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)

    def test_encrypted_key_formats(self):
        name, path, public = self.kind, self.path, self.public
        self.assertTrue(
            path.read_bytes().startswith(
                b"age-encryption.org/v1\n"
            )
        )

        self.assertEqual(
            path.stat().st_mode & 0o777, 0o600
        )

        self.assertEqual(
            public.startswith("age1pq1"),
            name == "pq"
        )

    def test_public_key_preserved(self):
        path, public = self.path, self.public
        self.assertEqual(
            protected_age_public(path, self.password),
            public
        )

    def test_wrong_password_rejected(self):
        path = self.path
        with self.assertRaises(RuntimeError):
            protected_age_public(
                path, "Incorrect-test-password"
            )

    def test_file_encryption_roundtrip(self):
        payload = b"ZeroTamper protected identity test"

        name, path, public = self.kind, self.path, self.public
        encrypted = self.work / f"{name}-data.age"
        restored = self.work / f"{name}-restored.txt"

        vault_crypt(
            [self.age, "-r", public],
            encrypted,
            payload=payload,
        )

        vault_crypt(
            [self.age, "-d", "-i", str(path)],
            restored,
            source=encrypted,
            password=self.password,
            encrypt=False,
        )

        self.assertEqual(
            restored.read_bytes(), payload
        )

    def test_protected_folder_roundtrip(self):
        path, public = self.path, self.public

        folder = self.work / "folder"
        folder.mkdir()
        (folder / "test.txt").write_bytes(b"test data")

        encrypted = self.work / "folder.tar.gz.age"
        restored = self.work / "restored-folder"

        vault_crypt(
            [self.age, "-r", public],
            encrypted,
            folder=folder,
        )

        restore_folder(
            [self.age, "-d", "-i", str(path)],
            restored,
            source=encrypted,
            password=self.password,
        )

        self.assertEqual(
            (restored / "test.txt").read_bytes(),
            b"test data"
        )



class ProtectedIdentityTests(IdentityCases, unittest.TestCase):
    kind = "classic"



class IdentityValidation(unittest.TestCase):
    password = IdentityCases.password

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.work = Path(temp.name)
        self.path = self.work / "fixture.age"
        self.path.write_bytes(b"age-encryption.org/v1\n")
        self.path.chmod(0o600)

    def test_short_password_rejected(self):
        target = self.work / "short.age"

        with self.assertRaises(ValueError):
            generate_protected_age_identity(
                target, "short", classic=True
            )

        self.assertFalse(target.exists())

    def test_existing_identity_not_overwritten(self):
        target = self.work / "existing.age"
        target.write_bytes(b"preserve original")

        with self.assertRaises(FileExistsError):
            generate_protected_age_identity(
                target, self.password, classic=True
            )

        self.assertEqual(
            target.read_bytes(), b"preserve original"
        )

    def test_unencrypted_identity_rejected(self):
        target = self.work / "legacy.txt"
        target.write_bytes(b"Unencrypted identity test")
        target.chmod(0o600)

        with self.assertRaises(ValueError):
            protected_age_identity(target)

    def test_insecure_permissions_rejected(self):
        original = self.path
        target = self.work / "insecure.age"
        target.write_bytes(original.read_bytes())
        target.chmod(0o644)

        with self.assertRaises(ValueError):
            protected_age_identity(target)

    def test_symlink_identity_rejected(self):
        original = self.path
        target = self.work / "link.age"
        target.symlink_to(original)

        with self.assertRaises(OSError):
            protected_age_identity(target)


class PostQuantumIdentityTests(IdentityCases, unittest.TestCase):
    kind = "pq"

    def setUp(self):
        if not self.supported:
            self.skipTest("age-keygen does not advertise -pq")
        super().setUp()

    @classmethod
    def setUpClass(cls):
        require_age("age", "age-keygen")
        cls.supported = pq_available()
        if cls.supported:
            super().setUpClass()


if __name__ == "__main__":
    unittest.main()
