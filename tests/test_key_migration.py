import tempfile
import subprocess
import unittest
from age_support import require_age
from pathlib import Path

from zerotamper.__main__ import (
    openssl_run,
    public_fingerprint,
    migrate_signing_key,
    sign_baseline,
    verify_baseline,
    canonical_baseline,
    age_command,
    age_public,
    protected_age_public,
    migrate_age_identity,
    vault_crypt,
)


class KeyMigrationTests(unittest.TestCase):

    password = "Disposable-Migration-Test-2026"

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def legacy_signing(self):
        path = self.root / "legacy.pem"

        path.write_bytes(
            openssl_run("genpkey", "-algorithm", "ED25519")
        )

        path.chmod(0o600)
        return path

    def legacy_age(self, classic=True):
        path = self.root / "legacy.txt"
        keygen = age_command("age-keygen")

        help_result = subprocess.run(
            [keygen, "--help"],
            capture_output=True,
            timeout=15
        )

        supports_pq = b"-pq" in (
            help_result.stdout + help_result.stderr
        )

        if not classic and not supports_pq:
            self.skipTest("Post-quantum age unavailable")

        flags = (["-pq=false"] if classic else ["-pq"]) if supports_pq else []

        subprocess.run(
            [keygen, *flags, "-o", str(path)],
            check=True,
            capture_output=True,
            timeout=30
        )

        path.chmod(0o600)
        return path

    def test_signing_key_migration(self):
        legacy = self.legacy_signing()
        original = legacy.read_bytes()
        target = self.root / "protected.pem"

        public = openssl_run(
            "pkey", "-pubout", "-passin", "pass:",
            data=original
        )

        _, fingerprint = migrate_signing_key(
            legacy, target, self.password
        )

        self.assertEqual(
            fingerprint, public_fingerprint(public)
        )

        self.assertEqual(legacy.read_bytes(), original)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

        self.assertTrue(target.read_bytes().startswith(
            b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
        ))

        snapshot = {
            "schema": 1,
            "created": "2026-12-21T00:00:00+00:00",
            "identity": "a" * 64,
            "files": {},
            "enabled_services": [],
        }

        envelope, derived_public = sign_baseline(
            snapshot, target, self.password
        )

        verified, verified_fp = verify_baseline(
            canonical_baseline(envelope), public
        )

        self.assertEqual(verified, snapshot)
        self.assertEqual(verified_fp, fingerprint)
        self.assertEqual(derived_public, public)

        with self.assertRaises((ValueError, RuntimeError)):
            sign_baseline(
                snapshot, target, "Incorrect-password"
            )

    def age_roundtrip(self, classic):
        require_age("age", "age-keygen")
        legacy = self.legacy_age(classic)
        original = legacy.read_bytes()
        public = age_public(legacy)

        self.assertEqual(
            public.startswith("age1pq1"), not classic
        )

        target = self.root / "protected.age"
        encrypted = self.root / "data.age"
        restored = self.root / "restored.txt"
        rejected = self.root / "rejected.txt"

        payload = b"Data encrypted before key migration"
        age = age_command("age")

        vault_crypt(
            [age, "-r", public],
            encrypted,
            payload=payload
        )

        _, migrated_public = migrate_age_identity(
            legacy, target, self.password
        )

        self.assertEqual(migrated_public, public)
        self.assertEqual(legacy.read_bytes(), original)
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)

        self.assertEqual(
            protected_age_public(target, self.password),
            public
        )

        vault_crypt(
            [age, "-d", "-i", str(target)],
            restored,
            source=encrypted,
            password=self.password,
            encrypt=False
        )

        self.assertEqual(restored.read_bytes(), payload)

        with self.assertRaises(RuntimeError):
            vault_crypt(
                [age, "-d", "-i", str(target)],
                rejected,
                source=encrypted,
                password="Incorrect-password",
                encrypt=False
            )

        self.assertFalse(rejected.exists())

    def test_classic_identity_migration(self):
        self.age_roundtrip(True)

    def test_post_quantum_identity_migration(self):
        self.age_roundtrip(False)

    def test_short_passphrase_rejected(self):
        for migrate in (
            migrate_signing_key, migrate_age_identity
        ):
            target = self.root / "short-key"

            with self.assertRaises(ValueError):
                migrate(self.root / "unused", target, "short")

            self.assertFalse(target.exists())

    def test_existing_destination_preserved(self):
        target = self.root / "existing"
        target.write_bytes(b"preserve this")

        for migrate in (
            migrate_signing_key, migrate_age_identity
        ):
            with self.assertRaises(FileExistsError):
                migrate(
                    self.root / "unused",
                    target,
                    self.password
                )

            self.assertEqual(
                target.read_bytes(), b"preserve this"
            )

    def test_invalid_key_rejected(self):
        source = self.root / "invalid"
        source.write_bytes(b"Not a private key")
        source.chmod(0o600)

        for migrate in (
            migrate_signing_key, migrate_age_identity
        ):
            target = self.root / "rejected"

            with self.assertRaises(ValueError):
                migrate(source, target, self.password)

            self.assertFalse(target.exists())

    def test_insecure_permissions_rejected(self):
        legacy = self.legacy_signing()
        legacy.chmod(0o644)
        target = self.root / "protected.pem"

        with self.assertRaises(ValueError):
            migrate_signing_key(
                legacy, target, self.password
            )

        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
