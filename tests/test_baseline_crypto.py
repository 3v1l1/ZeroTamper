import base64
import copy
import json
import stat
import tempfile
import unittest
from pathlib import Path

from zerotamper.__main__ import (
    generate_signing_keys,
    sign_baseline,
    verify_baseline,
    public_fingerprint,
    canonical_baseline,
    parse_baseline,
    baseline_read,
)


class BaselineCryptoTests(unittest.TestCase):

    password = "Disposable-signing-test-2026" 

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(
            prefix="zt-crypto-test-"
        )
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name)

        cls.folder, cls.fingerprint = generate_signing_keys(
            cls.root, cls.password
        )

        cls.private = cls.folder / "signing-private.pem"
        cls.public = (
            cls.folder / "signing-public.pem"
        ).read_bytes()

        cls.snapshot = {
            "schema": 1,
            "created": "2026-12-21T00:00:00+00:00",
            "identity": "a" * 64,
            "files": {
                "/etc/hosts": "b" * 64,
                "/etc/passwd": "c" * 64,
            },
            "enabled_services": ["example.service"],
            "persistence_v1": {
                "entries": {},
                "notes": [],
            },
        }

        cls.envelope, cls.derived_public = sign_baseline(
            cls.snapshot, cls.private, cls.password
        )

    def test_portable_signed_reference(self):
        from zerotamper import persistence as p
        from unittest.mock import patch
        import os
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder).resolve()
            for i in range(150):
                os.mkfifo(root / ('n' * 100 + str(i)))
            with patch.object(p, 'MAX_GAP_BYTES', 1200):
                inventory = p.collect_persistence([root])
            original = dict(self.snapshot, persistence_v2=inventory)
            candidate = p.baseline_snapshot(original)
            envelope, public = sign_baseline(candidate, self.private, self.password)
            decoded, fingerprint = verify_baseline(json.dumps(envelope).encode(), public)
            self.assertEqual(decoded, candidate)
            self.assertIn('overflow_gap_ids', inventory)
            self.assertNotIn('overflow_gap_ids', decoded['persistence_v2'])
            self.assertEqual(decoded['persistence_v2']['overflow_failures'], inventory['overflow_failures'])
            envelope['snapshot']['persistence_v2']['notes'][0] = 'changed'
            with self.assertRaises(ValueError):
                verify_baseline(json.dumps(envelope).encode(), public)

    def test_key_generation(self):
        self.assertTrue(self.private.is_file())
        self.assertEqual(
            public_fingerprint(self.public),
            self.fingerprint
        )

    def test_private_key_permissions(self):
        mode = stat.S_IMODE(self.private.stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_valid_signature(self):
        snapshot, fingerprint = verify_baseline(
            canonical_baseline(self.envelope),
            self.public
        )
        self.assertEqual(snapshot, self.snapshot)
        self.assertEqual(fingerprint, self.fingerprint)
        self.assertEqual(self.derived_public, self.public)


    def persistence_v2_snapshot(self):
        snapshot = copy.deepcopy(self.snapshot)

        snapshot["persistence_v2"] = {
            "schema": 2,
            "roots": ["/etc/systemd/system"],
            "files": [],
            "entries": {
                "/etc/systemd/system": {
                    "type": "directory",
                    "mode": 0o755,
                    "uid": 0,
                    "gid": 0,
                },
                "/etc/systemd/system/example.service": {
                    "type": "file",
                    "mode": 0o644,
                    "uid": 0,
                    "gid": 0,
                    "sha256": "d" * 64,
                },
            },
            "notes": [],
        }

        return snapshot

    def test_signed_persistence_v2_roundtrip(self):
        original = self.persistence_v2_snapshot()

        envelope, public = sign_baseline(
            original, self.private, self.password
        )

        restored, fingerprint = verify_baseline(
            canonical_baseline(envelope), public
        )

        self.assertEqual(restored, original)
        self.assertEqual(fingerprint, self.fingerprint)

    def test_signed_persistence_hash_tampering(self):
        envelope, public = sign_baseline(
            self.persistence_v2_snapshot(),
            self.private, self.password
        )

        entry = envelope["snapshot"]["persistence_v2"]["entries"][
            "/etc/systemd/system/example.service"
        ]

        entry["sha256"] = "e" * 64

        with self.assertRaises(ValueError):
            verify_baseline(
                canonical_baseline(envelope), public
            )

    def test_signed_persistence_removal_tampering(self):
        envelope, public = sign_baseline(
            self.persistence_v2_snapshot(),
            self.private, self.password
        )

        del envelope["snapshot"]["persistence_v2"]

        with self.assertRaises(ValueError):
            verify_baseline(
                canonical_baseline(envelope), public
            )

    def test_signed_persistence_coverage_tampering(self):
        envelope, public = sign_baseline(
            self.persistence_v2_snapshot(),
            self.private, self.password
        )

        envelope["snapshot"]["persistence_v2"]["notes"].append(
            "Coverage modified"
        )

        with self.assertRaises(ValueError):
            verify_baseline(
                canonical_baseline(envelope), public
            )

    def test_reject_invalid_persistence_v2_before_signing(self):
        snapshot = self.persistence_v2_snapshot()

        snapshot["persistence_v2"]["schema"] = 999

        with self.assertRaises(ValueError):
            sign_baseline(
                snapshot, self.private, self.password
            )

    def aide_snapshot(self):
        snapshot = copy.deepcopy(self.snapshot)

        snapshot["aide_reference_v1"] = {
            "collected_at": snapshot["created"],
            "reference": {
                "configuration": {
                    "sha256": "d" * 64,
                    "size": 1024
                },
                "database": {
                    "sha256": "e" * 64,
                    "size": 4096
                }
            }
        }

        return snapshot

    def test_signed_aide_reference_roundtrip(self):
        snapshot = self.aide_snapshot()

        envelope, public = sign_baseline(
            snapshot, self.private, self.password
        )

        verified, fingerprint = verify_baseline(
            canonical_baseline(envelope), self.public
        )

        self.assertEqual(verified, snapshot)
        self.assertEqual(fingerprint, self.fingerprint)

    def test_signed_aide_reference_tampering_rejected(self):
        envelope, public = sign_baseline(
            self.aide_snapshot(),
            self.private,
            self.password
        )

        envelope["snapshot"]["aide_reference_v1"][
            "reference"
        ]["database"]["sha256"] = "f" * 64

        with self.assertRaisesRegex(
            ValueError, "Signature verification failed"
        ):
            verify_baseline(
                canonical_baseline(envelope), self.public
            )

    def test_invalid_aide_reference_cannot_be_signed(self):
        snapshot = self.aide_snapshot()

        snapshot["aide_reference_v1"][
            "reference"
        ]["database"]["sha256"] = "invalid"

        with self.assertRaises(ValueError):
            sign_baseline(
                snapshot, self.private, self.password
            )

    def test_aide_legacy_baseline_unverified(self):
        from zerotamper.aide_reference import compare_aide_baseline

        reference = self.aide_snapshot()[
            "aide_reference_v1"
        ]["reference"]

        for baseline in (None, self.snapshot):
            with self.subTest(baseline=baseline):
                self.assertEqual(
                    compare_aide_baseline(
                        reference, baseline,
                        self.snapshot["identity"]
                    ),
                    ("unverified", ())
                )

    def test_aide_reference_match(self):
        from zerotamper.aide_reference import compare_aide_baseline

        snapshot = self.aide_snapshot()
        reference = snapshot["aide_reference_v1"]["reference"]

        self.assertEqual(
            compare_aide_baseline(
                reference, snapshot, snapshot["identity"]
            ),
            ("match", ())
        )

    def test_aide_reference_mismatches(self):
        from zerotamper.aide_reference import compare_aide_baseline

        snapshot = self.aide_snapshot()

        for name in ("configuration", "database"):
            with self.subTest(name=name):
                reference = copy.deepcopy(
                    snapshot["aide_reference_v1"]["reference"]
                )

                reference[name]["sha256"] = "f" * 64

                self.assertEqual(
                    compare_aide_baseline(
                        reference, snapshot, snapshot["identity"]
                    ),
                    ("mismatch", (name,))
                )

    def test_aide_different_device_rejected(self):
        from zerotamper.aide_reference import compare_aide_baseline

        snapshot = self.aide_snapshot()
        reference = snapshot["aide_reference_v1"]["reference"]

        self.assertEqual(
            compare_aide_baseline(
                reference, snapshot, "0" * 64
            ),
            ("device_mismatch", ())
        )

    def test_aide_invalid_collection_timestamp(self):
        from zerotamper.aide_reference import (
            validate_aide_baseline_record
        )

        for stamp in (
            None, "", "invalid",
            "2026-12-21T00:00:00",
            "x" * 65
        ):
            with self.subTest(stamp=stamp):
                record = self.aide_snapshot()["aide_reference_v1"]
                record["collected_at"] = stamp

                with self.assertRaises(ValueError):
                    validate_aide_baseline_record(record)

    def test_modified_identity_rejected(self):
        envelope = copy.deepcopy(self.envelope)
        envelope["snapshot"]["identity"] = "0" * 64

        with self.assertRaisesRegex(
            ValueError, "Signature verification failed"
        ):
            verify_baseline(
                canonical_baseline(envelope), self.public
            )

    def test_modified_file_hash_rejected(self):
        envelope = copy.deepcopy(self.envelope)
        envelope["snapshot"]["files"]["/etc/hosts"] = "0" * 64

        with self.assertRaises(ValueError):
            verify_baseline(
                canonical_baseline(envelope), self.public
            )

    def test_wrong_public_key_rejected(self):
        folder, _ = generate_signing_keys(self.root, self.password)
        wrong_key = (folder / "signing-public.pem").read_bytes()

        with self.assertRaises(ValueError):
            verify_baseline(
                canonical_baseline(self.envelope), wrong_key
            )

    def test_modified_signature_rejected(self):
        envelope = copy.deepcopy(self.envelope)
        signature = bytearray(
            base64.b64decode(envelope["signature"])
        )
        signature[0] ^= 1

        envelope["signature"] = base64.b64encode(
            signature
        ).decode("ascii")

        with self.assertRaises(ValueError):
            verify_baseline(
                canonical_baseline(envelope), self.public
            )

    def test_invalid_base64_rejected(self):
        envelope = copy.deepcopy(self.envelope)
        envelope["signature"] = "!!!invalid!!!"

        with self.assertRaises(ValueError):
            verify_baseline(
                canonical_baseline(envelope), self.public
            )

    def test_duplicate_json_keys_rejected(self):
        raw = b'{"schema":1,"schema":2}'

        with self.assertRaisesRegex(ValueError, "Duplicate"):
            parse_baseline(raw)

    def test_nested_duplicate_keys_rejected(self):
        raw = b'{"snapshot":{"identity":"a","identity":"b"}}'

        with self.assertRaisesRegex(ValueError, "Duplicate"):
            parse_baseline(raw)

    def test_malformed_json_rejected(self):
        with self.assertRaises(ValueError):
            verify_baseline(b'{"broken":', self.public)

    def test_unsigned_baseline_rejected(self):
        with self.assertRaises(ValueError):
            verify_baseline(
                canonical_baseline(self.snapshot),
                self.public
            )

    def test_canonical_json_deterministic(self):
        self.assertEqual(
            canonical_baseline({"b": 2, "a": 1}),
            canonical_baseline({"a": 1, "b": 2})
        )

    def test_insecure_private_key_rejected(self):
        path = self.root / "insecure.pem"
        path.write_bytes(self.private.read_bytes())
        path.chmod(0o644)

        try:
            with self.assertRaises(ValueError):
                sign_baseline(self.snapshot, path, self.password)
        finally:
            path.unlink()

    def test_symlink_key_rejected(self):
        path = self.root / "symlink.pem"
        path.symlink_to(self.private)

        try:
            with self.assertRaises(OSError):
                baseline_read(path, private=True)
        finally:
            path.unlink()


    def test_private_key_encrypted_at_rest(self):
        self.assertTrue(
            self.private.read_bytes().startswith(
                b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
            )
        )

    def test_wrong_signing_passphrase_rejected(self):
        with self.assertRaises(ValueError):
            sign_baseline(
                self.snapshot, self.private, "wrong-passphrase"
            )

    def test_short_signing_passphrase_rejected(self):
        before = set(self.root.iterdir())

        with self.assertRaises(ValueError):
            generate_signing_keys(self.root, "short")

        self.assertEqual(before, set(self.root.iterdir()))


if __name__ == "__main__":
    unittest.main()
