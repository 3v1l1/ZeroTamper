import copy
import json
import tempfile
import unittest

from pathlib import Path

import zerotamper.__main__ as app

from zerotamper.protected_integrity import (
    FIXED_FILES,
    FIXED_DIRECTORIES,
    validate_inventory,
    compare_protected_inventory,
)


def fixture():
    inventory = {
        "schema": 1,
        "files": {
            path: {"state": "absent"}
            for path in FIXED_FILES
        },
        "directories": {
            path: "complete"
            for path in FIXED_DIRECTORIES
        },
    }

    inventory["files"]["/etc/passwd"] = {
        "state": "hashed",
        "sha256": "a" * 64,
        "uid": 0,
        "gid": 0,
        "mode": 0o644,
        "size": 100,
    }

    return inventory


class IntegrityComparisonTests(unittest.TestCase):

    def setUp(self):
        self.old = fixture()
        self.new = copy.deepcopy(self.old)

    def compare(self):
        return compare_protected_inventory(
            self.new, self.old
        )

    def test_unchanged(self):
        self.assertEqual(
            self.compare()["status"], "NO CHANGE"
        )

    def test_content_change(self):
        self.new["files"]["/etc/passwd"]["sha256"] = "b" * 64

        result = self.compare()

        self.assertEqual(result["status"], "REVIEW")
        self.assertIn("content hash", result["detail"])

    def test_permission_and_group_change(self):
        record = self.new["files"]["/etc/passwd"]
        record["mode"] = 0o600
        record["gid"] = 100

        result = self.compare()

        self.assertEqual(result["status"], "REVIEW")
        self.assertIn("permissions", result["detail"])
        self.assertIn("group", result["detail"])

    def test_added_file(self):
        self.new["files"]["/etc/sudoers.d/test"] = (
            copy.deepcopy(self.old["files"]["/etc/passwd"])
        )

        result = self.compare()

        self.assertEqual(result["status"], "REVIEW")
        self.assertIn(
            "/etc/sudoers.d/test: created",
            result["detail"]
        )

    def test_removed_file(self):
        self.old["files"]["/etc/sudoers.d/test"] = (
            copy.deepcopy(self.old["files"]["/etc/passwd"])
        )

        result = self.compare()

        self.assertEqual(result["status"], "REVIEW")
        self.assertIn(
            "/etc/sudoers.d/test: removed",
            result["detail"]
        )

    def test_partial_inventory_not_removal(self):
        self.old["files"]["/etc/sudoers.d/test"] = (
            copy.deepcopy(self.old["files"]["/etc/passwd"])
        )

        self.new["directories"]["/etc/sudoers.d"] = "partial"

        result = self.compare()

        self.assertEqual(result["status"], "REVIEW")
        self.assertIn("verification lost", result["detail"])
        self.assertEqual(
            result["protected_coverage"]["changed"], 0
        )
        self.assertEqual(
            result["protected_coverage"]["unverified"], 1
        )

    def test_missing_baseline(self):
        result = compare_protected_inventory(
            self.new, None
        )

        self.assertEqual(result["status"], "NOT CHECKED")

    def test_unsafe_metadata_rejected(self):
        self.new["files"]["/etc/passwd"]["mode"] = 0o666

        with self.assertRaises(ValueError):
            validate_inventory(self.new)

    def test_directory_presence_change(self):
        self.old["directories"]["/etc/sudoers.d"] = "absent"

        result = self.compare()

        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(
            result["protected_coverage"]["directory_changes"],
            1
        )


class IntegritySignatureTests(unittest.TestCase):

    password = "Disposable-H2-Signing-Test"

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)

        cls.key = Path(temp.name) / "signing.pem"

        private = app.openssl_run(
            "genpkey", "-algorithm", "ED25519"
        )

        with app.signing_memory_fd(
            cls.password.encode() + b"\n"
        ) as fd:

            encrypted = app.openssl_run(
                "pkcs8", "-topk8",
                "-v2", "aes-256-cbc",
                "-iter", "600000",
                "-passout", f"fd:{fd}",
                data=private,
                pass_fds=(fd,)
            )

        cls.key.write_bytes(encrypted)
        cls.key.chmod(0o600)

    def setUp(self):
        self.snapshot = {
            "schema": 1,
            "created": "2026-12-22T00:00:00+00:00",
            "identity": "a" * 64,
            "files": {},
            "enabled_services": [],
            "protected_integrity_v1": fixture(),
        }

    def sign(self):
        return app.sign_baseline(
            self.snapshot,
            self.key,
            self.password
        )

    def test_signed_inventory_roundtrip(self):
        envelope, public = self.sign()

        restored, _ = app.verify_baseline(
            json.dumps(envelope).encode(),
            public
        )

        self.assertEqual(restored, self.snapshot)

    def test_signed_metadata_tampering_rejected(self):
        envelope, public = self.sign()

        envelope["snapshot"]["protected_integrity_v1"][
            "files"
        ]["/etc/passwd"]["mode"] = 0o600

        with self.assertRaises(ValueError):
            app.verify_baseline(
                json.dumps(envelope).encode(),
                public
            )

    def test_legacy_baseline_compatible(self):
        self.snapshot.pop("protected_integrity_v1")

        envelope, public = self.sign()

        restored, _ = app.verify_baseline(
            json.dumps(envelope).encode(),
            public
        )

        self.assertEqual(restored, self.snapshot)

    def test_invalid_inventory_cannot_be_signed(self):
        self.snapshot["protected_integrity_v1"][
            "files"
        ]["/etc/shadow"] = {"state": "absent"}

        with self.assertRaises(ValueError):
            self.sign()


if __name__ == "__main__":
    unittest.main()
