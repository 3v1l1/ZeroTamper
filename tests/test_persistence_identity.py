import tempfile
import unittest

from copy import deepcopy
from pathlib import Path
from zerotamper import persistence as p


class PersistenceIdentityTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        root = Path(temp.name).resolve()
        (root / "example.service").write_text("test")

        self.snapshot = {
            "identity": "a" * 64,
            "persistence_v2": p.collect_persistence([root])
        }

        self.baseline = deepcopy(self.snapshot)
        self.fingerprint = "b" * 64

    def compare(self, rejected=False):
        return p.compare_snapshot_persistence(
            self.snapshot,
            self.baseline,
            self.fingerprint,
            rejected
        )

    def test_matching_identity(self):
        self.assertEqual(self.compare()["status"], "NO CHANGE")

    def test_different_identity(self):
        self.baseline["identity"] = "c" * 64
        self.assertEqual(self.compare()["status"], "REVIEW")

    def test_unavailable_current_identity(self):
        self.snapshot["identity"] = "unavailable"
        self.assertEqual(self.compare()["status"], "NOT CHECKED")

    def test_matching_invalid_identities(self):
        for value in ("absent", "unavailable", "", "invalid"):
            with self.subTest(value=value):
                self.snapshot["identity"] = value
                self.baseline["identity"] = value
                self.assertEqual(
                    self.compare()["status"], "NOT CHECKED"
                )

    def test_missing_signature_verification(self):
        self.fingerprint = None
        self.assertEqual(self.compare()["status"], "NOT CHECKED")

    def test_rejected_baseline(self):
        self.assertEqual(
            self.compare(rejected=True)["status"], "NOT CHECKED"
        )

    def test_no_baseline(self):
        self.baseline = None
        self.assertEqual(self.compare()["status"], "NOT CHECKED")

    def test_legacy_baseline(self):
        del self.baseline["persistence_v2"]
        self.baseline["persistence_v1"] = {
            "entries": {}, "notes": []
        }
        self.assertEqual(self.compare()["status"], "NOT CHECKED")


if __name__ == "__main__":
    unittest.main()
