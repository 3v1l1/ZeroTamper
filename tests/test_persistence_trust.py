import tempfile
import unittest

from pathlib import Path
from copy import deepcopy

from zerotamper.persistence import collect_persistence
from zerotamper.baseline_trust import (
    persistence_replacement_warnings as warnings
)


class PersistenceTrustTests(unittest.TestCase):

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)

        self.root = Path(temp.name).resolve()
        self.file = self.root / "example.service"
        self.file.write_text("original")

        self.old = {
            "persistence_v2": collect_persistence([self.root])
        }
        self.new = deepcopy(self.old)

    def test_no_active_baseline(self):
        self.assertEqual(warnings(None, self.new), [])

    def test_legacy_upgrade(self):
        self.assertEqual(
            warnings({"persistence_v1": {}}, self.new), []
        )

    def test_unchanged_reference(self):
        self.assertEqual(warnings(self.old, self.new), [])

    def test_downgrade(self):
        del self.new["persistence_v2"]

        self.assertTrue(any(
            "downgrade" in message
            for message in warnings(self.old, self.new)
        ))

    def test_scope_change(self):
        self.new["persistence_v2"] = collect_persistence([])

        self.assertTrue(any(
            "scope changed" in message
            for message in warnings(self.old, self.new)
        ))

    def test_evidence_replacement(self):
        self.file.write_text("modified")

        self.new["persistence_v2"] = collect_persistence(
            [self.root]
        )

        self.assertTrue(any(
            "evidence replacement" in message
            for message in warnings(self.old, self.new)
        ))

    def test_coverage_change(self):
        self.new["persistence_v2"]["notes"].append(
            "Permission denied"
        )

        self.assertTrue(any(
            "coverage limitations changed" in message
            for message in warnings(self.old, self.new)
        ))


if __name__ == "__main__":
    unittest.main()
