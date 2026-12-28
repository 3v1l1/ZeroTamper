import time
import subprocess
import unittest

from unittest.mock import patch

from zerotamper.clamav_freshness import (
    database_freshness,
    probe_database_freshness,
)


class ClamAVFreshnessTests(unittest.TestCase):

    def setUp(self):
        self.timestamp = time.mktime(
            time.strptime(
                "Wed Dec 16 11:58:45 2026",
                "%a %b %d %H:%M:%S %Y"
            )
        )
        self.version = (
            "ClamAV 1.5.5/28213/"
            "Wed Dec 16 11:58:45 2026"
        )

    def test_fresh_database(self):
        for hours in (0, 12, 24):
            with self.subTest(hours=hours):
                state, _ = database_freshness(
                    self.version,
                    now=self.timestamp + hours * 3600
                )
                self.assertEqual(state, "fresh")

    def test_aging_database(self):
        for hours in (25, 36, 48):
            with self.subTest(hours=hours):
                state, _ = database_freshness(
                    self.version,
                    now=self.timestamp + hours * 3600
                )
                self.assertEqual(state, "aging")

    def test_stale_database(self):
        state, detail = database_freshness(
            self.version,
            now=self.timestamp + 144 * 3600
        )
        self.assertEqual(state, "stale")
        self.assertIn("28213", detail)

    def test_future_database(self):
        state, _ = database_freshness(
            self.version,
            now=self.timestamp - 3600
        )
        self.assertEqual(state, "unverified")

    def test_invalid_database_versions(self):
        for value in (
            None,
            "",
            "ClamAV 1.5.5",
            "ClamAV 1.5.5/28213/invalid",
            "x" * 513,
        ):
            with self.subTest(value=value):
                state, _ = database_freshness(value)
                self.assertEqual(state, "unverified")

    def test_probe_timeout(self):
        with patch(
            "zerotamper.clamav_freshness.trusted_run",
            side_effect=subprocess.TimeoutExpired(
                "clamscan", 5
            )
        ):
            state, _ = probe_database_freshness(
                "/usr/bin/clamscan"
            )
            self.assertEqual(state, "unverified")


if __name__ == "__main__":
    unittest.main()
