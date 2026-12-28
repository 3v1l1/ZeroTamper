import copy
import json
import unittest

from unittest.mock import patch

import zerotamper.live_audit as client

from zerotamper.protected_integrity import (
    FIXED_FILES,
    FIXED_DIRECTORIES,
)


class IntegrityClientTests(unittest.TestCase):

    def setUp(self):
        self.inventory = {
            "schema": 1,
            "files": {
                path: {"state": "absent"}
                for path in FIXED_FILES
            },
            "directories": {
                path: "absent"
                for path in FIXED_DIRECTORIES
            },
        }

    def collect(self, inventory, code=0):
        response = {
            "engine": "integrity",
            "returncode": code,
            "report": json.dumps(inventory),
            "stderr": "",
        }

        with patch.object(
            client, "run_audit",
            return_value=response
        ) as request:

            result = client.collect_protected_inventory()

            request.assert_called_once()
            self.assertEqual(
                request.call_args.args[0],
                "integrity"
            )

            return result

    def test_valid_inventory(self):
        self.assertEqual(
            self.collect(self.inventory),
            self.inventory
        )

    def test_failed_operation_rejected(self):
        with self.assertRaises(ValueError):
            self.collect(self.inventory, code=1)

    def test_boolean_exit_code_rejected(self):
        with self.assertRaises(ValueError):
            self.collect(self.inventory, code=False)

    def test_unexpected_path_rejected(self):
        bad = copy.deepcopy(self.inventory)
        bad["files"]["/etc/shadow"] = {
            "state": "absent"
        }

        with self.assertRaises(ValueError):
            self.collect(bad)

    def test_missing_required_path_rejected(self):
        bad = copy.deepcopy(self.inventory)
        bad["files"].pop("/etc/passwd")

        with self.assertRaises(ValueError):
            self.collect(bad)

    def test_false_coverage_rejected(self):
        bad = copy.deepcopy(self.inventory)

        bad["directories"]["/etc/pam.d"] = "complete"
        bad["files"]["/etc/pam.d/test"] = {
            "state": "unavailable"
        }

        with self.assertRaises(ValueError):
            self.collect(bad)

    def test_cancelled_response_rejected(self):
        response = {
            "engine": "integrity",
            "returncode": 0,
            "report": json.dumps(self.inventory),
        }

        with patch.object(
            client, "run_audit",
            return_value=response
        ):
            with self.assertRaisesRegex(
                ValueError, "cancelled"
            ):
                client.collect_protected_inventory(
                    lambda: True
                )


if __name__ == "__main__":
    unittest.main()
