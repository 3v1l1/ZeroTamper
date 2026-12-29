"""Check fixture isolation with simulated age-keygen usage output."""
import unittest
from subprocess import CompletedProcess
from unittest.mock import patch

import test_protected_identities as identities


class FixtureCompatibility(unittest.TestCase):
    def exercise(self, usage, code=0, fail_pq=False):
        class Classic(identities.ProtectedIdentityTests):
            pass
        class Hybrid(identities.PostQuantumIdentityTests):
            pass

        def generate(path, password, classic):
            if fail_pq and not classic:
                raise RuntimeError("fixture generation failed")
            path.write_bytes(b"age-encryption.org/v1\n")
            path.chmod(0o600)
            return path, "age1example" if classic else "age1pq1example"

        suite = unittest.TestSuite([Classic("test_encrypted_key_formats"),
                                    Hybrid("test_encrypted_key_formats")])
        result = unittest.TestResult()
        with patch("age_support.find_executable", side_effect=lambda name: "/usr/bin/" + name), \
                patch.object(identities, "age_command", side_effect=lambda name: name), \
                patch.object(identities, "trusted_run",
                             return_value=CompletedProcess([], code, b"", usage)), \
                patch.object(identities, "generate_protected_age_identity", side_effect=generate) as gen:
            suite.run(result)
        self.assertFalse(result.failures)
        return result, [call.kwargs["classic"] for call in gen.call_args_list]

    def test_classic_only(self):
        result, modes = self.exercise(b"Usage: age-keygen [-o FILE]", 1)
        self.assertTrue(result.wasSuccessful())
        self.assertEqual(modes, [True])
        self.assertEqual(result.testsRun, 2)
        self.assertEqual(len(result.skipped), 1)
        self.assertIn("Hybrid", result.skipped[0][0].id())

    def test_both_modes(self):
        result, modes = self.exercise(b"Usage: age-keygen [-pq]")
        self.assertTrue(result.wasSuccessful())
        self.assertEqual(modes, [True, False])
        self.assertFalse(result.skipped)

    def test_broken_probe_is_an_error(self):
        result, modes = self.exercise(b"unavailable", 1)
        self.assertEqual(modes, [True])
        self.assertEqual(len(result.errors), 1)
        self.assertFalse(result.skipped)

    def test_broken_supported_keygen_is_an_error(self):
        result, modes = self.exercise(b"Usage: age-keygen [-pq]", fail_pq=True)
        self.assertEqual(modes, [True, False])
        self.assertEqual(len(result.errors), 1)
        self.assertFalse(result.skipped)
