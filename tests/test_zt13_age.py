"""Simulate keygen releases independently of the installed age version."""
import tempfile
import unittest
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import patch
from zerotamper import vault_crypto as vault


class AgeSelection(unittest.TestCase):
    def check_selection(self, minor, classic, expected, *, wrong=False):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "identity.age"
            commands = []
            def run(args, **kwargs):
                if args == ["age-keygen", "--help"]:
                    help_text = b"Usage: age-keygen" if minor == 2 else b"Usage: age-keygen [-pq]"
                    return CompletedProcess(args, 0, b"", help_text)
                if args == ["age-keygen", "-y"]:
                    self.assertEqual(kwargs["input"], b"fixture")
                    hybrid = commands[0] == ["-pq"] or (not commands[0] and minor == 4)
                    if wrong:
                        hybrid = not hybrid
                    public = (b"age1pq1" if hybrid else b"age1") + b"a"*58
                    return CompletedProcess(args, 0, public, b"")
                self.assertEqual(args[0], "age-keygen")
                commands.append(args[1:])
                return CompletedProcess(args, 0, b"fixture", b"")

            with patch.object(vault, "age_command", side_effect=lambda name:name), \
                 patch.object(vault, "trusted_run", side_effect=run), \
                 patch.object(vault, "vault_crypt", return_value=str(target)) as save:
                def generate():
                    return vault.generate_protected_age_identity(
                        target, "test-only-passphrase", classic=classic)
                if expected is None or wrong:
                    with self.assertRaises(ValueError):
                        generate()
                    save.assert_not_called()
                    self.assertFalse(target.exists())
                else:
                    saved, public = generate()
                    self.assertEqual(saved, str(target))
                    self.assertEqual(public.startswith("age1pq1"), not classic)
                    save.assert_called_once()
                self.assertEqual(commands, [] if expected is None else [expected])

    def test_12_classic(self):
        self.check_selection(2, True, [])

    def test_12_hybrid_rejected(self):
        self.check_selection(2, False, None)

    def test_13_hybrid(self):
        self.check_selection(3, False, ["-pq"])

    def test_13_classic(self):
        self.check_selection(3, True, ["-pq=false"])

    def test_14_hybrid(self):
        self.check_selection(4, False, ["-pq"])

    def test_14_classic(self):
        self.check_selection(4, True, ["-pq=false"])

    def test_unexpected_output_never_saved(self):
        self.check_selection(3, False, ["-pq"], wrong=True)
