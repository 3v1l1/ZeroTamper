"""ZT-15: retain the invoked tool name after validating its target."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import scanner
from zerotamper import trusted_exec as trusted


class ToolDispatch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name).resolve()
        self.alias = self.directory / "last"
        self.alias.symlink_to("/bin/sh")
        self.resolved = str(self.alias.resolve(strict=True))

    def test_discovery_keeps_alias(self):
        with patch.object(trusted, "SYSTEM_DIRS", (str(self.directory),)), \
             patch.object(trusted, "trusted_path", return_value=self.resolved) as check:
            self.assertEqual(trusted.find_executable("last"), str(self.alias))
            check.assert_called_once_with(self.alias)

    def test_argv_keeps_alias(self):
        args = [self.alias, "-n", "15", "-w"]
        with patch.object(trusted, "trusted_path", return_value=self.resolved) as check:
            self.assertEqual(trusted.trusted_argv(args), [str(self.alias), "-n", "15", "-w"])
            check.assert_called_once_with(str(self.alias))
        self.assertIsInstance(args[0], Path)

    def test_scanner_dispatch(self):
        # Simulate trust only for a private fixture linked to the system shell.
        # The real subprocess selects its output from the actual invocation name.
        def fixture(path):
            self.assertEqual(Path(path), self.alias)
            self.assertEqual(os.readlink(path), "/bin/sh")
            return self.resolved
        with patch.object(trusted, "SYSTEM_DIRS", (str(self.directory),)), \
             patch.object(trusted, "trusted_path", side_effect=fixture):
            code, text = scanner.command(["last", "-c",
                'case "$0" in */last) echo dispatched;; *) exit 42;; esac'])
        self.assertEqual((code, text), (0, "dispatched"))

    def test_absolute_rejection(self):
        with patch.object(trusted, "trusted_path", side_effect=ValueError("untrusted")), \
             patch.object(subprocess, "run") as run:
            with self.assertRaises(ValueError):
                trusted.trusted_run([self.alias])
            run.assert_not_called()

    def test_discovery_rejects_without_trust(self):
        with patch.object(trusted, "SYSTEM_DIRS", (str(self.directory),)):
            self.assertIsNone(trusted.find_executable("last"))

    def test_recheck_before_execution(self):
        with patch.object(trusted, "SYSTEM_DIRS", (str(self.directory),)), \
             patch.object(trusted, "trusted_path", side_effect=[self.resolved, ValueError("changed")]), \
             patch.object(subprocess, "Popen") as popen:
            path = trusted.require_executable("last")
            with self.assertRaises(ValueError):
                trusted.trusted_popen([path])
            popen.assert_not_called()

    def test_named_popen(self):
        with patch.object(trusted, "SYSTEM_DIRS", (str(self.directory),)), \
             patch.object(trusted, "trusted_path", return_value=self.resolved), \
             patch.object(subprocess, "Popen") as popen:
            trusted.trusted_popen(["last", "-n", "15", "-w"])
            self.assertEqual(popen.call_args.args[0], [str(self.alias), "-n", "15", "-w"])

    def test_override_rejected(self):
        for launch in (trusted.trusted_run, trusted.trusted_popen):
            with self.assertRaises(ValueError):
                launch(["last"], executable="/bin/sh")
            with self.assertRaises(ValueError):
                launch(["last"], shell=True)
