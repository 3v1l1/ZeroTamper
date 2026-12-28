import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper.trusted_exec import (
    trusted_path,
    find_executable,
    require_executable,
    safe_environment,
    SYSTEM_PATH,
)


class TrustedExecutionTests(unittest.TestCase):

    def test_system_executable(self):
        path = Path(require_executable("sh"))

        self.assertTrue(path.is_absolute())
        self.assertEqual(path.stat().st_uid, 0)
        self.assertFalse(path.stat().st_mode & 0o022)

    def test_system_symlinks(self):
        path = trusted_path("/bin/sh")

        self.assertTrue(Path(path).is_file())
        self.assertFalse(Path(path).is_symlink())

    def test_untrusted_directory_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fake-engine"
            path.write_text("#!/bin/sh\nexit 0\n")
            path.chmod(0o755)

            with self.assertRaises(ValueError):
                trusted_path(path)

    def test_relative_path_rejected(self):
        with self.assertRaises(ValueError):
            trusted_path("./engine")

    def test_invalid_executable_names(self):
        for name in (
            "../sh", "/bin/sh", "sh;echo",
            "", "sh -c", ".."
        ):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    find_executable(name)

    def test_missing_executable(self):
        name = "zerotamper-nonexistent-engine-test"

        self.assertIsNone(find_executable(name))

        with self.assertRaises(RuntimeError):
            require_executable(name)

    def test_path_hijacking_prevented(self):
        expected = require_executable("sh")

        with tempfile.TemporaryDirectory() as directory:
            fake = Path(directory) / "sh"
            fake.write_text("#!/bin/sh\nexit 1\n")
            fake.chmod(0o755)

            with patch.dict(os.environ, {"PATH": directory}):
                self.assertEqual(
                    require_executable("sh"), expected
                )

    def test_environment_sanitized(self):
        unsafe = {
            "PATH": "/tmp/untrusted",
            "LD_PRELOAD": "/tmp/fake.so",
            "LD_LIBRARY_PATH": "/tmp/libraries",
            "PYTHONPATH": "/tmp/modules",
            "PYTHONHOME": "/tmp/python",
            "BASH_ENV": "/tmp/startup",
            "ENV": "/tmp/startup",
            "OPENSSL_CONF": "/tmp/openssl.cnf",
            "OPENSSL_MODULES": "/tmp/providers",
            "TAR_OPTIONS": "--unsafe-option",
            "GCONV_PATH": "/tmp/conversion",
            "AGE_PLUGIN_PATH": "/tmp/plugins",
        }

        with patch.dict(os.environ, unsafe):
            env = safe_environment()

            self.assertEqual(env["PATH"], SYSTEM_PATH)
            self.assertEqual(env["LC_ALL"], "C")

            for name in unsafe:
                if name != "PATH":
                    self.assertNotIn(name, env)


if __name__ == "__main__":
    unittest.main()
