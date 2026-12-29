import tempfile
import unittest
import time
from pathlib import Path
from unittest.mock import patch

from zerotamper import package_exec as engine
from zerotamper.malware import ScanCancelled
from zerotamper.package_integrity import OUTPUT_LIMIT


class PackageExecutionTests(unittest.TestCase):

    def run_python(self, code, **kwargs):
        return engine.run_bounded(
            ["python3", "-I", "-S", "-c", code],
            **kwargs
        )

    def test_normal_execution(self):
        result = self.run_python(
            "import sys; print('output'); "
            "print('diagnostic', file=sys.stderr)"
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"output\n")
        self.assertEqual(result.stderr, b"diagnostic\n")
        self.assertFalse(result.incomplete)

    def test_nonzero_exit_preserved(self):
        result = self.run_python(
            "import sys; sys.exit(1)"
        )
        self.assertEqual(result.returncode, 1)
        self.assertFalse(result.incomplete)

    def test_timeout(self):
        result = self.run_python(
            "import time; time.sleep(10)",
            timeout=0.2
        )
        self.assertTrue(result.incomplete)
        self.assertIn("timed out", result.reason)
        self.assertLess(result.returncode, 0)

    def test_cancel_before_launch(self):
        with patch.object(engine, "trusted_popen") as launch:
            with self.assertRaises(ScanCancelled):
                self.run_python(
                    "pass",
                    cancelled=lambda: True
                )

            launch.assert_not_called()

    def test_cancel_running_process(self):
        children = []
        original = engine.trusted_popen

        def capture(*args, **kwargs):
            child = original(*args, **kwargs)
            children.append(child)
            return child

        with patch.object(
            engine, "trusted_popen",
            side_effect=capture
        ):
            with self.assertRaises(ScanCancelled):
                self.run_python(
                    "import time; time.sleep(10)",
                    cancelled=lambda: bool(children)
                )

        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].poll())

    def test_stdout_limit(self):
        result = self.run_python(
            f"import os; os.write(1, b'x' * {OUTPUT_LIMIT * 2})"
        )
        self.assertTrue(result.incomplete)
        self.assertLessEqual(len(result.stdout), OUTPUT_LIMIT)
        self.assertIn("output limit", result.reason)

    def test_stderr_limit(self):
        result = self.run_python(
            f"import os; os.write(2, b'x' * {OUTPUT_LIMIT * 2})"
        )
        self.assertTrue(result.incomplete)
        self.assertLessEqual(len(result.stderr), OUTPUT_LIMIT)
        self.assertIn("output limit", result.reason)

    def test_invalid_timeout(self):
        for timeout in (0, -1, 121, float("nan"), True):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    self.run_python("pass", timeout=timeout)

    def test_untrusted_executable_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            executable = Path(directory) / "fake-rpm"
            executable.write_text("#!/bin/sh\nexit 0\n")
            executable.chmod(0o700)

            with self.assertRaises((OSError, ValueError)):
                engine.run_bounded([str(executable)])


    def assert_descendant_stopped(self, pid):
        deadline = time.monotonic() + 2

        while time.monotonic() < deadline:
            try:
                info = Path(
                    f"/proc/{pid}/stat"
                ).read_text()

            except (FileNotFoundError, ProcessLookupError):
                # A reaped child can disappear before open or during read.
                return

            state = info.rsplit(")", 1)[1].split()[0]

            if state in ("Z", "X"):
                return

            time.sleep(0.05)

        self.fail("Descendant process remained active.")

    def test_descendant_disappears_during_stat_read(self):
        with patch.object(Path, "read_text", side_effect=ProcessLookupError):
            self.assert_descendant_stopped(123)

    def test_descendant_permission_error_is_not_success(self):
        with patch.object(Path, "read_text", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                self.assert_descendant_stopped(123)

    def test_running_descendant_still_fails(self):
        with patch.object(Path, "read_text", return_value="123 (child) R"), \
             patch.object(time, "monotonic", side_effect=[0, 1, 3]), \
             patch.object(time, "sleep"):
            with self.assertRaisesRegex(AssertionError, "remained active"):
                self.assert_descendant_stopped(123)

    def test_descendant_after_normal_parent_exit(self):
        result = self.run_python("""
import os
import time

pid = os.fork()

if pid == 0:
    time.sleep(6)
    os._exit(0)

print(pid, flush=True)
os._exit(0)
""")

        self.assertEqual(result.returncode, 0)
        self.assertFalse(result.incomplete)

        pid = int(result.stdout.strip())

        self.assert_descendant_stopped(pid)

    def test_descendant_cleanup_on_timeout(self):
        result = self.run_python("""
import os
import time

pid = os.fork()

if pid == 0:
    time.sleep(6)
    os._exit(0)

print(pid, flush=True)
time.sleep(6)
""", timeout=1)

        self.assertTrue(result.incomplete)
        self.assertIn("timed out", result.reason)

        pid = int(result.stdout.strip())

        self.assert_descendant_stopped(pid)


if __name__ == "__main__":
    unittest.main()
