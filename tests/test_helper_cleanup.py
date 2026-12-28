import importlib.machinery
import importlib.util
import signal
import subprocess
import sys
import unittest

from pathlib import Path
from unittest.mock import Mock, patch, call

loader = importlib.machinery.SourceFileLoader(
    "helper_cleanup_test",
    str(Path(__file__).resolve().parents[1]
        / "admin/zerotamper-audit-helper")
)

spec = importlib.util.spec_from_loader(
    loader.name, loader
)

helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)


class HelperCleanupTests(unittest.TestCase):

    def test_termination_sequence(self):
        child = Mock()
        child.pid = 12345

        with (
            patch.object(helper.os, "killpg") as kill,
            patch.object(helper.time, "sleep"),
        ):
            helper.terminate(child)

            self.assertEqual(
                kill.call_args_list,
                [
                    call(child.pid, signal.SIGTERM),
                    call(child.pid, signal.SIGKILL),
                ]
            )

            child.wait.assert_called_once_with(timeout=5)

    def test_disappearing_process_group(self):
        child = Mock()
        child.pid = 12345

        with (
            patch.object(
                helper.os, "killpg",
                side_effect=ProcessLookupError
            ),
            patch.object(helper.time, "sleep"),
        ):
            helper.terminate(child)

        child.wait.assert_called_once_with(timeout=5)

    def test_unconfirmed_termination(self):
        child = Mock()
        child.pid = 12345

        child.wait.side_effect = subprocess.TimeoutExpired(
            "test", 5
        )

        with (
            patch.object(helper.os, "killpg"),
            patch.object(helper.time, "sleep"),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "termination could not be confirmed"
            ):
                helper.terminate(child)

    def test_real_process_termination(self):
        child = subprocess.Popen(
            [
                sys.executable, "-I", "-c",
                "import time; time.sleep(60)"
            ],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        try:
            helper.terminate(child)
            self.assertIsNotNone(child.poll())
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
