import builtins
import importlib.machinery
import importlib.util
import io
import json
import os
import tempfile
import unittest

from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from zerotamper import live_audit as client


loader = importlib.machinery.SourceFileLoader(
    "helper_security_test",
    str(Path(__file__).resolve().parents[1]
        / "admin/zerotamper-audit-helper")
)

spec = importlib.util.spec_from_loader(loader.name, loader)
helper = importlib.util.module_from_spec(spec)
loader.exec_module(helper)


class HelperSecurityTests(unittest.TestCase):


    def trusted_filesystem(self):
        return {
            "/": (0, 0o40755),
            "/usr": (0, 0o40755),
            "/usr/bin": (0, 0o40755),
            "/usr/bin/engine": (0, 0o100755),
        }

    def check_path(self, path, entries, links=None):
        links = links or {}

        def lstat(item, *args, **kwargs):
            uid, mode = entries[str(item)]
            return SimpleNamespace(
                st_uid=uid, st_mode=mode
            )

        def readlink(item, *args, **kwargs):
            return links[str(item)]

        with (
            patch.object(Path, "lstat", new=lstat),
            patch.object(helper.os, "readlink", new=readlink),
        ):
            return helper.trusted(path)

    def test_trusted_root_owned_file(self):
        path = "/usr/bin/engine"

        self.assertEqual(
            self.check_path(path, self.trusted_filesystem()),
            path
        )

    def test_unsafe_ownership_permissions_rejected(self):
        for uid, permissions in (
            (1000, 0o755),
            (0, 0o775),
            (0, 0o777),
        ):
            for location in (
                "/", "/usr", "/usr/bin", "/usr/bin/engine"
            ):
                with self.subTest(uid=uid, location=location):
                    entries = self.trusted_filesystem()

                    kind = (
                        0o100000
                        if location.endswith("engine")
                        else 0o40000
                    )

                    entries[location] = (
                        uid, kind | permissions
                    )

                    with self.assertRaisesRegex(
                        ValueError, "Unsafe ownership"
                    ):
                        self.check_path(
                            "/usr/bin/engine", entries
                        )

    def test_root_owned_symlinks_accepted(self):
        for destination in (
            "/usr/bin/engine", "engine"
        ):
            with self.subTest(destination=destination):
                entries = self.trusted_filesystem()
                entries["/usr/bin/link"] = (0, 0o120777)

                self.assertEqual(
                    self.check_path(
                        "/usr/bin/link",
                        entries,
                        {"/usr/bin/link": destination}
                    ),
                    "/usr/bin/engine"
                )

    def test_untrusted_symlink_rejected(self):
        entries = self.trusted_filesystem()
        entries["/usr/bin/link"] = (1000, 0o120777)

        with self.assertRaisesRegex(
            ValueError, "Untrusted symbolic link"
        ):
            self.check_path(
                "/usr/bin/link",
                entries,
                {"/usr/bin/link": "/usr/bin/engine"}
            )

    def test_writable_original_ancestor_rejected(self):
        entries = self.trusted_filesystem()
        entries["/unsafe"] = (0, 0o40777)
        entries["/unsafe/link"] = (0, 0o120777)

        with self.assertRaisesRegex(
            ValueError, "Unsafe ownership"
        ):
            self.check_path(
                "/unsafe/link",
                entries,
                {"/unsafe/link": "/usr/bin/engine"}
            )

    def test_symlink_loop_rejected(self):
        entries = self.trusted_filesystem()
        entries["/usr/bin/link"] = (0, 0o120777)

        with self.assertRaisesRegex(
            ValueError, "Too many symbolic links"
        ):
            self.check_path(
                "/usr/bin/link",
                entries,
                {"/usr/bin/link": "link"}
            )

    def test_nonregular_file_rejected(self):
        entries = self.trusted_filesystem()
        entries["/usr/bin/engine"] = (0, 0o40755)

        with self.assertRaisesRegex(
            ValueError, "Not a regular trusted file"
        ):
            self.check_path("/usr/bin/engine", entries)

    def test_relative_path_rejected(self):
        with self.assertRaisesRegex(
            ValueError, "Absolute trusted path"
        ):
            helper.trusted("engine")

    def test_nonexecutable_file_rejected(self):
        with (
            patch.object(
                helper.shutil, "which",
                return_value="/usr/bin/engine"
            ),
            patch.object(
                helper, "trusted",
                return_value="/usr/bin/engine"
            ),
            patch.object(
                helper.os, "stat",
                return_value=SimpleNamespace(
                    st_mode=0o100644
                )
            ),
        ):
            with self.assertRaisesRegex(
                ValueError, "not executable"
            ):
                helper.executable("engine")

    def test_executable_uses_fixed_system_path(self):
        with (
            patch.object(
                helper.shutil, "which",
                return_value="/usr/bin/lynis"
            ) as which,
            patch.object(
                helper, "trusted",
                return_value="/usr/bin/lynis"
            ) as trusted,
            patch.object(
                helper.os, "stat",
                return_value=SimpleNamespace(
                    st_mode=0o100755
                )
            ),
        ):
            self.assertEqual(
                helper.executable("lynis"),
                "/usr/bin/lynis"
            )

            which.assert_called_once_with(
                "lynis", path=helper.PATH
            )

            trusted.assert_called_once_with(
                "/usr/bin/lynis"
            )

    def test_missing_executable_rejected(self):
        with patch.object(
            helper.shutil, "which", return_value=None
        ):
            with self.assertRaises(ValueError):
                helper.executable("lynis")


    def test_secure_audit_lock_accepted(self):
        lock = Mock()

        with (
            patch.object(
                helper.os, "fstat",
                return_value=SimpleNamespace(
                    st_uid=0,
                    st_mode=0o100600,
                    st_nlink=1
                )
            ),
            patch.object(helper.fcntl, "flock") as flock,
        ):
            helper.acquire_audit_lock(lock)

            flock.assert_called_once_with(
                lock,
                helper.fcntl.LOCK_EX |
                helper.fcntl.LOCK_NB
            )

    def test_unsafe_audit_lock_rejected(self):
        for uid, mode, links in (
            (1000, 0o100600, 1),
            (0, 0o100644, 1),
            (0, 0o100666, 1),
            (0, 0o100600, 2),
            (0, 0o010600, 1),
            (0, 0o040600, 1),
        ):
            with self.subTest(
                uid=uid, mode=mode, links=links
            ):
                with (
                    patch.object(
                        helper.os, "fstat",
                        return_value=SimpleNamespace(
                            st_uid=uid,
                            st_mode=mode,
                            st_nlink=links
                        )
                    ),
                    patch.object(helper.fcntl, "flock") as flock,
                ):
                    with self.assertRaisesRegex(
                        ValueError, "Unsafe administrator audit lock"
                    ):
                        helper.acquire_audit_lock(Mock())

                    flock.assert_not_called()

    def test_concurrent_audit_rejected(self):
        with (
            patch.object(helper, "validate_audit_lock"),
            patch.object(
                helper.fcntl, "flock",
                side_effect=BlockingIOError
            ),
        ):
            with self.assertRaisesRegex(
                ValueError, "Another administrator audit"
            ):
                helper.acquire_audit_lock(Mock())

    def test_fifo_output_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            fifo = Path(directory) / "pipe"
            os.mkfifo(fifo)

            with self.assertRaises(ValueError):
                helper.read_bounded(fifo)

    def run_helper(self, engine, code=0,
                   report="test evidence", active=None,
                   reference_states=None):

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / "work"
            work.mkdir()

            child = MagicMock()
            child.returncode = code
            child.poll.return_value = (
                None if active else code
            )

            args = ["/usr/bin/test-engine"]

            def local_open(path, *a, **kw):
                if str(path) == "/run/zerotamper-audit.lock":
                    path = root / "audit.lock"
                return builtins.open(path, *a, **kw)

            def fake_popen(*a, **kw):
                kw["stdout"].write(report.encode("utf-8"))
                kw["stderr"].write(b"test diagnostics")

                if engine == "lynis":
                    (work / "report.dat").write_text(report)

                return child

            with (
                patch.object(
                    helper, "aide_reference_state",
                    side_effect=reference_states,
                    return_value={
                        "configuration": {
                            "sha256": "a" * 64,
                            "size": 232
                        },
                        "database": {
                            "sha256": "b" * 64,
                            "size": 306
                        }
                    }
                ),
                patch.object(helper.os, "umask"),
                patch.object(helper.os, "chdir"),
                patch.object(helper, "open",
                             side_effect=local_open, create=True),
                patch.object(helper, "validate_audit_lock"),
                patch.object(helper.fcntl, "flock") as lock,
                patch.object(
                    helper.tempfile, "TemporaryDirectory",
                    return_value=nullcontext(str(work))
                ),
                patch.object(helper, "commands",
                             return_value=args),
                patch.object(helper, "cancelled",
                             return_value=False) as cancel,
                patch.object(helper.resource, "setrlimit") as limit,
                patch.object(helper.subprocess, "Popen",
                             side_effect=fake_popen) as launch,
                patch.object(helper, "terminate") as terminate,
                patch.object(helper.time, "monotonic",
                             return_value=0) as clock,
                patch.object(helper.time, "sleep"),
            ):
                if active == "cancel":
                    cancel.side_effect = [False, True]

                if active == "timeout":
                    clock.side_effect = [0, helper.TIMEOUT]

                try:
                    result = helper.run(engine)
                finally:
                    if active:
                        terminate.assert_called_once_with(child)

                options = launch.call_args.kwargs

                self.assertEqual(options["cwd"], "/")
                self.assertEqual(options["env"], {
                    "PATH": helper.PATH,
                    "HOME": "/root",
                    "LANG": "C",
                    "LC_ALL": "C",
                    "TERM": "dumb",
                })

                self.assertTrue(options["start_new_session"])
                self.assertEqual(
                    options["stdin"], helper.subprocess.DEVNULL
                )
                self.assertFalse(options.get("shell", False))

                lock.assert_called_once()
                limit.assert_called_once_with(
                    helper.resource.RLIMIT_FSIZE,
                    (16 * 1024 * 1024, 16 * 1024 * 1024)
                )

                return result

    def test_helper_restricted_execution(self):
        result = self.run_helper("lynis")
        self.assertEqual(result["report"], "test evidence")
        self.assertEqual(result["returncode"], 0)

    def aide_test_reference(self):
        return {
            "configuration": {
                "sha256": "a" * 64,
                "size": 232,
                "identity": (1, 100)
            },
            "database": {
                "sha256": "b" * 64,
                "size": 306,
                "identity": (1, 200)
            }
        }

    def test_aide_reference_fingerprints_returned(self):
        result = self.run_helper("aide")

        self.assertEqual(
            result["reference"]["configuration"]["sha256"],
            "a" * 64
        )

        self.assertEqual(
            result["reference"]["database"]["sha256"],
            "b" * 64
        )

        self.assertEqual(
            result["reference"]["database"]["size"], 306
        )

    def test_aide_configuration_change_rejected(self):
        before = self.aide_test_reference()
        after = self.aide_test_reference()

        after["configuration"]["sha256"] = "c" * 64

        with self.assertRaisesRegex(
            ValueError, "reference changed"
        ):
            self.run_helper(
                "aide", reference_states=[before, after]
            )

    def test_aide_database_change_rejected(self):
        before = self.aide_test_reference()
        after = self.aide_test_reference()

        after["database"]["sha256"] = "d" * 64

        with self.assertRaisesRegex(
            ValueError, "reference changed"
        ):
            self.run_helper(
                "aide", reference_states=[before, after]
            )

    def test_aide_identical_content_replacement_rejected(self):
        before = self.aide_test_reference()
        after = self.aide_test_reference()

        after["database"]["identity"] = (1, 201)

        with self.assertRaisesRegex(
            ValueError, "reference changed"
        ):
            self.run_helper(
                "aide", reference_states=[before, after]
            )

    def test_aide_reference_identity_not_exported(self):
        reference = self.aide_test_reference()

        result = self.run_helper(
            "aide",
            reference_states=[reference, reference]
        )

        for item in result["reference"].values():
            self.assertEqual(
                set(item), {"sha256", "size"}
            )

    def test_aide_valid_exit_codes(self):
        for code in range(8):
            with self.subTest(code=code):
                result = self.run_helper("aide", code=code)
                self.assertEqual(result["returncode"], code)

    def test_engine_failure_rejected(self):
        for engine, code in (
            ("lynis", 1),
            ("aide", 8),
            ("chkrootkit", -9),
            ("chkrootkit", 256),
        ):
            with self.subTest(engine=engine, code=code):
                with self.assertRaisesRegex(ValueError, "failed"):
                    self.run_helper(engine, code=code)

    def test_rootkit_partial_evidence_retained(self):
        for code in (1, 2, 127, 255):
            with self.subTest(code=code):
                result = self.run_helper(
                    "chkrootkit",
                    code=code,
                    report="Partial screening evidence"
                )

                self.assertEqual(result["engine"], "chkrootkit")
                self.assertEqual(result["returncode"], code)
                self.assertEqual(
                    result["report"],
                    "Partial screening evidence"
                )

    def test_rootkit_empty_partial_evidence_rejected(self):
        with self.assertRaisesRegex(ValueError, "No audit evidence"):
            self.run_helper("chkrootkit", code=2, report="")

    def test_rootkit_cancelled_evidence_rejected(self):
        with self.assertRaisesRegex(ValueError, "cancelled"):
            self.run_helper("chkrootkit", active="cancel")

    def test_rootkit_timeout_evidence_rejected(self):
        with self.assertRaisesRegex(ValueError, "timed out"):
            self.run_helper("chkrootkit", active="timeout")

    def test_empty_evidence_rejected(self):
        with self.assertRaisesRegex(ValueError, "No audit evidence"):
            self.run_helper("lynis", report="")

    def test_active_audit_cancellation(self):
        with self.assertRaisesRegex(ValueError, "cancelled"):
            self.run_helper("lynis", active="cancel")

    def test_audit_timeout_terminates_child(self):
        with self.assertRaisesRegex(ValueError, "timed out"):
            self.run_helper("lynis", active="timeout")


@patch("zerotamper.live_audit.LIVE_AUDITS_ENABLED", True)
class AuditClientSecurityTests(unittest.TestCase):

    def response(self, raw, code=0, cancel=False):
        child = MagicMock()
        child.stdin = io.BytesIO()
        child.returncode = code
        child.poll.return_value = code

        cancelled = Mock(return_value=False)

        if cancel:
            child.poll.side_effect = [None, code]
            cancelled.side_effect = [False, True, True]

        def fake_popen(*a, **kw):
            kw["stdout"].write(raw)
            return child

        with (
            patch.object(client, "helper_ready",
                         return_value=True),
            patch.object(client, "trusted_popen",
                         side_effect=fake_popen) as launch,
            patch.object(client.time, "sleep"),
        ):
            try:
                return client.run_audit("lynis", cancelled)
            finally:
                self.assertTrue(child.stdin.closed)
                child.wait.assert_called_once()

                launch.assert_called_once()

                self.assertEqual(launch.call_args.args[0], [
                    client.PKEXEC,
                    "--disable-internal-agent",
                    client.HELPER,
                    "lynis",
                ])

    def test_valid_response_accepted(self):
        result = {
            "helper_version": client.HELPER_VERSION,
            "engine": "lynis",
            "returncode": 0,
            "report": "test evidence",
            "stderr": "",
        }

        self.assertEqual(
            self.response(json.dumps(result).encode()),
            result
        )

    def test_invalid_responses_rejected(self):
        for raw in (
            b"not JSON",
            b"[]",
            b"{}",
            json.dumps(dict(helper_version=client.HELPER_VERSION, engine="aide", report="test")).encode(),
            json.dumps(dict(helper_version=client.HELPER_VERSION, engine="lynis", report=123)).encode(),
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    self.response(raw)

    def test_helper_error_rejected(self):
        with self.assertRaisesRegex(ValueError, "test failure"):
            self.response(b'{"error":"test failure"}', code=1)

    def test_client_cancellation(self):
        with self.assertRaisesRegex(ValueError, "cancelled"):
            self.response(b"", cancel=True)


if __name__ == "__main__":
    unittest.main()
