"""ZT-07. Simulated system paths and package-manager responses only."""
import stat
import unittest
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, patch

from zerotamper import (dpkg_selection, rpm_adapter, pacman_adapter,
                        package_scope as scope, trusted_exec, package_scan)
from zerotamper.package_finding import package_finding
from zerotamper.package_exec import PackageExecution
from zerotamper.package_integrity import parse_rpm_verification
from zerotamper.malware import ScanCancelled


class UtilityScope(unittest.TestCase):
    engines = {"rpm": rpm_adapter, "dpkg": dpkg_selection, "pacman": pacman_adapter}

    def scan(self, engine="rpm", *, uid=0, mode=0o755, failure=None, absent=False):
        module = self.engines[engine]
        path = "/usr/bin/sudo"
        def lookup(name, *args, **kwargs):
            if str(name) == path:
                if absent:
                    raise FileNotFoundError()
                if failure == "inaccessible":
                    raise PermissionError()
                return SimpleNamespace(st_uid=uid, st_mode=stat.S_IFREG | mode,
                                       st_dev=1, st_ino=2)
            return SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o755,
                                   st_dev=1, st_ino=1)
        answer = PackageExecution(0, b"sudo: /usr/bin/sudo\n" if engine == "dpkg"
                                  else b"sudo\n", b"", False, "")
        if failure == "unowned":
            answer = {
                "rpm": PackageExecution(1, b"file /usr/bin/sudo is not owned by any package\n", b"", False, ""),
                "dpkg": PackageExecution(1, b"", b"dpkg-query: no path found matching pattern /usr/bin/sudo\n", False, ""),
                "pacman": PackageExecution(1, b"", b"error: No package owns /usr/bin/sudo\n", False, ""),
            }[engine]
        elif failure == "database":
            answer = PackageExecution(1, b"", b"database error\n", False, "")

        verify = Mock(side_effect=lambda name, **kw: parse_rpm_verification(name, 0, b""))
        with ExitStack() as stack:
            def mock(obj, attr, *args, **kw):
                return stack.enter_context(patch.object(obj, attr, *args, **kw))
            mock(module, "CORE_PACKAGES", ("core",))
            mock(module, "SECURITY_TOOLS", ("sudo",))
            mock(scope, "SYSTEM_DIRS", ("/usr/bin",))
            mock(scope.os, "lstat", side_effect=lookup)
            mock(scope.os, "stat", side_effect=lookup)
            mock(scope.os, "access", return_value=True)
            mock(dpkg_selection, "merged_usr_alias", return_value=None)
            runner = mock(module, "_run_" + engine, return_value=answer)
            report = package_scan.collect_package_integrity(
                engine, getattr(module, "select_" + engine + "_packages"), verify)
        if absent or failure == "inaccessible":
            runner.assert_not_called()
        else:
            runner.assert_called_once()
            args = runner.call_args.args
            self.assertEqual(args[0][-1] if engine == "rpm" else
                             args[1][-1] if engine == "dpkg" else args[1], path)
        if not absent and not failure:
            self.assertEqual(report["ownership"]["sudo"], ["sudo"])
            self.assertIn("sudo", [call.args[0] for call in verify.call_args_list])
        report["distribution"] = "fixture"
        return report

    def test_world_writable_rpm(self):
        self.assertEqual(self.scan(mode=0o777)["status"], "REVIEW")

    def test_nonroot_dpkg(self):
        self.assertEqual(self.scan("dpkg", uid=1000)["status"], "REVIEW")

    def test_group_writable_pacman(self):
        self.assertEqual(self.scan("pacman", mode=0o775)["status"], "REVIEW")

    def test_untrusted_survives_database_error(self):
        for engine in self.engines:
            row = self.scan(engine, uid=1000, failure="database")
            self.assertEqual(row["status"], "REVIEW")
            self.assertFalse(row["complete"])
            self.assertIn("untrusted", package_finding(row)["detail"])
            self.assertFalse(row["unavailable_tools"])

    def test_absent_is_scope_only(self):
        for engine in self.engines:
            row = self.scan(engine, absent=True)
            self.assertEqual(row["status"], "NO FINDING")
            self.assertTrue(row["complete"])
            self.assertIn("absent from scope: sudo", package_finding(row)["detail"])

    def test_confirmed_unowned(self):
        for engine in self.engines:
            row = self.scan(engine, failure="unowned")
            self.assertEqual(row["status"], "REVIEW")
            self.assertIn("no installed package", package_finding(row)["detail"])
            self.assertFalse(row["unavailable_tools"])

    def test_database_error_is_not_unowned(self):
        for engine in self.engines:
            row = self.scan(engine, failure="database")
            self.assertEqual(row["status"], "NOT CHECKED")
            self.assertFalse(row["tool_findings"])

    def test_inaccessible_is_not_absent(self):
        row = self.scan(failure="inaccessible")
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertFalse(row["unavailable_tools"])

    def test_trusted_owner(self):
        self.assertEqual(self.scan()["status"], "NO FINDING")

    def test_nonexecutable(self):
        self.assertEqual(self.scan(mode=0o644)["status"], "REVIEW")

    def test_bad_name(self):
        with self.assertRaises(ValueError):
            scope.inspect_owners("../sudo", Mock(), ([], []), lambda: False)

    def test_cancellation(self):
        with self.assertRaises(ScanCancelled):
            scope.inspect_owners("sudo", Mock(), ([], []), lambda: True)

    def test_same_directory_alias(self):
        query = Mock(return_value=("sudo",))
        info = SimpleNamespace(st_dev=1, st_ino=1)
        with patch.object(scope, "SYSTEM_DIRS", ("/usr/bin", "/bin")), \
                patch.object(scope.os, "stat", return_value=info), \
                patch.object(scope.os, "lstat", return_value=info), \
                patch.object(scope, "trusted_path", side_effect=ValueError()):
            scope.inspect_owners("sudo", query, ([], []), lambda: False)
        query.assert_called_once()

    def test_execution_still_rejected(self):
        with patch.object(trusted_exec, "trusted_path", side_effect=ValueError()):
            with self.assertRaises(RuntimeError):
                trusted_exec.require_executable("sudo")

    def test_later_trusted_copy_does_not_hide_untrusted_tool(self):
        alerts, limits = [], []
        def identity(path):
            return SimpleNamespace(st_dev=1, st_ino=1 if path.startswith("/usr/") else 2)
        query = Mock(side_effect=[("owner-one",), ("owner-two",)])
        with patch.object(scope, "SYSTEM_DIRS", ("/usr/bin", "/bin")), \
                patch.object(scope.os, "stat", side_effect=identity), \
                patch.object(scope.os, "lstat", side_effect=identity), \
                patch.object(scope, "trusted_path", side_effect=[ValueError(), "/bin/sudo"]):
            owners = scope.inspect_owners("sudo", query, (alerts, limits), lambda: False)
        self.assertEqual(owners, ("owner-one", "owner-two"))
        self.assertIn("/usr/bin/sudo", alerts[0])
        self.assertFalse(limits)
