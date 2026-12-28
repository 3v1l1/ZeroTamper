"""Debian path filters, relocated utilities and architecture-specific checks."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from zerotamper import dpkg_adapter as a, dpkg_selection as s, package_scan
from zerotamper.package_exec import PackageExecution
from zerotamper.malware import ScanCancelled


def output(data, code=0, err=b""):
    return PackageExecution(code, data, err, False, "")


def scope():
    return dict(packages=["zt-test"], ownership={}, limitations=[],
                tool_findings=[], unavailable_tools=[])


class Portability(unittest.TestCase):
    rules = ((True, "/usr/share/doc/*"), (False, "/usr/share/doc/*/copyright"))
    missing = b"missing   /usr/share/doc/abc/README (No such file or directory)\n"
    status = (b"zt-test:amd64\tamd64\tinstalled\tok\n"
              b"zt-test:i386\ti386\tinstalled\tok\n")

    def parse(self, data):
        return a.parse_dpkg_verification("zt-test", 0, data, filters=self.rules)

    def test_excluded_not_clean(self):
        row = self.parse(self.missing)
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertEqual(row["missing_files"], 0)
        self.assertEqual(row["excluded_files"], 1)
        self.assertIn("README", row["excluded_examples"][0])

    def test_reincluded(self):
        row = self.parse(self.missing.replace(b"README", b"copyright"))
        self.assertEqual(row["status"], "REVIEW")
        self.assertEqual(row["missing_files"], 1)

    def test_evidence_budget(self):
        row = self.parse(self.missing * 150 + b"missing   /usr/bin/example\n")
        self.assertEqual(row["excluded_files"], 150)
        self.assertEqual(row["evidence"][0]["path"], "/usr/bin/example")
        self.assertEqual(row["status"], "REVIEW")

    def test_changed_file_in_excluded_location(self):
        row = self.parse(b"??5??????   /usr/share/doc/abc/test\n")
        self.assertEqual(row["status"], "REVIEW")

    def test_access_denied(self):
        row = self.parse(self.missing.replace(b"No such file or directory", b"Permission denied"))
        self.assertEqual(row["unverifiable_files"], 1)
        self.assertEqual(row["excluded_files"], 0)

    def test_config_order(self):
        with patch.object(a, "check_system_path", side_effect=[False, True, True]), \
             patch("builtins.open", unittest.mock.mock_open(read_data=(
                 b"path-exclude=/usr/share/doc/*\npath-include /usr/share/doc/*/copyright\n"))):
            self.assertEqual(a.path_filters(), self.rules)

    def test_read_failure_keeps_missing(self):
        with patch.object(a, "installed_package", return_value=("zt-test","all")), \
             patch.object(a, "validate_package_metadata", return_value=False), \
             patch.object(a, "_run_dpkg", side_effect=[output(self.missing), output(b"/.\n"),output(b"\n")]), \
             patch.object(a, "path_filters", side_effect=ValueError("invalid config")):
            row = a.verify_dpkg_package("zt-test")
        self.assertEqual(row["status"], "REVIEW")
        self.assertEqual(row["missing_files"], 1)

    def test_adapter_exclusion(self):
        with patch.object(a, "installed_package", return_value=("zt-test","all")), \
             patch.object(a, "validate_package_metadata", return_value=False), \
             patch.object(a, "_run_dpkg", side_effect=[output(self.missing), output(b"/.\n"),output(b"\n")]), \
             patch.object(a, "path_filters", return_value=self.rules):
            row = a.verify_dpkg_package("zt-test")
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertEqual(row["excluded_files"], 1)
        self.assertEqual(row["missing_files"], 0)

    def test_cargo_target(self):
        path = "/usr/lib/cargo/bin/sudo"
        with patch.object(s, "find_executable", return_value=path), \
             patch.object(s, "_run_dpkg", return_value=output(f"sudo-rs: {path}\n".encode())):
            self.assertEqual(s.dpkg_package_owners("sudo"), ("sudo-rs",))

    def test_audited_target_and_link(self):
        def inspect(name, lookup, audit, cancelled):
            return lookup("/usr/bin/sudo", cancelled=cancelled)
        with patch.object(s, "inspect_owners", inspect), \
             patch.object(s, "trusted_path", return_value="/usr/lib/cargo/bin/sudo"), \
             patch.object(s, "merged_usr_alias", return_value=None), \
             patch.object(s, "_run_dpkg", side_effect=[
                 output(b"sudo: /usr/bin/sudo\n"), output(b"sudo-rs: /usr/lib/cargo/bin/sudo\n")]):
            self.assertEqual(s.dpkg_package_owners("sudo", audit=([], [])), ("sudo", "sudo-rs"))

    def test_invalid_paths(self):
        for path in ("relative", "/usr/*", "/usr/../bin/sudo", "/usr//bin/sudo", "/usr/bin/ssh\n"):
            with self.subTest(path=path), patch.object(s, "_run_dpkg") as run:
                with self.assertRaises(ValueError):
                    s._owners_at(path, cancelled=lambda: False)
                run.assert_not_called()

    def test_multiarch(self):
        with patch.object(a, "_run_dpkg", return_value=output(self.status)):
            selected = a.expand_architectures(scope())
        self.assertEqual(selected["packages"], ["zt-test:amd64", "zt-test:i386"])

    def test_wrong_package(self):
        with patch.object(a, "_run_dpkg", return_value=output(self.status.replace(b"zt-test",b"other"))):
            selected = a.expand_architectures(scope())
        self.assertEqual(selected["packages"], ["zt-test"])
        self.assertTrue(selected["limitations"])

    def test_cancel(self):
        with self.assertRaises(ScanCancelled):
            a.expand_architectures(scope(), cancelled=lambda: True)


@unittest.skipUnless(all(os.access("/usr/bin/"+tool, os.X_OK)
                         for tool in ("dpkg", "dpkg-query")), "Debian tools unavailable")
class LiveMultiarch(unittest.TestCase):
    def test_isolated_database(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        db = base / "db"
        info = db / "info"
        info.mkdir(parents=True)
        (info / "format").write_text("1\n")
        records = []
        digest = hashlib.md5(b"sample", usedforsecurity=False).hexdigest()
        for arch in ("amd64", "i386"):
            records.append("Package: zt-test\nStatus: install ok installed\n"
                           f"Architecture: {arch}\nMulti-Arch: same\nVersion: 1\n"
                           "Maintainer: Test <test@example.org>\nDescription: local test\n\n")
            item = base / arch
            item.write_bytes(b"sample" if arch == "amd64" else b"edited")
            (info / f"zt-test:{arch}.list").write_text(f"{item}\n")
            (info / f"zt-test:{arch}.md5sums").write_text(f"{digest}  {str(item)[1:]}\n")
        (db / "status").write_text("".join(records))

        def run(tool, args, **kw):
            p = subprocess.run(["/usr/bin/" + tool, "--admindir="+str(db), *args],
                               env={"PATH": "/usr/bin:/bin","LC_ALL":"C","HOME":str(base)},
                               capture_output=True, timeout=10)
            return output(p.stdout, p.returncode, p.stderr)
        with patch.object(s, "select_dpkg_packages", return_value=scope()), \
             patch.object(a, "_run_dpkg", run), \
             patch.object(a, "validate_package_metadata", return_value=True):
            data = package_scan.scan_dpkg_packages()
        self.assertEqual(data["attempted_packages"], 2)
        self.assertEqual({r["package"]:r["status"] for r in data["results"]},
                         {"zt-test:amd64":"NOT CHECKED", "zt-test:i386":"REVIEW"})
