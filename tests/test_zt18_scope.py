"""Regression tests for package coverage and the example AIDE scope."""
import sys
from pathlib import Path
import unittest
from unittest.mock import patch
from zerotamper import dpkg_adapter as deb, dpkg_selection, rpm_adapter, pacman_adapter
from zerotamper.package_exec import PackageExecution
from zerotamper.package_scan import MAX_PACKAGES
from zerotamper.package_scope import select_packages


class ExpandedScope(unittest.TestCase):
    def check(self, module, engine, expected):
        def owners(name, **kwargs):
            return ("owner-" + name,)
        with patch.object(module, engine + "_package_owners", side_effect=owners):
            scope = getattr(module, "select_" + engine + "_packages")()
        self.assertTrue(expected.issubset(scope["packages"]))
        self.assertFalse(scope["limitations"])
        self.assertLessEqual(len(scope["packages"]), 32)
        if engine != "pacman":
            self.assertIn("owner-python3", scope["packages"])
            self.assertIn(f"owner-python{sys.version_info.major}.{sys.version_info.minor}", scope["packages"])

    def test_rpm(self):
        self.check(rpm_adapter, "rpm", {"rpm", "pam", "libopenssl3", "util-linux"})

    def test_dpkg(self):
        self.check(dpkg_selection, "dpkg", {"dpkg", "libpam0g", "libpam-modules",
                   "libssl3", "libssl3t64", "util-linux", "python3-minimal"})

    def test_pacman(self):
        self.check(pacman_adapter, "pacman", {"pacman", "pam", "openssl", "util-linux",
                                            "util-linux-libs", "python"})

    def test_overflow_retains_core_and_reports_limit(self):
        self.assertEqual(MAX_PACKAGES, 32)
        selection = select_packages(("zzcore",), [str(i) for i in range(40)],
                                    lambda name, **kw: (name,), lambda: False)
        self.assertEqual(len(selection["packages"]), 32)
        self.assertIn("zzcore", selection["packages"])
        self.assertTrue(selection["limitations"])

    def expand(self, names, error=b""):
        scope = {"packages": ["libssl3", "libssl3t64", "dpkg"], "limitations": []}
        data = b"dpkg\tamd64\tinstalled\tok\n"
        for name, arch in names:
            data += f"{name}:{arch}\t{arch}\tinstalled\tok\n".encode()
        result = PackageExecution(int(bool(error)), data, error, False, "")
        with patch.object(deb, "_run_dpkg", return_value=result):
            return deb.expand_architectures(scope)

    def test_ssl_alternatives(self):
        for name, other in (("libssl3", "libssl3t64"), ("libssl3t64", "libssl3")):
            scope = self.expand([(name, "amd64")],
                                f"dpkg-query: no packages found matching {other}\n".encode())
            self.assertEqual(scope["packages"], ["dpkg", name])
            self.assertFalse(scope["limitations"])

    def test_ssl_multiarch(self):
        scope = self.expand([("libssl3", "amd64"), ("libssl3", "i386"), ("libssl3t64", "arm64")])
        self.assertEqual(scope["packages"], ["dpkg", "libssl3:amd64", "libssl3:i386", "libssl3t64"])

    def test_missing_both(self):
        self.assertTrue(self.expand([])["limitations"])

    def test_diagnostics_preserved(self):
        err = b"dpkg-query: no packages found matching libssl3\nadditional diagnostic\n"
        self.assertTrue(self.expand([("libssl3t64", "amd64")], err)["limitations"])

    def test_aide_limits_documented(self):
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text()
        self.assertIn("omits most shared libraries and kernel modules", " ".join(readme.split()))
