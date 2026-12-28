"""ZT-05: isolated dpkg evidence. No installation or privileges required."""
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from zerotamper import dpkg_adapter as a
from zerotamper.package_exec import PackageExecution
from zerotamper.malware import ScanCancelled


def output(data):
    return PackageExecution(0, data, b"", False, "")


class Coverage(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.file = self.root / "regular file"
        self.file.write_bytes(b"test")
        self.listing = (str(self.file) + "\n").encode()

    def measure(self, listing=None, conffiles=b"", **kwargs):
        return a._inventory_coverage(
            self.listing if listing is None else listing, conffiles,
            set(), **kwargs)

    def test_clean_not_certified(self):
        result = a.parse_dpkg_verification("example", 0, b"")
        self.assertEqual(result["status"], "NOT CHECKED")
        self.assertFalse(result["complete"])
        for word in ("permissions", "ownership", "capabilities"):
            self.assertIn(word, " ".join(result["limitations"]).lower())

    def test_no_digest(self):
        self.assertEqual(self.measure()["missing_checksums"], 1)

    def test_configuration_excluded(self):
        line = b" " + self.listing[:-1] + b" " + b"a"*32 + b"\n"
        self.assertEqual(self.measure(conffiles=line)["missing_checksums"], 0)

    def test_nonregular_excluded(self):
        link = self.root / "alias"
        link.symlink_to(self.file)
        listing = f"/.\n{self.root}\n{link}\n".encode()
        self.assertEqual(self.measure(listing)["missing_checksums"], 0)

    def test_missing_path(self):
        self.file.unlink()
        self.assertEqual(self.measure()["unclassified_paths"], 1)

    def test_bad_listing(self):
        for data in (b"relative\n", b"/etc/../tmp\n", b"/tmp", self.listing*2, b""):
            with self.subTest(data=data), self.assertRaises(ValueError):
                self.measure(data)

    def test_bad_conffiles(self):
        with self.assertRaises(ValueError):
            self.measure(conffiles=b" invalid data\n")

    def test_cancel(self):
        with self.assertRaises(ScanCancelled):
            self.measure(cancelled=lambda: True)

    def test_difference_survives_inventory_error(self):
        with patch.object(a, "installed_package", return_value=("example", "all")), \
             patch.object(a, "validate_package_metadata", return_value=True), \
             patch.object(a, "_run_dpkg", side_effect=[
                 output(b"??5??????   /example\n"),
                 output(b"a"*32+b"  example\n"), ValueError("inventory failed")]):
            result = a.verify_dpkg_package("example")
        self.assertEqual(result["status"], "REVIEW")
        self.assertEqual(result["modified_files"], 1)
        self.assertFalse(result["complete"])


@unittest.skipUnless(all(os.access("/usr/bin/"+x, os.X_OK)
                         for x in ("dpkg", "dpkg-query")), "Debian tools unavailable")
class RealDpkg(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        parent = Path(tmp.name).resolve()
        self.db = parent / "db"
        info = self.db / "info"
        info.mkdir(parents=True)
        self.first = parent / "one"
        self.second = parent / "two"
        self.first.write_bytes(b"original")
        self.second.write_bytes(b"original")
        (self.db / "status").write_text(
            "Package: zt-fixture\nStatus: install ok installed\n"
            "Architecture: all\nVersion: 1\nMaintainer: Test <test@example.org>\n"
            "Description: local test\n")
        (info / "zt-fixture.list").write_text(f"{self.first}\n{self.second}\n")
        self.md5 = info / "zt-fixture.md5sums"
        self.record = hashlib.md5(b"original", usedforsecurity=False).hexdigest()
        self.md5.write_text("".join(f"{self.record}  {str(f)[1:]}\n"
                                   for f in (self.first, self.second)))

    def run_tool(self, tool, args, **kwargs):
        cmd = ["/usr/bin/"+tool, "--admindir="+str(self.db), *args]
        proc = subprocess.run(cmd, capture_output=True, timeout=10,
                              env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                                   "HOME": str(self.db), "DPKG_COLORS": "never"})
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stderr, b"")
        return output(proc.stdout)

    def verify(self):
        with patch.object(a, "_run_dpkg", self.run_tool), \
             patch.object(a, "validate_package_metadata", return_value=True):
            return a.verify_dpkg_package("zt-fixture")

    def test_permission_only(self):
        self.first.chmod(0o4755)
        result = self.verify()
        self.assertEqual(result["status"], "NOT CHECKED", result)
        self.assertEqual(result["coverage"]["missing_checksums"], 0)

    def test_uncovered_change(self):
        self.md5.write_text(f"{self.record}  {str(self.first)[1:]}\n")
        self.second.write_bytes(b"edited")
        result = self.verify()
        self.assertEqual(result["status"], "NOT CHECKED", result)
        self.assertEqual(result["coverage"]["missing_checksums"], 1)
        self.assertTrue(any("without" in x for x in result["limitations"]))
        self.assertEqual(result["coverage"]["listed_regular_files"], 2)

    def test_covered_change(self):
        self.first.write_bytes(b"edited")
        result = self.verify()
        self.assertEqual(result["status"], "REVIEW", result)
        self.assertEqual(result["modified_files"], 1)

    def test_real_conffile(self):
        with (self.db / "status").open("a") as status:
            status.write(f"Conffiles:\n {self.second} {self.record}\n")
        self.md5.write_text(f"{self.record}  {str(self.first)[1:]}\n")
        result = self.verify()
        self.assertEqual(result["coverage"]["missing_checksums"], 0)
        self.assertEqual(result["coverage"]["listed_regular_files"], 1)
