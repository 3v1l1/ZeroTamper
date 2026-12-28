"""ZT-10: distinguish incomplete coverage and configuration from alerts."""
import unittest
from zerotamper.scan_results import protected_integrity_result
from zerotamper.live_audit import rootkit_row
from zerotamper.pacman_integrity import parse_pacman_verification
from zerotamper.package_integrity import parse_rpm_verification
from zerotamper.dpkg_integrity import parse_dpkg_verification
from zerotamper.package_finding import package_finding
from zerotamper.package_scan import collect_package_integrity


class StatusPolicy(unittest.TestCase):
    backup = b"backup file: sudo: /etc/sudoers (SHA256 checksum mismatch)\n"
    clean = b"sudo: 100 total files, 0 altered files\n"

    def report(self, engine, item):
        scope = dict(packages=["sudo"], limitations=[], ownership={},
                     unavailable_tools=["lynis"], tool_findings=[])
        report = collect_package_integrity(
            engine, lambda **kw: scope, lambda name, **kw: item)
        report["distribution"] = "fixture"
        return package_finding(report)

    def test_healthy_rpm_optional_tool_absent(self):
        row = self.report("rpm", parse_rpm_verification("sudo", 0, b""))
        self.assertEqual(row["status"], "NO FINDING")
        self.assertIn("lynis", row["detail"])

    def test_debian_limited(self):
        row = self.report("dpkg", parse_dpkg_verification("sudo", 0, b""))
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_arch_customization_visible(self):
        item = parse_pacman_verification("sudo", 0, self.clean, self.backup)
        row = self.report("pacman", item)
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertIn("Configuration difference:", row["detail"])
        self.assertIn("/etc/sudoers", row["detail"])
        self.assertEqual(row["package_integrity"]["modified_records"], 0)

    def test_arch_mixed(self):
        data = self.backup + b"warning: sudo: /usr/bin/sudo (Size mismatch)\n"
        item = parse_pacman_verification("sudo", 1, b"sudo: 100 total files, 1 altered file\n", data)
        self.assertEqual(item["status"], "REVIEW")
        self.assertEqual(item["modified_files"], 1)
        self.assertEqual(item["configuration_files"], 1)

    def test_conflicting_markers(self):
        data = self.backup + self.backup.replace(b"backup file:", b"warning:")
        self.assertEqual(parse_pacman_verification("sudo", 0, self.clean, data)["status"], "REVIEW")

    def test_config_security_attributes(self):
        for reason in (b"Permissions mismatch", b"UID mismatch", b"GID mismatch",
                       b"No such file or directory", b"Symlink path mismatch"):
            data = self.backup.replace(b"SHA256 checksum mismatch", reason)
            self.assertEqual(parse_pacman_verification("sudo", 0, self.clean, data)["status"], "REVIEW")

    def test_config_failed_run(self):
        self.assertEqual(parse_pacman_verification("sudo", 2, self.backup)["status"], "REVIEW")

    def test_config_count_per_path(self):
        data = self.backup + self.backup.replace(b"SHA256 checksum", b"Size")
        item = parse_pacman_verification("sudo", 0, self.clean, data)
        self.assertEqual(item["configuration_files"], 1)
        self.assertEqual(set(item["evidence"][0]["changed"]), {"size", "sha256"})

    def test_ordinary_unreadable(self):
        snap = {"files": {"/etc/passwd": "a"*64, "/etc/sudoers": "unavailable"}}
        row = protected_integrity_result(snap, snap)
        self.assertEqual(row["status"], "NOT CHECKED")
        self.assertEqual(row["coverage"]["unverified"], 1)
        self.assertIn("/etc/sudoers", row["detail"])

    def test_change_beats_skipped(self):
        before = {"files": {"/etc/passwd": "a"*64, "/etc/sudoers": "unavailable"}}
        after = {"files": {"/etc/passwd": "b"*64, "/etc/sudoers": "unavailable"}}
        self.assertEqual(protected_integrity_result(after, before)["status"], "REVIEW")

    def test_rootkit_empty(self):
        row = rootkit_row(dict(report="", returncode=0))
        self.assertTrue(row["rootkit"]["coverage_incomplete"])
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_rootkit_skips(self):
        row = rootkit_row(dict(report="Checking ps... skipped", returncode=0))
        self.assertEqual(row["status"], "NOT CHECKED")

    def test_rootkit_complete(self):
        row = rootkit_row(dict(report="Checking ls... not infected", returncode=0))
        self.assertEqual(row["status"], "INFO")

    def test_rootkit_warning_overrides_partial(self):
        row = rootkit_row(dict(report="WARNING: suspicious file\nChecking ps... skipped", returncode=1))
        self.assertEqual(row["status"], "REVIEW")

    def test_warning_on_stderr(self):
        row = rootkit_row(dict(report="Checking ps... not infected", returncode=2,
                               stderr="WARNING: suspicious file"))
        self.assertEqual(row["status"], "REVIEW")
        self.assertEqual(row["rootkit"]["indicator_count"], 1)
