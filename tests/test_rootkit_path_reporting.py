import unittest

from zerotamper.live_audit import rootkit_row
from zerotamper.dashboard_model import finding_view


class RootkitPathReportingTests(unittest.TestCase):

    def parse(self, report):
        return rootkit_row({
            "report": report,
            "returncode": 0
        })

    def test_multiple_path_listing_lines(self):
        row = self.parse(
            "Searching for suspicious files and dirs...\n"
            "/usr/lib/.build-id /usr/lib/.libssl.hmac\n"
            "/usr/lib/.packlist\n"
            "Checking ls... not infected"
        )

        self.assertEqual(
            row["rootkit"]["path_list_line_count"], 2
        )
        self.assertEqual(
            row["rootkit"]["indicator_count"], 0
        )

    def test_heading_without_paths(self):
        row = self.parse(
            "Searching for suspicious files and dirs...\n"
            "Checking ls... not infected"
        )

        self.assertEqual(
            row["rootkit"]["path_list_line_count"], 0
        )

    def test_unrelated_paths_not_counted(self):
        row = self.parse(
            "Searching for suspicious files and dirs...\n"
            "/usr/lib/.build-id\n"
            "Checking ls... not infected\n"
            "/tmp/unrelated"
        )

        self.assertEqual(
            row["rootkit"]["path_list_line_count"], 1
        )

    def test_dashboard_path_metric(self):
        row = self.parse(
            "Searching for suspicious files and dirs...\n"
            "/usr/lib/.build-id"
        )

        stats = dict(finding_view(row)["stats"])

        self.assertEqual(stats["Reported path-list lines"], "1")
        self.assertEqual(stats["Indicator lines"], "0")
        self.assertEqual(row["status"], "INFO")


if __name__ == "__main__":
    unittest.main()
