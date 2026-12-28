"""L-2. Exercise argument classification with synthetic process and startup data."""
from pathlib import Path
import tempfile
import unittest

from zerotamper.mining import indicators, mining_result
from zerotamper.mining_startup import command_evidence

URL = b"stratum+tcp://pool.invalid:3333"


class MiningOptions(unittest.TestCase):
    def test_grep_text_mode(self):
        self.assertFalse(indicators(b"grep", b"grep", [b"grep", b"-a", URL]))

    def test_curl_credentials(self):
        for option in ([b"-u", b"user:pass", URL], [b"--user=user:pass", b"--url="+URL]):
            self.assertFalse(indicators(b"curl", b"curl", [b"curl", *option]))

    def test_missing_executable(self):
        self.assertFalse(indicators(b"curl", b"", [b"curl", b"-u", b"user", URL]))

    def test_startup_paths(self):
        for cmd in (b"/usr/bin/curl -u user ", b"env curl --user=user --url=", b"grep -a "):
            self.assertIsNone(command_evidence(cmd+URL))

    def test_known_name_still_reported(self):
        self.assertTrue(indicators(b"xmrig", b"curl", [b"curl", b"-u", URL]))
        self.assertTrue(indicators(b"grep", b"xmrig", [b"grep", b"-a", URL]))

    def test_mining_specific_options_still_reported(self):
        for exe in (b"curl", b"grep", b"other"):
            self.assertTrue(indicators(exe, exe, [exe, b"--rig-id=one", b"-o", URL]))

    def test_executable_takes_priority(self):
        self.assertTrue(indicators(b"curl", b"other", [b"curl", b"-o", URL, b"-u", b"test"]))

    def test_unknown_tool_short_options(self):
        self.assertTrue(indicators(b"other", b"other", [b"other", b"-a", b"rx", b"-o", URL]))

    def test_procfs_integration(self):
        with tempfile.TemporaryDirectory() as root:
            for pid, args in enumerate(([b"grep", b"-a", URL], [b"curl", b"-u", b"private", URL]), 10):
                folder = Path(root, str(pid))
                folder.mkdir()
                (folder/"comm").write_bytes(args[0]+b"\n")
                (folder/"exe").symlink_to("/usr/bin/"+args[0].decode())
                (folder/"cmdline").write_bytes(b"\0".join(args)+b"\0")
            result = mining_result(Path(root))
            self.assertEqual(result["status"], "NO FINDING")
            self.assertNotIn("private", result["detail"])
