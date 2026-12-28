"""Stratum V2 indicators use local, synthetic data only."""
import unittest
from zerotamper.mining import indicators
from zerotamper.mining_network import pool_ports
from zerotamper.mining_startup import command_evidence

POOL = b"stratum2+tcp://pool.invalid:3333"


class Stratum2(unittest.TestCase):
    def test_process(self):
        self.assertTrue(indicators(b"tool", b"tool", [b"tool", b"-o", POOL, b"-u", b"worker"]))

    def test_attached_option(self):
        self.assertTrue(indicators(b"", b"", [b"tool", b"--pool="+POOL.upper(), b"--algo=test"]))

    def test_startup(self):
        self.assertIn("Stratum", command_evidence(b"env tool --url="+POOL+b" --rig-id=one") or "")

    def test_tcp_port(self):
        self.assertEqual(pool_ports([b"tool", b"--url="+POOL+b"/path"]), {3333})

    def test_ipv6_credentials(self):
        url = b"STRATUM2+TCP://user:pass@[::1]:5000/path?x=abc"
        self.assertEqual(pool_ports([b"tool", b"-o", url]), {5000})

    def test_invalid_port(self):
        for suffix in (b":0", b":65536", b":port", b""):
            self.assertFalse(pool_ports([b"tool", b"stratum2+tcp://example.invalid"+suffix]))

    def test_no_standalone_url_alert(self):
        self.assertFalse(indicators(b"tool", b"tool", [b"tool", POOL]))
        self.assertIsNone(command_evidence(b"tool "+POOL))

    def test_search_and_transfer(self):
        for tool, opt in ((b"grep", b"-a"), (b"curl", b"-u")):
            self.assertFalse(indicators(tool, tool, [tool, opt, b"example", POOL]))

    def test_lookalikes(self):
        for value in (b"x"+POOL, b"stratum20+tcp://pool.invalid:3333",
                      b"https://pool.invalid:3333", b"stratum2+tcp://"):
            self.assertFalse(indicators(b"", b"", [b"tool", b"--wallet=test", value]))
            self.assertFalse(pool_ports([b"tool", value]))
