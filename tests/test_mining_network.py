import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from zerotamper import mining_network as net, mining

HEADER = b"sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"


def record(state="01", inode=45, port=3333, width=8):
    return f"0: {'0'*width}:0001 {'A'*width}:{port:04X} {state} 0:0 0:0 0 1000 0 {inode}\n".encode()


class Network(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.p = self.root / "42"
        (self.p / "fd").mkdir(parents=True)
        (self.p / "net").mkdir()
        (self.p / "fd/3").symlink_to("socket:[45]")
        (self.p / "comm").write_bytes(b"python\n")
        (self.p / "exe").symlink_to("/bin/python")
        (self.p / "cmdline").write_bytes(b"python\0--url=stratum+ssl://secret@pool.invalid:3333\0-u\0wallet\0")
        self.tcp = self.p / "net/tcp"
        self.tcp6 = self.p / "net/tcp6"
        self.tcp.write_bytes(HEADER + record())
        self.tcp6.write_bytes(HEADER)

    def detail(self):
        row = mining.mining_result(self.root)
        self.assertEqual(row["status"],"REVIEW")
        return row["detail"]

    def test_match_and_privacy(self):
        text = self.detail()
        self.assertIn("Established TCP connections: 1", text)
        self.assertIn("matches a configured", text)
        for token in ("AAAAAAAA","3333","secret","wallet","pool.invalid"):
            self.assertNotIn(token,text)

    def test_ipv6(self):
        self.tcp.write_bytes(HEADER)
        self.tcp6.write_bytes(HEADER + record(width=32))
        self.assertIn("matches a configured",self.detail())

    def test_listener(self):
        self.tcp.write_bytes(HEADER + record("0A"))
        self.assertIn("No established",self.detail())

    def test_unrelated_socket(self):
        self.tcp.write_bytes(HEADER + record(inode=46))
        self.assertIn("No established",self.detail())

    def test_other_port(self):
        self.tcp.write_bytes(HEADER + record(port=443))
        self.assertNotIn("matches a configured",self.detail())

    def test_port_alone(self):
        (self.p / "cmdline").write_bytes(b"python\0")
        with patch.object(mining, "connection_note") as check:
            self.assertEqual(mining.mining_result(self.root)["status"],"NO FINDING")
            check.assert_not_called()

    def test_duplicate_fd(self):
        (self.p / "fd/5").symlink_to("socket:[45]")
        self.assertIn("Established TCP connections: 1",self.detail())

    def test_partial(self):
        self.tcp6.unlink()
        text = self.detail()
        self.assertIn("matches a configured",text)
        self.assertIn("TCP check incomplete",text)

    def test_bad_record(self):
        self.tcp.write_bytes(HEADER+b"bad\n")
        self.assertIn("TCP check incomplete",self.detail())

    def test_inaccessible(self):
        with patch.object(net,"sockets",side_effect=PermissionError()):
            self.assertIn("TCP check unavailable",self.detail())

    def test_changed_process(self):
        with patch.object(net,"identity",side_effect=[net.identity(self.p),None]):
            self.assertIn("process changed",self.detail())

    def test_closed(self):
        with patch.object(net,"sockets",side_effect=[({45},False),(set(),False)]):
            self.assertNotIn("matches a configured",self.detail())

    def test_deadline(self):
        self.assertIn("unavailable",net.connection_note(self.p,net.identity(self.p),set(),0))

    def test_fd_limit(self):
        with patch.object(net,"MAX_FDS",0):
            self.assertIn("TCP check incomplete",self.detail())

    def test_ports(self):
        self.assertEqual(net.pool_ports([b"x",b"stratum://host:65536",b"stratum+tcp://[::1]:443",
                       b"stratum+udp://host:4444",b"stratum://host:0",b"--pool=stratum://abc:99/x"]),{443,99})
