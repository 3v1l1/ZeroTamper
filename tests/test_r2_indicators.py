"""Synthetic chkrootkit examples. No live audit or administrator privileges."""
import unittest
from zerotamper.live_audit import rootkit_row

def parse(text, code=0, stderr=""):
    return rootkit_row(dict(report=text,returncode=code,stderr=stderr))

class Indicators(unittest.TestCase):
    def alert(self,line):
        row=parse(line)
        self.assertEqual(row["status"],"REVIEW")
        self.assertEqual(row["rootkit"]["indicator_count"],1)
        self.assertEqual(row["rootkit"]["indicator_samples"],[line])

    def test_possible_install(self):
        self.alert("Possible Linux/Xor.DDoS installed")

    def test_dotted(self):
        self.alert("Checking x... Possible Linux.Xor.DDoS installed")

    def test_sniffer(self):
        self.alert("eth0: PACKET SNIFFER(NetworkManager[123])")

    def test_hidden(self):
        self.alert("You have     4 process hidden for readdir command")

    def test_ps(self):
        self.alert("You have 2 processes hidden for ps command")

    def test_zero(self):
        self.assertEqual(parse("You have     0 process hidden for ps command")["status"],"INFO")

    def test_negatives(self):
        for line in ("lo: not promisc and no packet sniffer sockets",
                     "No PACKET SNIFFER(foo)", "Possible Linux/Xor.DDoS not installed",
                     "Checking packet sniffer... not infected"):
            self.assertEqual(parse(line)["status"],"INFO",line)

    def test_same_line(self):
        self.alert("not infected; WARNING: PACKET SNIFFER(x)")

    def test_mixed(self):
        self.alert("no packet sniffer sockets; PACKET SNIFFER(x)")

    def test_diagnostic(self):
        row=parse("Checking ls... not infected",2,"PACKET SNIFFER(x)")
        self.assertEqual(row["status"],"REVIEW")
        self.assertTrue(row["rootkit"]["coverage_incomplete"])

    def test_late(self):
        row=parse("Checking ls... not infected\n"*270+"Possible Linux/Xor.DDoS installed")
        self.assertEqual(row["status"],"REVIEW")
        self.assertIn("Xor.DDoS",row["rootkit"]["indicator_samples"][0])

    def test_unknown_result(self):
        row=parse("Checking foo... UNFAMILIAR RESULT")
        self.assertEqual(row["status"],"NOT CHECKED")
        self.assertTrue(row["rootkit"]["coverage_incomplete"])
        self.assertIn("Unrecognized",row["detail"])

    def test_neutral(self):
        for end in ("not found","not infected","nothing found","no suspicious files found"):
            self.assertEqual(parse("Checking foo... "+end)["status"],"INFO",end)

    def test_multiple(self):
        row=parse("PACKET SNIFFER(x)\n"*9)
        self.assertEqual(row["rootkit"]["indicator_count"],9)
        self.assertEqual(len(row["rootkit"]["indicator_samples"]),6)
