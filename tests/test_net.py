import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aiguard import net  # noqa: E402


def conn(**kw):
    base = {"id": 1, "proto": "TCP", "local": "0.0.0.0:445", "remote": "0.0.0.0:0",
            "state": "LISTENING", "pid": 4, "name": "System", "exe": r"C:\Windows\System32\ntoskrnl.exe"}
    base.update(kw)
    return base


class AddrTest(unittest.TestCase):
    def test_ipv4(self):
        self.assertEqual(net._split_addr("192.168.1.5:52344"), ("192.168.1.5", 52344))

    def test_ipv6(self):
        self.assertEqual(net._split_addr("[::]:443"), ("::", 443))

    def test_wildcard(self):
        self.assertEqual(net._split_addr("*:0"), ("*", 0))

    def test_garbage(self):
        self.assertEqual(net._split_addr(""), ("", 0))
        self.assertEqual(net._split_addr("nonsense"), ("", 0))


class ExposureTest(unittest.TestCase):
    def test_all_interfaces(self):
        self.assertTrue(net.is_exposed("0.0.0.0"))
        self.assertTrue(net.is_exposed("::"))

    def test_loopback(self):
        self.assertFalse(net.is_exposed("127.0.0.1"))
        self.assertFalse(net.is_exposed("::1"))


class ScoreTest(unittest.TestCase):
    def test_exposed_listener_is_ask_not_block(self):
        item = conn()
        flags = dict(net.score(item))
        self.assertIn("listening on all interfaces", flags)

    def test_loopback_listener_is_quiet(self):
        item = conn(local="127.0.0.1:9540")
        flags = dict(net.score(item))
        self.assertIn("local listener", flags)
        self.assertNotIn("listening on all interfaces", flags)

    def test_temp_dir_is_loud(self):
        item = conn(local="127.0.0.1:5000", exe=r"C:\Users\me\AppData\Local\Temp\x\a.exe", name="a.exe")
        flags = dict(net.score(item))
        self.assertTrue(any(k.startswith("runs from") for k in flags))
        self.assertGreaterEqual(sum(flags.values()), 28)

    def test_inbound_session(self):
        item = conn(local="192.168.1.9:135", remote="203.0.113.7:4444", state="ESTABLISHED")
        flags = dict(net.score(item))
        self.assertIn("inbound session", flags)
        self.assertTrue(any("unusual remote port" in k for k in flags))


if __name__ == "__main__":
    unittest.main()
