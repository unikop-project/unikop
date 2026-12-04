import socket
import threading
import unittest

from unikop import dnsrelay


def udp(port=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    s.settimeout(3)
    return s


class Relay(unittest.TestCase):
    def setUp(self):
        self.upstream = udp()
        self.seen = []

        def answer():
            while True:
                try:
                    data, peer = self.upstream.recvfrom(4096)
                except OSError:
                    return
                self.seen.append(data)
                if data[2:3] == b"\x01":  # a stray answer with another id first, then the real one
                    self.upstream.sendto(b"\xff\xff" + data[2:] + b"STRAY", peer)
                self.upstream.sendto(data + b"ANSWER", peer)
        threading.Thread(target=answer, daemon=True).start()
        target = self.upstream.getsockname()
        self.relay = dnsrelay.Relay(port=0, allowed=("127.0.0.1",), resolver=lambda: target)
        self.relay.bind()
        threading.Thread(target=self.relay.serve, daemon=True).start()
        self.addr = self.relay.sock.getsockname()
        self.client = udp()

    def tearDown(self):
        self.relay.stop()
        self.upstream.close()
        self.client.close()

    def test_forwards_the_query_and_returns_the_answer(self):
        q = b"\x12\x34" + b"\x00" * 10 + b"query"
        self.client.sendto(q, self.addr)
        self.assertEqual(self.client.recv(4096), q + b"ANSWER")
        self.assertEqual(self.seen, [q])

    def test_skips_an_answer_with_another_id(self):
        q = b"\xab\xcd\x01" + b"\x00" * 9
        self.client.sendto(q, self.addr)
        self.assertEqual(self.client.recv(4096), q + b"ANSWER")

    def test_only_the_namespace_is_answered(self):
        self.relay.allowed = {"169.254.77.2"}
        self.client.settimeout(0.5)
        self.client.sendto(b"\x00" * 12, self.addr)
        with self.assertRaises(socket.timeout):
            self.client.recv(4096)
        self.assertEqual(self.seen, [])

    def test_no_resolver_no_answer(self):
        self.relay._resolver = lambda: None
        self.client.settimeout(0.5)
        self.client.sendto(b"\x00" * 12, self.addr)
        with self.assertRaises(socket.timeout):
            self.client.recv(4096)

    def test_resolver_from_resolv_conf(self):
        import os
        import tempfile
        from unikop import sidecar
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "resolv.conf")
            with open(path, "w") as f:
                f.write("nameserver 127.0.0.1\n")
            saved, sidecar.RESOLV_CONF = sidecar.RESOLV_CONF, path
            real = dnsrelay.time.monotonic
            dnsrelay.time.monotonic = lambda: 5.0  # just after boot: no cached answer to trust yet
            try:
                self.assertEqual(dnsrelay.Relay().resolver(), ("127.0.0.1", 53))
                with open(path, "w") as f:
                    f.write("nameserver 192.168.1.1\n")
                self.assertIsNone(dnsrelay.Relay().resolver())
            finally:
                sidecar.RESOLV_CONF = saved
                dnsrelay.time.monotonic = real


if __name__ == "__main__":
    unittest.main()
