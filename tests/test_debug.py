"""The «Отладка» page: host checks, the route tester and the command wrappers (debug.py)."""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from unikop import core, debug  # noqa: E402
from unikop.generator import rule_set_key  # noqa: E402
from unikop.model import normalize  # noqa: E402
from test_audit2 import Root  # noqa: E402

LIST_URL = "https://lists.example/blocked.json"


class Hosts(Root):
    def test_good(self):
        self.assertEqual(debug.validate_host(" Example.COM. "), "example.com")
        self.assertEqual(debug.validate_host("https://www.youtube.com/watch?v=1"), "www.youtube.com")
        self.assertEqual(debug.validate_host("ya.ru/path"), "ya.ru")
        self.assertEqual(debug.validate_host("1.1.1.1"), "1.1.1.1")
        self.assertEqual(debug.validate_host("[2606:4700::1111]"), "2606:4700::1111")
        self.assertEqual(debug.validate_host("пример.рф"), "xn--e1afmkfd.xn--p1ai")

    def test_bad(self):
        for bad in ("", "-c1 x", "a b", "x;reboot", "$(id)", "a..b", "-oops.com", "999.1.1.1", "a" * 300):
            with self.assertRaises(debug.DebugError, msg=bad):
                debug.validate_host(bad)

    def test_ports_and_devices(self):
        self.assertEqual(debug._port(None), 443)
        self.assertEqual(debug._port("80"), 80)
        with self.assertRaises(debug.DebugError):
            debug._port("70000")
        with self.assertRaises(debug.DebugError):
            debug._ip("phone")


class Route(Root):
    def setUp(self):
        super().setUp()
        self.saved = debug.resolve, debug._now_server, debug.dns_query

        def dns_query(*a, **kw):  # 0.7.1: no core here to ask first
            raise OSError
        debug.dns_query = dns_query
        debug.resolve = lambda host, timeout=5, family=0: {"blocked.example": ["203.0.113.5"],
                                                           "own.example": ["198.51.100.7"]}.get(host, ["192.0.2.1"])
        debug._now_server = lambda tag: "DE"
        cfg = normalize({"version": 3, "servers": [
            {"type": "link", "name": "DE", "link": "trojan://pw@de.example:443?security=tls#DE"}],
            "sections": [
                {"name": "Реклама", "action": "block", "destinations": "ads.example"},
                {"name": "Телефон", "action": "bypass", "destinations": "phone.example", "devices": ["192.168.1.40"]},
                {"name": "Свои", "action": "connection", "destinations": "own.example\n45.9.0.0/16",
                 "connections": [{"type": "server", "name": "DE"}]},
                {"name": "Списки", "action": "connection", "rule_sets": [{"url": LIST_URL}],
                 "connections": [{"type": "server", "name": "DE"}]},
            ]})
        core.save_config(cfg)
        core.write_atomic(core.applied_path(), json.dumps(cfg))
        folder = os.path.join(core.P.root, "rulesets")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, rule_set_key(LIST_URL) + ".json"), "w") as f:
            json.dump({"version": 2, "rules": [{"domain_suffix": ["blocked.example"]}]}, f)

    def tearDown(self):
        debug.resolve, debug._now_server, debug.dns_query = self.saved
        super().tearDown()

    def test_own_entry(self):
        r = debug.route("www.own.example")
        v = r["verdict"]
        self.assertEqual((v["kind"], v["section"], v["action"]), ("dest", "Свои", "route"))
        self.assertEqual(v["item"], {"field": "domain_suffix", "value": "own.example"})
        self.assertEqual(v["server"], "DE")
        self.assertTrue(r["applied"])

    def test_list(self):
        v = debug.route("https://m.blocked.example/x")["verdict"]
        self.assertEqual((v["kind"], v["section"]), ("lists", "Списки"))
        self.assertEqual(v["list"], LIST_URL)

    def test_block_and_private_and_final(self):
        self.assertEqual(debug.route("ads.example")["verdict"]["action"], "reject")
        self.assertEqual(debug.route("192.168.1.1")["verdict"]["kind"], "private")
        r = debug.route("github.com")
        self.assertEqual((r["verdict"]["kind"], r["verdict"]["outbound"]), ("final", "direct"))

    def test_device_only_section(self):
        r = debug.route("phone.example")
        self.assertEqual(r["verdict"]["kind"], "final")
        self.assertEqual(r["device_sections"], ["Телефон"])
        # without «Сохранять IP устройств» the core sees the tunnel's address: device rules do not match
        r = debug.route("phone.example", device="192.168.1.40")
        self.assertEqual((r["verdict"]["kind"], r["device_ignored"]), ("final", True))
        cfg = core.load_config()
        cfg["settings"]["preserve_source_ip"] = True
        core.save_config(cfg)
        core.write_atomic(core.applied_path(), json.dumps(cfg))
        r = debug.route("phone.example", device="192.168.1.40")
        self.assertEqual((r["verdict"]["section"], r["device_ignored"]), ("Телефон", False))
        self.assertEqual(debug.route("phone.example", device="192.168.1.41")["verdict"]["kind"], "final")

    def test_trail_says_how_each_section_met_the_connection(self):
        r = debug.route("m.blocked.example")
        self.assertEqual([(t["section"], t["state"]) for t in r["trail"]],
                         [("Реклама", "miss"), ("Телефон", "device"), ("Свои", "miss"), ("Списки", "hit")])
        r = debug.route("ads.example")
        self.assertEqual([t["state"] for t in r["trail"]], ["hit", "after", "after", "after"])

    def test_single_server_section_names_its_server(self):
        debug._now_server = lambda tag: None
        v = debug.route("own.example")["verdict"]
        self.assertTrue(v["server"])

    def test_idn_is_shown_as_typed(self):
        self.assertEqual(debug.shown_host("xn--e1afmkfd.xn--p1ai"), "пример.рф")
        self.assertEqual(debug.shown_host("example.com"), "example.com")

    def test_ip_entry_and_port(self):
        self.assertEqual(debug.route("45.9.1.2")["verdict"]["section"], "Свои")
        with self.assertRaises(debug.DebugError):
            debug.route("own.example", entry="nope")

    def test_binary_list_without_core_is_reported(self):
        folder = os.path.join(core.P.root, "rulesets")
        key = rule_set_key(LIST_URL)
        os.rename(os.path.join(folder, key + ".json"), os.path.join(folder, key + ".srs"))
        r = debug.route("m.blocked.example", matchers={"binary": lambda p, q: None, "source": debug.source_rule_set_match})
        self.assertEqual(r["verdict"]["kind"], "final")
        self.assertEqual(r["unchecked"], [LIST_URL])


class Commands(Root):
    def setUp(self):
        super().setUp()
        self.saved = core.run
        self.calls = []

    def tearDown(self):
        core.run = self.saved
        super().tearDown()

    def fake(self, out, code=0):
        def run(*args, check=True, timeout=None):
            self.calls.append(args)
            return subprocess.CompletedProcess(args, code, out)
        core.run = run

    def test_ping_parses_summary_and_passes_the_host_as_one_argument(self):
        self.fake("4 packets transmitted, 3 received, 25% packet loss\nrtt min/avg/max/mdev = 10.1/20.5/30.2/1.0 ms\n")
        r = debug.ping("Example.com")
        self.assertEqual(r["summary"], {"sent": 4, "received": 3, "avg_ms": 20.5})
        self.assertEqual(self.calls[0][-1], "example.com")
        self.assertEqual(self.calls[0][0], "ping")

    def test_traceroute_hops(self):
        self.fake("traceroute to x (1.2.3.4), 20 hops max\n 1  192.168.1.1  0.5 ms\n 2  *\n 3  1.2.3.4  12.9 ms\n")
        r = debug.traceroute("x.example")
        self.assertEqual(r["hops"], 3)
        self.assertEqual(r["rows"][1], {"n": 2, "addr": None, "ms": None})
        self.assertEqual(r["rows"][2]["ms"], 12.9)
        tp = debug.parse_hops(" 1?: [LOCALHOST] pmtu 1500\n 1:  192.168.1.1  0.512ms\n 1:  192.168.1.1  0.4ms\n 2:  no reply\n")
        self.assertEqual([(h["n"], h["addr"]) for h in tp], [(1, "192.168.1.1"), (2, None)])

    def test_one_at_a_time(self):
        debug._busy.acquire()
        try:
            with self.assertRaises(debug.DebugError):
                debug.ping("example.com")
        finally:
            debug._busy.release()

    def test_dns_wants_a_name(self):
        with self.assertRaises(debug.DebugError):
            debug.dns("1.1.1.1")

    def test_dns_parser(self):
        # an answer for example.com A 93.184.216.34, with a compressed name
        import socket
        import struct
        q = b"\x07example\x03com\x00" + struct.pack(">HH", 1, 1)
        ans = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + socket.inet_aton("93.184.216.34")
        sent = {}

        class Sock:
            def __init__(self, *a):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def settimeout(self, t):
                pass

            def sendto(self, data, addr):
                sent["id"] = data[:2]

            def recvfrom(self, n):
                return sent["id"] + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q + ans, None
        real = socket.socket
        socket.socket = Sock
        try:
            self.assertEqual(debug.dns_query("1.1.1.1", "example.com"), ["93.184.216.34"])
        finally:
            socket.socket = real
