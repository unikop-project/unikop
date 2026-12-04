"""The connection format shown on server cards: «VLESS · REALITY · TCP · Vision». The panel has the
same rules in JS (panel/1-core.js linkFormat); tests/e2e checks a few of them there."""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unikop.formats import counts, link_format, outbound_format  # noqa: E402
from unikop.generator import generate_all  # noqa: E402
from tests.test_fakeip import KEYS  # noqa: E402

VMESS = "vmess://" + base64.b64encode(json.dumps({"add": "h", "port": 443, "id": "x", "net": "grpc", "tls": "tls"}).encode()).decode()
SS22 = "ss://" + base64.urlsafe_b64encode(b"2022-blake3-aes-128-gcm:pw").decode() + "@h:1#a"


class Links(unittest.TestCase):
    def test_formats(self):
        for link, want in (
                ("vless://u@h:443?security=reality&type=tcp&flow=xtls-rprx-vision&pbk=k#a", "VLESS · REALITY · TCP · Vision"),
                ("vless://u@h:443?security=tls&type=xhttp#a", "VLESS · TLS · xhttp"),
                ("vless://u@h:443?type=splithttp&security=none#a", "VLESS · xhttp"),
                ("trojan://p@h:443?type=ws#a", "Trojan · TLS · WS"),
                ("trojan://p@h:443?type=grpc&serviceName=s#a", "Trojan · TLS · gRPC"),
                (VMESS, "VMess · TLS · gRPC"),
                (SS22, "SS2022"),
                ("ss://aes-256-gcm:pw@h:1#a", "Shadowsocks"),
                ("hy2://p@h:443#a", "Hysteria2"), ("hysteria2://p@h:443#a", "Hysteria2"),
                ("tuic://u:p@h:443#a", "TUIC"),
                ("not a link", ""), ("", ""), ("vmess://!!!", "VMess · TCP")):
            self.assertEqual(link_format(link), want, link)

    def test_counts_most_common_first(self):
        self.assertEqual(counts(["hy2://p@h:1", "vless://u@h:1?security=reality", "hy2://p@h:2"]),
                         {"Hysteria2": 2, "VLESS · REALITY · TCP": 1})

    def test_counts_leave_out_what_is_skipped_on_apply(self):
        """mKCP, QUIC and protocols unikop has no parser for never become servers: not shown as if they were."""
        self.assertEqual(counts(["vless://u@h:1?type=kcp", "vmess://" + __import__("base64").b64encode(
            b'{"add":"h","port":"1","id":"u","net":"quic"}').decode(), "socks://h:1", "anytls://p@h:1",
            "trojan://p@h:1?type=ws"]), {"Trojan · TLS · WS": 1})


class Outbounds(unittest.TestCase):
    def test_outbounds_and_endpoints(self):
        self.assertEqual(outbound_format({"type": "vless", "flow": "xtls-rprx-vision",
                                          "tls": {"enabled": True, "reality": {"enabled": True}}}), "VLESS · REALITY · TCP · Vision")
        self.assertEqual(outbound_format({"type": "trojan", "tls": {"enabled": True}, "transport": {"type": "ws"}}), "Trojan · TLS · WS")
        self.assertEqual(outbound_format({"type": "parser", "link": "vless://u@h:1?security=tls&type=xhttp"}), "VLESS · TLS · xhttp")
        self.assertEqual(outbound_format({"type": "wireguard"}), "WireGuard")
        self.assertEqual(outbound_format({"type": "wireguard", "amnezia": {"jc": 4, "h1": 5}}), "AmneziaWG")
        self.assertEqual(outbound_format({"type": "wireguard", "amnezia": {"jc": 4, "h1": "5-9"}}), "AmneziaWG 2.0")
        self.assertEqual(outbound_format({"type": "amneziawg", "amnezia": {"i1": "<b 0x01>"}}), "AmneziaWG 2.0")
        self.assertEqual(outbound_format({"type": "shadowsocks", "method": "2022-blake3-aes-256-gcm"}), "SS2022")
        self.assertEqual(outbound_format(None), "")

    def test_generator_names_every_member(self):
        cfg = {"version": 2, "core": "extended", "sections": [{"name": "A", "connections": [
            {"type": "link", "name": "R", "link": "vless://00000000-0000-4000-8000-000000000000@203.0.113.1:443?security=reality&sni=example.com&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&fp=chrome&flow=xtls-rprx-vision#R"},
            {"type": "link", "name": "X", "link": "vless://00000000-0000-4000-8000-000000000000@203.0.113.2:443?security=tls&sni=example.com&type=xhttp&path=%2F#X"},
            {"type": "json", "name": "J", "outbound": {"type": "trojan", "server": "203.0.113.3", "server_port": 443, "password": "p",
                                                       "tls": {"enabled": True, "server_name": "example.com"}}}],
            "destinations": "example.com"}]}
        meta = {}
        generate_all(cfg, KEYS, meta=meta)
        self.assertEqual(meta["formats"], {"A/R": "VLESS · REALITY · TCP · Vision", "A/X": "VLESS · TLS · xhttp", "A/J": "Trojan · TLS · TCP"})


if __name__ == "__main__":
    unittest.main()
