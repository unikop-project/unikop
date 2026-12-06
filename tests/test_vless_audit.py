"""VLESS links after the audit: VLESS Encryption on sing-box-extended, early data range, BOM in a
subscription, ALPN for gRPC and blank entries, SNI of a CDN link given as an IP, Xray's fingerprint name."""
import base64
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unikop.links import LinkError, parse_link, parse_subscription  # noqa: E402

UUID = "00000000-0000-4000-8000-000000000000"
KEY32 = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
ENC = "mlkem768x25519plus.native.0rtt." + KEY32


class Encryption(unittest.TestCase):
    def test_extended_carries_it(self):
        link = "vless://%s@a.example:443?security=none&encryption=%s&flow=xtls-rprx-vision#E" % (UUID, ENC)
        _, ob = parse_link(link, core="extended")
        self.assertEqual((ob["encryption"], ob["flow"]), (ENC, "xtls-rprx-vision"))
        self.assertNotIn("tls", ob)  # made to run without TLS: not refused as plaintext
        _, ob = parse_link(link.replace("security=none", "security=tls&sni=a.example"), core="extended")
        self.assertEqual(ob["encryption"], ENC)

    def test_other_cores_refuse_it(self):
        with self.assertRaises(LinkError) as e:
            parse_link("vless://%s@a.example:443?security=tls&encryption=%s" % (UUID, ENC))
        self.assertIn("sing-box-extended", str(e.exception))

    def test_malformed_refused(self):
        for enc in ("mlkem768x25519plus.native.2rtt." + KEY32, "aes.native.0rtt." + KEY32,
                    "mlkem768x25519plus.native.0rtt." + KEY32[:-2], "mlkem768x25519plus.native.0rtt",
                    "mlkem768x25519plus.xorpub.1rtt.100-200-300"):
            with self.assertRaises(LinkError, msg=enc):
                parse_link("vless://%s@a.example:443?security=tls&encryption=%s" % (UUID, enc), core="extended")
        _, ob = parse_link("vless://%s@a.example:443?security=tls&encryption=mlkem768x25519plus.random.1rtt."
                           "100-200-300.%s" % (UUID, KEY32), core="extended")
        self.assertTrue(ob["encryption"].startswith("mlkem768x25519plus.random"))


class Transport(unittest.TestCase):
    def test_early_data_range(self):
        for ed in ("-1", "4294967296", "99999999999"):
            with self.assertRaises(LinkError, msg=ed):
                parse_link("vless://%s@a.example:443?security=tls&type=ws&path=/ws?ed=%s" % (UUID, ed))
        _, ob = parse_link("vless://%s@a.example:443?security=tls&type=ws&path=/ws?ed=2048" % UUID)
        self.assertEqual(ob["transport"]["max_early_data"], 2048)
        _, ob = parse_link("vless://%s@a.example:443?security=tls&type=ws&path=/ws?ed=0" % UUID)
        self.assertNotIn("max_early_data", ob["transport"])

    def test_alpn(self):
        _, ob = parse_link("vless://%s@a.example:443?security=tls&type=ws&alpn=h2,%%20http/1.1" % UUID)
        self.assertEqual(ob["tls"]["alpn"], ["http/1.1"])
        _, ob = parse_link("vless://%s@a.example:443?security=tls&type=grpc&serviceName=g&alpn=http/1.1" % UUID)
        self.assertEqual(ob["tls"]["alpn"], ["h2"])

    def test_cdn_ip_takes_sni_from_host(self):
        _, ob = parse_link("vless://%s@104.16.1.1:443?security=tls&type=ws&host=cdn.example.com" % UUID)
        self.assertEqual(ob["tls"]["server_name"], "cdn.example.com")
        _, ob = parse_link("vless://%s@104.16.1.1:443?security=tls&type=ws&host=cdn.example.com&sni=s.example" % UUID)
        self.assertEqual(ob["tls"]["server_name"], "s.example")
        _, ob = parse_link("vless://%s@a.example:443?security=tls&type=ws&host=cdn.example.com" % UUID)
        self.assertEqual(ob["tls"]["server_name"], "a.example")

    def test_xray_fingerprint_name(self):
        _, ob = parse_link("vless://%s@a.example:443?security=tls&fp=randomizednoalpn" % UUID)
        self.assertEqual(ob["tls"]["utls"]["fingerprint"], "randomized")


class Subscription(unittest.TestCase):
    def test_bom(self):
        link = "vless://%s@a.example:443?security=tls#A" % UUID
        self.assertEqual(parse_subscription("﻿" + link + "\r\n"), ([link], []))
        b64 = base64.b64encode(link.encode()).decode()
        self.assertEqual(parse_subscription("﻿" + b64), ([link], []))


if __name__ == "__main__":
    unittest.main()
