"""Xray JSON subscriptions (Remnawave answering Happ) and the Happ request headers."""
import json
import os
import sys
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from unikop import core, links  # noqa: E402

PBK = "A" * 43


def config(remarks, outbound):
    return {"remarks": remarks, "dns": {"servers": ["1.1.1.1"]}, "inbounds": [{"protocol": "socks", "port": 10808}],
            "outbounds": [outbound, {"protocol": "freedom", "tag": "direct"}, {"protocol": "blackhole", "tag": "block"}]}


REALITY = config("🇳🇱 Нидерланды", {
    "tag": "proxy", "protocol": "vless",
    "settings": {"vnext": [{"address": "nl.example.com", "port": 443,
                            "users": [{"id": "11111111-2222-3333-4444-555555555555", "flow": "xtls-rprx-vision",
                                       "encryption": "none"}]}]},
    "streamSettings": {"network": "tcp", "security": "reality",
                       "realitySettings": {"serverName": "www.microsoft.com", "fingerprint": "chrome",
                                           "publicKey": PBK, "shortId": "abcd", "spiderX": "/"}}})
XHTTP = config("DE xhttp", {
    "tag": "proxy", "protocol": "vless",
    "settings": {"vnext": [{"address": "de.example.com", "port": 443,
                            "users": [{"id": "11111111-2222-3333-4444-666666666666", "encryption": "none"}]}]},
    "streamSettings": {"network": "xhttp", "security": "reality",
                       "realitySettings": {"serverName": "ya.ru", "fingerprint": "chrome", "publicKey": PBK,
                                           "shortId": "01"},
                       "xhttpSettings": {"path": "/x", "host": "", "mode": "auto",
                                         "extra": {"xPaddingBytes": "100-1000"}}}})
WS = config("FI ws", {
    "protocol": "vless",
    "settings": {"vnext": [{"address": "fi.example.com", "port": 8443,
                            "users": [{"id": "11111111-2222-3333-4444-777777777777", "encryption": "none"}]}]},
    "streamSettings": {"network": "ws", "security": "tls",
                       "tlsSettings": {"serverName": "cdn.example.com", "alpn": ["h2", "http/1.1"],
                                       "fingerprint": "firefox"},
                       "wsSettings": {"path": "/ws?ed=2048", "headers": {"Host": "cdn.example.com"}}}})
TROJAN = config("TR", {"protocol": "trojan", "tag": "proxy",
                       "settings": {"servers": [{"address": "tr.example.com", "port": 443, "password": "p@ss/word"}]},
                       "streamSettings": {"network": "tcp", "security": "tls",
                                          "tlsSettings": {"serverName": "tr.example.com"}}})
SS = config("SS", {"protocol": "shadowsocks", "tag": "proxy",
                   "settings": {"servers": [{"address": "2001:db8::1", "port": 8388,
                                             "method": "chacha20-ietf-poly1305", "password": "secret"}]}})
VMESS = config("VM", {"protocol": "vmess", "tag": "proxy",
                      "settings": {"vnext": [{"address": "vm.example.com", "port": 443,
                                              "users": [{"id": "11111111-2222-3333-4444-888888888888",
                                                         "alterId": 0, "security": "auto"}]}]},
                      "streamSettings": {"network": "grpc", "security": "tls",
                                         "tlsSettings": {"serverName": "vm.example.com"},
                                         "grpcSettings": {"serviceName": "svc"}}})


class XrayJsonSubscription(unittest.TestCase):
    def parse(self, *configs):
        got, errs = links.parse_subscription(json.dumps(list(configs), ensure_ascii=False))
        return got, errs

    def test_reality_vision(self):
        got, errs = self.parse(REALITY)
        self.assertEqual(errs, [])
        name, out = links.parse_link(got[0])
        self.assertEqual(name, "🇳🇱 Нидерланды")
        self.assertEqual((out["server"], out["server_port"], out["flow"]), ("nl.example.com", 443, "xtls-rprx-vision"))
        self.assertEqual(out["tls"]["reality"], {"enabled": True, "public_key": PBK, "short_id": "abcd"})
        self.assertEqual(out["tls"]["server_name"], "www.microsoft.com")

    def test_xhttp_goes_to_the_sidecar_with_extra(self):
        got, errs = self.parse(XHTTP)
        self.assertEqual(errs, [])
        self.assertTrue(links.needs_forkop(got[0]))
        q = dict(links.parse_qsl(links.urlsplit(got[0]).query))
        self.assertEqual((q["type"], q["path"], q["mode"]), ("xhttp", "/x", "auto"))
        self.assertEqual(json.loads(q["extra"]), {"xPaddingBytes": "100-1000"})
        links.check_forkop_link(got[0])

    def test_ws_tls_name_falls_back(self):
        got, errs = self.parse(dict(WS, remarks=""))
        self.assertEqual(errs, [])
        name, out = links.parse_link(got[0])
        self.assertEqual(name, "server-1")
        self.assertEqual(out["transport"], {"type": "ws", "path": "/ws", "max_early_data": 2048,
                                            "early_data_header_name": "Sec-WebSocket-Protocol",
                                            "headers": {"Host": "cdn.example.com"}})
        self.assertEqual(out["tls"]["alpn"], ["http/1.1"])  # ws needs HTTP/1.1: the link pipeline drops h2
        self.assertEqual(out["tls"]["utls"]["fingerprint"], "firefox")

    def test_trojan_shadowsocks_vmess(self):
        got, errs = self.parse(TROJAN, SS, VMESS)
        self.assertEqual(errs, [])
        outs = [links.parse_link(x)[1] for x in got]
        self.assertEqual((outs[0]["type"], outs[0]["password"]), ("trojan", "p@ss/word"))
        self.assertEqual((outs[1]["type"], outs[1]["server"], outs[1]["password"]), ("shadowsocks", "2001:db8::1", "secret"))
        self.assertEqual((outs[2]["type"], outs[2]["transport"]), ("vmess", {"type": "grpc", "service_name": "svc"}))

    def test_one_config_and_unsupported(self):
        got, errs = links.parse_subscription(json.dumps(REALITY))
        self.assertEqual(len(got), 1)
        bad = config("hy", {"protocol": "hysteria", "settings": {}})
        got, errs = self.parse(bad, REALITY)
        self.assertEqual(len(got), 1)
        self.assertEqual(len(errs), 1)

    def test_other_json_is_not_taken_for_xray(self):
        got, errs = links.parse_subscription('{"a": 1}')
        self.assertEqual(got, [])
        self.assertTrue(errs)


class HappHeaders(unittest.TestCase):
    def fetch(self, conn):
        seen = {}

        def fake(req, *a, **k):
            seen["ua"] = req.get_header("User-agent")
            seen["hdr"] = dict(req.unredirected_hdrs)
            return b"vless://u@h:443#a"
        with mock.patch.object(core, "fetch_bytes", fake):
            core.fetch_subscription(dict({"url": "https://sub.example.com/x"}, **conn))
        return seen

    def test_old_default_means_versioned_happ(self):
        self.assertEqual(self.fetch({"user_agent": "Happ"})["ua"], core.HAPP_UA)
        self.assertEqual(self.fetch({})["ua"], core.HAPP_UA)
        self.assertEqual(self.fetch({"user_agent": "v2rayNG/1.9"})["ua"], "v2rayNG/1.9")

    def test_hwid_comes_with_the_device(self):
        hdr = self.fetch({"hwid": "unikop-1"})["hdr"]
        self.assertEqual(hdr["X-hwid"], "unikop-1")
        self.assertEqual(hdr["X-device-os"], "Linux")
        self.assertIn("X-device-model", hdr)
        self.assertEqual(self.fetch({})["hdr"], {})

    def test_device_headers_stay_on_the_origin(self):
        req = urllib.request.Request("https://sub.example.com/a")
        for k, v in core.device_headers("h").items():
            req.add_unredirected_header(k, v)
        handler = core._HttpsOnlyRedirects()
        same = handler.redirect_request(req, None, 302, "", {}, "https://sub.example.com/b")
        other = handler.redirect_request(req, None, 302, "", {}, "https://evil.example.net/b")
        self.assertEqual(len(same.unredirected_hdrs), 4)
        self.assertEqual(other.unredirected_hdrs, {})


if __name__ == "__main__":
    unittest.main()
