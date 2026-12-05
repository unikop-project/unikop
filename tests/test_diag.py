"""The diagnostic archive: nothing secret gets out, the useful parts stay."""
import io
import json
import os
import sys
import tarfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from unikop import core, diag  # noqa: E402

UUID = "11111111-2222-3333-4444-555555555555"
WGKEY = "kE8dMZpNqG0c4vH3wYy9T5fQ2hS7aB1nR6uX0iJ+lOE="
PBK = "Zk9yZXN0LW9mLWtleXMtdGhhdC1hcmUtc2VjcmV0LTQz"[:43]
LINK = "vless://%s@203.0.113.7:443?security=reality&pbk=%s&sid=ab&sni=www.microsoft.com&fp=chrome&type=tcp#NL" % (UUID, PBK)
SUB = "https://a.my-provider.example/cart/SECRETTOKEN123?x=1"
CFG = {
    "version": 3,
    "servers": [{"type": "subscription", "name": "Провайдер", "url": SUB, "hwid": "unikop-udmse-0001", "user_agent": "Happ/3.6.0"},
                {"type": "link", "name": "NL", "link": LINK},
                {"type": "wireguard", "name": "WG", "config": "[Interface]\nPrivateKey = %s\n[Peer]\nEndpoint = 198.51.100.4:51820\n" % WGKEY},
                {"type": "outbound", "name": "raw", "outbound": {"type": "trojan", "server": "tr.example.org", "server_port": 443, "password": "pw"}}],
    "sections": [{"name": "Заблокированное", "action": "connection", "lists": ["ru_blocked"], "destinations": "youtube.com",
                  "connections": [{"type": "server", "name": "NL"}]}],
    "entries": [{"id": "main", "port": 51821}],
    "settings": {"dns_servers": ["https://dns.nextdns.io/abc123", "1.1.1.1"], "devices": ["192.168.1.20 # TV"]},
}
SINGBOX = {"outbounds": [{"type": "vless", "tag": "Заблокированное/NL", "server": "203.0.113.7", "server_port": 443, "uuid": UUID,
                          "tls": {"server_name": "www.microsoft.com", "reality": {"public_key": PBK, "short_id": "ab"}}},
                         {"type": "trojan", "server": "tr.example.org", "password": "pw"}],
           "endpoints": [{"type": "wireguard", "private_key": WGKEY, "address": ["10.77.1.1/30"],
                          "peers": [{"address": "127.0.0.1", "port": 51821, "public_key": WGKEY}]}],
           "experimental": {"clash_api": {"secret": "clashsecret"}},
           "dns": {"servers": [{"type": "https", "server": "1.1.1.1"}]}}
SECRETS = (UUID, WGKEY, PBK, "SECRETTOKEN123", "unikop-udmse-0001", "203.0.113.7", "198.51.100.4", "clashsecret",
           '"pw"', "tr.example", "abc123")


class Redaction(unittest.TestCase):
    def assertClean(self, blob):
        for s in SECRETS:
            self.assertNotIn(s, blob)

    def test_config(self):
        out = json.dumps(diag.config(CFG), ensure_ascii=False)
        self.assertClean(out)
        self.assertIn("Заблокированное", out)
        self.assertIn("ru_blocked", out)
        self.assertIn("VLESS", out)            # the format stays
        self.assertIn("a.my-provider.example", out)  # the subscription host stays, the path goes
        self.assertIn("192.168.1.20", out)     # LAN devices stay
        self.assertIn('"main"', out)           # entry ids are not secrets

    def test_singbox(self):
        out = json.dumps(diag.tree(SINGBOX), ensure_ascii=False)
        self.assertClean(out)
        self.assertIn("www.microsoft.com", out)  # SNI says how REALITY is set up
        self.assertIn("10.77.1.1/30", out)
        self.assertIn("127.0.0.1", out)
        self.assertIn("1.1.1.1", out)            # a public resolver says nothing about the user
        self.assertIn("<host>.org", out)

    def test_log_text(self):
        line = ("ERROR outbound/vless[NL]: dial 203.0.113.7:443 for %s, link %s, sub %s, key %s, mac aa:bb:cc:dd:ee:ff, "
                "v6 2001:db8:85a3::8a2e:370:7334, lan 192.168.1.5, at 10:00:00, core 1.14.6" % (UUID, LINK, SUB, WGKEY))
        out = diag.text(line)
        self.assertClean(out)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", out)
        self.assertNotIn("2001:db8:85a3", out)
        for kept in ("192.168.1.5", "10:00:00", "1.14.6", "outbound/vless[NL]"):
            self.assertIn(kept, out)


class Archive(unittest.TestCase):
    def test_build_without_a_router(self):
        with mock.patch.object(core, "load_config", return_value=CFG), \
                mock.patch.object(core, "status", return_value={"service": "inactive", "entries": [], "subscriptions": {}}), \
                mock.patch.object(core, "runtime", return_value={"groups": []}), \
                mock.patch.object(core, "run", side_effect=FileNotFoundError("no such tool")), \
                mock.patch.object(diag, "logs_text", return_value="log line 203.0.113.7\n"):
            name, data = diag.build()
        self.assertTrue(name.startswith("unikop-diag-") and name.endswith(".tar.gz"))
        with tarfile.open(fileobj=io.BytesIO(data)) as tar:
            files = {os.path.basename(m.name): tar.extractfile(m).read().decode() for m in tar.getmembers()}
        self.assertEqual(set(files) >= {"README.txt", "summary.txt", "config.json", "status.json", "network.txt", "logs.txt"}, True)
        for body in files.values():
            for s in SECRETS:
                self.assertNotIn(s, body)
        self.assertIn("unikop", files["summary.txt"])


if __name__ == "__main__":
    unittest.main()
