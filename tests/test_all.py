import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

from unikop import wgkeys  # noqa: E402
from unikop.generator import ConfigError, client_conf, generate, subscription_nodes  # noqa: E402
from unikop.links import LinkError, parse_link, parse_subscription  # noqa: E402


def example():
    with open(os.path.join(REPO, "examples", "config.example.json"), encoding="utf-8") as f:
        return json.load(f)


def fake_keys(cfg):
    keys = {}
    for e in cfg["entries"]:
        sp, spub = wgkeys.keypair()
        cp, cpub = wgkeys.keypair()
        keys[e["id"]] = {"server_private": sp, "server_public": spub, "client_private": cp, "client_public": cpub}
    return keys


class WgKeys(unittest.TestCase):
    def test_rfc7748_vector(self):
        priv = base64.b64encode(bytes.fromhex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")).decode()
        self.assertEqual(base64.b64decode(wgkeys.public_key(priv)).hex(),
                         "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")

    def test_shared_secret_agrees(self):
        a, apub = wgkeys.keypair()
        b, bpub = wgkeys.keypair()
        s1 = wgkeys._x25519(base64.b64decode(a), base64.b64decode(bpub))
        s2 = wgkeys._x25519(base64.b64decode(b), base64.b64decode(apub))
        self.assertEqual(s1, s2)


class Links(unittest.TestCase):
    def test_vless_reality(self):
        name, ob = parse_link("vless://uuid-1@nl.example.com:443?security=reality&sni=www.microsoft.com"
                              "&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sid=ab&fp=firefox&flow=xtls-rprx-vision&type=tcp#%F0%9F%87%B3%F0%9F%87%B1%20NL")
        self.assertEqual(name, "🇳🇱 NL")
        self.assertEqual(ob["type"], "vless")
        self.assertEqual(ob["flow"], "xtls-rprx-vision")
        self.assertEqual(ob["tls"]["server_name"], "www.microsoft.com")
        self.assertEqual(ob["tls"]["reality"], {"enabled": True, "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "short_id": "ab"})
        self.assertEqual(ob["tls"]["utls"]["fingerprint"], "firefox")
        self.assertNotIn("transport", ob)

    def test_vless_ws_early_data(self):
        _, ob = parse_link("vless://u@h.example:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048&host=cdn.example")
        self.assertEqual(ob["transport"], {"type": "ws", "path": "/ws", "max_early_data": 2048,
                                           "early_data_header_name": "Sec-WebSocket-Protocol",
                                           "headers": {"Host": "cdn.example"}})

    def test_vless_xhttp_rejected_by_upstream_parser_but_routed_to_forkop(self):
        from unikop.links import needs_forkop, with_fragment
        link = "vless://u@h.example:443?security=reality&type=xhttp&mode=auto&extra=%7B%22xmux%22%3A%7B%7D%7D#FI"
        with self.assertRaises(LinkError):
            parse_link(link)
        self.assertTrue(needs_forkop(link))
        self.assertTrue(needs_forkop(link.replace("type=xhttp", "type=splithttp")))
        self.assertFalse(needs_forkop("vless://u@h.example:443?security=tls&type=ws"))
        self.assertTrue(with_fragment(link, "unikop 1").endswith("#unikop%201"))

    def test_insecure_requires_opt_in(self):
        link = "trojan://pw@h.example:443?allowInsecure=1"
        with self.assertRaises(LinkError):
            parse_link(link)
        _, ob = parse_link(link, allow_insecure=True)
        self.assertTrue(ob["tls"]["insecure"])

    def test_trojan_defaults_to_tls(self):
        _, ob = parse_link("trojan://pw@h.example:443#T")
        self.assertTrue(ob["tls"]["enabled"])
        self.assertEqual(ob["tls"]["server_name"], "h.example")

    def test_vmess(self):
        raw = {"v": "2", "ps": "VM", "add": "vm.example", "port": "443", "id": "uuid-2", "aid": "0",
               "net": "grpc", "path": "svc", "tls": "tls", "sni": "vm.example"}
        link = "vmess://" + base64.b64encode(json.dumps(raw).encode()).decode()
        name, ob = parse_link(link)
        self.assertEqual(name, "VM")
        self.assertEqual(ob["transport"], {"type": "grpc", "service_name": "svc"})
        self.assertEqual(ob["server_port"], 443)

    def test_upgrade_transports_drop_h2_from_alpn(self):
        # a panel's alpn=h2,http/1.1 on a ws node: the server picks h2 and the upgrade never happens
        _, ob = parse_link("vless://u@h.example:443?security=tls&type=ws&path=%2Fw&alpn=h2%2Chttp%2F1.1#W")
        self.assertEqual(ob["tls"]["alpn"], ["http/1.1"])
        _, ob = parse_link("vless://u@h.example:443?security=tls&type=httpupgrade&alpn=h2#U")
        self.assertEqual(ob["tls"]["alpn"], ["http/1.1"])
        _, ob = parse_link("trojan://pw@h.example:443?type=grpc&serviceName=svc&alpn=h2%2Chttp%2F1.1#G")
        self.assertEqual(ob["tls"]["alpn"], ["h2", "http/1.1"])  # gRPC is HTTP/2: left as it is

    def test_grpc_custom_path_is_refused(self):
        # Xray: serviceName=/a/b is the path /a/b; sing-box would send /%2Fa%2Fb/Tun
        with self.assertRaises(LinkError) as cm:
            parse_link("trojan://pw@h.example:443?type=grpc&serviceName=%2F12108%2Fabc#G")
        self.assertIn("собственным путём", str(cm.exception))
        raw = {"v": "2", "add": "vm.example", "port": "443", "id": "u", "net": "grpc", "path": "/a/b", "tls": "tls"}
        with self.assertRaises(LinkError):
            parse_link("vmess://" + base64.b64encode(json.dumps(raw).encode()).decode())

    def test_skipped_servers_one_line_per_reason(self):
        links = ["trojan://pw@h.example:443?type=grpc&serviceName=%%2F%d%%2Fabc#G%d" % (i, i) for i in range(3)]
        links += ["vless://u@h.example:443?security=tls&type=kcp#K", "trojan://pw@ok.example:443#OK"]
        warnings = []
        nodes = subscription_nodes({"name": "sub"}, links, warnings)
        self.assertEqual([n for n, _, _ in nodes], ["OK"])
        self.assertEqual(len(warnings), 2)
        self.assertTrue(warnings[0].startswith("sub: пропущено серверов: 3 — trojan: gRPC с собственным путём (формат Xray)"))
        self.assertNotIn("serviceName=", warnings[0])  # the reason, not one server's path
        self.assertTrue(warnings[1].startswith("sub: пропущен сервер — vless: транспорт 'kcp'"))

    def test_ss_sip002_and_plugin(self):
        ui = base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:secret").decode().rstrip("=")
        _, ob = parse_link("ss://%s@ss.example:8388/?plugin=obfs-local%%3Bobfs%%3Dhttp%%3Bobfs-host%%3Dbing.com#SS" % ui)
        self.assertEqual(ob["method"], "chacha20-ietf-poly1305")
        self.assertEqual(ob["password"], "secret")
        self.assertEqual(ob["plugin"], "obfs-local")
        self.assertEqual(ob["plugin_opts"], "obfs=http;obfs-host=bing.com")

    def test_ss2022_plain_userinfo(self):
        _, ob = parse_link("ss://2022-blake3-aes-128-gcm:QUJDREVGR0hJSktMTU5PUA%3D%3D@ss.example:443#S22")
        self.assertEqual(ob["method"], "2022-blake3-aes-128-gcm")
        self.assertEqual(ob["password"], "QUJDREVGR0hJSktMTU5PUA==")

    def test_ss_legacy(self):
        body = base64.b64encode(b"aes-256-gcm:pw@old.example:8388").decode()
        _, ob = parse_link("ss://%s#Old" % body)
        self.assertEqual((ob["server"], ob["server_port"], ob["method"]), ("old.example", 8388, "aes-256-gcm"))

    def test_hysteria2_ports_and_obfs(self):
        _, ob = parse_link("hysteria2://pass@hy.example:443,20000-30000/?sni=hy.example&obfs=salamander"
                           "&obfs-password=x&hop-interval=30&upmbps=50#HY")
        self.assertEqual(ob["server_port"], 443)
        self.assertEqual(ob["server_ports"], ["20000:30000"])
        self.assertEqual(ob["hop_interval"], "30s")
        self.assertEqual(ob["obfs"], {"type": "salamander", "password": "x"})
        self.assertEqual(ob["up_mbps"], 50)
        self.assertNotIn("utls", ob["tls"])

    def test_hy2_alias_and_mport(self):
        _, ob = parse_link("hy2://pass@hy.example:443?mport=40000-41000&fp=chrome")
        self.assertEqual(ob["server_ports"], ["40000:41000"])
        self.assertNotIn("utls", ob["tls"])

    def test_tuic(self):
        _, ob = parse_link("tuic://33333333-4444-5555-6666-777777777777:pw@tuic.example:443?congestion_control=cubic&disable_sni=1#TU")
        self.assertEqual(ob["congestion_control"], "cubic")
        self.assertEqual(ob["tls"]["alpn"], ["h3"])
        self.assertTrue(ob["tls"]["disable_sni"])

    def test_unknown_scheme(self):
        with self.assertRaises(LinkError):
            parse_link("wireguard://x")

    def test_subscription_base64(self):
        body = base64.b64encode(b"trojan://a@h1.example:443#A\n\nvless://u@h2.example:443#B\n").decode()
        links, errs = parse_subscription(body)
        self.assertEqual(len(links), 2)
        self.assertEqual(errs, [])


class ClientConf(unittest.TestCase):
    def test_client_conf(self):
        cfg = example()
        keys = fake_keys(cfg)
        text = client_conf(cfg, keys, "tv")
        self.assertIn("Endpoint = 127.0.0.1:51822", text)
        self.assertIn("Address = 10.77.2.2/32", text)
        # UniFi refuses a .conf without «DNS = IP address» in [Interface].
        self.assertRegex(text, r"\nDNS = \d+\.\d+\.\d+\.\d+\n")
        self.assertIn("PublicKey = " + keys["tv"]["server_public"], text)
        # The UniFi side's key must pair with what sing-box expects as its peer.
        self.assertEqual(wgkeys.public_key(keys["tv"]["client_private"]), keys["tv"]["client_public"])

    def test_client_dns(self):
        from unikop.generator import client_dns
        self.assertEqual(client_dns({}), "1.1.1.1")
        self.assertEqual(client_dns({"bootstrap_dns": ["192.168.1.1", "77.88.8.8"]}), "77.88.8.8")
        self.assertEqual(client_dns({"dns_servers": ["https://dns.google/dns-query", "9.9.9.9"]}), "9.9.9.9")

    def test_entry_errors(self):
        for mutate in (lambda c: c["entries"][1].update(port=51821),
                       lambda c: c["entries"].extend({"id": "e%d" % i, "port": 52000 + i} for i in range(3)),
                       lambda c: c["entries"][0].update(id="Bad ID")):
            cfg = example()
            mutate(cfg)
            with self.assertRaises(ConfigError):
                generate(cfg, fake_keys(example()), {}, "s")


class Cli(unittest.TestCase):
    def test_init_check_wgconf(self):
        with tempfile.TemporaryDirectory() as root:
            env = dict(os.environ, UNIKOP_ROOT=root)
            unikop = [sys.executable, os.path.join(REPO, "bin", "unikop")]
            out = subprocess.run(unikop + ["init"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 universal_newlines=True)
            self.assertEqual(out.returncode, 0, out.stdout)
            with open(os.path.join(root, "keys.json")) as f:
                keys = json.load(f)
            self.assertEqual(oct(os.stat(os.path.join(root, "keys.json")).st_mode & 0o777), "0o600")
            out = subprocess.run(unikop + ["check"], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 universal_newlines=True)
            self.assertEqual(out.returncode, 0, out.stdout)
            out = subprocess.run(unikop + ["wg-conf"], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 universal_newlines=True)
            self.assertIn("PrivateKey = " + keys["main"]["client_private"], out.stdout)
            # init again must not rotate keys
            subprocess.run(unikop + ["init"], env=env, stdout=subprocess.DEVNULL)
            with open(os.path.join(root, "keys.json")) as f:
                self.assertEqual(json.load(f), keys)


if __name__ == "__main__":
    unittest.main()
