"""0.8.1: what a link says reaches the core as it is meant, and one odd link costs one server, not the whole config;
a WireGuard server given by a name does not keep the official core from starting."""
import base64
import json
import os
import unittest
from unittest import mock
from urllib.parse import parse_qs, quote, urlsplit

from tests import test_071_core
from tests.test_071_links import ENC, GOOD, KEY32, UUID, vless, vmess, xhttp
from unikop import api, core
from unikop.generator import generate_all, subscription_nodes
from unikop.links import LinkError, parse_link, parse_subscription
from unikop.sidecar import sidecar_config


def extra_of(link):
    """extra= as the core will read it."""
    return json.loads(parse_qs(urlsplit(link).query)["extra"][0])


class Links(unittest.TestCase):
    """Each refused or kept the way `sing-box check` of 1.14.10-extended-2.7.6 does."""
    def lost_alone(self, link, core="extended"):
        warnings = []
        nodes = subscription_nodes({"name": "P"}, [GOOD % (1, 1), link, GOOD % (2, 2)], warnings, core)
        self.assertEqual([n for n, _, _ in nodes], ["Good1", "Good2"], link)
        self.assertEqual(len(warnings), 1, link)
        return warnings[0]

    def kept(self, link, core="extended"):
        warnings = []
        nodes = subscription_nodes({"name": "P"}, [link], warnings, core)
        self.assertEqual((len(nodes), warnings), (1, []), link)
        return nodes[0][2]

    XH = "vless://%s@s.example:443?type=xhttp&security=tls&sni=a.example&path=%%2Fp"

    def test_link_the_url_parser_of_the_core_refuses(self):
        good = self.XH % UUID
        for link in (good + "#-100%", good + "#Быстрый 45%", good.replace("vless://", "VLESS://") + "#N", self.XH % "a b" + "#N",
                     self.XH % "a%zz" + "#N", self.XH % "aé" + "#N", good + "&x=\ty#N"):
            got = self.kept(link)
            head, _, rest = got.partition("?")
            self.assertRegex(head, r"^vless://[A-Za-z0-9_.~%-]+@s\.example:443$", link)
            self.assertNotRegex(rest, r"%(?![0-9A-Fa-f]{2})|[\x00-\x1f]", link)
        # the name and the id are the ones written, and an address of six stays in its brackets
        self.assertTrue(self.kept(good + "#-100%").endswith("#-100%25"))
        self.assertIn("vless://a%20b@", self.kept(self.XH % "a b" + "#N"))
        self.assertIn("@[2001:db8::1]:443?", self.kept(good.replace("s.example", "[2001:db8::1]") + "#N"))

    def test_bad_server_address(self):
        for host in ("s s.example", "s%zz.example", "[fe80::1%25eth0]"):
            self.assertIn("неверный адрес сервера", self.lost_alone((self.XH % UUID).replace("s.example", host) + "#N"))

    def test_padding_of_vless_encryption(self):
        def link(pad):
            return vless("xhttp", "/p", "&encryption=" + ENC.replace("0rtt.", "0rtt.%s." % pad))
        for pad in ("0-0-0", "50-35-35", "100-34-34", "100-35-70000", "100-35-60000.100-1-1.100-1-9000"):
            self.assertIn("padding", self.lost_alone(link(pad)), pad)
        for pad in ("100-35-35", "100-50-40", "100-35-35.0-5-1", "100-111-1111.75-0-111.50-0-3333"):
            self.kept(link(pad))
        with self.assertRaises(LinkError):  # over TCP too
            parse_link(vless("tcp", "/", "&encryption=" + ENC.replace("0rtt.", "0rtt.0-0-0.")), core="extended")

    def test_reality_of_the_download_leg(self):
        def link(**reality):
            return xhttp({"downloadSettings": {"address": "d.example", "port": 443, "security": "reality", "realitySettings": dict(
                {"serverName": "x.example", "fingerprint": "chrome"}, **reality)}}, "&mode=packet-up")
        self.kept(link(publicKey=KEY32, shortId="01ab"))
        self.kept(link(password=KEY32))
        for bad in ({"publicKey": "short"}, {"publicKey": KEY32, "shortId": "zz"}, {"publicKey": KEY32, "shortId": "abc"}):
            self.lost_alone(link(**bad))

    def test_session_table(self):
        for extra in ({"sessionIDTable": "hex"}, {"sessionIDTable": "hex", "sessionIDLength": 7}, {"sessionIDTable": "a", "sessionIDLength": 9}):
            self.assertIn("sessionIDTable", self.lost_alone(xhttp(extra)), extra)
        for extra in ({"sessionIDTable": "hex", "sessionIDLength": 8}, {"sessionIDTable": "Base62", "sessionIDLength": "8-10"}):
            self.kept(xhttp(extra))

    def test_new_names_of_the_session_fields(self):
        """Xray 26.6 renamed them; the core passes the new ones by, and the server gets the session where it does not look."""
        new = {"sessionIDPlacement": "header", "sessionIDKey": "X-Sess", "xmux": {"maxConnections": 2}}
        for name in ("extended", "sing-box"):
            got = extra_of(self.kept(xhttp(new), name))
            self.assertEqual(got, {"sessionPlacement": "header", "sessionKey": "X-Sess", "xmux": {"maxConnections": 2}})
        # base64, and the leg back
        raw = base64.urlsafe_b64encode(json.dumps(new).encode()).decode().rstrip("=")
        self.assertEqual(extra_of(self.kept(vless("xhttp", "/p", "&extra=" + raw)))["sessionKey"], "X-Sess")
        leg = {"downloadSettings": {"address": "d.example", "port": 443, "security": "tls", "xhttpSettings": dict(new, path="/p")}}
        got = extra_of(self.kept(xhttp(leg, "&mode=packet-up")))
        self.assertEqual(got["downloadSettings"]["xhttpSettings"]["sessionPlacement"], "header")
        # the old names win where both stand, and extra with nothing to rename is not rewritten
        both = {"sessionPlacement": "query", "sessionIDPlacement": "header"}
        self.assertEqual(extra_of(self.kept(xhttp(both))), both)

    def test_host_of_websocket(self):
        """Without host= Xray sends the TLS name; the core would send the address with its port."""
        for link in ("vless://%s@1.2.3.4:443?type=ws&security=tls&sni=a.example&path=/x#N" % UUID,
                     "trojan://pw@1.2.3.4:443?type=ws&security=tls&sni=a.example&path=/x#N",
                     vmess(add="1.2.3.4", host="", sni="a.example")):
            self.assertEqual(parse_link(link)[1]["transport"]["headers"], {"Host": "a.example"}, link)
        self.assertEqual(parse_link(vless("ws", "/", "&host=h.example"))[1]["transport"]["headers"], {"Host": "h.example"})
        for link in ("vless://%s@a.example:443?type=ws&security=tls&path=/x#N" % UUID,  # the same name: as before
                     "vless://%s@1.2.3.4:80?type=ws&security=none&sni=a.example&path=/x#N" % UUID):
            self.assertNotIn("headers", parse_link(link, True)[1]["transport"], link)

    def test_other_names_of_shadowsocks_ciphers(self):
        def link(method):
            return "ss://%s@s.example:8388#S" % base64.urlsafe_b64encode((method + ":pw").encode()).decode().rstrip("=")
        for name, method in (("chacha20-poly1305", "chacha20-ietf-poly1305"), ("xchacha20-poly1305", "xchacha20-ietf-poly1305"),
                             ("AEAD_AES_128_GCM", "aes-128-gcm"), ("aead_aes_256_gcm", "aes-256-gcm"),
                             ("AEAD_CHACHA20_POLY1305", "chacha20-ietf-poly1305")):
            self.assertEqual(self.kept(link(name))["method"], method)
        # «plain» is Xray's «none»: only when allowed, and under the name the core has
        self.assertIn("без шифрования", self.lost_alone(link("plain")))
        self.assertEqual(parse_link(link("plain"), True)[1]["method"], "none")

    def test_vmess_of_xray_json_says_insecure(self):
        def config(proto):
            return json.dumps([{"remarks": "N", "outbounds": [{"tag": "proxy", "protocol": proto, "settings": {"vnext": [
                {"address": "h.example", "port": 443, "users": [{"id": UUID, "encryption": "none", "security": "auto"}]}]},
                "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {
                    "serverName": "h.example", "allowInsecure": True}}}]}])
        for proto in ("vless", "vmess"):
            (link,), _ = parse_subscription(config(proto))
            with self.assertRaises(LinkError, msg=proto) as ctx:
                parse_link(link)
            self.assertIn("insecure", str(ctx.exception))
            self.assertTrue(parse_link(link, True)[1]["tls"]["insecure"], proto)

    def test_grpc_service_name_with_a_slash(self):
        """The core of 1.14 and forkop send /a/b/Tun, the server waits for /a%2Fb/Tun."""
        def links(service):
            return (vless("grpc", "/", "&serviceName=" + quote(service, safe="")),
                    "trojan://pw@s.example:443?type=grpc&serviceName=%s#N" % quote(service, safe=""),
                    vmess(net="grpc", path=service, host=""))
        for link in links("a/b"):
            self.assertIn("gRPC", self.lost_alone(link))
            self.assertEqual(self.kept(link, "sing-box")["transport"]["service_name"], "a/b")
            # kept by hand: built with a warning, as every other server that does not answer
            cfg = {"version": 3, "core": "extended", "entries": [{"id": "main", "port": 51821}], "sections": [{
                "name": "A", "destinations": "x.example", "connections": [{"type": "link", "name": "N", "link": link}]}]}
            sb, warnings, _ = generate_all(cfg, {"main": {"server_private": KEY32 + "=", "client_public": KEY32 + "="}})
            self.assertIn("A/N", [o["tag"] for o in sb["outbounds"]])
            self.assertTrue(any("serviceName" in w for w in warnings), warnings)
        for link in links("ab"):
            self.kept(link)


KEYS = {"main": {"server_private": KEY32 + "=", "client_public": KEY32 + "="}}
KEYS["tv"] = KEYS["main"]
OTHER = base64.b64encode(bytes(range(1, 33))).decode().rstrip("=")
NL = {"type": "link", "name": "NL", "link": "trojan://pw@203.0.113.7:443?security=tls&sni=nl.example#NL"}


def wg(host, key=KEY32, more=""):
    return ("[Interface]\nPrivateKey = %s=\nAddress = 10.8.0.2/32\n%s[Peer]\nPublicKey = %s=\nEndpoint = %s:51820\n"
            "AllowedIPs = 0.0.0.0/0\n" % (key, more, KEY32, host))


def vpn(name="VPN", **kw):
    return dict({"name": name, "action": "connection", "destinations": "site.example", "connections": [NL]}, **kw)


def build(*sections, core="extended", files=None, settings=None, subs=None, **kw):
    cfg = {"version": 3, "core": core, "entries": [{"id": "main", "port": 51821}, {"id": "tv", "port": 51822}],
           "settings": dict({"dns_mode": "unifi"}, **(settings or {})), "sections": list(sections)}
    return generate_all(cfg, KEYS, subs, "s", rule_set_files=files, **kw)


class WireGuardByName(test_071_core.Router):
    """The official core exits at start-up while the name of a WireGuard server does not resolve."""
    NAME, IP = wg("wg.example"), wg("203.0.113.5", OTHER)

    def section(self, *confs):
        return vpn(connections=[{"type": "wireguard", "name": "W%d" % i, "conf": c} for i, c in enumerate(confs)])

    def test_goes_to_the_second_core(self):
        sb, w, items = build(self.section(self.NAME), core="sing-box")
        self.assertEqual([(tag, kind) for tag, kind, _ in items], [("VPN/W0", "awg")])
        self.assertEqual([o["type"] for o in sb["outbounds"] if o["tag"] == "VPN/W0"], ["socks"])
        self.assertNotIn("wg.example", json.dumps(sb))
        self.assertEqual(w, [])
        # an address stays in the main core; the cores of 1.14 start without the name
        for core_name, conf in (("sing-box", self.IP), ("sing-box", wg("[2001:db8::5]")), ("extended", self.NAME)):
            sb, _, items = build(self.section(conf), core=core_name)
            self.assertEqual(items, [], core_name)
            self.assertIn("VPN/W0", [e["tag"] for e in sb["endpoints"]], core_name)

    def test_a_home_network_behind_it_stays_open(self):
        _, _, items = build(self.section(self.NAME, wg("awg.example", OTHER, "Jc = 4\nJmin = 40\nJmax = 70\n")), core="sing-box")
        rules = sidecar_config(items)["route"]["rules"]
        private = rules.index({"ip_is_private": True, "action": "reject"})
        self.assertEqual(rules.index({"inbound": ["socks-0"], "action": "route", "outbound": "awg-0"}), private - 1)
        self.assertEqual(rules.index({"inbound": ["socks-1"], "action": "route", "outbound": "awg-1"}), private + 1)

    def apply(self, installs, *confs):
        self.asked_for = []

        def install(name, log=print, **kw):
            self.asked_for.append(name)
            if not installs:
                raise core.UnikopError("не удалось скачать sing-box-forkop: timed out")
            with open(core.core_path(name), "w") as f:
                os.chmod(f.fileno(), 0o755)
        self.patch((core, "install_core", install))
        core.select_core_link("sing-box")
        res = self.save(dict(test_071_core.config(sections=[self.section(*confs)]), core="sing-box", servers=[]))
        with open(core.P.run_config) as f:
            return res["warnings"], [e["tag"] for e in json.load(f)["endpoints"]]

    def test_second_core_downloaded(self):
        w, endpoints = self.apply(True, self.NAME, self.IP)
        self.assertEqual(self.asked_for, ["forkop"])
        self.assertEqual(endpoints[1:], ["VPN/W1"])
        self.assertTrue(any("Скачано второе ядро" in x and "(«W0»)" in x for x in w), w)
        w, _ = self.apply(True, self.NAME, self.IP)  # said once: it is there now
        self.assertEqual((self.asked_for, w), ([], []))

    def test_second_core_not_downloaded(self):
        """The server worked in the main core until now, and goes on so."""
        w, endpoints = self.apply(False, self.NAME)
        self.assertIn("VPN/W0", endpoints)
        self.assertTrue(any("timed out" in x and "«W0»" in x and "Применить" in x for x in w), w)
        w, endpoints = self.apply(True, self.NAME)
        self.assertNotIn("VPN/W0", endpoints)

    def test_not_asked_for_an_address(self):
        self.apply(True, self.IP)
        self.assertEqual(self.asked_for, [])

    def test_the_panel_names_the_process(self):
        handler, sent = mock.Mock(), []
        handler.send = lambda code, body: sent.append(body["needs_forkop"])
        for name in ("sing-box", "extended"):
            core.select_core_link(name)
            for conf in (self.NAME, self.IP):
                handler.body = lambda: {"conf": conf}  # noqa: B023
                api.Handler.h_post_parse_wg(handler, None)
        self.assertEqual(sent, [True, False, False, False])


if __name__ == "__main__":
    unittest.main()
