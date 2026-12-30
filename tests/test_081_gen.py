"""0.8.1: what a link says reaches the core as it is meant, and one odd link costs one server, not the whole config;
a section that does not do what it looks like says so; «Куда пойдёт сайт?» knows FakeIP."""
import base64
import json
import os
import unittest
from unittest import mock
from urllib.parse import parse_qs, quote, urlsplit

from tests import test_071_core
from tests.test_071_links import ENC, GOOD, KEY32, UUID, vless, vmess, xhttp
from unikop import api, core, debug
from unikop.generator import generate_all, list_key, rule_set_key, subscription_key, subscription_nodes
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


class Sections(unittest.TestCase):
    """What a section does not do is said at «Применить»; where its traffic goes stays as it was."""

    def said(self, *sections, **kw):
        return build(*sections, **kw)[1]

    def own_rules(self, *sections, **kw):
        return [r for r in build(*sections, **kw)[0]["route"]["rules"] if r.get("source_ip_cidr") or r.get("port") or r["action"] == "reject"
                and r.get("inbound") == ["in-main", "in-tv"]]

    def test_ports_do_not_narrow_all_traffic(self):
        mail = {"name": "Почта", "action": "block", "ports": "25, 465-587"}
        w, = self.said(dict(mail, all_traffic=True))
        self.assertIn("'Почта'", w)
        self.assertIn("порты 25, 465-587", w)
        self.assertIn("снимите", w)
        w, = self.said(dict(mail, all_traffic_devices=["192.168.1.5"]))
        self.assertIn("«Только для устройств»", w)
        # ports that narrow something are not news: alone, on addresses, of some devices
        for kw in ({}, {"destinations": "mail.example"}, {"devices": ["192.168.1.5"]}, {"entries": ["tv"]},
                   {"destinations": "mail.example", "all_traffic_devices": ["192.168.1.5"]}):
            self.assertEqual(self.said(dict(mail, **kw)), [], kw)
        # the rules are the ones of 0.8.0
        rules = self.own_rules(dict(mail, all_traffic_devices=["192.168.1.5"]))
        self.assertEqual(rules, [{"port": [25], "port_range": ["465:587"], "action": "reject"},
                                 {"source_ip_cidr": ["192.168.1.5/32"], "action": "reject"}])

    def test_a_section_that_catches_nothing(self):
        kids = {"name": "Дети", "action": "block"}
        w, = self.said(dict(kids, devices=["192.168.0.50"]))
        self.assertIn("'Дети'", w)
        self.assertIn("«Весь трафик устройств»", w)
        w, = self.said(dict(kids, entries=["tv"]))
        self.assertIn("«Весь трафик этих точек входа»", w)
        self.assertEqual(self.said(kids), [])  # nothing at all: left so on purpose, the panel asks
        self.assertEqual(self.said(dict(kids, devices=["192.168.0.50"], enabled=False)), [])
        self.assertEqual(self.said(dict(kids, devices=["192.168.0.50"], ports="80")), [])
        # kept for the DNS or for the lists: it works without conditions
        for key in ("dns_detour_section", "lists_via_section"):
            self.assertEqual(self.said(vpn(destinations="", devices=["192.168.0.50"]), settings={
                key: "VPN", "dns_servers": ["1.1.1.1"]}), [], key)
        # its lists are not there yet: that has its own line
        w = self.said(dict(kids, devices=["192.168.0.50"], lists=["ads"]), files={})
        self.assertFalse([x for x in w if "условий нет, секция" in x], w)

    FAKE = {"dns_mode": "singbox", "dns_servers": ["https://1.1.1.1/dns-query"], "fakeip": True, "dns_devices": ["192.168.7.0/24"]}

    def test_addresses_above_names_with_fakeip(self):
        nets = {"name": "RU", "action": "bypass", "destinations": "203.0.113.0/24"}
        w, = self.said(nets, vpn(), vpn("Second"), settings=self.FAKE)
        self.assertIn("'RU'", w)
        self.assertIn("(«VPN», «Second»)", w)
        files = {list_key("ads"): "/x.srs", list_key("ads") + "-dns": "/x.dns.json"}  # names in a list
        self.assertEqual(len(self.said(nets, vpn(destinations="", lists=["ads"]), settings=self.FAKE, files=files)), 1)
        # a list of addresses alone is one too, and the section above it with names is not
        files = {rule_set_key("https://x.example/ru.srs"): "/ru.srs"}
        by_set = {"name": "RU", "action": "bypass", "rule_sets": [{"url": "https://x.example/ru.srs"}]}
        self.assertEqual(len(self.said(by_set, vpn(), settings=self.FAKE, files=files)), 1)
        for case, sections, settings in (
                ("FakeIP off", (nets, vpn()), dict(self.FAKE, fakeip=False)),
                ("below", (vpn(), nets), self.FAKE),
                ("the names go direct", (nets, {"name": "D", "action": "bypass", "destinations": "site.example"}), self.FAKE),
                ("names above", (dict(nets, destinations="203.0.113.0/24\nru"), vpn()), self.FAKE),
                ("other devices", (dict(nets, devices=["192.168.7.5"]), vpn(devices=["192.168.7.6"])), self.FAKE),
                ("devices without FakeIP", (dict(nets, devices=["192.168.9.5"]), vpn()), self.FAKE),
                ("other entries", (dict(nets, entries=["main"]), vpn(entries=["tv"])), self.FAKE)):
            self.assertEqual(self.said(*sections, settings=settings), [], case)

    def test_the_patch_does_not_reach_xhttp(self):
        sub = {"type": "subscription", "name": "P", "url": "https://p.example/s", "patch": {"connect_timeout": "3s"}}
        links = ["trojan://pw@a.example:443?security=tls#TCP"] + [Links.XH % UUID + "#X%d" % i for i in range(3)]
        subs = {subscription_key("", "P", True): links}
        for name in ("extended", "sing-box"):
            w, = self.said(vpn(connections=[sub]), subs=subs, core=name)
            self.assertIn("«JSON-правка серверов» не действует на серверы xhttp (их 3)", w)
        # once for the subscription, only of the servers the filter lets in, and not without a patch
        self.assertEqual(len(self.said(vpn(connections=[sub]), vpn("Two", connections=[sub]), subs=subs)), 1)
        some = dict(sub, filter={"mode": "only", "include": ["TCP", "X1"]})
        self.assertIn("(их 1)", self.said(vpn(connections=[some]), subs=subs)[0])
        for conn in (dict(sub, patch={}), dict(sub, filter={"mode": "only", "include": ["TCP"]})):
            self.assertEqual(self.said(vpn(connections=[conn]), subs=subs), [])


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


class RouteWithFakeIP(test_071_core.Router):
    """«Куда пойдёт сайт?»: a device that gets a fake address meets no rule by address."""
    URL = "https://x.example/names.txt"

    def setUp(self):
        super().setUp()
        self.patch((debug, "resolve", lambda *a, **k: ["203.0.113.2"]), (debug, "dns_query", mock.Mock(side_effect=OSError)),
                   (debug, "_now_server", lambda tag: "NL"))
        folder = os.path.join(core.P.root, "rulesets")
        os.makedirs(folder)
        for ext, rules in ((".json", [{"domain_suffix": ["listed.example"], "ip_cidr": ["198.51.100.0/24"]}]),
                           (".dns.json", [{"domain_suffix": ["listed.example"]}])):
            with open(os.path.join(folder, rule_set_key(self.URL) + ext), "w") as f:
                json.dump({"version": 3, "rules": rules}, f)
        self.settings = dict(Sections.FAKE, preserve_source_ip=True, static_hosts="203.0.113.2 nas.site.example")

    def go(self, host, device=None, **settings):
        cfg = {"version": 3, "core": "extended", "settings": dict(self.settings, **settings), "sections": [
            {"name": "RU", "action": "bypass", "destinations": "203.0.113.0/24"},
            vpn(rule_sets=[{"url": self.URL}], destinations="site.example\nprinter.lan")]}
        core.write_atomic(core.applied_path(), json.dumps(cfg))
        r = debug.route(host, device)
        return r["verdict"]["section"], bool(r.get("fakeip")), r["ips"]

    def test_the_name_decides(self):
        for host in ("site.example", "www.listed.example"):  # an own entry, a list
            self.assertEqual(self.go(host, "192.168.7.10"), ("VPN", True, []), host)

    def test_a_real_address(self):
        real = ("RU", False, ["203.0.113.2"])
        self.assertEqual(self.go("other.example", "192.168.7.10"), real)  # no section has the name
        self.assertEqual(self.go("site.example", "192.168.9.10"), real)   # not a device of FakeIP
        self.assertEqual(self.go("nas.site.example", "192.168.7.10"), real)  # a static record
        self.assertEqual(self.go("printer.lan", "192.168.7.10"), real)    # a local name
        self.assertEqual(self.go("site.example", "192.168.7.10", fakeip=False), real)
        with mock.patch.object(core, "dns_suspended", lambda: True):
            self.assertEqual(self.go("site.example", "192.168.7.10"), real)

    def test_the_dns_sees_the_device_without_its_address_kept(self):
        self.assertEqual(self.go("site.example", "192.168.7.10", preserve_source_ip=False), ("VPN", True, []))
        self.assertEqual(self.go("site.example", "192.168.9.10", preserve_source_ip=False)[0], "RU")

    def test_no_device_named(self):
        self.assertEqual(self.go("site.example"), ("VPN", True, []))
        self.assertEqual(debug.route("site.example")["fakeip_device"], "192.168.7.0/24")  # said: assumed
        self.assertIsNone(debug.route("site.example", "192.168.7.10")["fakeip_device"])
        self.assertIsNone(debug.route("other.example")["fakeip_device"])


if __name__ == "__main__":
    unittest.main()
