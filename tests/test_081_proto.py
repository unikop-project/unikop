"""0.8.1: servers that every other client opens. VMess over TLS, httpupgrade with ?ed=, xhttp over HTTP/3, through
REALITY and with a download of its own, port hopping, and who is asked for the sites behind AmneziaWG on the official
core. Each case was seen to fail, and then to work, against a real Xray server."""
import json
import os
import tempfile
import unittest
from unittest import mock
from urllib.parse import parse_qs, quote, urlsplit

from tests.test_071_links import GOOD, KEY32, UUID, vless, vmess
from unikop import core, sidecar, wgkeys
from unikop.generator import generate_all, subscription_nodes
from unikop.links import LinkError, check_forkop_link, parse_link, reality_pq_link

KEYS = {"main": {"server_private": KEY32 + "=", "client_public": KEY32 + "="}}
TLS = "&security=tls&sni=a.example"
REALITY = "&security=reality&sni=a.example&pbk=%s&sid=ab" % KEY32
SINGBOX_DNS = {"dns_mode": "singbox", "dns_servers": ["https://9.9.9.9/dns-query"], "fakeip": True,
               "dns_devices": ["192.168.0.0/24"]}
PLAIN = {"type": "udp", "tag": "dns", "server": "1.1.1.1"}
MAIN = {"type": "udp", "tag": "main", "server": "169.254.77.1", "server_port": 5399}


def xhttp(host="198.51.100.7", security=TLS, alpn="", extra=None):
    return "vless://%s@%s:443?type=xhttp&path=%%2Fp%s%s%s#X" % (
        UUID, host, security, "&alpn=" + quote(alpn, safe="") if alpn else "",
        "&extra=" + quote(json.dumps(extra), safe="") if extra else "")


def download(address, security="tls", **settings):
    """extra= with a separate download leg, as 3x-ui writes it."""
    return {"downloadSettings": {"address": address, "port": 443, "network": "xhttp", "security": security,
                                 security + "Settings": dict({"serverName": "b.example"}, **settings),
                                 "xhttpSettings": {"path": "/p"}}}


def query(link):
    return {k: v[0] for k, v in parse_qs(urlsplit(link).query).items()}


def leg(link):
    return json.loads(query(link)["extra"])["downloadSettings"]


def build(*sections, **kw):
    settings, name = dict(kw.get("settings") or {}), kw.get("core", "extended")
    cfg = {"version": 3, "core": name, "entries": [{"id": "main", "port": 51821}], "settings": settings, "sections": [
        {"name": "S%d" % i, "action": "connection", "destinations": "site%d.example" % i, "connections": [c]}
        for i, c in enumerate(sections, 1)]}
    return generate_all(cfg, KEYS)


class Links(unittest.TestCase):
    def test_vmess_over_tls_names_a_cipher(self):
        """The core sends "zero" for "auto" over TLS, and Xray since 26.7.11 hangs up on it and on "none"."""
        for net in ("tcp", "ws", "grpc", "httpupgrade"):
            for scy in ({}, {"scy": "auto"}, {"scy": "AUTO"}, {"scy": "zero"}, {"scy": "none"}):
                for name in ("extended", "sing-box", "forkop"):
                    self.assertEqual(parse_link(vmess(net=net, path="p" if net == "grpc" else "/p", **scy), core=name)[1]["security"], "aes-128-gcm", (net, scy))
        # a cipher that is named stays, and without TLS "auto" is a cipher already
        for scy in ("aes-128-gcm", "chacha20-poly1305"):
            self.assertEqual(parse_link(vmess(scy=scy))[1]["security"], scy)
        self.assertEqual(parse_link(vmess(scy="auto", tls=""))[1]["security"], "auto")
        with self.assertRaises(LinkError):
            parse_link(vmess(scy="none", tls=""))

    def test_early_data_mark_is_no_part_of_the_path(self):
        def paths(net, path):
            return [parse_link(x)[1]["transport"]["path"] for x in (
                vless(net, path), vless(net, path).replace("vless://", "trojan://"), vmess(net=net, path=path))]
        for net in ("httpupgrade", "ws"):
            self.assertEqual(paths(net, "/u?ed=2560"), ["/u"] * 3, net)
            self.assertEqual(paths(net, "/u?k=1&ed=2560&n=2"), ["/u?k=1&n=2"] * 3, net)
            self.assertEqual(paths(net, "?ed=2560"), ["/"] * 3, net)
            self.assertEqual(paths(net, "/u?k=1"), ["/u?k=1"] * 3, net)
        # nothing to take out: the path as it is written, the server may be as odd
        self.assertEqual(paths("httpupgrade", "/u?a&&b=")[0], "/u?a&&b=")
        ws = parse_link(vless("ws", "/w?ed=2048"))[1]["transport"]
        self.assertEqual((ws["max_early_data"], ws["early_data_header_name"]), (2048, "Sec-WebSocket-Protocol"))
        # said twice, it stayed in the path
        ws = parse_link(vless("ws", "/w?ed=2048", "&ed=1024"))[1]["transport"]
        self.assertEqual((ws["path"], ws["max_early_data"]), ("/w", 1024))

    def test_port_hopping_no_faster_than_the_core_dials(self):
        def hop(q):
            return parse_link("hysteria2://pw@s.example:443?sni=a.example&mport=20000-30000%s#H" % q)[1].get("hop_interval")
        for q in ("1", "3", "4s", "2-10", " 4"):
            self.assertEqual(hop("&hop-interval=" + quote(q)), "5s", q)
        for q, want in (("0", "0s"), ("5", "5s"), ("30", "30s"), ("10-30", "10s"), ("1m", "1m"), ("1h", "1h"), ("x", None)):
            self.assertEqual(hop("&hop-interval=" + q), want, q)
        self.assertIsNone(hop(""))


class Xhttp(unittest.TestCase):
    def test_http_version_as_xray_picks_it(self):
        """HTTP/3 or HTTP/1.1 for one name alone, HTTP/2 for a list; sing-box-extended goes by the first name."""
        for alpn, want in (("h3,h2,http/1.1", "h2,http/1.1"), ("h3,h2", "h2"), ("h2,h3", "h2"),
                           ("h3,http/1.1", "h2,http/1.1"), ("h2,http/1.1", "h2,http/1.1"), ("h2", "h2"), ("http/1.1", "http/1.1"),
                           ("h3", "h3"), ("", None)):
            for name in ("extended", "sing-box"):
                self.assertEqual(query(check_forkop_link(xhttp(alpn=alpn), core=name)).get("alpn"), want, alpn)
        for alpn, want in (("h3", "h2"), ("http/1.1", "h2,http/1.1"), ("h3,h2", "h2"), ("h2", "h2"), ("", None)):
            self.assertEqual(query(check_forkop_link(xhttp(alpn=alpn, security=REALITY), core="extended")).get("alpn"), want, alpn)

    def test_a_front_without_http2_goes_on_working(self):
        """nginx with «listen 443 ssl» behind alpn=http/1.1,h2: sing-box-extended spoke HTTP/1.1 to it up to 0.8.0, and a
        front with both takes that name alone. sing-box-forkop spoke HTTP/2 to such a link always, and goes on with it."""
        for alpn in ("http/1.1,h2", "http/1.1,h2,h3", "http/1.1, h2", "http/1.1,h3"):
            self.assertEqual(query(check_forkop_link(xhttp(alpn=alpn), core="extended"))["alpn"], "http/1.1", alpn)
            self.assertEqual(query(check_forkop_link(xhttp(alpn=alpn), core="sing-box"))["alpn"], "h2,http/1.1", alpn)
        for alpn in (["http/1.1", "h2"], "http/1.1,h2"):
            link = check_forkop_link(xhttp(extra=download("198.51.100.8", alpn=alpn)), core="extended")
            self.assertEqual(leg(link)["tlsSettings"]["alpn"], ["http/1.1"], alpn)

    def test_reality_with_a_hello_that_has_no_key_share(self):
        """android and 360 open no REALITY server, in Xray neither; sing-box-forkop refuses its whole config over one."""
        for fp in ("android", "360"):
            for name in ("extended", "sing-box"):
                self.assertEqual(query(check_forkop_link(xhttp(security=REALITY + "&fp=" + fp), core=name))["fp"], "chrome")
                self.assertEqual(parse_link(vless("tcp", "", REALITY + "&fp=" + fp).replace(TLS, ""), core=name)[1]["tls"]["utls"],
                                 {"enabled": True, "fingerprint": "chrome"})
            # plain TLS does with them, and the hellos REALITY can use stay as they are written
            self.assertEqual(query(check_forkop_link(xhttp(security=TLS + "&fp=" + fp), core="sing-box"))["fp"], fp)
        for fp in ("firefox", "safari", "ios", "edge", "qq", "random", "randomized"):
            self.assertEqual(query(check_forkop_link(xhttp(security=REALITY + "&fp=" + fp), core="sing-box"))["fp"], fp)

    def test_no_fingerprint_over_quic(self):
        """«unsupported usage for uTLS»: the core dialled no server with alpn=h3."""
        for fp in ("", "&fp=firefox"):
            self.assertNotIn("fp", query(check_forkop_link(xhttp(alpn="h3", security=TLS + fp), core="extended")))
            got = query(check_forkop_link(xhttp(alpn="h3", security=REALITY + fp), core="extended"))
            self.assertEqual(got["fp"], "firefox" if fp else "chrome")
        self.assertEqual(query(check_forkop_link(xhttp(alpn="h3,h2"), core="extended"))["fp"], "chrome")

    def test_mask_of_udp_only_where_there_is_quic(self):
        fm = "&fm=" + quote(json.dumps({"udp": [{"type": "salamander", "settings": {"password": "x"}}]}), safe="")
        with self.assertRaises(LinkError):
            check_forkop_link(xhttp(alpn="h3", security=TLS + fm), core="extended")
        for alpn, security in (("h2,h3", TLS), ("h3,h2", TLS), ("h3", REALITY)):
            self.assertIn("alpn=h2", check_forkop_link(xhttp(alpn=alpn, security=security + fm), core="extended"), alpn)

    def test_download_leg_reads_its_alpn_the_same_way(self):
        def tls(alpn, name="extended"):
            link = xhttp(extra=download("198.51.100.8", alpn=alpn, fingerprint="chrome"))
            return leg(check_forkop_link(link, core=name))["tlsSettings"]
        for alpn in (["h3"], "h3"):
            self.assertEqual(tls(alpn), {"serverName": "b.example", "alpn": ["h3"]}, alpn)
        for alpn in (["h3", "h2"], "h3,h2", ["h2", "h3"]):
            self.assertEqual(tls(alpn), {"serverName": "b.example", "alpn": ["h2"], "fingerprint": "chrome"}, alpn)
        self.assertEqual(tls(["http/1.1"])["alpn"], ["http/1.1"])
        # sing-box-forkop does all of this itself: its link stays as it came
        self.assertEqual(tls(["h3"], "sing-box"), {"serverName": "b.example", "alpn": ["h3"], "fingerprint": "chrome"})

    def test_download_from_a_name_has_a_resolver(self):
        """«domain not resolved»: the core gives the server's outbound a resolver only when the server is a name."""
        def way(host, address, name="extended", **kw):
            extra = download(address)
            extra["downloadSettings"].update(kw)
            return leg(check_forkop_link(xhttp(host, extra=extra), core=name)).get("detour")
        self.assertEqual(way("198.51.100.7", "cdn.example"), "direct")
        self.assertEqual(way("[2001:db8::7]", "cdn.example"), "direct")
        self.assertEqual(way("198.51.100.7", "cdn.example", detour="other"), "other")
        for host, address, name in (("s.example", "cdn.example", "extended"), ("198.51.100.7", "198.51.100.8", "extended"),
                                    ("198.51.100.7", "2001:db8::8", "extended"), ("198.51.100.7", "cdn.example", "sing-box")):
            self.assertIsNone(way(host, address, name), (host, address, name))

    def test_download_name_does_not_wait_for_its_own_section(self):
        """«DNS через секцию»: "direct" asks the DNS that goes through this very server."""
        servers = [{"type": "link", "name": "N", "link": xhttp(extra=download("cdn.example"))},
                   {"type": "link", "name": "M", "link": xhttp("203.0.113.9", extra=download("cdn2.example"))}]
        sb, _, _ = build(*servers, settings=dict(SINGBOX_DNS, dns_detour_section="S1"))
        outbounds = {o["tag"]: (i, o) for i, o in enumerate(sb["outbounds"])}
        at, own = outbounds["direct-download"]
        self.assertEqual(own, {"type": "direct", "tag": "direct-download", "domain_resolver": "local"})
        self.assertLess(at, outbounds["S1/N"][0])  # the core looks for it while it builds the server
        self.assertEqual(leg(outbounds["S1/N"][1]["link"])["detour"], "direct-download")
        self.assertEqual(leg(outbounds["S2/M"][1]["link"])["detour"], "direct")
        self.assertEqual(sb["outbounds"][0], {"type": "direct", "tag": "direct"})
        # without the setting there is nothing to wait for
        sb, _, _ = build(*servers, settings=SINGBOX_DNS)
        self.assertNotIn("direct-download", [o["tag"] for o in sb["outbounds"]])
        self.assertEqual(leg(next(o for o in sb["outbounds"] if o["tag"] == "S1/N")["link"])["detour"], "direct")

    def test_new_servers_switch_reaches_the_download_leg(self):
        """Xray since 26.7.11 refuses a REALITY client without X25519MLKEM768, and the download is a client of its own."""
        def pq(security=TLS, fingerprint="chrome", **settings):
            link = xhttp(security=security, extra=download("198.51.100.8", "reality", publicKey=KEY32, shortId="ab",
                                                           fingerprint=fingerprint, **settings))
            return reality_pq_link(check_forkop_link(link, core="extended"))
        for security in (TLS, REALITY + "&fp=chrome"):
            got = leg(pq(security))["realitySettings"]
            self.assertEqual((got["supportX25519MLKEM768"], got["fingerprint"]), (True, "chrome"))
            self.assertEqual(leg(pq(security, "ios"))["realitySettings"]["fingerprint"], "chrome")
        self.assertTrue(pq().endswith("#X"))
        self.assertEqual(query(pq())["security"], "tls")
        # its own word stays, and a leg that is not REALITY has nothing to say
        self.assertIs(leg(pq(supportX25519MLKEM768=False))["realitySettings"]["supportX25519MLKEM768"], False)
        plain = check_forkop_link(xhttp(extra=download("198.51.100.8")), core="extended")
        self.assertEqual(reality_pq_link(plain), plain)

    def test_a_subscription_keeps_them_all(self):
        links = [GOOD % (1, 1), xhttp(alpn="h3"), xhttp(extra=download("cdn.example", alpn="h3,h2")), GOOD % (2, 2)]
        warnings = []
        self.assertEqual((len(subscription_nodes({"name": "P"}, links, warnings, "extended")), warnings), (4, []))


def awg(n, allowed="0.0.0.0/0", address=None):
    private = wgkeys.keypair()[0]
    return {"type": "wireguard", "name": "W%d" % n, "conf": "[Interface]\nPrivateKey = %s\nAddress = %s\nJc = 4\nJmin = 40\n"
            "Jmax = 70\nS1 = 15\nS2 = 25\nH1 = 11\nH2 = 22\nH3 = 33\nH4 = 44\n[Peer]\nPublicKey = %s\nEndpoint = wg%d.example:51820\n"
            "AllowedIPs = %s\n" % (private, address or "10.55.%d.2/32" % n, wgkeys.keypair()[1], n, allowed)}


def first(inbound, server):
    """The rules that ask this DNS server and take its answer, if there is one within 2 s."""
    return [{"inbound": [inbound], "action": "evaluate", "server": server, "timeout": "2s"},
            {"inbound": [inbound], "match_response": True, "response_rcode": "NOERROR", "action": "respond"}]


class SitesBehindAmneziaWG(unittest.TestCase):
    """The official core: AmneziaWG lives in a second process and resolves the sites it is asked for by name. It asked
    1.1.1.1 in plain DNS, past the DNS server of the settings."""
    XH = {"type": "link", "name": "XH", "link": xhttp("s.example")}

    def second_process(self, items, settings):
        """The config «Применить» writes for it."""
        class Written(Exception):
            pass
        with tempfile.TemporaryDirectory() as root, mock.patch.object(sidecar, "run_dir", lambda: os.path.join(root, "side")), \
                mock.patch.object(core, "ns_core", lambda name=None: False), \
                mock.patch.object(core, "core_runs", lambda name: True), \
                mock.patch.object(core, "write_atomic", side_effect=Written) as write, self.assertRaises(Written):
            sidecar.apply(items, settings)
        return json.loads(write.call_args[0][1])

    def config(self, *sections, **settings):
        settings = dict(SINGBOX_DNS, **settings)
        sb, _, items = build(*sections, core="sing-box", settings=settings)
        side = self.second_process(items, settings)
        # the servers' own names never go through a section, or they would wait for one another
        self.assertEqual((side["dns"]["final"], side["route"]["default_domain_resolver"], side["dns"]["servers"][0]),
                         ("dns", "dns", PLAIN))
        return sb, side["dns"]

    def test_the_dns_server_of_the_settings_is_asked(self):
        """Through each server itself, and by the main core when that has no answer. By the main core alone, servers that
        work went for dead ones as soon as it had none: the provider blocks the DNS server, or 0.8.0 is back."""
        sb, dns = self.config(awg(1), self.XH, awg(2))
        self.assertEqual(dns["servers"][1:], [{"type": "https", "tag": "dns-0", "server": "9.9.9.9", "detour": "awg-0"},
                                              {"type": "https", "tag": "dns-2", "server": "9.9.9.9", "detour": "awg-2"}, MAIN])
        # xhttp servers get the name as it is: only their own address and that of a download are asked for here
        self.assertEqual(dns["rules"], first("socks-0", "dns-0") + first("socks-2", "dns-2") + [
            {"inbound": ["socks-0", "socks-2"], "action": "route", "server": "main"}])
        self.assertEqual(next(i for i in sb["inbounds"] if i["tag"] == "dns-in")["listen_port"], 5399)
        items = [("S1/W1", "awg", {"type": "amneziawg", "tag": "S1/W1"})]
        self.assertEqual(self.second_process(items, {"log_level": "info"})["log"]["level"], "info")

    def test_a_dns_server_given_by_name_or_at_home(self):
        """Its name is asked in plain DNS, through the tunnel: the provider may block that. The main core knows it already.
        One at home, or on the router, only the main core reaches."""
        name = {"type": "udp", "tag": "name-0", "server": "1.1.1.1", "detour": "awg-0"}
        named = {"type": "https", "tag": "dns-0", "server": "dns.example", "domain_resolver": "name-0", "detour": "awg-0"}
        _, dns = self.config(awg(1), dns_servers=["https://dns.example/dns-query"])
        self.assertEqual(dns["servers"][1:], [name, named, MAIN])
        self.assertEqual(dns["rules"], first("socks-0", "main") + [{"inbound": ["socks-0"], "action": "route", "server": "dns-0"}])
        for server in ("192.168.0.42", "udp://127.0.0.1:5353", "https://[fd00::1]/dns-query"):
            _, dns = self.config(awg(1), awg(2), dns_servers=[server])
            self.assertEqual((dns["servers"][1:], dns["rules"]), (
                [MAIN], [{"inbound": ["socks-0", "socks-1"], "action": "route", "server": "main"}]), server)
        # nor does a tunnel that leads elsewhere
        self.assertEqual(self.config(awg(1, allowed="198.51.100.0/24"))[1]["servers"][1:], [MAIN])

    def test_each_server_asks_through_itself_with_a_dns_section(self):
        """The provider may block the DNS server; and a dead server of that section must not silence the others."""
        _, dns = self.config(awg(1), self.XH, awg(2), dns_detour_section="S1")
        self.assertEqual(dns["servers"][1:], [{"type": "https", "tag": "dns-%d" % i, "server": "9.9.9.9", "detour": "awg-%d" % i}
                                              for i in (0, 2)])
        self.assertEqual(dns["rules"], [{"inbound": ["socks-%d" % i], "action": "route", "server": "dns-%d" % i} for i in (0, 2)])
        # a DNS server given by name: its own name goes the same way, unless 1.1.1.1 is not behind this tunnel
        named = {"dns_detour_section": "S1", "dns_servers": ["https://dns.example/dns-query"]}
        _, dns = self.config(awg(1), **named)
        own = {"type": "https", "tag": "dns-0", "server": "dns.example", "domain_resolver": "name-0", "detour": "awg-0"}
        self.assertEqual(dns["servers"][1:], [{"type": "udp", "tag": "name-0", "server": "1.1.1.1", "detour": "awg-0"}, own])
        _, dns = self.config(awg(1, allowed="198.51.100.0/24"), **named)
        self.assertEqual(dns["servers"][1:], [dict(own, domain_resolver="dns")])

    def test_a_signature_the_second_process_dies_on(self):
        """`check` passes it, the start does not: every AmneziaWG and xhttp section was down for one server."""
        for sig, want in (("<b 0xdeadbeef><c><t><r 16>", "<b 0xdeadbeef><r 4><t><r 16>"), ("< c x><r -5>", "<r 4><r 0>"), ("<rc 70000><dz -2>", "<rc 65535><dz 0>"),
                          ("<b 0xaa><r 0><rd 5 x><rc 65535><t><d><ds>", "<b 0xaa><r 0><rd 5 x><rc 65535><t><d><ds>")):
            endpoint = {"type": "amneziawg", "tag": "S1/W1", "amnezia": {"jc": 4, "i1": sig, "i5": sig}}
            got = sidecar.sidecar_config([("S1/W1", "awg", endpoint)])["endpoints"][0]["amnezia"]
            self.assertEqual(got, {"jc": 4, "i1": want, "i5": want})
            self.assertEqual(endpoint["amnezia"]["i1"], sig)  # the main config's own stays

    def test_a_tunnel_that_does_not_lead_to_the_dns_server(self):
        def asks(dns):
            return [r["server"] for r in dns["rules"]]
        for server in (awg(1, allowed="198.51.100.0/24"), awg(1, allowed="198.51.100.0/24, 2001:db8::/32")):
            self.assertEqual(asks(self.config(server, dns_detour_section="S1")[1]), ["main"])
        six = {"dns_detour_section": "S1", "dns_servers": ["https://[2620:fe::fe]/dns-query"]}
        self.assertEqual(asks(self.config(awg(1, allowed="0.0.0.0/0, ::/0"), **six)[1]), ["main"])
        self.assertEqual(asks(self.config(awg(1, allowed="0.0.0.0/0, ::/0", address="10.55.1.2/32, fd00::2/128"), **six)[1]), ["dns-0"])
        # a private address is one behind the DNS section: its own servers lead there, the others do not
        self.assertEqual(asks(self.config(awg(1), awg(2), dns_detour_section="S2", dns_servers=["10.55.2.1"])[1]), ["dns-1", "main"])

    def test_nothing_to_ask_nothing_changes(self):
        for settings in ({"dns_mode": "unifi"}, {"dns_servers": []}, {"dns_mode": "unifi", "dns_detour_section": "S1"}):
            self.assertEqual(self.config(awg(1), **settings)[1], {"servers": [PLAIN], "final": "dns"}, settings)
        self.assertEqual(self.config(self.XH)[1], {"servers": [PLAIN], "final": "dns"})
        items = [("S1/W1", "awg", {"type": "amneziawg", "tag": "S1/W1"})]
        self.assertEqual(sidecar.sidecar_config(items)["dns"], {"servers": [PLAIN], "final": "dns"})

    def test_the_second_process_gets_the_real_address(self):
        """«Только для устройств» 0.0.0.0/0 is every address, that of the second process too: a fake one led nowhere."""
        mine = {"inbound": ["dns-in"], "source_ip_cidr": ["169.254.77.2/32"], "action": "route", "server": "dns-main"}
        rules = self.config(awg(1), dns_devices=["0.0.0.0/0"])[0]["dns"]["rules"]
        fake = [i for i, r in enumerate(rules) if r.get("server") == "fakeip"]
        self.assertTrue(fake)
        self.assertLess(rules.index(mine), fake[0])
        self.assertNotIn(mine, self.config(self.XH)[0]["dns"]["rules"])

    def test_the_guard_lets_it_ask(self):
        rules = []

        def run(*args, check=True, timeout=None):
            if args[2] == "-I":
                rules.insert(int(args[4]) - 1, " ".join(args[5:]))
            return mock.Mock(returncode=1 if args[2] == "-S" else 0, stdout="")
        for ns, port in ((False, 5399), (True, 5399), (False, None)):
            del rules[:]
            with mock.patch.object(core, "run", run), mock.patch.object(core, "entry_ports", lambda: [51821]), \
                    mock.patch.object(core, "run_dns_port", lambda: port), mock.patch.object(core, "ns_core", lambda name=None: ns), \
                    mock.patch.object(core.shutil, "which", lambda tool: tool if tool == "iptables" else None), \
                    mock.patch.object(core, "ensure_first_jump", lambda *a, **k: False), \
                    mock.patch.object(sidecar, "main_firewall", lambda ports, on=True: None):
                core.guard()
            for proto in ("udp", "tcp"):
                mine = "-s 169.254.77.2/32 -i unikop-awg0 -p %s -m %s --dport 5399 -j ACCEPT" % (proto, proto)
                self.assertEqual(rules.count(mine), 0 if ns or not port else 1, (ns, port))
                if mine in rules:  # before the rule that closes the port to everyone else
                    self.assertEqual(rules[rules.index(mine) + 1],
                                     "! -i lo -p %s -m %s --dport 5399 -m conntrack ! --ctstate DNAT -j DROP" % (proto, proto))


class OddServersOfTheSecondProcess(unittest.TestCase):
    """One link sing-box-forkop does not take was its whole config lost, and all sections of AmneziaWG and xhttp with it."""
    ITEMS = [("S1/W1", "awg", {"type": "amneziawg"}), ("S2/A", "link", "good"), ("S2/B", "link", "odd: fault 1"),
             ("S2/C", "link", "odd: fault 2"), ("S2/D", "link", "odd: fault 1"), ("S3/W2", "awg", {"type": "amneziawg"})]

    def apply(self, items, refuses):
        """(warnings or the error, the config written, systemctl) of sidecar.apply with a core that refuses(config)."""
        calls = []

        def run(*args, check=True, timeout=None):
            if args[0] == "systemctl":
                calls.append(" ".join(args[1:]))
                return mock.Mock(returncode=0, stdout="active\n")
            with open(args[args.index("-c") + 1], encoding="utf-8") as f:
                why = refuses(json.load(f))
            return mock.Mock(returncode=1 if why else 0, stdout=why or "")
        with tempfile.TemporaryDirectory() as root, mock.patch.object(sidecar, "run_dir", lambda: os.path.join(root, "side")), \
                mock.patch.object(core, "ns_core", lambda name=None: False), \
                mock.patch.object(core, "core_runs", lambda name: True), \
                mock.patch.object(sidecar, "install_unit", lambda: None), mock.patch.object(sidecar, "run", run):
            try:
                said = sidecar.apply(items, SINGBOX_DNS)
            except core.UnikopError as exc:
                return str(exc), None, calls
            with open(sidecar.config_path(), encoding="utf-8") as f:
                return said, json.load(f), calls

    @staticmethod
    def link_refused(cfg):
        """As sing-box-forkop 1.14.4-r1 puts it: the first one, by its number."""
        return next(("\x1b[31mFATAL\x1b[0m[0000] initialize outbound[%d] parser[%s]: invalid XHTTP settings: %s\n" % (
            i, o["tag"], o["link"]) for i, o in enumerate(cfg["outbounds"]) if o.get("link", "").startswith("odd")), None)

    def test_the_others_go_on(self):
        said, cfg, calls = self.apply(self.ITEMS, self.link_refused)
        self.assertEqual(said, ["S2/B, S2/D: пропущено серверов: 2 — invalid XHTTP settings: odd: fault 1",
                                "S2/C: пропущен сервер — invalid XHTTP settings: odd: fault 2"])
        self.assertIn("restart unikop-awg", calls)
        self.assertNotIn("disable --now unikop-awg", calls)
        # every port stays with its own server: the main core numbers them the same way
        self.assertEqual([i["listen_port"] for i in cfg["inbounds"]], list(range(52080, 52086)))
        self.assertEqual({r["inbound"][0]: r.get("outbound", r["action"]) for r in cfg["route"]["rules"][2:]}, {
            "socks-0": "awg-0", "socks-1": "link-1", "socks-2": "reject", "socks-3": "reject", "socks-4": "reject", "socks-5": "awg-5"})
        self.assertEqual([o["tag"] for o in cfg["outbounds"]], ["direct", "link-1"])

    def test_an_amneziawg_server_too(self):
        def refuses(cfg):
            tags = [e["tag"] for e in cfg["endpoints"]]
            return "FATAL[0000] decode config at /x: endpoints[%d].address: no '/'" % tags.index("awg-5") if "awg-5" in tags else None
        said, cfg, _ = self.apply(self.ITEMS, refuses)
        self.assertEqual(said, ["S3/W2: пропущен сервер — no '/'"])
        self.assertNotIn("awg-5", json.dumps(cfg))  # nor a DNS server through it

    def test_a_refusal_of_no_server_in_particular(self):
        for why in ("FATAL[0000] decode config: dns.rules[0]: unknown", "FATAL[0000] initialize outbound[0] direct[direct]: x", "killed"):
            said, cfg, calls = self.apply(self.ITEMS, lambda cfg: why)
            self.assertIn(why, said)
            self.assertIsNone(cfg)
            self.assertEqual(calls[-1], "disable --now unikop-awg", why)


if __name__ == "__main__":
    unittest.main()
