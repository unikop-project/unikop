"""Regression tests for the third code audit: tunnels, VLESS/REALITY/xhttp, DNS, runtime."""
import json
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, sidecar, system, wgkeys  # noqa: E402
from unikop.generator import DNS_PORT, GATEWAY_ONLY, LOCAL_DNS, generate  # noqa: E402
from unikop.links import LinkError, check_forkop_link, parse_link  # noqa: E402
from unikop.model import ModelError, normalize  # noqa: E402
from unikop.wgconf import parse_conf  # noqa: E402
from tests.test_model import example, keys_for  # noqa: E402
from tests.test_tunnels import FakeIptables  # noqa: E402

UUID = "00000000-0000-4000-8000-000000000000"
PBK = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"


class Isolation(unittest.TestCase):
    """F1: a WireGuard peer must not reach the gateway itself (loopback services, Clash API) or sidecar."""

    def test_rule_head(self):
        cfg = example()
        sb, _ = generate(cfg, keys_for(cfg))
        rules = sb["route"]["rules"]
        # 0.5.0: and the speed test's proxy, which listens on the gateway's loopback only
        self.assertEqual(rules[0], {"inbound": ["in-" + e["id"] for e in cfg["entries"]] + ["speed-in", "bot-in"], "invert": True,
                                    "action": "reject"})
        speed = [i for i in sb["inbounds"] if i["tag"] == "speed-in"]
        self.assertEqual(speed[0]["listen"], "127.0.0.1")
        self.assertEqual(rules[1], {"ip_cidr": GATEWAY_ONLY, "action": "reject"})
        for net in ("127.0.0.0/8", "169.254.77.0/30", "10.77.0.0/16"):
            self.assertIn(net, GATEWAY_ONLY)
        self.assertEqual(rules[2], {"action": "sniff"})
        self.assertFalse(any(i.get("tag") == "dns-in" for i in sb.get("inbounds") or []))


class DnsMode(unittest.TestCase):
    """DNS switch: "unifi" keeps today's behaviour; "singbox" adds a DNS inbound the gateway redirects to."""

    def gen(self, **settings):
        cfg = example()
        cfg.setdefault("settings", {}).update(settings)
        return generate(cfg, keys_for(cfg))

    def test_singbox_mode(self):
        sb, warnings = self.gen(dns_mode="singbox", dns_servers=["https://1.1.1.1/dns-query"])
        dns_in = [i for i in sb["inbounds"] if i["tag"] == "dns-in"]
        self.assertEqual(dns_in, [{"type": "direct", "tag": "dns-in", "listen": "0.0.0.0", "listen_port": DNS_PORT}])
        rules = sb["route"]["rules"]
        self.assertIn("dns-in", rules[0]["inbound"])
        self.assertEqual(rules[1], {"inbound": ["dns-in"], "action": "hijack-dns"})
        self.assertEqual(rules[2]["action"], "reject")  # gateway-only nets still refused after the DNS hijack
        self.assertIn(dict(LOCAL_DNS, action="route", server="local"), sb["dns"]["rules"])
        self.assertEqual(sb["dns"]["final"], "dns-main")
        self.assertFalse(any("DNS через sing-box" in w for w in warnings))

    def test_singbox_without_servers_warns(self):
        _, warnings = self.gen(dns_mode="singbox", dns_servers=[])
        self.assertTrue(any("DNS через sing-box без своих DNS-серверов" in w for w in warnings))

    def test_unknown_mode_refused(self):
        cfg = example()
        cfg.setdefault("settings", {})["dns_mode"] = "isp"
        with self.assertRaises(ModelError):
            normalize(cfg)


class ForkopLinks(unittest.TestCase):
    """V1: xhttp links skip sing-box's parser, so they get the same checks before forkop sees them."""

    X = "vless://%s@x.example:443?type=xhttp&security=reality&sni=www.example.com&pbk=%s#X" % (UUID, PBK)

    def test_good_link_passes_unchanged(self):
        from urllib.parse import parse_qsl, urlsplit

        def params(link):
            return sorted(parse_qsl(urlsplit(link).query))
        with_fp = self.X.replace("#X", "&fp=firefox#X")
        self.assertEqual(params(check_forkop_link(with_fp)), params(with_fp))
        self.assertTrue(check_forkop_link(with_fp).endswith("#X"))
        # no fingerprint: Chrome, as for every other link (REALITY needs uTLS in sing-box-extended)
        self.assertEqual(params(check_forkop_link(self.X)), params(self.X.replace("#X", "&fp=chrome#X")))

    def test_handed_on_as_checked(self):
        # the cores' parsers match names and values exactly: what was checked is what they read
        from urllib.parse import parse_qs, urlsplit

        def params(link):
            return {k: v[0] for k, v in parse_qs(urlsplit(check_forkop_link(link)).query).items()}
        tls = "vless://%s@127.0.0.1:443?security=TLS&sni=a.example&type=XHTTP&path=/x&mode=auto#T" % UUID
        p = params(tls)
        self.assertEqual((p["security"], p["type"], p["fp"], p["path"], p["mode"]), ("tls", "xhttp", "chrome", "/x", "auto"))
        p = params("vless://%s@h.example:443?security=reality&sni=www.example.com&publicKey=%s&shortId=ab"
                   "&fingerprint=Firefox&net=splithttp&serviceName=evil.example#R" % (UUID, PBK))
        self.assertEqual((p["pbk"], p["sid"], p["fp"], p["type"], p["sni"]), (PBK, "ab", "firefox", "xhttp", "www.example.com"))
        self.assertNotIn("serviceName", p)  # it would override the SNI in extended's parser
        p = params("vless://%s@h.example:443?security=xtls&sni=a.example&type=xhttp&fp=none#N" % UUID)
        self.assertEqual((p["security"], p["fp"]), ("tls", "chrome"))

    def test_refused(self):
        bad = {
            "plain": "vless://%s@x.example:443?type=xhttp&security=none" % UUID,
            "no sni": self.X.replace("&sni=www.example.com", ""),
            "short key": self.X.replace(PBK, PBK[:-1]),
            "flow": self.X.replace("#X", "&flow=xtls-rprx-vision#X"),
            "insecure": "vless://%s@x.example:443?type=xhttp&security=tls&sni=a.example&allowInsecure=1" % UUID,
            "no id": "vless://x.example:443?type=xhttp&security=tls&sni=a.example",
            "trojan plain": "trojan://pw@t.example:443?type=xhttp&security=none",
            "trojan": "trojan://pw@t.example:443?type=xhttp&sni=t.example#T",
        }
        for what, link in bad.items():
            with self.subTest(what), self.assertRaises(LinkError):
                check_forkop_link(link)

    def test_opt_in_allows_plain(self):
        link = "vless://%s@x.example:443?type=xhttp&security=none" % UUID
        self.assertEqual(check_forkop_link(link, allow_insecure=True), link)

    def test_only_vless(self):
        """The core's parser dials VMess and Trojan with type=xhttp as plain VMess/Trojan over TLS (checked
        against an xhttp server on sing-box-extended): refused with the reason, even with the opt-in."""
        import base64
        v = base64.b64encode(json.dumps({"add": "v.example", "port": "443", "id": UUID, "net": "xhttp",
                                         "tls": "tls", "sni": "v.example"}).encode()).decode()
        for link in ("vmess://" + v, "trojan://pw@t.example:443?type=xhttp&security=tls&sni=t.example#T"):
            with self.subTest(link[:6]), self.assertRaisesRegex(LinkError, "только с VLESS"):
                check_forkop_link(link, allow_insecure=True)


class WrongInput(unittest.TestCase):
    """What a provider hands out instead of a server link gets a message that says what to do."""

    def test_messages(self):
        from unikop.links import parse_link
        for text, says in (("https://sub.example.com/abc", "Подписка"), ("dmxlc3M6Ly9hYmNkZWY=", "vless://"),
                           ("socks5://1.2.3.4:1080", "подходят vless")):
            with self.subTest(text), self.assertRaisesRegex(LinkError, says):
                parse_link(text)


class SingBoxLinks(unittest.TestCase):
    """V3–V7, O1, O2, O4: links for sing-box itself."""

    def test_reality_needs_sni_and_valid_key(self):
        base = "vless://%s@r.example:443?security=reality&pbk=%s" % (UUID, PBK)
        with self.assertRaises(LinkError):
            parse_link(base)
        _, ob = parse_link(base + "&sni=www.example.com")
        self.assertTrue(ob["tls"]["reality"]["enabled"])
        with self.assertRaises(LinkError):
            parse_link(base.replace(PBK, PBK + "=") + "&sni=www.example.com")

    def test_utls_default_and_opt_out(self):
        _, ob = parse_link("trojan://pw@t.example:443?sni=t.example")
        self.assertEqual(ob["tls"]["utls"], {"enabled": True, "fingerprint": "chrome"})
        _, ob = parse_link("trojan://pw@t.example:443?sni=t.example&fp=none")
        self.assertNotIn("utls", ob["tls"])

    def test_flow_only_on_raw_tcp_with_tls(self):
        tls = "vless://%s@v.example:443?security=tls&sni=v.example&flow=xtls-rprx-vision" % UUID
        self.assertEqual(parse_link(tls)[1]["flow"], "xtls-rprx-vision")
        with self.assertRaises(LinkError):
            parse_link(tls + "&type=ws")
        with self.assertRaises(LinkError):
            parse_link("vless://%s@v.example:443?security=none&flow=xtls-rprx-vision" % UUID, allow_insecure=True)

    def test_plain_connections_need_opt_in(self):
        for link in ("vless://%s@v.example:80?security=none" % UUID,
                     "trojan://pw@t.example:80?security=none",
                     "ss://" + __import__("base64").b64encode(b"rc4-md5:pw").decode() + "@s.example:8388"):
            with self.subTest(link):
                with self.assertRaises(LinkError):
                    parse_link(link)
                parse_link(link, allow_insecure=True)

    def test_unknown_ss_method_refused(self):
        import base64
        with self.assertRaises(LinkError):
            parse_link("ss://" + base64.b64encode(b"des-cbc:pw").decode() + "@s.example:8388", allow_insecure=True)

    def test_tuic_options_checked(self):
        base = "tuic://%s:pw@t.example:443?sni=t.example" % UUID
        self.assertEqual(parse_link(base + "&congestion_control=bbr")[1]["congestion_control"], "bbr")
        for bad in ("&congestion_control=reno2", "&udp_relay_mode=raw"):
            with self.subTest(bad), self.assertRaises(LinkError):
                parse_link(base + bad)

    def test_hysteria2_hop_range_keeps_lower_bound(self):
        _, ob = parse_link("hysteria2://pw@h.example:443?sni=h.example&mport=20000-30000&hop_interval=10-30")
        self.assertEqual(ob.get("hop_interval"), "10s")


_P, _ = wgkeys.keypair()
_, _PUB = wgkeys.keypair()


def wg(extra="", mtu=None, address="10.9.0.2/32"):
    return ("[Interface]\nPrivateKey = %s\nAddress = %s\n%s%s\n[Peer]\nPublicKey = %s\n"
            "Endpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\n") % (
        _P, address, ("MTU = %d\n" % mtu) if mtu else "", extra, _PUB)


class AmneziaBounds(unittest.TestCase):
    """O2: AmneziaWG values sing-box-forkop would choke on, or that undo the obfuscation."""

    def test_zero_flags_are_plain_wireguard(self):
        kind, _, _ = parse_conf(wg("RandomTrailers = 0\nDisableCookies = 0\n"))
        self.assertEqual(kind, "wireguard")

    def test_out_of_range(self):
        for extra in ("Jc = 200\nJmin = 10\nJmax = 50\n", "Jc = 3\nJmin = 10\nJmax = 2000\n",
                      "Jc = 3\nJmin = 10\nJmax = 50\nS1 = 20\nS2 = 76\n", "S1 = 1200\n"):
            with self.subTest(extra), self.assertRaises(ValueError):
                parse_conf(wg(extra))

    def test_mtu_floor(self):
        with self.assertRaises(ValueError):
            parse_conf(wg(mtu=500))
        with self.assertRaises(ValueError):
            parse_conf(wg(mtu=1000, address="10.9.0.2/32, fd00::2/128"))
        parse_conf(wg(mtu=1000))


class Root(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.run)
        self.saved_core = {k: getattr(core, k) for k in ("clash", "select", "run", "service_state", "udp_listening")}

    def tearDown(self):
        for k, v in self.saved_core.items():
            setattr(core, k, v)
        self.tmp.cleanup()


class HealthRuntime(Root):
    """F4: no switching while the internet itself is down; F5: checks use the latency test URL;
    reset_failover: an apply gives sections their server back."""

    def setUp(self):
        super().setUp()
        self.proxies = {"fo:nl": {"type": "Selector", "now": "nl", "all": ["nl", "direct"]}, "nl": {"type": "VLESS"}}
        self.selected = []

        def clash(path, method="GET", body=None, timeout=5):
            if path == "/proxies":
                return {"proxies": self.proxies}
            return {}

        def select(group, name):
            self.selected.append((group, name))
            self.proxies[group]["now"] = name
        core.clash, core.select = clash, select

    def test_wan_down_switches_nothing(self):
        for t in range(1, 6):
            self.assertEqual(core.health_tick(now=t, probe=lambda tag: False, log=lambda *_: None), [])
        self.assertEqual(self.proxies["fo:nl"]["now"], "nl")
        self.assertEqual(self.selected, [])
        # internet back but the server still dead: now it counts
        probe = lambda tag: tag == "direct"  # noqa: E731
        core.health_tick(now=7, probe=probe, log=lambda *_: None)
        core.health_tick(now=8, probe=probe, log=lambda *_: None)
        self.assertEqual(self.proxies["fo:nl"]["now"], "direct")

    def test_health_url_follows_settings(self):
        self.assertEqual(core.health_url(), core.HEALTH_URL)
        cfg = normalize(example())
        cfg["settings"]["latency_test_url"] = "https://cp.example/204"
        core.write_atomic(core.applied_path(), json.dumps(cfg))
        self.assertEqual(core.health_url(), "https://cp.example/204")

    def test_reset_failover(self):
        self.proxies["fo:nl"]["now"] = "direct"
        core.write_atomic(core.health_path(), json.dumps({"fo:nl": {"fails": 5, "mode": "direct"}}))
        core.reset_failover()
        self.assertEqual(self.selected, [("fo:nl", "nl")])
        with open(core.health_path()) as f:
            self.assertEqual(json.load(f), {})


class FirstApplyFailure(Root):
    """No previous config: a core that will not start is stopped, not left to Restart= forever."""

    def test_stopped_and_kept(self):
        core.init(log=lambda *_: None)
        calls = []
        saved = (core.guard, core.restart, core.check_ports, core.singbox_check, sidecar.apply)
        try:
            core.guard = lambda: None
            core.check_ports = lambda: []
            core.singbox_check = lambda path: None
            sidecar.apply = lambda items, level="warn", log=print: []
            core.service_state = lambda: "inactive"
            core.udp_listening = lambda *a: False

            def restart():
                raise core.UnikopError("сервис не запустился")
            core.restart = restart
            core.run = lambda *a, **k: calls.append(a) or type("R", (), {"returncode": 0, "stdout": ""})()
            with self.assertRaises(core.UnikopError) as ctx:
                core.apply(log=lambda *_: None)
        finally:
            core.guard, core.restart, core.check_ports, core.singbox_check, sidecar.apply = saved
        self.assertIn("Неудачный конфиг сохранён", str(ctx.exception))
        self.assertIn(("systemctl", "stop", core.SERVICE + ".service"), calls)
        self.assertFalse(os.path.exists(core.P.run_config))
        self.assertTrue(os.path.exists(core.P.run_config + ".failed"))


class SidecarStop(Root):
    """V2: when forkop refuses the new sidecar config, the old sidecar must not keep running on a port
    layout the main core no longer has."""

    def test_refused_config_stops_running_sidecar(self):
        calls = []

        def run(*a, check=True):
            calls.append(a)
            r = type("R", (), {})()
            r.returncode, r.stdout = (1, "bad") if "check" in a else (0, "active")
            return r
        saved = (sidecar.run, core.install_core, core.core_path)
        bin_ = os.path.join(self.tmp.name, "forkop")
        with open(bin_, "w") as f:
            f.write("")
        os.chmod(bin_, 0o755)
        try:
            sidecar.run = run
            core.core_path = lambda name: bin_
            core.install_core = lambda *a, **k: None
            with self.assertRaises(core.UnikopError):
                sidecar.apply([("x/xh", "link", ForkopLinks.X)])
        finally:
            sidecar.run, core.install_core, core.core_path = saved
        self.assertIn(("systemctl", "disable", "--now", sidecar.SERVICE), calls)
        self.assertTrue(sidecar.touched())


class Units(unittest.TestCase):
    """F2: the maintenance timer starts at install, not only after the next reboot; the core service
    turns the DNS redirect on and off with itself."""

    def test_timer_started_and_dns_hooks(self):
        calls = []
        tmp = tempfile.mkdtemp()
        saved = (system.run, system.SYSTEMD_DIR, system.ON_BOOT_DIR, os.symlink, os.makedirs)
        try:
            system.run = lambda *a, **k: calls.append(a)
            system.SYSTEMD_DIR = tmp
            system.ON_BOOT_DIR = os.path.join(tmp, "none")
            os.symlink = lambda *a: None
            real_makedirs = saved[4]
            os.makedirs = lambda p, *a, **k: None if p == "/usr/local/bin" else real_makedirs(p, *a, **k)
            core.set_root(tmp)
            system.install_units()
            with open(os.path.join(tmp, core.SERVICE + ".service")) as f:
                unit = f.read()
        finally:
            system.run, system.SYSTEMD_DIR, system.ON_BOOT_DIR, os.symlink, os.makedirs = saved
            shutil.rmtree(tmp, ignore_errors=True)
        self.assertIn(("systemctl", "enable", "--now", core.SERVICE + "-maint.timer"), calls)
        self.assertIn("dns-redirect --up --wait 15", unit)
        self.assertIn("dns-redirect --off", unit)


class DnsRedirect(Root):
    """The redirect exists only while sing-box listens on its DNS port; otherwise devices keep UniFi DNS."""

    def setUp(self):
        super().setUp()
        self.fake = FakeIptables()
        self.fake.chains[("nat", "PREROUTING")] = ["-j UBIOS_PREROUTING"]
        core.run = self.fake
        self.saved_which = core.shutil.which
        core.shutil.which = lambda tool: "/usr/sbin/" + tool
        core.service_state = lambda: "active"
        core.udp_listening = lambda *a: True
        core.write_atomic(core.P.run_config, json.dumps({"inbounds": [
            {"type": "direct", "tag": "dns-in", "listen": "0.0.0.0", "listen_port": DNS_PORT}]}))

    def tearDown(self):
        core.shutil.which = self.saved_which
        super().tearDown()

    def edits(self):
        return [c for c in self.fake.cmds if any(op in c for op in ("-A", "-I", "-D", "-F", "-N", "-X"))]

    def test_on_idempotent_off(self):
        self.assertTrue(core.dns_redirect())
        chain = self.fake.chains[("nat", core.DNS_CHAIN)]
        self.assertEqual(len(chain), 2)
        self.assertIn("--dport 53", chain[0])
        self.assertIn("--to-ports %d" % DNS_PORT, chain[0])
        self.assertEqual(self.fake.chains[("nat", "PREROUTING")][0], "-j " + core.DNS_CHAIN)
        self.fake.cmds.clear()
        self.assertTrue(core.dns_redirect())
        self.assertEqual(self.edits(), [])  # the timer runs it every 30 s: no churn
        self.assertFalse(core.dns_redirect(off=True))
        self.assertNotIn(("nat", core.DNS_CHAIN), self.fake.chains)
        self.assertEqual(self.fake.chains[("nat", "PREROUTING")], ["-j UBIOS_PREROUTING"])

    def test_not_listening_means_no_redirect(self):
        core.udp_listening = lambda *a: False
        self.assertFalse(core.dns_redirect())
        self.assertNotIn(("nat", core.DNS_CHAIN), self.fake.chains)

    def test_unifi_mode_means_no_redirect(self):
        core.write_atomic(core.P.run_config, json.dumps({"inbounds": []}))
        self.assertFalse(core.dns_redirect())
        self.assertIsNone(core.run_dns_port())

    def test_guard_closes_dns_port_to_direct_access(self):
        saved = core.entry_ports
        try:
            core.entry_ports = lambda: [51821]
            core._guard()
        finally:
            core.entry_ports = saved
        rules = self.fake.chains[("filter", core.GUARD_CHAIN)]
        self.assertTrue(any("--dport %d" % DNS_PORT in r and "! --ctstate DNAT" in r for r in rules), rules)


if __name__ == "__main__":
    unittest.main()
