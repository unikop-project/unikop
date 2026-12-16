"""sing-box-extended as the main core: one process with AmneziaWG and xhttp, running in our network
namespace (sing-box 1.14 pauses on UniFi without a default route in table main), reached by NAT."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unikop import core, sidecar, system  # noqa: E402
from unikop.generator import NS_IP, generate_all  # noqa: E402
from unikop.model import normalize  # noqa: E402
from tests.test_tunnels import AWG, WG, FakeIptables, GeneratorTunnels, keys_for  # noqa: E402

X = GeneratorTunnels.X


def cfg(core_name, **settings):
    return {"version": 2, "core": core_name, "entries": [{"id": "main", "port": 51821}],
            "settings": settings, "sections": [
                {"name": "x", "destinations": "a.com", "connections": [
                    {"type": "wireguard", "name": "home", "conf": WG},
                    {"type": "wireguard", "name": "awg", "conf": AWG},
                    {"type": "link", "name": "xh", "link": X},
                    {"type": "link", "name": "nl", "link": "trojan://pw@nl.example:443"}],
                 "urltest": {"enabled": True}}]}


class Generate(unittest.TestCase):
    def test_one_process_amneziawg_as_wireguard(self):
        c = cfg("extended")
        sb, _, items = generate_all(c, keys_for(c))
        self.assertEqual(items, [])  # nothing for a sidecar
        eps = {e["tag"]: e for e in sb["endpoints"]}
        self.assertEqual(eps["x/awg"]["type"], "wireguard")  # extended: AmneziaWG is WireGuard + "amnezia"
        self.assertEqual(eps["x/awg"]["amnezia"]["h1"], "1000-2000")
        self.assertEqual(eps["x/home"]["type"], "wireguard")
        self.assertNotIn("amnezia", eps["x/home"])
        self.assertEqual(eps["in-main"]["listen_port"], 51821)
        obs = {o["tag"]: o for o in sb["outbounds"]}
        self.assertEqual(obs["x/xh"], {"type": "parser", "tag": "x/xh", "link": GeneratorTunnels.X_FP})
        self.assertEqual(obs["ut:x"]["outbounds"], ["x/home", "x/awg", "x/xh", "x/nl"])

    def test_local_services_on_the_namespace_address(self):
        for name, host in (("extended", NS_IP), ("sing-box", "127.0.0.1")):
            c = cfg(name, dns_mode="singbox", lists_via_section="x")
            sb, _, _ = generate_all(c, keys_for(c))
            ins = {i["tag"]: i for i in sb["inbounds"]}
            with self.subTest(name):
                self.assertEqual(sb["experimental"]["clash_api"]["external_controller"], host + ":9090")
                self.assertEqual(ins["lists-in"]["listen"], host)
                self.assertEqual(ins["dns-in"]["listen"], NS_IP if name == "extended" else "0.0.0.0")
        # a peer of an entry never reaches them: the namespace's /30 is gateway-only
        self.assertIn("169.254.77.0/30", next(r["ip_cidr"] for r in sb["route"]["rules"] if r.get("action") == "reject"
                                              and "ip_cidr" in r))

    def test_model_accepts_the_core(self):
        self.assertEqual(normalize(cfg("extended"))["core"], "extended")

    def test_pinned_build(self):
        spec = core.CORES["extended"]
        self.assertTrue(spec["url"].startswith("https://github.com/shtorm-7/sing-box-extended/releases/download/"))
        self.assertTrue(spec["url"].endswith("-linux-arm64.tar.gz"))  # static: UniFi OS has no matching glibc
        self.assertRegex(spec["sha256"], r"^[0-9a-f]{64}$")
        self.assertEqual(spec["format"], "tgz")
        self.assertEqual(sidecar.NS_IP, NS_IP)


class Namespace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        self.fake = FakeIptables()
        self.written, self.localnet = {}, []
        self.saved = (sidecar.run, core.write_atomic, sidecar.set_route_localnet, sidecar.RESOLV_CONF)
        sidecar.run = self.fake
        real_write = core.write_atomic
        core.write_atomic = lambda path, text, mode=0o600: self.written.__setitem__(path, text) \
            if path.startswith("/etc/netns") else real_write(path, text, mode)
        sidecar.set_route_localnet = self.localnet.append
        sidecar.RESOLV_CONF = os.path.join(self.tmp.name, "resolv.conf")
        self.resolv("nameserver 127.0.0.1\nnameserver 9.9.9.9\nnameserver ::1\nsearch lan\n")

    def tearDown(self):
        sidecar.run, core.write_atomic, sidecar.set_route_localnet, sidecar.RESOLV_CONF = self.saved
        self.tmp.cleanup()

    def resolv(self, text):
        with open(sidecar.RESOLV_CONF, "w") as f:
            f.write(text)

    def test_resolvers_as_the_namespace_sees_them(self):
        self.assertEqual(sidecar.root_resolvers(), (["169.254.77.1", "9.9.9.9"], "127.0.0.1"))
        self.resolv("nameserver 192.168.1.1\n")
        self.assertEqual(sidecar.root_resolvers(), (["192.168.1.1"], None))
        self.resolv("")
        self.assertEqual(sidecar.root_resolvers(), (["1.1.1.1"], None))

    def test_ns_up_for_the_main_core(self):
        sidecar.ns_up(main=True)
        self.assertEqual(self.written["/etc/netns/unikop-awg/resolv.conf"], "nameserver 169.254.77.1\nnameserver 9.9.9.9\nnameserver 1.1.1.1\n")
        self.assertEqual(self.localnet, [True])
        fwd = self.fake.chains[("filter", "UNIKOP_AWG_FWD")]
        # devices' DNS is DNATed in; nothing else from the LAN gets to the namespace
        self.assertLess(fwd.index("-o unikop-awg0 -d 169.254.77.2/32 -m conntrack --ctstate DNAT -j ACCEPT"),
                        fwd.index("-o unikop-awg0 -j DROP"))
        self.assertIn("-s 127.0.0.0/8 -o unikop-awg0 -j SNAT --to-source 169.254.77.1",
                      self.fake.chains[("nat", "UNIKOP_AWG_NAT")])
        sidecar.ns_up(main=False)  # the sidecar keeps its own resolver and needs no route_localnet
        self.assertEqual(self.written["/etc/netns/unikop-awg/resolv.conf"], "nameserver 1.1.1.1\n")
        self.assertEqual(self.localnet, [True, False])

    def test_resolvers_follow_a_wan_change(self):
        # 0.4.6: the gateway's resolvers changed (a router in front taken away) while the core ran: the
        # timer rewrites the namespace's copy in place, where the running core's bind mount still sees it
        saved = (sidecar.NS_RESOLV, core.ns_core, sidecar.firewall_present)
        try:
            sidecar.NS_RESOLV = os.path.join(self.tmp.name, "ns-resolv.conf")
            core.ns_core = lambda name=None: True
            sidecar.firewall_present = lambda: True
            fake = self.fake

            def run(*a, **kw):
                if a[0] == "systemctl":
                    return type("R", (), {"returncode": 0, "stdout": "active\n"})()
                return fake(*a, **kw)
            sidecar.run = run
            self.resolv("nameserver 192.168.1.1\n")
            self.assertTrue(sidecar.write_ns_resolv(True))
            inode = os.stat(sidecar.NS_RESOLV).st_ino
            self.assertIsNone(sidecar.maint())  # nothing changed, nothing written
            self.resolv("")  # the gateway's file between two writes: the copy stays
            self.assertIsNone(sidecar.maint())
            self.resolv("nameserver 127.0.0.1\n")
            self.assertTrue(sidecar.maint())
            with open(sidecar.NS_RESOLV) as f:
                self.assertEqual(f.read(), "nameserver 169.254.77.1\nnameserver 1.1.1.1\n")
            self.assertEqual(os.stat(sidecar.NS_RESOLV).st_ino, inode)
        finally:
            sidecar.NS_RESOLV, core.ns_core, sidecar.firewall_present = saved

    def test_main_firewall(self):
        self.fake.chains[("nat", "OUTPUT")] = ["-j UBIOS_OUTPUT"]
        self.fake.chains[("nat", "PREROUTING")] = ["-j UNIKOP_DNS", "-j UBIOS_PREROUTING"]
        self.assertTrue(sidecar.main_firewall([51821, 51822]))
        self.assertEqual(self.fake.chains[("nat", "OUTPUT")], ["-j UNIKOP_NS_OUT", "-j UBIOS_OUTPUT"])
        self.assertEqual(self.fake.chains[("nat", "UNIKOP_NS_OUT")], [
            "-d 127.0.0.1/32 -p udp -m udp --dport 51821 -j DNAT --to-destination 169.254.77.2:51821",
            "-d 127.0.0.1/32 -p udp -m udp --dport 51822 -j DNAT --to-destination 169.254.77.2:51822"])
        # ours stay in front of UniFi's, in any order among themselves
        self.assertEqual(self.fake.chains[("nat", "PREROUTING")][2:], ["-j UBIOS_PREROUTING"])
        self.assertEqual(self.fake.chains[("nat", "UNIKOP_NS_DNS")], [
            "-s 169.254.77.2/32 -d 169.254.77.1/32 -i unikop-awg0 -p %s -m %s --dport 53 -j DNAT "
            "--to-destination 127.0.0.1:5398" % (p, p) for p in ("udp", "tcp")] + [
            # 0.5.4: the core's way to the mask relay in the API
            "-s 169.254.77.2/32 -d 169.254.77.1/32 -i unikop-awg0 -p tcp -m tcp --dport 5397 -j DNAT "
            "--to-destination 127.0.0.1:5397"])
        n = len(self.fake.cmds)
        self.assertFalse(sidecar.main_firewall([51821, 51822]))  # the timer: nothing to change, nothing touched
        self.assertFalse([c for c in self.fake.cmds[n:] if c[0] == "iptables" and "-S" not in c])
        self.assertTrue(sidecar.main_firewall([51821]))  # an entry removed
        self.assertEqual(len(self.fake.chains[("nat", "UNIKOP_NS_OUT")]), 1)
        self.assertTrue(sidecar.main_firewall([], on=False))  # another core: no trace left
        self.assertEqual(self.fake.chains[("nat", "OUTPUT")], ["-j UBIOS_OUTPUT"])
        self.assertEqual(self.fake.chains[("nat", "PREROUTING")], ["-j UNIKOP_DNS", "-j UBIOS_PREROUTING"])
        self.assertNotIn(("nat", "UNIKOP_NS_OUT"), self.fake.chains)

    def test_no_loopback_resolver_no_forward(self):
        self.resolv("nameserver 192.168.1.1\n")
        sidecar.main_firewall([51821])
        # no way to a resolver that is not there; the mask relay's stays (0.5.4)
        self.assertEqual([r for r in self.fake.chains.get(("nat", "UNIKOP_NS_DNS"), []) if "--dport 53 " in r], [])

    def test_ns_down_removes_the_main_rules_too(self):
        sidecar.ns_up(main=True)
        sidecar.main_firewall([51821])
        sidecar.ns_down()
        self.assertEqual(self.fake.chains.get(("nat", "OUTPUT")), [])
        self.assertNotIn(("nat", "UNIKOP_NS_OUT"), self.fake.chains)
        self.assertFalse(self.fake.ns)


class CoreInNamespace(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.bin)
        self.saved = (core.CLASH, core.unit_state, core.run, sidecar.main_firewall, sidecar.ns_down, sidecar._exists_ns,
                      sidecar.run)
        core.CLASH = None

    def tearDown(self):
        (core.CLASH, core.unit_state, core.run, sidecar.main_firewall, sidecar.ns_down, sidecar._exists_ns,
         sidecar.run) = self.saved
        self.tmp.cleanup()

    def test_where_the_gateway_finds_it(self):
        core.select_core_link("sing-box")
        self.assertFalse(core.ns_core())
        self.assertEqual(core.clash_url(), "http://127.0.0.1:9090")
        self.assertEqual(core.core_udp_files(), ("/proc/net/udp", "/proc/net/udp6"))
        core.select_core_link("extended")
        self.assertTrue(core.ns_core() and core.native_core())
        self.assertEqual(core.clash_url(), "http://169.254.77.2:9090")
        core.unit_state = lambda unit=None: ("active", "4242")
        self.assertEqual(core.core_udp_files(), ("/proc/4242/net/udp", "/proc/4242/net/udp6"))
        core.unit_state = lambda unit=None: ("inactive", "0")
        self.assertEqual(core.core_udp_files(), ())  # not running: none of its ports are open

    def test_devices_dns_is_dnated_into_the_namespace(self):
        self.assertEqual(core._dns_rules(5399, ns=True)[0][-3:], ["DNAT", "--to-destination", "169.254.77.2:5399"])
        self.assertEqual(core._dns_rules(5399)[0][-3:], ["REDIRECT", "--to-ports", "5399"])

    def test_unit(self):
        core.select_core_link("extended")
        text = system.core_unit_text()
        self.assertIn("netns exec unikop-awg %s run -c" % core.P.singbox, text)
        # the veth before the NAT into it
        self.assertLess(text.index("ExecStartPre=+%s awg-netns up" % core.P.app_bin), text.index("ExecStartPre=+%s guard" % core.P.app_bin))
        self.assertNotIn("RestrictNamespaces", text)  # `ip netns exec` needs setns
        core.select_core_link("sing-box")
        text = system.core_unit_text()
        self.assertIn("ExecStart=%s run -c" % core.P.singbox, text)
        self.assertIn("RestrictNamespaces=yes", text)

    def test_guard_lets_the_resolver_answer_and_nats_the_entries(self):
        core.select_core_link("extended")
        fake, calls = FakeIptables(), []
        fake.chains[("filter", "INPUT")] = []
        core.run = lambda *a, check=True, timeout=None: fake(*a, check=check)
        sidecar.main_firewall = lambda ports, on=True: calls.append((list(ports), on))
        core.write_atomic(core.P.config, '{"version": 2, "entries": [{"id": "main", "port": 51821}], "sections": []}')
        core.guard()
        self.assertIn("-s 169.254.77.2/32 -i unikop-awg0 -m conntrack --ctstate DNAT -j ACCEPT",
                      fake.chains[("filter", "UNIKOP_GUARD")])
        self.assertEqual(calls, [([51821], True)])
        core.select_core_link("sing-box")
        core.guard()
        self.assertEqual(calls[-1], ([51821], False))
        self.assertNotIn("-s 169.254.77.2/32 -i unikop-awg0 -m conntrack --ctstate DNAT -j ACCEPT",
                         fake.chains[("filter", "UNIKOP_GUARD")])

    def test_no_sidecar_and_the_namespace_stays(self):
        core.select_core_link("extended")
        downs = []
        sidecar.ns_down = lambda: downs.append(1)
        sidecar._exists_ns = lambda: True
        sidecar.run = FakeIptables()
        self.assertEqual(sidecar.apply([]), [])
        self.assertEqual(downs, [])  # the main core lives there
        with self.assertRaises(core.UnikopError):
            sidecar.apply([("x/awg", "awg", {})])
        core.select_core_link("sing-box")
        sidecar.apply([])
        self.assertEqual(downs, [1])  # nobody uses it any more


if __name__ == "__main__":
    unittest.main()
