import hashlib
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, wgkeys  # noqa: E402
from unikop.generator import ConfigError, generate, generate_all  # noqa: E402
from unikop.sidecar import sidecar_config  # noqa: E402
from unikop import sidecar  # noqa: E402
from unikop.history import History  # noqa: E402
from unikop.wgconf import WgConfError, needs_forkop_core, parse_conf  # noqa: E402

PRIV, PUB = wgkeys.keypair()
PRIV2 = wgkeys.keypair()[0]  # the AmneziaWG fixture's own key: one key may not back two different endpoints
PEER = wgkeys.keypair()[1]

WG = """[Interface]
PrivateKey = %s
Address = 10.8.0.2/32, fd00::2/128
DNS = 1.1.1.1
MTU = 1380

[Peer]
PublicKey = %s
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
""" % (PRIV, PEER)

WG_IP = WG.replace("vpn.example.com", "203.0.113.7")  # 0.8.1: one with a name runs in the sidecar of the official core

AWG = """# exported by AmneziaVPN
[Interface]
PrivateKey = %s
Address = 10.9.0.2/32
Jc = 4
Jmin = 10
Jmax = 50
S1 = 86
S2 = 12
S3 = 20
S4 = 16
H1 = 1000-2000
H2 = 3000
H3 = 4000-4100
H4 = 5000
I1 = <b 0xc700000001><r 16>
HeaderProtectionKey = %s
RandomTrailers = 1

[Peer]
PublicKey = %s
PresharedKey = %s
Endpoint = [2001:db8::1]:443
AllowedIPs = 0.0.0.0/0
""" % (PRIV2, PUB, PEER, PUB)


def keys_for(cfg):
    out = {}
    for e in cfg["entries"]:
        sp, spub = wgkeys.keypair()
        cp, cpub = wgkeys.keypair()
        out[e["id"]] = {"server_private": sp, "server_public": spub, "client_private": cp, "client_public": cpub}
    return out


class WgConf(unittest.TestCase):
    def test_plain_wireguard(self):
        kind, ep, summary = parse_conf(WG)
        self.assertEqual(kind, "wireguard")
        self.assertFalse(needs_forkop_core(ep))
        self.assertEqual(ep["address"], ["10.8.0.2/32", "fd00::2/128"])
        self.assertEqual(ep["mtu"], 1380)
        self.assertEqual(ep["peers"][0], {"address": "vpn.example.com", "port": 51820, "public_key": PEER,
                                          "allowed_ips": ["0.0.0.0/0", "::/0"], "persistent_keepalive_interval": 25})
        self.assertEqual(summary, "wireguard · vpn.example.com:51820")

    def test_amneziawg(self):
        kind, ep, _ = parse_conf(AWG)
        self.assertEqual(kind, "amneziawg")
        self.assertTrue(needs_forkop_core(ep))
        a = ep["amnezia"]
        self.assertEqual((a["jc"], a["s1"], a["h1"], a["h2"]), (4, 86, "1000-2000", 3000))
        self.assertEqual(a["i1"], "<b 0xc700000001><r 16>")
        self.assertTrue(a["random_trailers"])
        self.assertEqual(ep["peers"][0]["address"], "2001:db8::1")
        self.assertEqual(ep["peers"][0]["pre_shared_key"], PUB)

    def test_one_sided_params_still_need_forkop(self):
        kind, ep, _ = parse_conf(WG.replace("MTU = 1380", "MTU = 1380\nJc = 3\nJmin = 1\nJmax = 9"))
        self.assertEqual(kind, "wireguard")
        self.assertTrue(needs_forkop_core(ep))

    def test_rejections(self):
        bad = {
            "overlap": AWG.replace("H2 = 3000", "H2 = 1500"),
            "hpk small padding": AWG.replace("S2 = 12", "S2 = 8"),
            "jmin>jmax": AWG.replace("Jmin = 10", "Jmin = 90"),
            "bad key": WG.replace(PEER, "abc"),
            "bad signature": AWG.replace("<b 0xc700000001><r 16>", "<zz 1>"),
            "no peer": WG.split("[Peer]")[0],
            "unknown key": WG.replace("MTU = 1380", "Foo = 1"),
            "bad endpoint": WG.replace("vpn.example.com:51820", "vpn.example.com"),
        }
        for name, text in bad.items():
            with self.subTest(name), self.assertRaises(WgConfError):
                parse_conf(text)


class GeneratorTunnels(unittest.TestCase):
    X = "vless://00000000-0000-4000-8000-000000000000@x.example:443?security=reality&type=xhttp&sni=www.example.com&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8#XH"
    # as handed to the core: canonical names, and no fingerprint means Chrome
    X_FP = ("vless://00000000-0000-4000-8000-000000000000@x.example:443?type=xhttp&security=reality&sni=www.example.com"
            "&fp=chrome&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8#XH")

    def cfg(self, core_name="sing-box"):
        return {"version": 2, "core": core_name, "entries": [{"id": "main", "port": 51821}], "sections": [
            {"name": "x", "destinations": "a.com", "connections": [
                {"type": "wireguard", "name": "home", "conf": WG_IP},
                {"type": "wireguard", "name": "awg", "conf": AWG},
                {"type": "link", "name": "nl", "link": "trojan://pw@nl.example:443"}],
             "urltest": {"enabled": True}}]}

    def test_awg_goes_to_sidecar_on_main_core(self):
        cfg = self.cfg()
        sb, _, items = generate_all(cfg, keys_for(cfg))
        obs = {o["tag"]: o for o in sb["outbounds"]}
        self.assertEqual(obs["x/awg"], {"type": "socks", "tag": "x/awg", "server": "169.254.77.2",
                                        "server_port": 52080, "version": "5"})
        eps = {e["tag"]: e for e in sb["endpoints"]}
        self.assertEqual(eps["x/home"]["type"], "wireguard")  # plain WireGuard stays in the main core
        self.assertNotIn("x/awg", eps)
        self.assertEqual(sb["route"]["rules"][-1]["outbound"], "fo:ut:x")
        self.assertEqual([t for t, _, _ in items], ["x/awg"])
        side = sidecar_config(items)
        self.assertEqual(side["inbounds"][0], {"type": "mixed", "tag": "socks-0", "listen": "169.254.77.2",
                                               "listen_port": 52080})
        self.assertEqual(side["endpoints"][0]["type"], "amneziawg")
        self.assertEqual(side["route"]["rules"][0], {"inbound": ["socks-0"], "invert": True, "action": "reject"})
        self.assertEqual(side["route"]["rules"][1], {"ip_is_private": True, "action": "reject"})
        self.assertEqual(side["route"]["rules"][2], {"inbound": ["socks-0"], "action": "route", "outbound": "awg-0"})

    def test_xhttp_links_share_the_sidecar_with_awg(self):
        cfg = self.cfg()
        conns = cfg["sections"][0]["connections"]
        conns.insert(0, {"type": "link", "name": "xh", "link": self.X})
        conns.append({"type": "subscription", "name": "prov", "url": "https://s.example/x"})
        sb, _, items = generate_all(cfg, keys_for(cfg), {":servers/prov": [self.X, "trojan://pw@t.example:443#T"]})
        self.assertEqual([(t, k) for t, k, _ in items], [("x/xh", "link"), ("x/awg", "awg"), ("x/XH", "link")])
        ports = {o["tag"]: o["server_port"] for o in sb["outbounds"] if o["type"] == "socks"}
        self.assertEqual(ports, {"x/xh": 52080, "x/awg": 52081, "x/XH": 52082})
        self.assertEqual(next(o for o in sb["outbounds"] if o["tag"] == "x/T")["type"], "trojan")
        side = sidecar_config(items)
        self.assertEqual(side["outbounds"][1], {"type": "parser", "tag": "link-0", "link": self.X_FP})
        self.assertEqual(side["endpoints"][0]["tag"], "awg-1")
        self.assertEqual([r["outbound"] for r in side["route"]["rules"][2:]], ["link-0", "awg-1", "link-2"])
        self.assertEqual([i["listen_port"] for i in side["inbounds"]], [52080, 52081, 52082])

    def test_several_awg_get_their_own_ports(self):
        cfg = self.cfg()
        cfg["sections"][0]["connections"].append({"type": "wireguard", "name": "awg2",
                                                   "conf": AWG.replace(PRIV2, wgkeys.keypair()[0])})
        sb, _ = generate(cfg, keys_for(cfg))
        ports = {o["tag"]: o.get("server_port") for o in sb["outbounds"] if o["type"] == "socks"}
        self.assertEqual(ports, {"x/awg": 52080, "x/awg2": 52081})
        # the very same AmneziaWG config twice is one tunnel, not two sessions fighting over a key
        cfg["sections"][0]["connections"].append({"type": "wireguard", "name": "awg3", "conf": AWG})
        _, _, items = generate_all(cfg, keys_for(cfg))
        self.assertEqual(len(items), 2)

    def test_forkop_core_emits_endpoints(self):
        cfg = self.cfg("forkop")
        cfg["sections"][0]["connections"].append({"type": "link", "name": "xh", "link": self.X})
        sb, _, items = generate_all(cfg, keys_for(cfg))
        self.assertEqual(items, [])
        eps = {e["tag"]: e for e in sb["endpoints"]}
        self.assertEqual(eps["x/awg"]["type"], "amneziawg")
        self.assertEqual(eps["x/home"]["type"], "wireguard")
        self.assertNotIn("listen_port", eps["x/awg"])
        self.assertEqual(eps["in-main"]["listen_port"], 51821)
        obs = {o["tag"]: o for o in sb["outbounds"]}
        self.assertEqual(obs["x/xh"], {"type": "parser", "tag": "x/xh", "link": self.X_FP})
        self.assertEqual(obs["ut:x"]["outbounds"], ["x/home", "x/awg", "x/nl", "x/xh"])

    def test_plain_wireguard_on_upstream(self):
        cfg = self.cfg()
        cfg["sections"] = [{"name": "x", "all_traffic": True,
                            "connections": [{"type": "wireguard", "name": "home", "conf": WG_IP}]}]
        sb, _ = generate(cfg, keys_for(cfg))
        self.assertEqual(sb["endpoints"][1]["tag"], "x/home")
        self.assertEqual(sb["route"]["rules"][-1], {"inbound": ["in-main"], "action": "route", "outbound": "fo:x/home"})

    def test_unknown_core(self):
        cfg = self.cfg("xray")
        with self.assertRaises(ConfigError):
            generate(cfg, keys_for(cfg))


def _tgz(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class SharedWireGuardKey(unittest.TestCase):
    def conf(self, mtu=None):
        from unikop.wgkeys import keypair
        if not hasattr(self, "keys"):
            self.keys = (keypair()[0], keypair()[1])
        return ("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.2/32\n%s[Peer]\nPublicKey = %s\n"
                "Endpoint = 1.2.3.4:51820\n" % (self.keys[0], "MTU = %d\n" % mtu if mtu else "", self.keys[1]))

    def cfg(self, second):
        return {"version": 2, "entries": [{"id": "main", "port": 51821}], "sections": [
            {"name": "A", "all_traffic": True, "connections": [{"type": "wireguard", "name": "Дом", "conf": self.conf()}]},
            {"name": "B", "destinations": "b.com", "connections": [{"type": "wireguard", "name": "Дом", "conf": second}]}]}

    def test_same_endpoint_reused(self):
        cfg = self.cfg(self.conf())
        sb, _ = generate(cfg, keys_for(cfg))
        wg = [e for e in sb["endpoints"] if e["tag"] != "in-main"]
        self.assertEqual([e["tag"] for e in wg], ["A/Дом"])
        b = next(r for r in sb["route"]["rules"] if r.get("domain_suffix") == ["b.com"])
        self.assertEqual(b["outbound"], "fo:s:B")  # 0.8.1: the server is one, the section keeps its own name

    def test_same_key_different_settings_refused(self):
        with self.assertRaises(ConfigError):
            cfg = self.cfg(self.conf(mtu=1300))
            generate(cfg, keys_for(cfg))


class Cores(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        self.saved = dict(core.CORES)

    def tearDown(self):
        core.CORES.clear()
        core.CORES.update(self.saved)
        self.tmp.cleanup()

    def test_extract_upstream_tgz(self):
        blob = _tgz({"sing-box-1.13.21-linux-arm64/LICENSE": b"x", "sing-box-1.13.21-linux-arm64/sing-box": b"ELF"})
        self.assertEqual(core.extract_binary(blob, "tgz"), b"ELF")

    def test_extract_ipk(self):
        data = _tgz({"./etc/init.d/sing-box": b"#!/bin/sh", "./usr/bin/sing-box": b"ELF64"})
        ipk = _tgz({"./debian-binary": b"2.0\n", "./control.tar.gz": _tgz({"./control": b"x"}), "./data.tar.gz": data})
        self.assertEqual(core.extract_binary(ipk, "ipk"), b"ELF64")

    def test_install_checks_sha_and_runs_version(self):
        script = b"#!/bin/sh\necho 'sing-box version 9.9.9'\n"
        blob = _tgz({"pkg/sing-box": script})
        core.CORES["test"] = {"title": "t", "file": "sing-box-test", "url": "x", "format": "tgz",
                              "sha256": hashlib.sha256(blob).hexdigest()}
        self.assertEqual(core.install_core("test", fetch=lambda u: blob, log=lambda *_: None), "sing-box version 9.9.9")
        self.assertTrue(os.access(core.core_path("test"), os.X_OK))
        core.CORES["test"]["sha256"] = "0" * 64
        with self.assertRaises(core.UnikopError):
            core.install_core("test", fetch=lambda u: blob, log=lambda *_: None)

    def test_select_link(self):
        os.makedirs(core.P.bin)
        core.select_core_link("forkop")
        self.assertEqual(os.readlink(core.P.singbox), "sing-box-forkop")
        self.assertEqual(core.current_core(), "forkop")
        core.select_core_link("sing-box")
        self.assertEqual(core.current_core(), "sing-box")

    def fake_core(self, name, version):
        os.makedirs(core.P.bin, exist_ok=True)
        path = core.core_path(name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\necho 'sing-box version %s'\n" % version)
        os.chmod(path, 0o755)

    def test_new_install_gets_extended_and_nothing_else(self):
        script = b"#!/bin/sh\necho 'sing-box version 1.14.10-extended-2.7.6'\n"
        blob = _tgz({"pkg/sing-box": script})
        core.CORES["extended"] = dict(core.CORES["extended"], sha256=hashlib.sha256(blob).hexdigest())
        fetched = []
        real = core.install_core
        core.install_core = lambda name, log=print: real(name, fetch=lambda u: fetched.append(u) or blob, log=log)
        try:
            self.fake_core("sing-box", "1.13.21")  # left over from an earlier version
            self.assertEqual(core.ensure_core(log=lambda *_: None), "extended")
            self.assertEqual(core.current_core(), "extended")
            self.assertEqual(len(fetched), 1)
            self.assertFalse(os.path.exists(core.core_path("sing-box")))
            core.ensure_core(log=lambda *_: None)  # the pinned version is there: nothing downloaded again
            self.assertEqual(len(fetched), 1)
        finally:
            core.install_core = real

    def test_an_existing_choice_is_kept_with_its_sidecar(self):
        self.fake_core("sing-box", "1.13.21")
        self.fake_core("forkop", "1.14.4-r1")
        core.select_core_link("sing-box")
        self.assertEqual(core.ensure_core(log=lambda *_: None), "sing-box")
        self.assertTrue(os.path.exists(core.core_path("forkop")))  # the AmneziaWG/xhttp sidecar of 1.13

    def test_init_writes_the_core_it_builds_for(self):
        os.makedirs(core.P.bin)
        core.select_core_link("extended")
        core.init(log=lambda *_: None)
        self.assertEqual(core.load_config()["core"], "extended")

    def test_udp_listening(self):
        proc = os.path.join(self.tmp.name, "udp")
        with open(proc, "w") as f:
            f.write("  sl  local_address rem_address   st\n"
                    "   0: 00000000:C95D 00000000:0000 07 00000000:00000000\n")
        self.assertTrue(core.udp_listening(51549, (proc,)))
        self.assertFalse(core.udp_listening(51821, (proc,)))


class FakeIptables:
    """Just enough iptables/ip to follow what the sidecar does to the system."""
    def __init__(self):
        self.chains = {("filter", "FORWARD"): [], ("nat", "POSTROUTING"): []}
        self.cmds = []
        self.ns = False
        self.links = set()
        self.ns_links = set()

    def __call__(self, *args, check=True, timeout=None):
        self.cmds.append(args)
        out, rc = "", 0
        a = list(args)
        if a[0] == "iptables":
            a = a[2:]  # drop -w
            table = "filter"
            if a[0] == "-t":
                table, a = a[1], a[2:]
            op, chain = a[0], a[1] if len(a) > 1 else None
            key = (table, chain)
            if op == "-S":
                out = "\n".join(["-P %s ACCEPT" % chain] + ["-A %s %s" % (chain, r) for r in self.chains.get(key, [])])
            elif op == "-N":
                if key in self.chains:
                    rc = 1
                self.chains.setdefault(key, [])
            elif op == "-F":
                self.chains[key] = []
            elif op == "-A":
                self.chains.setdefault(key, []).append(" ".join(a[2:]))
            elif op == "-I":
                self.chains.setdefault(key, []).insert(int(a[2]) - 1, " ".join(a[3:]))
            elif op == "-D" and len(a) == 3 and a[2].isdigit():  # by rule number
                if int(a[2]) <= len(self.chains.get(key, [])):
                    del self.chains[key][int(a[2]) - 1]
                else:
                    rc = 1
            elif op == "-D":
                rule = " ".join(a[2:])
                if rule in self.chains.get(key, []):
                    self.chains[key].remove(rule)
                else:
                    rc = 1
            elif op == "-X":
                self.chains.pop(key, None)
        elif a[:3] == ["ip", "netns", "list"]:
            out = "unikop-awg (id: 0)" if self.ns else ""
        elif a[:3] == ["ip", "netns", "add"]:
            self.ns, self.stale = True, False
        elif a[:4] == ["ip", "netns", "exec", "unikop-awg"] and a[4:] == ["true"]:
            rc = 1 if getattr(self, "stale", False) else 0
        elif a[:3] == ["ip", "link", "show"]:
            rc = 0 if a[3] in self.links else 1
        elif a[:4] == ["ip", "netns", "exec", "unikop-awg"] and a[4:7] == ["ip", "link", "show"]:
            rc = 0 if a[7] in self.ns_links else 1
        elif a[:3] == ["ip", "link", "add"]:
            self.links.add(a[3])
            if "peer" in a:
                self.links.add(a[a.index("peer") + 2])
        elif a[:3] == ["ip", "link", "set"] and a[4:5] == ["netns"]:
            self.links.discard(a[3])
            self.ns_links.add(a[3])
        elif a[:3] == ["ip", "link", "del"]:  # a veth pair goes away together
            self.links.discard(a[3])
            self.links.discard("unikop-awg1")
            self.ns_links.discard("unikop-awg1")
        elif a[:3] == ["ip", "netns", "del"]:
            self.ns = False

        class R:
            pass
        r = R()
        r.returncode, r.stdout = rc, out
        return r


class Sidecar(unittest.TestCase):
    def setUp(self):
        self.fake = FakeIptables()
        self.saved = sidecar.run
        sidecar.run = self.fake
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        self.saved_write = core.write_atomic
        core.write_atomic = lambda path, text, mode=0o600: None if path.startswith("/etc/netns") else self.saved_write(path, text, mode)

    def tearDown(self):
        sidecar.run = self.saved
        core.write_atomic = self.saved_write
        self.tmp.cleanup()

    def test_ns_up_builds_namespace_and_firewall(self):
        sidecar.ns_up()
        cmds = [" ".join(c) for c in self.fake.cmds]
        self.assertIn("ip netns add unikop-awg", cmds)
        self.assertIn("ip link add unikop-awg0 type veth peer name unikop-awg1", cmds)
        self.assertIn("ip netns exec unikop-awg ip route replace default via 169.254.77.1 dev unikop-awg1", cmds)
        self.assertEqual(self.fake.chains[("filter", "FORWARD")][0], "-j UNIKOP_AWG_FWD")
        self.assertEqual(self.fake.chains[("nat", "POSTROUTING")][0], "-j UNIKOP_AWG_NAT")
        self.assertIn("-s 169.254.77.2/32 ! -o unikop-awg0 -j MASQUERADE", self.fake.chains[("nat", "UNIKOP_AWG_NAT")])
        n = len(self.fake.cmds)
        sidecar.ns_up()  # idempotent: no second namespace or veth, no duplicate jumps
        again = [" ".join(c) for c in self.fake.cmds[n:]]
        self.assertNotIn("ip netns add unikop-awg", again)
        self.assertFalse(any(c.startswith("ip link add") for c in again))
        self.assertEqual(self.fake.chains[("filter", "FORWARD")].count("-j UNIKOP_AWG_FWD"), 1)

    def test_half_built_pair_rebuilt(self):
        self.fake.ns, self.fake.links = True, {"unikop-awg0", "unikop-awg1"}  # the move into the ns failed
        sidecar.ns_up()
        cmds = [" ".join(c) for c in self.fake.cmds]
        self.assertIn("ip link del unikop-awg0", cmds)
        self.assertIn("ip link set unikop-awg1 netns unikop-awg", cmds)
        self.assertEqual(self.fake.ns_links, {"unikop-awg1"})

    def test_namespace_seen_only_as_a_file_is_made_again(self):
        # made earlier by the panel API in its own mount namespace: listed, but nobody can enter it
        self.fake.ns, self.fake.stale = True, True
        sidecar.ns_up()
        cmds = [" ".join(c) for c in self.fake.cmds]
        self.assertLess(cmds.index("ip netns del unikop-awg"), cmds.index("ip netns add unikop-awg"))
        self.assertLess(cmds.index("ip netns add unikop-awg"), cmds.index("ip link set unikop-awg1 netns unikop-awg"))

    def test_private_mount_namespace_hands_over_to_the_system(self):
        saved = sidecar.private_mounts
        sidecar.private_mounts = lambda: True
        try:
            sidecar.ns_up()
            sidecar.ns_down()
        finally:
            sidecar.private_mounts = saved
        cmds = [" ".join(c) for c in self.fake.cmds]
        self.assertEqual(cmds, ["systemd-run --wait --pipe --quiet --collect %s awg-netns up" % core.P.app_bin,
                                "systemd-run --wait --pipe --quiet --collect %s awg-netns down" % core.P.app_bin])
        self.assertFalse(self.fake.ns)

    def test_jump_behind_unifi_is_not_present(self):
        sidecar.ns_up()
        self.fake.chains[("filter", "FORWARD")] = ["-j UBIOS_FORWARD", "-j UNIKOP_AWG_FWD"]
        self.assertFalse(sidecar.firewall_present())
        self.fake.chains[("filter", "FORWARD")] = ["-j UNIKOP_GUARD", "-j UNIKOP_AWG_FWD", "-j UBIOS_FORWARD"]
        self.assertTrue(sidecar.firewall_present())

    def test_unifi_reprovision_restored(self):
        sidecar.ns_up()
        self.fake.chains[("filter", "FORWARD")] = ["-j UBIOS_FORWARD"]  # UniFi rewrote FORWARD
        self.assertFalse(sidecar.firewall_present())
        sidecar.firewall()
        self.assertEqual(self.fake.chains[("filter", "FORWARD")], ["-j UNIKOP_AWG_FWD", "-j UBIOS_FORWARD"])

    def test_subnet_conflict_stops_before_any_change(self):
        orig = self.fake.__call__

        def with_addr(*args, check=True):
            if list(args[:5]) == ["ip", "-4", "-o", "addr", "show"]:
                class R:
                    returncode, stdout = 0, "7: wgsrv1    inet 169.254.77.1/30 scope global wgsrv1\n"
                return R()
            return orig(*args, check=check)
        sidecar.run = with_addr
        with self.assertRaises(core.UnikopError):
            sidecar.ns_up()
        self.assertFalse(self.fake.ns)
        self.assertEqual(self.fake.chains[("filter", "FORWARD")], [])

    def test_ns_down_cleans_up(self):
        sidecar.ns_up()
        sidecar.ns_down()
        self.assertEqual(self.fake.chains[("filter", "FORWARD")], [])
        self.assertNotIn(("filter", "UNIKOP_AWG_FWD"), self.fake.chains)
        self.assertFalse(self.fake.ns)


class SourceIp(unittest.TestCase):
    WG_SHOW = ("wgclt1\tAAAA=\t127.0.0.1:51821\n"
               "wgclt2\tBBBB=\t203.0.113.5:51820\n"      # a real VPN provider: keeps its NAT
               "wgclt3\tDDDD=\t169.254.77.2:51822\n"     # ours, roamed to the core after a conntrack flush
               "wgclt4\tEEEE=\t169.254.77.2:40000\n"     # not one of our ports
               "wgsrv1\tCCCC=\t198.51.100.7:40000\n")

    def setUp(self):
        from unikop import srcip
        self.srcip = srcip
        self.fake = FakeIptables()
        self.fake.chains[("nat", "POSTROUTING")] = ["-j UBIOS_POSTROUTING_USER_HOOK"]

        def run(*args, check=True):
            if args[:2] == ("wg", "show"):
                class R:
                    returncode, stdout = 0, self.WG_SHOW
                return R()
            r = self.fake(*args, check=check)
            if args[3:5] == ("-S", "UNIKOP_SRC") and ("nat", "UNIKOP_SRC") not in self.fake.chains:
                r.returncode = 1
            return r
        self.saved = srcip.run
        srcip.run = run
        import unikop.sidecar
        self.saved_side = unikop.sidecar.run
        unikop.sidecar.run = run

    def tearDown(self):
        import unikop.sidecar
        self.srcip.run = self.saved
        unikop.sidecar.run = self.saved_side

    def test_a_peer_roamed_into_the_namespace_is_ours(self):
        self.assertEqual(self.srcip.entry_interfaces([51821, 51822]), {"wgclt1": 51821, "wgclt3": 51822})
        from unikop import sidecar
        self.assertIn(sidecar.NS_IP, self.srcip.OUR_HOSTS)

    def test_only_our_entries_are_exempt(self):
        self.assertEqual(self.srcip.entry_interfaces([51821]), {"wgclt1": 51821})
        note = self.srcip.apply(True, self.srcip.entry_interfaces([51821]))
        self.assertIn("wgclt1", note)
        self.assertEqual(self.fake.chains[("nat", "UNIKOP_SRC")], ["-o wgclt1 -j ACCEPT"])
        self.assertEqual(self.fake.chains[("nat", "POSTROUTING")][0], "-j UNIKOP_SRC")
        self.assertIsNone(self.srcip.apply(True, {"wgclt1": 51821}))  # idempotent
        self.fake.chains[("nat", "POSTROUTING")] = ["-j UBIOS_POSTROUTING_USER_HOOK"]  # UniFi re-provisioned
        self.assertIn("восстановлено", self.srcip.apply(True, {"wgclt1": 51821}))
        self.assertEqual(self.fake.chains[("nat", "POSTROUTING")], ["-j UNIKOP_SRC", "-j UBIOS_POSTROUTING_USER_HOOK"])
        self.srcip.apply(False)
        self.assertEqual(self.fake.chains[("nat", "POSTROUTING")], ["-j UBIOS_POSTROUTING_USER_HOOK"])
        self.assertNotIn(("nat", "UNIKOP_SRC"), self.fake.chains)

    def test_verdict(self):
        conns = [{"metadata": {"type": "wireguard/in-main", "sourceIP": "192.168.0.10"}},
                 {"metadata": {"type": "wireguard/in-main", "sourceIP": "192.168.0.10"}},
                 {"metadata": {"type": "mixed/lists-in", "sourceIP": "127.0.0.1"}}]
        seen = self.srcip.observed_sources(conns)
        self.assertEqual(dict(seen), {"192.168.0.10": 2})
        self.assertEqual(self.srcip.verdict(seen), "preserved")
        self.assertEqual(self.srcip.verdict({"10.77.1.2": 5}), "masqueraded")
        self.assertEqual(self.srcip.verdict({}), "no-traffic")


class HistoryTest(unittest.TestCase):
    def proxies(self, now, delays):
        p = {"auto": {"type": "URLTest", "now": now, "all": list(delays)}}
        for k, d in delays.items():
            p[k] = {"type": "VLESS", "history": [{"delay": d}] if d is not None else []}
        return p

    def test_series_events_and_persistence(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "h.json")
            h = History(path)
            h.record(self.proxies("nl", {"nl": 80, "de": 120}), now=1000)
            h.record(self.proxies("nl", {"nl": 0, "de": 120}), now=1060)
            h.record(self.proxies("de", {"nl": 0, "de": 110}), now=1120)
            snap = h.snapshot()
            self.assertEqual(snap["series"]["auto"], [[1000, "nl", 80], [1060, "nl", None], [1120, "de", 110]])
            self.assertEqual(len(snap["events"]), 1)
            ev = snap["events"][0]
            self.assertEqual((ev["from"], ev["to"], ev["reason"]), ("nl", "de", "предыдущий не отвечает"))
            h.save()
            h2 = History(path)
            self.assertEqual(h2.snapshot(since=1100)["series"]["auto"], [[1120, "de", 110]])
            h2.record(self.proxies("de", {"nl": 50, "de": 110}), now=1180)
            self.assertEqual(len(h2.snapshot()["events"]), 1)  # no fake switch after reload
            with open(path) as f:
                self.assertIn("series", json.load(f))

    def test_selector_follows_nested_group(self):
        h = History()
        p = self.proxies("nl", {"nl": 80})
        p["manual"] = {"type": "Selector", "now": "auto", "all": ["auto", "nl"]}
        h.record(p, now=1)
        self.assertEqual(h.snapshot()["series"]["manual"], [[1, "auto", 80]])

    def test_removed_group_dropped(self):
        h = History()
        h.record(self.proxies("nl", {"nl": 80}), now=1)
        h.record({"other": {"type": "Selector", "now": "x", "all": ["x"]}, "x": {}}, now=2)
        self.assertNotIn("auto", h.snapshot()["series"])


if __name__ == "__main__":
    unittest.main()
