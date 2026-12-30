"""FakeIP: the sections' domains get 198.18.x.x from sing-box's DNS (dns_mode "singbox"), and the
connection is dialled by name. Lists reach the DNS rule as domain-only copies: sing-box 1.14 refuses a
DNS rule whose rule-set holds an address-only rule. «Только для устройств» narrows the DNS redirect."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unikop import core  # noqa: E402
from unikop.generator import FAKEIP_RANGE, generate_all  # noqa: E402
from unikop.model import ModelError, normalize  # noqa: E402
from tests.test_catalog import WG  # noqa: E402

KEYS = {"main": {"server_private": "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=",
                 "client_public": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg="}}


def cfg(settings, **section):
    s = {"name": "A", "connections": [{"type": "wireguard", "name": "W", "conf": WG}],
         "lists": ["ru_blocked_all"], "destinations": "youtube.com\nkeyword:goog\n1.2.3.0/24"}
    s.update(section)
    base = {"dns_mode": "singbox", "fakeip": True, "dns_devices": ["192.168.77.0/24"],
            "dns_servers": ["https://1.1.1.1/dns-query"]}
    base.update(settings)
    return {"version": 2, "settings": base, "sections": [s]}


def build(c, files=None):
    sb, warnings, _ = generate_all(c, KEYS, rule_set_files=files)
    return sb, warnings


class Generator(unittest.TestCase):
    def test_fake_answers_for_the_sections_domains(self):
        sb, warnings = build(cfg({}))
        servers = {s["tag"]: s for s in sb["dns"]["servers"]}
        self.assertEqual(servers["fakeip"], {"type": "fakeip", "tag": "fakeip", "inet4_range": FAKEIP_RANGE})
        fake = [r for r in sb["dns"]["rules"] if r.get("server") == "fakeip"]
        self.assertEqual(fake[0], {"domain_suffix": ["youtube.com"], "domain_keyword": ["goog"],
                                   "source_ip_cidr": ["192.168.77.0/24"], "inbound": ["dns-in"],
                                   "query_type": ["A", "AAAA"], "action": "route", "server": "fakeip"})
        self.assertEqual(fake[1]["rule_set"], ["list-ru_blocked_all-dns"])  # the copy, not the list itself
        # local names are answered first, by UniFi
        self.assertLess(sb["dns"]["rules"].index(next(r for r in sb["dns"]["rules"] if r.get("server") == "local")),
                        sb["dns"]["rules"].index(fake[0]))
        tags = {r["tag"]: r for r in sb["route"]["rule_set"]}
        self.assertEqual(tags["list-ru_blocked_all-dns"]["format"], "source")
        self.assertTrue(sb["experimental"]["cache_file"]["store_fakeip"])
        self.assertEqual(warnings, [])

    def test_section_devices_narrow_the_answer(self):
        sb, _ = build(cfg({}, devices=["192.168.77.142"]))
        fake = [r for r in sb["dns"]["rules"] if r.get("server") == "fakeip"]
        self.assertTrue(all(r["source_ip_cidr"] == ["192.168.77.142/32"] for r in fake))

    def test_not_for_direct_or_blocked_sections(self):
        for action in ("bypass", "block"):
            sb, _ = build(cfg({}, action=action, connections=[]))
            self.assertFalse([r for r in sb["dns"]["rules"] if r.get("server") == "fakeip"], action)
            # the server stays: addresses devices still hold must keep leading somewhere
            self.assertIn("fakeip", [s["tag"] for s in sb["dns"]["servers"]], action)

    def test_https_records_answered_empty(self):
        sb, _ = build(cfg({}))
        svcb = [r for r in sb["dns"]["rules"] if r.get("action") == "predefined"]
        self.assertEqual(len(svcb), 2)
        self.assertEqual((svcb[0]["query_type"], svcb[0]["rcode"], svcb[0]["inbound"]), (["HTTPS", "SVCB"], "NOERROR", ["dns-in"]))

    def test_core_resolves_names_with_the_settings_dns(self):
        sb, _ = build(cfg({}))
        self.assertEqual(sb["route"]["default_domain_resolver"], "dns-main")
        sb, _ = build(cfg({"dns_mode": "unifi"}))
        self.assertEqual(sb["route"]["default_domain_resolver"], "local")  # as before, for UniFi DNS
        sb, _ = build(cfg({"dns_servers": []}))
        self.assertEqual(sb["route"]["default_domain_resolver"], "local")

    def test_public_reverse_lookups_not_local(self):
        from unikop.generator import LOCAL_DNS
        self.assertNotIn("in-addr.arpa", LOCAL_DNS["domain_suffix"])
        self.assertIn("168.192.in-addr.arpa", LOCAL_DNS["domain_suffix"])
        self.assertIn("20.172.in-addr.arpa", LOCAL_DNS["domain_suffix"])

    def test_refused_settings(self):
        with self.assertRaises(ModelError):
            normalize(cfg({"dns_devices": ["fd00::/64"]}))  # would mean the whole LAN for the IPv4 redirect
        with self.assertRaises(ModelError):
            normalize(cfg({"dns_strategy": "ipv6_only"}))
        normalize(cfg({"dns_strategy": "ipv6_only", "dns_mode": "unifi"}))

    def test_core_and_generator_agree(self):
        # a copy the generator leaves out would make every maintenance tick rebuild and restart the core
        for st in ({}, {"dns_devices": []}, {"dns_mode": "unifi"}, {"fakeip": False}):
            settings = normalize(cfg(st))["settings"]
            from unikop.generator import fakeip_active
            self.assertEqual(core.fakeip_on(settings), fakeip_active(settings), st)

    def test_off_without_sing_box_dns(self):
        sb, warnings = build(cfg({"dns_mode": "unifi"}))
        self.assertNotIn("fakeip", [s["tag"] for s in sb["dns"]["servers"]])
        self.assertNotIn("store_fakeip", sb["experimental"]["cache_file"])
        self.assertNotIn("list-ru_blocked_all-dns", [r["tag"] for r in sb["route"].get("rule_set", [])])
        self.assertEqual(warnings, [])  # dormant: its checkbox shows only with DNS through sing-box
        sb, warnings = build(cfg({"fakeip": False}))
        self.assertNotIn("fakeip", [s["tag"] for s in sb["dns"]["servers"]])
        self.assertEqual(warnings, [])

    def test_waits_for_devices(self):
        # a 198.18.x.x address is a dead end for a device routed past unikop: never for the whole LAN
        sb, warnings = build(cfg({"dns_devices": []}))
        self.assertNotIn("fakeip", [s["tag"] for s in sb["dns"]["servers"]])
        self.assertTrue(any("FakeIP" in w for w in warnings))
        sb, warnings = build(cfg({"dns_devices": ["# just a comment"]}))
        self.assertNotIn("fakeip", [s["tag"] for s in sb["dns"]["servers"]])

    def test_list_without_domains_is_left_out(self):
        files = {"list-ru_blocked_all": "/x/list-ru_blocked_all.srs"}  # no copy: the list named no domain
        sb, _ = build(cfg({}), files)
        fake = [r for r in sb["dns"]["rules"] if r.get("server") == "fakeip"]
        self.assertEqual(len(fake), 1)
        self.assertNotIn("rule_set", fake[0])

    def test_defaults(self):
        st = normalize({"version": 3})["settings"]
        self.assertEqual((st["dns_mode"], st["fakeip"], st["dns_servers"], st["dns_devices"]),
                         ("singbox", True, ["https://1.1.1.1/dns-query"], []))
        self.assertEqual(normalize(json.loads(json.dumps(core.DEFAULT_CONFIG)))["settings"]["dns_mode"], "singbox")
        # an older config keeps what a missing key meant then: UniFi's DNS, no FakeIP
        for old in ({"version": 2}, {"version": 2, "settings": {"dns_servers": ["8.8.8.8"]}}, {}):
            st = normalize(old)["settings"]
            self.assertEqual((st["dns_mode"], st["fakeip"]), ("unifi", False), old)
        self.assertEqual(normalize({"version": 2, "settings": {"dns_mode": "singbox"}})["settings"]["dns_servers"], [])
        self.assertEqual(normalize({"version": 2})["version"], 3)

    def test_model(self):
        with self.assertRaises(ModelError):
            normalize(cfg({"dns_devices": ["not an address"]}))


class Twin(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def write(self, name, doc):
        path = os.path.join(self.tmp, name)
        with open(path, "w") as f:
            f.write(json.dumps(doc) if not isinstance(doc, str) else doc)
        return path

    def test_domain_only_copy(self):
        src = self.write("k.json", {"version": 2, "rules": [
            {"domain_suffix": ["a.com"], "ip_cidr": ["1.2.3.0/24"]},
            {"ip_cidr": ["5.6.7.0/24"], "network": ["tcp"], "port_range": ["1:2"]},
            {"domain": ["b.com"], "invert": True},
            {"type": "logical", "mode": "and", "rules": [{"domain": ["c.com"]}]}]})
        twin, err = core.dns_twin("k", src)
        self.assertIsNone(err)
        with open(twin) as f:
            self.assertEqual(json.load(f), {"version": 3, "rules": [{"domain_suffix": ["a.com"]}]})
        os.utime(twin, (os.path.getmtime(src) + 5,) * 2)
        with open(twin, "w") as f:
            f.write(json.dumps({"version": 3, "rules": [{"domain": ["kept.com"]}]}))
        os.utime(twin, (os.path.getmtime(src) + 5,) * 2)
        self.assertEqual(core.dns_twin("k", src), (twin, None))  # not remade while newer than the list
        with open(twin) as f:
            self.assertIn("kept.com", f.read())

    def test_addresses_only(self):
        src = self.write("ip.json", {"version": 2, "rules": [{"ip_cidr": ["1.2.3.0/24"]}]})
        self.assertEqual(core.dns_twin("ip", src), (None, None))
        self.assertEqual(core.dns_twin("ip", src), (None, None))  # remembered by an empty file

    def test_srs_without_core(self):
        src = self.write("b.srs", "SRS\x01")
        old = core.P.singbox
        core.P.singbox = os.path.join(self.tmp, "missing")
        try:
            twin, err = core.dns_twin("b", src)
        finally:
            core.P.singbox = old
        self.assertIsNone(twin)
        self.assertTrue(err)


class Refresh(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.run)

    def tearDown(self):
        self.tmp.cleanup()

    def test_copies_made_with_the_lists(self):
        c = normalize(cfg({}))
        files, warnings, _ = core.refresh_rule_sets(c, fetch=lambda url: b"youtube.com\n1.2.3.0/24\n")
        self.assertEqual(warnings, [])
        self.assertTrue(files["list-ru_blocked_all-dns"].endswith("list-ru_blocked_all.dns.json"))
        sb, _ = build(c, files)
        self.assertIn({"type": "local", "tag": "list-ru_blocked_all-dns", "format": "source",
                       "path": files["list-ru_blocked_all-dns"]}, sb["route"]["rule_set"])
        c["settings"]["fakeip"] = False
        files, _, _ = core.refresh_rule_sets(c, fetch=lambda url: b"")
        self.assertEqual(list(files), ["list-ru_blocked_all"])
        # the copy is kept while its list is: prune_caches() leaves it
        core.prune_caches(normalize(cfg({})), now=10 ** 12)
        self.assertTrue(os.path.exists(os.path.join(core.P.root, "rulesets", "list-ru_blocked_all.dns.json")))


class Refresh2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.run)

    def tearDown(self):
        self.tmp.cleanup()

    def test_no_copies_while_fakeip_waits_for_devices(self):
        c = normalize(cfg({"dns_devices": []}))
        files, _, _ = core.refresh_rule_sets(c, fetch=lambda url: b"youtube.com\n")
        self.assertEqual(list(files), ["list-ru_blocked_all"])
        sb, _ = build(c, files)
        self.assertEqual({(r["tag"], r["path"]) for r in sb["route"]["rule_set"]}, set(files.items()))


class DnsHealth(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.run)
        self.saved = (core.run_dns_port, core.service_state, core.dns_redirect, core._internet)
        self.redirects = []
        core._internet = True  # without it nothing is counted
        core.run_dns_port = lambda: 5399
        core.service_state = lambda: "active"
        core.dns_redirect = lambda **kw: self.redirects.append(core.dns_suspended())

    def tearDown(self):
        core.run_dns_port, core.service_state, core.dns_redirect, core._internet = self.saved
        self.tmp.cleanup()

    def test_devices_go_back_to_unifi_and_return(self):
        notes = [core.dns_health_tick(probe=lambda port: False) for _ in range(core.DNS_FAILS_TO_DROP)]
        self.assertEqual(notes[:-1], [None] * (core.DNS_FAILS_TO_DROP - 1))
        self.assertTrue(notes[-1])
        self.assertTrue(core.dns_suspended())
        self.assertEqual(self.redirects[-1], True)  # the redirect is told, and drops itself
        self.assertIsNone(core.dns_health_tick(probe=lambda port: True))
        self.assertTrue(core.dns_health_tick(probe=lambda port: True))
        self.assertFalse(core.dns_suspended())

    def test_no_fallback_keeps_the_devices_on_sing_box(self):
        saved = core.dns_fallback
        core.dns_fallback = lambda: "none"
        try:
            notes = [core.dns_health_tick(probe=lambda port: False) for _ in range(core.DNS_FAILS_TO_DROP + 2)]
            self.assertEqual(len([n for n in notes if n]), 1)  # said once
            self.assertFalse(core.dns_suspended())
            self.assertEqual(set(self.redirects), {False})  # the redirect stays
            self.assertIsNone(core.dns_health_tick(probe=lambda port: True))
            self.assertTrue(core.dns_health_tick(probe=lambda port: True))  # and back: said once more
        finally:
            core.dns_fallback = saved

    def test_switching_to_no_fallback_lifts_a_suspension(self):
        for _ in range(core.DNS_FAILS_TO_DROP):
            core.dns_health_tick(probe=lambda port: False)
        self.assertTrue(core.dns_suspended())
        saved = core.dns_fallback
        core.dns_fallback = lambda: "none"
        try:
            core.dns_health_tick(probe=lambda port: False)
            self.assertFalse(core.dns_suspended())
        finally:
            core.dns_fallback = saved

    def test_one_miss_changes_nothing(self):
        for ok in (False, False, True, False, False, True):
            self.assertIsNone(core.dns_health_tick(probe=lambda port, ok=ok: ok))
        self.assertFalse(core.dns_suspended())

    def test_probe_reads_an_answer(self):
        import socket
        import struct
        import threading
        srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        srv.bind(("127.0.0.1", 0))

        def answer(count):
            data, addr = srv.recvfrom(512)
            srv.sendto(data[:2] + struct.pack(">HHHHH", 0x8180, 1, count, 0, 0) + data[12:], addr)
        old = core.ns_core
        core.ns_core = lambda name=None: False
        try:
            for count, want in ((1, True), (0, False)):
                t = threading.Thread(target=answer, args=(count,))
                t.start()
                self.assertEqual(core.dns_probe(srv.getsockname()[1], "a.example", timeout=2), want)
                t.join()
            self.assertFalse(core.dns_probe(srv.getsockname()[1], "a.example", timeout=0.2))  # no answer
        finally:
            core.ns_core = old
            srv.close()


class Redirect(unittest.TestCase):
    def test_only_the_chosen_devices(self):
        rules = core._dns_rules(5399, True, ["192.168.77.0/24", "10.0.0.5/32"])
        self.assertEqual(len(rules), 4)
        self.assertEqual(rules[0][:4], ["-s", "192.168.77.0/24", "-i", "br+"])
        self.assertEqual(rules[0][-4:], ["-j", "DNAT", "--to-destination", "169.254.77.2:5399"])
        self.assertEqual(core._dns_rules(5399)[0][:2], ["-i", "br+"])  # the whole LAN
        self.assertEqual(len(core._dns_rules(5399)), 2)


if __name__ == "__main__":
    unittest.main()
