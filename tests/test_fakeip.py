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
            self.assertNotIn("fakeip", [s["tag"] for s in sb["dns"]["servers"]], action)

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
