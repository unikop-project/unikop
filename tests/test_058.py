"""0.5.8: «DNS через секцию» with the devices' DNS in sing-box. The core resolved the names of that
section's own servers through dns-main, which goes through the section: "DNS resolution loop detected",
the section never came up (checked on sing-box-extended 2.7.6 with a Shadowsocks server named srv.test)."""
import base64
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from unikop import links  # noqa: E402
from unikop.generator import ConfigError, check_outbound, generate_all, subscription_key  # noqa: E402
from tests.test_054 import ZERO, reality, xray_config  # noqa: E402
from tests.test_tunnels import keys_for  # noqa: E402

SS = "ss://" + base64.urlsafe_b64encode(b"aes-256-gcm:password").decode().rstrip("=") + "@%s:8388#%s"
XHTTP = "vless://11111111-2222-4333-8444-555555555555@%s:443?security=reality&sni=example.com&sid=0123abcd" \
        "&pbk=VBLTFurPATdgnowsUgJCSRUPVRoNABSz8_is59-Usjs&type=xhttp&path=%%2Fx#%s"


def config(links, other=None, **settings):
    with open(os.path.join(ROOT, "examples", "config.example.json"), encoding="utf-8") as f:
        cfg = json.load(f)
    sec = next(x for x in cfg["sections"] if x["action"] == "connection")
    sections = [dict(sec, name="VPN", lists=[], destinations="example.org", urltest={"enabled": len(links) > 1},
                     connections=[{"type": "link", "name": n, "link": link} for n, link in links])]
    if other:
        sections.append(dict(sec, name="Другая", lists=[], destinations="example.net", urltest={"enabled": False},
                             connections=[{"type": "link", "name": n, "link": link} for n, link in other]))
    cfg["sections"] = sections
    cfg["core"] = "extended"
    cfg["settings"].update(dict(dict(dns_mode="singbox", dns_servers=["https://1.1.1.1/dns-query"],
                                     dns_detour_section="VPN", bootstrap_dns=[], fakeip=False), **settings))
    return cfg


def outbounds(cfg):
    sb, _, _ = generate_all(cfg, keys_for(cfg))
    return sb, {x["tag"]: x for x in sb["outbounds"] + sb["endpoints"]}


class DnsThroughSection(unittest.TestCase):
    def test_its_server_resolves_with_the_gateway(self):
        sb, obs = outbounds(config([("S", SS % ("srv.example.com", "S"))]))
        self.assertEqual(sb["route"]["default_domain_resolver"], "dns-main")
        self.assertIn(next(x for x in sb["dns"]["servers"] if x["tag"] == "dns-main")["detour"], ("VPN/S", "fo:VPN/S"))
        self.assertEqual(obs["VPN/S"].get("domain_resolver"), "local")

    def test_with_bootstrap(self):
        _, obs = outbounds(config([("S", SS % ("srv.example.com", "S"))], bootstrap_dns=["9.9.9.9"]))
        self.assertEqual(obs["VPN/S"].get("domain_resolver"), "bootstrap")

    def test_through_urltest_and_failover(self):
        """Two servers: a URLTest in between; «при сбое: напрямую»: the failover selector before it."""
        sb, obs = outbounds(config([("A", SS % ("a.example.com", "A")), ("B", SS % ("b.example.com", "B"))],
                                   on_failure="direct"))
        detour = next(x for x in sb["dns"]["servers"] if x["tag"] == "dns-main")["detour"]
        self.assertTrue(detour.startswith("fo:"), detour)
        self.assertEqual((obs["VPN/A"].get("domain_resolver"), obs["VPN/B"].get("domain_resolver")), ("local", "local"))

    def test_a_parser_link(self):
        """sing-box-extended's own parser (REALITY + xhttp): the name is in the link."""
        _, obs = outbounds(config([("X", XHTTP % ("x.example.com", "X"))]))
        ob = next(x for x in obs.values() if x.get("type") == "parser")
        self.assertEqual(ob.get("domain_resolver"), "local")

    def test_other_sections_keep_the_dns_of_the_settings(self):
        _, obs = outbounds(config([("S", SS % ("srv.example.com", "S"))], other=[("O", SS % ("o.example.com", "O"))]))
        self.assertNotIn("domain_resolver", obs["Другая/O"])

    def test_a_server_by_address_needs_none(self):
        _, obs = outbounds(config([("S", SS % ("203.0.113.5", "S"))]))
        self.assertNotIn("domain_resolver", obs["VPN/S"])

    def test_unchanged_without_the_loop(self):
        for settings in ({"dns_detour_section": ""}, {"dns_mode": "unifi"}):
            _, obs = outbounds(config([("S", SS % ("srv.example.com", "S"))], **settings))
            self.assertNotIn("domain_resolver", obs["VPN/S"], settings)

    def test_a_chain_resolves_at_the_far_side(self):
        """A JSON connection with a detour: the core hands its name to the next hop unresolved, and the far
        side resolves it. That hop is on the way of dns-main: it resolves with the gateway's."""
        cfg = config([("S", SS % ("srv.example.com", "S"))], other=[("O", SS % ("o.example.com", "O"))])
        cfg["sections"][0]["connections"] = [{"type": "json", "name": "J", "outbound": {
            "type": "socks", "server": "inner.example.com", "server_port": 1080, "detour": "Другая/O"}}]
        _, obs = outbounds(cfg)
        self.assertEqual(obs["VPN/J"]["detour"], "Другая/O")
        self.assertNotIn("domain_resolver", obs["VPN/J"])
        self.assertEqual(obs["Другая/O"].get("domain_resolver"), "local")

    def test_a_masked_server_of_another_section(self):
        """0.5.6 gave every masked server the gateway's resolver once dns-main went through a section: only
        that section's need it, the others keep the DNS of the settings."""
        named = {}
        for name in ("de", "fr"):
            named[name] = xray_config(name, reality(finalmask=ZERO))
            named[name]["outbounds"][0]["settings"]["vnext"][0]["address"] = name + ".example.com"
        cfg = config([("S", SS % ("srv.example.com", "S"))])
        sec = cfg["sections"][0]
        cfg["sections"] = [dict(sec, name="x", connections=[{"type": "subscription", "name": "tx", "url": "https://sub.example/x"}]),
                           dict(sec, name="y", destinations="example.net",
                                connections=[{"type": "subscription", "name": "ty", "url": "https://sub.example/y"}])]
        cfg["settings"]["dns_detour_section"] = "x"
        subs = {}
        for sname, node in (("x", "de"), ("y", "fr")):
            subs[subscription_key(sname, "t" + sname, True)], _ = links.parse_subscription(json.dumps([named[node]]))
        sb, _, _ = generate_all(cfg, keys_for(cfg), subs)
        obs = {o["tag"]: o for o in sb["outbounds"]}
        self.assertEqual(obs["x/de"]["domain_resolver"], "local")
        self.assertEqual(obs["y/fr"]["domain_resolver"], "dns-main")


class Naive(unittest.TestCase):
    def test_refused(self):
        """Neither core loads it: "naive outbound is not included in this build" (sing-box-extended),
        "cronet: library not found" (sing-box 1.13). One such server stopped the whole core."""
        with self.assertRaises(ConfigError):
            check_outbound({"type": "naive", "server": "n.example.com", "server_port": 443}, "J")


if __name__ == "__main__":
    unittest.main()
