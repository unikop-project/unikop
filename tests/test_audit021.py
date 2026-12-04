"""0.2.1 audit: a DNS or lists section that cannot carry traffic never becomes a silent direct path."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unikop.model import ModelError, normalize  # noqa: E402
from tests.test_fakeip import build, cfg  # noqa: E402


def detour_cfg(on_failure, **section):
    c = cfg({"on_failure": on_failure, "dns_detour_section": "A", "lists_via_section": "A"}, **section)
    return c


def dns_main(sb):
    return next((s for s in sb["dns"]["servers"] if s["tag"] == "dns-main"), None)


def lists_rule(sb):
    return next(r for r in sb["route"]["rules"] if r.get("inbound") == ["lists-in"])


class DisabledOrEmptySection(unittest.TestCase):
    def test_working_section_carries_dns_and_lists(self):
        sb, warnings = build(detour_cfg("block"))
        self.assertTrue(dns_main(sb)["detour"])
        self.assertNotEqual(lists_rule(sb).get("outbound"), "direct")
        self.assertEqual(warnings, [])

    def check_block(self, **section):
        sb, warnings = build(detour_cfg("block", **section))
        self.assertIsNone(dns_main(sb))  # no server may be asked
        self.assertEqual(sb["dns"]["rules"][-1], {"action": "predefined", "rcode": "SERVFAIL"})
        local = next(r for r in sb["dns"]["rules"] if r.get("server") == "local")
        self.assertLess(sb["dns"]["rules"].index(local), len(sb["dns"]["rules"]) - 1)  # local names still answer
        self.assertNotEqual(sb["route"]["default_domain_resolver"], "dns-main")
        self.assertEqual(lists_rule(sb), {"inbound": ["lists-in"], "action": "reject"})
        self.assertTrue(any("DNS через секцию" in w for w in warnings))
        self.assertTrue(any("Списки через секцию" in w for w in warnings))
        self.assertFalse(any(r.get("outbound") == "direct" and r.get("inbound") == ["lists-in"]
                             for r in sb["route"]["rules"]))

    def test_disabled_section_with_block(self):
        self.check_block(enabled=False)

    def test_empty_section_with_block(self):
        self.check_block(connections=[])

    def test_direct_policy_goes_direct_but_says_so(self):
        sb, warnings = build(detour_cfg("direct", enabled=False))
        self.assertNotIn("detour", dns_main(sb))
        self.assertEqual(lists_rule(sb)["outbound"], "direct")
        self.assertTrue(any("напрямую (при сбое: напрямую)" in w for w in warnings))

    def test_no_dns_server_never_leaves_the_gateway_resolver_silently(self):
        """0.2.2 audit 5: the matrix «DNS server empty/set» × «section usable/not» with a strict policy."""
        for servers in ([], ["https://1.1.1.1/dns-query"]):
            for section in ({}, {"enabled": False}):
                c = detour_cfg("block", **section)
                c["settings"]["dns_servers"] = servers
                sb, warnings = build(c)
                usable = servers and not section
                if usable:
                    self.assertEqual(sb["dns"]["final"], "dns-main")
                else:
                    self.assertEqual(sb["dns"]["rules"][-1], {"action": "predefined", "rcode": "SERVFAIL"}, (servers, section))
                    self.assertTrue(any("DNS через секцию" in w for w in warnings))
        c = detour_cfg("direct")
        c["settings"]["dns_servers"] = []
        sb, warnings = build(c)
        self.assertTrue(any("не задан DNS-сервер" in w and "мимо секции" in w for w in warnings))

    def test_only_a_server_section_may_carry_them(self):
        for key in ("dns_detour_section", "lists_via_section"):
            c = cfg({key: "A"}, action="bypass", connections=[])
            with self.assertRaises(ModelError):
                normalize(c)


class Downloads(unittest.TestCase):
    def test_lists_wait_for_the_section_while_the_core_is_down(self):
        from unikop import core
        saved = (core.service_state, core.urllib.request.build_opener)
        opened = []
        core.service_state = lambda: "inactive"
        core.urllib.request.build_opener = lambda *a: opened.append(a) or saved[1](*a)
        try:
            with self.assertRaises(ValueError):
                core.fetch_bytes("https://example.invalid/list.srs", 10, 1, 1, via_proxy=True)
            self.assertEqual(opened, [])  # no direct opener was even built
        finally:
            core.service_state, core.urllib.request.build_opener = saved

    def test_hwid_only_to_the_same_origin(self):
        import io
        import urllib.request
        from unikop import core
        h = core._HttpsOnlyRedirects()
        req = urllib.request.Request("https://sub.example.com/a", headers={"User-Agent": "Happ"})
        req.add_unredirected_header("X-HWID", "device-1")
        same = h.redirect_request(req, io.BytesIO(), 302, "Found", {}, "https://sub.example.com/b")
        other = h.redirect_request(req, io.BytesIO(), 302, "Found", {}, "https://cdn.other.net/b")
        self.assertEqual(same.get_header("X-hwid"), "device-1")
        self.assertIsNone(other.get_header("X-hwid"))
        self.assertNotIn("device-1", str(other.headers) + str(other.unredirected_hdrs))
        self.assertEqual(other.get_header("User-agent"), "Happ")

    def test_subscription_request_carries_hwid_unredirected(self):
        from unikop import core
        seen = []
        saved = core.fetch_bytes
        core.fetch_bytes = lambda req, *a, **k: seen.append(req) or b"ok"
        try:
            core.fetch_subscription({"url": "https://sub.example.com/x", "hwid": "device-1"})
        finally:
            core.fetch_bytes = saved
        self.assertEqual(seen[0].unredirected_hdrs.get("X-hwid"), "device-1")
        self.assertNotIn("X-hwid", seen[0].headers)


class Settings(unittest.TestCase):
    def test_dns_fallback_values(self):
        self.assertEqual(normalize(cfg({}))["settings"]["dns_fallback"], "unifi")
        self.assertEqual(normalize(cfg({"dns_fallback": "none"}))["settings"]["dns_fallback"], "none")
        with self.assertRaises(ModelError):
            normalize(cfg({"dns_fallback": "maybe"}))


if __name__ == "__main__":
    unittest.main()
