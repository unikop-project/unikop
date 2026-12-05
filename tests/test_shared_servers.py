"""The config's own «Серверы» list: a server (usually a provider's subscription) kept once and used by
any number of sections through a {"type": "server", "name": …} reference."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unikop import core, generator  # noqa: E402
from unikop.model import ModelError, normalize, section_connections  # noqa: E402
from tests.test_model import keys_for  # noqa: E402

SUB = {"type": "subscription", "name": "Провайдер", "url": "https://sub.example/x"}
NL = {"type": "link", "name": "NL", "link": "trojan://pw@nl.example:443?security=tls#NL"}


def cfg(servers, *sections):
    return normalize({"version": 3, "servers": servers, "sections": [
        {"name": n, "action": "connection", "destinations": "%s.example" % n.lower(), "connections": conns}
        for n, conns in sections]})


class Model(unittest.TestCase):
    def test_old_config_gets_an_empty_list(self):
        self.assertEqual(normalize({"version": 3, "sections": []})["servers"], [])

    def test_reference_is_kept_and_stripped(self):
        c = cfg([dict(SUB)], ("A", [{"type": "server", "name": " Провайдер ", "url": "leak"}]))
        self.assertEqual(c["sections"][0]["connections"], [{"type": "server", "name": "Провайдер"}])
        self.assertEqual(c["servers"][0]["name"], "Провайдер")

    def test_unknown_reference(self):
        with self.assertRaises(ModelError) as cm:
            cfg([], ("A", [{"type": "server", "name": "Нет"}]))
        self.assertIn("Нет", str(cm.exception))

    def test_shared_list_is_checked_like_a_section(self):
        for bad in ([dict(SUB), dict(SUB)], [{"type": "server", "name": "x"}], [{"type": "link", "name": "a/b"}]):
            with self.assertRaises(ModelError):
                cfg(bad)

    def test_reference_and_own_server_cannot_share_a_name(self):
        with self.assertRaises(ModelError):
            cfg([dict(NL)], ("A", [{"type": "server", "name": "NL"}, dict(NL)]))


class Expansion(unittest.TestCase):
    def test_order_and_mark(self):
        c = cfg([dict(SUB)], ("A", [dict(NL), {"type": "server", "name": "Провайдер"}]))
        got = section_connections(c, c["sections"][0])
        self.assertEqual([x["name"] for x in got], ["NL", "Провайдер"])
        self.assertTrue(got[1]["shared"])
        self.assertNotIn("shared", got[0])
        self.assertNotIn("shared", c["servers"][0])  # the list itself is not touched

    def test_subscription_is_fetched_once(self):
        c = cfg([dict(SUB)], ("A", [{"type": "server", "name": "Провайдер"}]),
                ("B", [{"type": "server", "name": "Провайдер"}]), ("C", [dict(SUB)]))
        subs = core.section_subscriptions(c)
        self.assertEqual([k for k, _ in subs], [":servers/Провайдер", "C/Провайдер"])
        self.assertNotIn("shared", subs[0][1])

    def test_unused_shared_server_is_not_fetched(self):
        self.assertEqual(core.section_subscriptions(cfg([dict(SUB)], ("A", [dict(NL)]))), [])

    def test_key_cannot_meet_a_section_key(self):
        self.assertNotEqual(generator.subscription_key("servers", "x"), generator.subscription_key("A", "x", True))


class Generator(unittest.TestCase):
    def test_both_sections_use_the_shared_link(self):
        c = cfg([dict(NL)], ("A", [{"type": "server", "name": "NL"}]), ("B", [{"type": "server", "name": "NL"}]))
        sb, warnings, _ = generator.generate_all(c, keys_for(c), {}, "s")
        servers = [o for o in sb["outbounds"] if o.get("server") == "nl.example"]
        self.assertTrue(servers)
        self.assertFalse([w for w in warnings if "нет ни одного сервера" in w])

    def test_shared_subscription_links(self):
        link = "trojan://pw@de.example:443?security=tls#DE"
        c = cfg([dict(SUB)], ("A", [{"type": "server", "name": "Провайдер"}]))
        sb, warnings, _ = generator.generate_all(c, keys_for(c), {":servers/Провайдер": [link]}, "s")
        self.assertTrue([o for o in sb["outbounds"] if o.get("server") == "de.example"])
        self.assertFalse([w for w in warnings if "не загружена" in w])


if __name__ == "__main__":
    unittest.main()
