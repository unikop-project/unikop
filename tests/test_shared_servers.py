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
        self.assertTrue(all(x["shared"] for x in got))
        self.assertNotIn("shared", c["servers"][0])  # the list itself is not touched

    def test_subscription_is_fetched_once(self):
        c = cfg([dict(SUB)], ("A", [{"type": "server", "name": "Провайдер"}]),
                ("B", [{"type": "server", "name": "Провайдер"}]), ("C", [dict(SUB)]))
        subs = core.section_subscriptions(c)
        self.assertEqual([k for k, _ in subs], [":servers/Провайдер"])  # C's identical copy is the same server
        self.assertNotIn("shared", subs[0][1])

    def test_unused_shared_server_is_not_fetched(self):
        self.assertEqual(core.section_subscriptions(cfg([dict(SUB)], ("A", [dict(NL)]))), [])

    def test_key_cannot_meet_a_section_key(self):
        self.assertNotEqual(generator.subscription_key("servers", "x"), generator.subscription_key("A", "x", True))


class MoveToList(unittest.TestCase):
    """A section's own server (an older config) moves to the shared list on load."""
    def test_own_server_becomes_a_reference(self):
        c = cfg([], ("A", [dict(NL)]))
        self.assertEqual(c["sections"][0]["connections"], [{"type": "server", "name": "NL"}])
        self.assertEqual([x["name"] for x in c["servers"]], ["NL"])

    def test_the_same_server_in_two_sections_is_kept_once(self):
        c = cfg([], ("A", [dict(NL)]), ("B", [dict(NL)]))
        self.assertEqual(len(c["servers"]), 1)
        self.assertEqual(c["sections"][1]["connections"], [{"type": "server", "name": "NL"}])

    def test_another_server_with_a_taken_name_is_renamed(self):
        other = dict(NL, link="trojan://pw@nl2.example:443?security=tls#NL")
        c = normalize({"version": 3, "sections": [
            {"name": "A", "action": "connection", "destinations": "a.example", "connections": [dict(NL)]},
            {"name": "B", "action": "connection", "destinations": "b.example",
             "connections": [other, dict(NL, name="DE", link="trojan://pw@de.example:443?security=tls#DE")],
             "urltest": {"enabled": True, "filter": {"mode": "only", "include": ["NL"]}},
             "fallback": {"enabled": False, "groups": [{"mode": "except", "exclude": ["NL", "DE"]}]}}]})
        self.assertEqual([x["name"] for x in c["servers"]], ["NL", "NL (B)", "DE"])
        b = c["sections"][1]
        self.assertEqual([x["name"] for x in b["connections"]], ["NL (B)", "DE"])
        self.assertEqual(b["urltest"]["filter"]["include"], ["NL (B)"])
        self.assertEqual(b["fallback"]["groups"][0]["exclude"], ["NL (B)", "DE"])
        self.assertEqual(normalize(c), c)  # once moved, nothing moves again

    def test_cached_list_follows_the_move(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        old_subs = core.P.subs
        core.P.subs = d
        self.addCleanup(setattr, core.P, "subs", old_subs)
        sub = dict(SUB)
        with open(core.sub_path("A/Провайдер"), "w") as f:
            f.write("trojan://pw@de.example:443#DE\n")
        with open(core._source_path("A/Провайдер"), "w") as f:
            f.write(core.source_fingerprint(dict(sub, user_agent="Happ")) + "\n")
        c = cfg([], ("A", [sub]))
        info = core.subscription_info(c)
        self.assertEqual(info[":servers/Провайдер"]["nodes"], 1)


class UnusedSubscription(unittest.TestCase):
    """A subscription in «Серверы» that no section picked yet: downloaded only when asked."""
    def setUp(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        old_subs = core.P.subs
        core.P.subs = d
        self.addCleanup(setattr, core.P, "subs", old_subs)
        self.cfg = cfg([dict(SUB)], ("A", [dict(NL)]))
        self.calls = []

    def fetch(self, conn):
        self.calls.append(conn["url"])
        return "trojan://pw@de.example:443#DE\n"

    def test_schedule_skips_it_the_button_fetches_it(self):
        core.refresh_subscriptions(self.cfg, fetch=self.fetch)
        self.assertEqual(self.calls, [])
        _, warnings, changed = core.refresh_subscriptions(self.cfg, True, only=":servers/Провайдер", fetch=self.fetch)
        self.assertEqual((self.calls, warnings, changed), (["https://sub.example/x"], [], True))
        self.assertEqual(core.subscription_info(self.cfg)[":servers/Провайдер"]["nodes"], 1)
        self.assertNotIn(":servers/Провайдер", dict(core.section_subscriptions(self.cfg)))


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
