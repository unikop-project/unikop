"""0.5.2: «REALITY для новых серверов» — the key share servers on Xray 26.9+ require, turned on for a
link or a subscription. Only sing-box-extended has the option (and reads it from an xhttp link too)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unikop import i18n, links  # noqa: E402
from unikop.generator import generate_all, subscription_key, subscription_nodes  # noqa: E402
from unikop.model import ModelError, normalize  # noqa: E402
from tests.test_tunnels import keys_for  # noqa: E402

U = "11111111-2222-4333-8444-555555555555"
K = "VBLTFurPATdgnowsUgJCSRUPVRoNABSz8_is59-Usjs"
TCP = "vless://%s@de.example:443?type=tcp&security=reality&pbk=%s&sid=0123abcd&sni=example.com&flow=xtls-rprx-vision#de" % (U, K)
XH = "vless://%s@fi.example:443?type=xhttp&path=%%2Fx&security=reality&pbk=%s&sid=0123abcd&sni=example.com#fi" % (U, K)
TLS = "vless://%s@nl.example:443?type=ws&security=tls&sni=example.com#nl" % U
XH_TLS = "vless://%s@us.example:443?type=xhttp&path=%%2Fx&security=tls&sni=example.com#us" % U
PARAM = "support-x25519mlkem768=true"


def cfg(core_name, on=True):
    conns = [{"type": "link", "name": n, "link": link} for n, link in (("de", TCP), ("fi", XH), ("nl", TLS), ("us", XH_TLS))]
    conns.append({"type": "subscription", "name": "sub", "url": "https://sub.example/x"})
    for c in conns:
        if on:
            c["reality_pq"] = True
    return {"version": 2, "core": core_name, "entries": [{"id": "main", "port": 51821}], "settings": {},
            "sections": [{"name": "x", "destinations": "a.com", "connections": conns}]}


def build(core_name, on=True):
    c = cfg(core_name, on)
    subs = {subscription_key("x", "sub", True):  # normalize() moves a section's servers to the shared list
             [TCP.replace("#de", "#s-de"), XH.replace("#fi", "#s-fi"), TLS.replace("#nl", "#s-nl")]}
    sb, warnings, items = generate_all(c, keys_for(c), subs)
    return {o["tag"]: o for o in sb["outbounds"]}, warnings, dict((tag, payload) for tag, _, payload in items)


def pq(ob):
    return ob["tls"].get("reality", {}).get("support_x25519mlkem768")


class Extended(unittest.TestCase):
    def test_reality_outbounds_get_the_key_share(self):
        obs, warnings, items = build("extended")
        for tag in ("x/de", "x/s-de"):
            self.assertIs(pq(obs[tag]), True, tag)
        for tag in ("x/nl", "x/s-nl"):  # TLS without REALITY: nothing is added, not even an empty block
            self.assertNotIn("reality", obs[tag]["tls"], tag)
        self.assertEqual(items, {})
        self.assertFalse([w for w in warnings if "REALITY" in w])

    def test_xhttp_link_says_so_to_the_cores_parser(self):
        obs, _, _ = build("extended")
        for tag in ("x/fi", "x/s-fi"):
            self.assertEqual(obs[tag]["type"], "parser")
            self.assertEqual(obs[tag]["link"].count(PARAM), 1, tag)
            self.assertLess(obs[tag]["link"].index(PARAM), obs[tag]["link"].index("#"))  # in the query, not the name
        self.assertNotIn("x25519mlkem768", obs["x/us"]["link"])  # TLS + xhttp: not a REALITY link

    def test_off_by_default(self):
        obs, _, _ = build("extended", on=False)
        for tag in ("x/de", "x/s-de"):
            self.assertIsNone(pq(obs[tag]), tag)
        for tag in ("x/fi", "x/s-fi"):
            self.assertNotIn("x25519mlkem768", obs[tag]["link"])

    def test_the_patch_of_a_subscription_has_the_last_word(self):
        conn = {"name": "sub", "reality_pq": True, "patch": {"tls": {"reality": {"support_x25519mlkem768": False}}}}
        (_, _, ob), = subscription_nodes(conn, [TCP], [], "extended")
        self.assertIs(pq(ob), False)

    def test_a_link_that_already_says_keeps_its_own_word(self):
        for name in ("support-x25519mlkem768", "support_x25519mlkem768"):
            link = links.check_forkop_link(XH.replace("#fi", "&%s=false#fi" % name))
            self.assertEqual(links.reality_pq_link(link), link)
        self.assertEqual(links.reality_pq_link("ss://YWVzLTEyOC1nY206cHc@h.example:8388#s"), "ss://YWVzLTEyOC1nY206cHc@h.example:8388#s")

    def test_the_parsed_outbound_is_not_changed_in_place(self):
        from unikop.generator import reality_pq_outbound
        _, ob = links.parse_link(TCP, core="extended")
        self.assertIsNot(reality_pq_outbound(ob), ob)
        self.assertIsNone(pq(ob))


class Fingerprints(unittest.TestCase):
    """The option keeps the key share a hello has; ios, edge, android, qq, 360 and random(ized) have none
    (or not always): with the switch on they become chrome. Checked against Xray 26.11.9."""

    def node(self, link, on=True, core="extended"):
        (_, kind, payload), = subscription_nodes(dict({"name": "s"}, **({"reality_pq": True} if on else {})), [link], [], core)
        return payload

    def test_a_hello_without_the_share_becomes_chrome(self):
        for fp in ("ios", "edge", "android", "qq", "360", "random", "randomized"):
            with self.subTest(fp):
                ob = self.node(TCP.replace("#de", "&fp=%s#de" % fp))
                self.assertEqual(ob["tls"]["utls"], {"enabled": True, "fingerprint": "chrome"})
                link = self.node(XH.replace("#fi", "&fp=%s#fi" % fp))
                self.assertIn("&fp=chrome&", link)
                self.assertNotIn("fp=" + fp, link)
                self.assertEqual(link.count("fp="), 1)

    def test_a_hello_with_the_share_stays(self):
        for fp in ("chrome", "firefox", "safari"):
            with self.subTest(fp):
                self.assertEqual(self.node(TCP.replace("#de", "&fp=%s#de" % fp))["tls"]["utls"]["fingerprint"], fp)
                self.assertIn("&fp=%s&" % fp, self.node(XH.replace("#fi", "&fp=%s#fi" % fp)))

    def test_untouched_without_the_switch_and_without_reality(self):
        self.assertEqual(self.node(TCP.replace("#de", "&fp=ios#de"), on=False)["tls"]["utls"]["fingerprint"], "ios")
        self.assertIn("fp=ios", self.node(XH.replace("#fi", "&fp=ios#fi"), on=False))
        self.assertEqual(self.node(TLS.replace("#nl", "&fp=ios#nl"))["tls"]["utls"]["fingerprint"], "ios")
        self.assertIn("fp=ios", self.node(XH_TLS.replace("#us", "&fp=ios#us")))

    def test_a_name_with_fp_in_it_is_not_rewritten(self):
        link = self.node(XH.replace("#fi", "&fp=ios#a?fp=ios&fp=ios"))
        self.assertTrue(link.endswith("#a?fp=ios&fp=ios"), link)

    def test_trojan_with_reality_gets_it_too(self):
        ob = self.node("trojan://pw@tr.example:443?security=reality&pbk=%s&sid=0123abcd&sni=example.com#tr" % K)
        self.assertIs(pq(ob), True)


class XhttpParams(unittest.TestCase):
    """sing-box-extended 2.7.5 refuses the whole config for a link its parser does not like (2.7.4 read
    past these): such a link is refused by name, and in a subscription skipped."""
    BAD = ("&mode=foo", "&extra=null", "&extra=%5B%5D", "&extra=notjson!!", "&extra=%7B%22headers%22%3A%7B%22Host%22%3A%22a.example%22%7D%7D",
           "&extra=%7B%22mode%22%3A%22foo%22%7D", "&mode=stream-one&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22d.example%22%7D%7D",
           "&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22d.example%22%2C%22port%22%3A0%7D%7D",
           "&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22d.example%22%2C%22port%22%3A443%2C%22security%22%3A%22reality%22%7D%7D",
           "&extra=%7B%22downloadSettings%22%3A5%7D", "&extra=%7B%22downloadSettings%22%3Anull%7D",
           "&extra=%7B%22downloadSettings%22%3A%7B%22security%22%3A%22reality%22%2C%22realitySettings%22%3A%7B%22publicKey%22%3A%22k%22%7D%7D%7D", "&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3Anull%7D%7D",
           "&extra=%7B%22downloadSettings%22%3A%7B%22security%22%3A%22foo%22%7D%7D")
    GOOD = ("", "&mode=auto", "&mode=packet-up", "&mode=stream-up", "&mode=stream-one", "&extra=%7B%22xPaddingBytes%22%3A%22100-1000%22%7D",
            "&extra=eyJ4UGFkZGluZ0J5dGVzIjoiMTAwLTEwMDAifQ", "&extra=%7B%22headers%22%3A%7B%22X-A%22%3A%22b%22%7D%7D",
            "&mode=packet-up&extra=%7B%22downloadSettings%22%3A%7B%22address%22%3A%22d.example%22%2C%22port%22%3A443%7D%7D",
            "&extra=%7B%22downloadSettings%22%3A%7B%22security%22%3A%22reality%22%2C%22realitySettings%22%3A%7B%22publicKey%22%3A%22VBLTFurPATdgnowsUgJCSRUPVRoNABSz8_is59-Usjs%22%2C%22fingerprint%22%3A%22chrome%22%7D%7D%7D",
            "&extra=%7B%22downloadSettings%22%3A%7B%22tlsSettings%22%3A%7B%22serverName%22%3A%22d.example%22%7D%7D%7D", "&extra=%7B%22download%22%3Anull%7D")

    def link(self, more):
        return XH.replace("#fi", more + "#fi")

    def test_extended_refuses_what_its_parser_refuses(self):
        for more in self.BAD:
            with self.subTest(more), self.assertRaises(links.LinkError):
                links.check_forkop_link(self.link(more), core="extended")

    def test_extended_takes_the_rest(self):
        for more in self.GOOD:
            with self.subTest(more):
                links.check_forkop_link(self.link(more), core="extended")

    def test_the_sidecar_is_not_held_to_it(self):
        # sing-box-forkop reads past them: a server that works there is not taken away
        for core_name in (None, "sing-box", "forkop"):
            for more in self.BAD:
                with self.subTest(core=core_name, more=more):
                    links.check_forkop_link(self.link(more), core=core_name)

    def test_one_bad_server_of_a_subscription_is_skipped_not_fatal(self):
        warnings = []
        nodes = subscription_nodes({"name": "sub"}, [self.link("&mode=foo"), TCP, XH], warnings, "extended")
        self.assertEqual([n for n, _, _ in nodes], ["de", "fi"])
        self.assertEqual(len(warnings), 1)
        self.assertIn("mode=foo", warnings[0])

    def test_a_link_of_its_own_is_refused_by_name(self):
        from unikop.generator import ConfigError
        c = cfg("extended", on=False)
        c["sections"][0]["connections"] = [{"type": "link", "name": "плохой", "link": self.link("&mode=foo")}]
        with self.assertRaises(ConfigError) as e:
            generate_all(c, keys_for(c))
        self.assertIn("плохой", str(e.exception))


class OtherCores(unittest.TestCase):
    def test_official_sing_box_gets_no_unknown_field_and_a_warning(self):
        # sing-box 1.13 refuses the whole config for a field it does not know
        obs, warnings, items = build("sing-box")
        for tag in ("x/de", "x/s-de"):
            self.assertIsNone(pq(obs[tag]), tag)
        told = [w for w in warnings if "REALITY для новых серверов" in w]
        self.assertEqual(len(told), 2, warnings)  # the link and the subscription, once each
        self.assertTrue(any(w.startswith("сервер «de»:") for w in told), told)
        self.assertTrue(any(w.startswith("sub:") for w in told), told)
        # xhttp goes to sing-box-forkop, which always sends the share: its link stays as it is
        self.assertFalse([link for link in items.values() if "x25519mlkem768" in link])

    def test_official_sing_box_without_reality_servers_is_not_warned(self):
        warnings = []
        subscription_nodes({"name": "sub", "reality_pq": True}, [TLS, XH], warnings, "sing-box")
        self.assertEqual(warnings, [])

    def test_a_shared_server_is_named_once_not_per_section(self):
        c = cfg("sing-box")
        servers = c["sections"][0].pop("connections")
        c["servers"] = [s for s in servers if s["name"] in ("de", "sub")]
        c["sections"] = [{"name": n, "destinations": d, "connections": [{"type": "server", "name": "de"}, {"type": "server", "name": "sub"}]}
                         for n, d in (("x", "a.com"), ("y", "b.com"), ("z", "c.com"))]
        _, warnings, _ = generate_all(c, keys_for(c), {subscription_key("x", "sub", True): [TCP.replace("#de", "#s-de")]})
        told = [w for w in warnings if "REALITY для новых серверов" in w]
        self.assertEqual(len(told), 2, told)

    def test_a_patch_that_takes_reality_away_is_not_warned_about(self):
        warnings = []
        subscription_nodes({"name": "sub", "reality_pq": True, "patch": {"tls": {"reality": None}}}, [TCP], warnings, "sing-box")
        self.assertEqual(warnings, [])

    def test_forkop_always_sends_it(self):
        obs, warnings, _ = build("forkop")
        self.assertIsNone(pq(obs["x/de"]))
        self.assertNotIn("x25519mlkem768", obs["x/fi"]["link"])
        self.assertFalse([w for w in warnings if "REALITY" in w])


class Model(unittest.TestCase):
    def one(self, **conn):
        c = cfg("extended", on=False)
        c["sections"][0]["connections"] = [dict({"type": "link", "name": "de", "link": TCP}, **conn)]
        return normalize(c)["servers"][0]  # a section's own server moves to the shared list

    def test_yes_stays_no_goes(self):
        self.assertIs(self.one(reality_pq=True)["reality_pq"], True)
        self.assertNotIn("reality_pq", self.one(reality_pq=False))
        self.assertNotIn("reality_pq", self.one())

    def test_not_a_yes_or_no_is_refused(self):
        for bad in ("yes", 1, {"on": True}):
            with self.assertRaises(ModelError, msg=repr(bad)):
                self.one(reality_pq=bad)

    def test_the_refusal_names_the_key(self):
        with self.assertRaises(ModelError) as e:
            self.one(reality_pq="yes")
        self.assertIn("reality_pq", str(e.exception))

    def test_an_explicit_no_is_the_same_server(self):
        # two sections with the same server, one says "reality_pq": false: one shared server, not two
        c = cfg("extended", on=False)
        de = {"type": "link", "name": "de", "link": TCP}
        c["sections"] = [{"name": "x", "destinations": "a.com", "connections": [dict(de)]},
                         {"name": "y", "destinations": "b.com", "connections": [dict(de, reality_pq=False)]}]
        self.assertEqual([s["name"] for s in normalize(c)["servers"]], ["de"])

    def test_the_diagnostic_archive_shows_it(self):
        from unikop import diag
        self.assertIs(diag._connection({"type": "link", "name": "de", "link": TCP, "reality_pq": True})["reality_pq"], True)

    def test_only_links_and_subscriptions_carry_it(self):
        ob = {"type": "socks", "server": "h.example", "server_port": 1080}
        self.assertNotIn("reality_pq", self.one(type="json", outbound=ob, reality_pq=True))


class SomeServers(unittest.TestCase):
    """0.5.3: «REALITY для новых серверов» for some servers of a subscription — one list can hold servers on new
    Xray, which need the key share, and on old Xray, which stop answering with it."""
    LINKS = [TCP.replace("#de", "#new"), TCP.replace("#de", "#old"), XH.replace("#fi", "#old-xh")]

    def nodes(self, f, core="extended", **conn):
        out = subscription_nodes(dict({"name": "sub", "reality_pq": True, "reality_pq_filter": f}, **conn),
                                 self.LINKS, [], core)
        return {name: payload for name, _, payload in out}

    def on(self, payload):
        return PARAM in payload if isinstance(payload, str) else pq(payload) is True  # xhttp: a link for the parser

    def test_all_but(self):
        got = self.nodes({"mode": "except", "exclude": ["old"], "exclude_regex": "-xh$"})
        self.assertEqual({n: self.on(p) for n, p in got.items()}, {"new": True, "old": False, "old-xh": False})

    def test_only(self):
        got = self.nodes({"mode": "only", "include": ["new"]})
        self.assertEqual({n: self.on(p) for n, p in got.items()}, {"new": True, "old": False, "old-xh": False})

    def test_case_blind_pattern_as_in_go(self):
        got = self.nodes({"mode": "only", "include_regex": "(?i)^NEW$"})
        self.assertEqual({n: self.on(p) for n, p in got.items()}, {"new": True, "old": False, "old-xh": False})

    def test_names_after_prefix_as_the_tiles_show_them(self):
        got = self.nodes({"mode": "except", "exclude": ["DE old"]}, prefix="DE ")
        self.assertEqual({n: self.on(p) for n, p in got.items()}, {"DE new": True, "DE old": False, "DE old-xh": True})

    def test_no_filter_is_all(self):
        got = self.nodes(None)
        self.assertTrue(all(self.on(p) for p in got.values()))

    def test_switch_off_the_filter_does_nothing(self):
        got = self.nodes({"mode": "only", "include": ["new"]}, reality_pq=False)
        self.assertFalse(any(self.on(p) for p in got.values()))

    def test_the_official_core_is_warned_only_for_servers_it_is_for(self):
        warnings = []
        subscription_nodes({"name": "sub", "reality_pq": True, "reality_pq_filter": {"mode": "only", "include": ["x"]}},
                           self.LINKS[:2], warnings, "sing-box")
        self.assertFalse([w for w in warnings if "REALITY" in w])

    def sub(self, **conn):
        c = cfg("extended", on=False)
        c["sections"][0]["connections"] = [dict({"type": "subscription", "name": "sub", "url": "https://sub.example/x"}, **conn)]
        return normalize(c)["servers"][0]

    def test_model_keeps_it_only_where_it_means_something(self):
        f = {"mode": "except", "exclude": ["old"]}
        self.assertEqual(self.sub(reality_pq=True, reality_pq_filter=f)["reality_pq_filter"], f)
        self.assertNotIn("reality_pq_filter", self.sub(reality_pq=True, reality_pq_filter={"mode": "all"}))
        self.assertNotIn("reality_pq_filter", self.sub(reality_pq_filter=f))  # the switch is off
        link = self.sub(type="link", link=TCP, reality_pq=True, reality_pq_filter=f)
        self.assertNotIn("reality_pq_filter", link)

    def test_model_refuses_a_bad_filter(self):
        for bad in ({"mode": "some"}, {"mode": "only", "include_regex": "("}, ["old"]):
            with self.assertRaises(ModelError, msg=repr(bad)) as e:
                self.sub(reality_pq=True, reality_pq_filter=bad)
            self.assertIn("REALITY", str(e.exception))

    # review of 0.5.3
    def test_servers_that_share_a_name_are_told_apart_as_the_tiles_do(self):
        links = [TCP.replace("#de", "#DE"), TCP.replace("#de", "#DE"), TCP.replace("#de", "#DE")]
        run = lambda f: [self.on(p) for _, _, p in subscription_nodes(
            {"name": "sub", "reality_pq": True, "reality_pq_filter": f}, links, [], "extended")]
        self.assertEqual(run({"mode": "except", "exclude": ["DE #2"]}), [True, False, True])
        self.assertEqual(run({"mode": "except", "exclude": ["DE"]}), [False, False, False])
        self.assertEqual(run({"mode": "only", "include": ["DE #3"]}), [False, False, True])
        self.assertEqual(run({"mode": "only", "include": ["DE"]}), [True, True, True])

    def test_a_pattern_left_with_the_switch_off_is_not_compiled(self):
        conn = {"name": "sub", "reality_pq": False, "reality_pq_filter": {"mode": "except", "exclude_regex": "("}}
        self.assertEqual(len(subscription_nodes(conn, self.LINKS, [], "extended")), 3)
        self.assertNotIn("reality_pq_filter", self.sub(reality_pq_filter={"mode": "only", "include_regex": "("}))

    def test_a_filter_that_says_nothing_is_the_same_server(self):
        sub = {"type": "subscription", "name": "sub", "url": "https://sub.example/x"}
        for first, second in ((sub, dict(sub, reality_pq_filter={"mode": "except", "exclude": ["a"]})),  # switch off
                              (dict(sub, reality_pq=True), dict(sub, reality_pq=True, reality_pq_filter={"mode": "all"}))):
            c = cfg("extended", on=False)
            c["sections"] = [{"name": "x", "destinations": "a.com", "connections": [dict(first)]},
                             {"name": "y", "destinations": "b.com", "connections": [dict(second)]}]
            self.assertEqual([s["name"] for s in normalize(c)["servers"]], ["sub"], second)

    def test_the_preview_names_a_bad_pattern_from_the_cache_too(self):
        import tempfile
        from unikop import core
        with tempfile.TemporaryDirectory() as tmp:
            core.set_root(tmp)
            os.makedirs(os.path.dirname(core.sub_path("k")), exist_ok=True)
            with open(core.sub_path("k"), "w") as f:
                f.write("\n".join(self.LINKS))
            conn = {"type": "subscription", "name": "sub", "url": "https://sub.example/x", "reality_pq": True,
                    "reality_pq_filter": {"mode": "except", "exclude_regex": "("}}
            with self.assertRaises(core.UnikopError) as e:
                core.preview_subscription(conn, "k")
            self.assertIn("REALITY", str(e.exception))
            conn["reality_pq_filter"]["exclude_regex"] = "old"
            self.assertEqual(core.preview_subscription(conn, "k")["nodes"], 3)

    def test_the_diagnostic_archive_shows_it(self):
        from unikop import diag
        f = {"mode": "except", "exclude": ["old"]}
        self.assertEqual(diag._connection({"type": "subscription", "name": "s", "reality_pq": True, "reality_pq_filter": f})["reality_pq_filter"], f)


class English(unittest.TestCase):
    def test_messages_are_translated(self):
        i18n.set_language("en")
        try:
            warnings = []
            subscription_nodes({"name": "sub", "reality_pq": True}, [TCP], warnings, "sing-box")
            self.assertRegex(warnings[0], r'^sub: "REALITY for new servers"')
            with self.assertRaises(ModelError) as e:
                Model().one(reality_pq="yes")
            self.assertNotRegex(str(e.exception), "[А-Яа-я]")
        finally:
            i18n.set_language("ru")


if __name__ == "__main__":
    unittest.main()


class RunningCore(unittest.TestCase):
    """0.5.3: the config is built for the core bin/core points at, not for what config.json says (or omits)."""

    def setUp(self):
        import json
        import tempfile
        from unikop import core
        self.core, self.tmp = core, tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.bin)
        c = cfg("extended")
        del c["core"]  # written before the key existed, or kept over a reinstall
        with open(core.P.config, "w") as f:
            json.dump(c, f)

    def tearDown(self):
        self.tmp.cleanup()

    def test_extended_on_disk_wins_over_a_missing_key(self):
        self.core.select_core_link("extended")
        c = self.core.load_config()
        self.assertEqual(c["core"], "extended")
        sb, warnings, _ = generate_all(c, keys_for(c), {})
        obs = {o["tag"]: o for o in sb["outbounds"]}
        self.assertIs(pq(obs["x/de"]), True)
        self.assertFalse([w for w in warnings if "REALITY" in w])

    def test_and_over_a_stale_one(self):
        self.core.select_core_link("sing-box")
        self.assertEqual(self.core.load_config()["core"], "sing-box")

    def test_no_link_keeps_the_file(self):
        self.assertNotIn("core", self.core.load_config())
