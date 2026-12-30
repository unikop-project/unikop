"""Config model v2 (Forkop-style sections) and the generator built on it."""
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

from unikop import wgkeys  # noqa: E402
from unikop.generator import ConfigError, generate, generate_all, list_key, rule_set_key, wanted_rule_sets  # noqa: E402
from unikop.model import (ModelError, migrate_v1, name_filter, normalize, parse_destinations, parse_hosts,  # noqa: E402
                       parse_ports, parse_rename)


def example():
    with open(os.path.join(REPO, "examples", "config.example.json"), encoding="utf-8") as f:
        return json.load(f)


def keys_for(cfg):
    out = {}
    for e in cfg["entries"]:
        sp, spub = wgkeys.keypair()
        cp, cpub = wgkeys.keypair()
        out[e["id"]] = {"server_private": sp, "server_public": spub, "client_private": cp, "client_public": cpub}
    return out


_P, _ = wgkeys.keypair()
_, _PUB = wgkeys.keypair()
WG_CONF = ("[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = %s\n"
           "Endpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\n") % (_P, _PUB)

SUB = ["trojan://pw@a.example:443#🇩🇪 Германия",
       "trojan://pw@b.example:443#🇷🇺 Россия",
       "trojan://pw@c.example:443#🇩🇪 Германия",
       "vless://00000000-0000-4000-8000-000000000000@x.example:443?security=reality&type=xhttp&sni=www.example.com&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8#Финляндия XH"]


class Fields(unittest.TestCase):
    def test_destinations(self):
        d = parse_destinations("example.com\n.ru\nfull:API.x.com  # точный\nkeyword:google\n"
                               "regex:^ads\\..*\\.com$\n1.1.1.1\n149.154.160.0/20\n2001:67c:4e8::/48\n// коммент\n.рф")
        self.assertEqual(d["domain_suffix"], ["example.com", "ru", "xn--p1ai"])
        self.assertEqual(d["domain"], ["api.x.com"])
        self.assertEqual(d["domain_keyword"], ["google"])
        self.assertEqual(d["domain_regex"], ["^ads\\..*\\.com$"])
        self.assertEqual(d["ip_cidr"], ["1.1.1.1/32", "149.154.160.0/20", "2001:67c:4e8::/48"])
        for bad in ("exa mple.com", "regex:([", "full:"):
            with self.subTest(bad), self.assertRaises(ModelError):
                parse_destinations(bad)

    def test_ports_hosts_rename_filter(self):
        self.assertEqual(parse_ports("443, 50000-65535 8443"), ([443, 8443], ["50000:65535"]))
        with self.assertRaises(ModelError):
            parse_ports("70000")
        self.assertEqual(parse_hosts("192.168.1.20 nas.home media.home\n10.8.0.1 vpn.corp"),
                         {"nas.home": ["192.168.1.20"], "media.home": ["192.168.1.20"], "vpn.corp": ["10.8.0.1"]})
        rules = parse_rename("^HK-(.*)$ => Гонконг $1\n🇩🇪 => DE\n\\s*\\[Premium\\]$ =>")
        name = "HK-01 [Premium]"
        for rx, repl in rules:
            name = rx.sub(repl, name)
        self.assertEqual(name, "Гонконг 01")
        keep = name_filter({"mode": "only", "include": ["A"], "include_regex": "(?i)^de", "exclude_regex": "slow"})
        self.assertEqual([n for n in ["A", "DE 1", "de slow", "FR"] if keep(n)], ["A", "DE 1"])
        self.assertTrue(name_filter(None)("anything"))


class Normalize(unittest.TestCase):
    def test_defaults_and_errors(self):
        cfg = normalize({"version": 2, "sections": [{"name": "A", "lists": ["youtube"]}]})
        self.assertEqual(cfg["sections"][0]["action"], "connection")
        self.assertEqual(cfg["settings"]["on_failure"], "direct")
        self.assertEqual(cfg["settings"]["dns_servers"], [])
        bad = [
            {"sections": [{"name": "A"}, {"name": "A"}]},
            {"sections": [{"name": "A/B"}]},
            {"sections": [{"name": "A", "action": "dns"}]},
            {"sections": [{"name": "A", "lists": ["nope"]}]},
            {"sections": [{"name": "A", "lists": ["ru_blocked_all", "youtube"]}]},
            {"sections": [{"name": "A", "rule_sets": [{"url": "http://x"}]}]},
            {"sections": [{"name": "A", "connections": [{"type": "link", "name": "x/y", "link": "x"}]}]},
            {"sections": [{"name": "A", "connections": [{"type": "subscription", "name": "s", "url": "ftp://x"}]}]},
            {"settings": {"dns_detour_section": "nope"}, "sections": []},
            {"settings": {"bootstrap_dns": ["dns.google"]}, "sections": []},
            {"sections": [{"name": "A", "color": 0}]},
            {"sections": [{"name": "A", "color": 9}]},
            {"sections": [{"name": "A", "color": "3"}]},
            {"sections": [{"name": "A", "color": True}]},
        ]
        for cfg in bad:
            with self.subTest(cfg), self.assertRaises(ModelError):
                normalize(dict(cfg, version=2))

    def test_section_color_is_kept(self):
        # 0.4.6: the panel writes a colour per section; it passes through as it is
        cfg = normalize({"version": 2, "sections": [{"name": "A", "color": 5}, {"name": "B"}]})
        self.assertEqual(cfg["sections"][0]["color"], 5)
        self.assertNotIn("color", cfg["sections"][1])

    def test_ru_blocked_parts_message(self):
        with self.assertRaises(ModelError) as ctx:
            normalize({"version": 2, "sections": [{"name": "A", "lists": ["ru_blocked_rkn", "youtube", "telegram"]}]})
        self.assertIn("YouTube", str(ctx.exception))
        self.assertIn("Telegram", str(ctx.exception))


class MigrateV1(unittest.TestCase):
    V1 = {
        "entries": [{"id": "main", "port": 51821}],
        "connections": [{"tag": "nl", "link": "trojan://pw@nl.example:443#NL"},
                        {"tag": "home", "wg_conf": WG_CONF}],
        "subscriptions": [{"tag": "prov", "url": "https://s.example/x", "user_agent": "Happ/2.0", "update_hours": 12}],
        "groups": [{"tag": "auto", "type": "urltest", "members": ["nl", "prov/*"], "tolerance": 80}],
        "rule_sets": [{"tag": "ru", "url": "https://x.example/ru.srs"}],
        "sections": [
            {"name": "Реклама", "domain_suffix": ["doubleclick.net"], "outbound": "block"},
            {"name": "Заблок", "rule_sets": ["ru"], "domain_suffix": ["youtube.com"], "domain": ["a.b"],
             "ip_cidr": ["1.2.3.0/24"], "port": [443], "port_range": ["5000:6000"], "outbound": "auto"},
            {"name": "ТВ", "entries": ["main"], "match_all": True, "outbound": "nl"},
        ],
        "final": "home",
        "dns": {"server": "https://1.1.1.1/dns-query"},
        "on_failure": "block",
    }

    def test_migration(self):
        v2 = migrate_v1(self.V1)
        s = {x["name"]: x for x in v2["sections"]}
        self.assertEqual(s["Реклама"]["action"], "block")
        z = s["Заблок"]
        self.assertEqual([c["name"] for c in z["connections"]], ["nl", "prov"])
        self.assertEqual(z["connections"][1]["update_interval"], "12h")
        self.assertEqual(z["urltest"]["tolerance"], 80)
        self.assertEqual(z["destinations"], "youtube.com\nfull:a.b\n1.2.3.0/24")
        self.assertEqual(z["rule_sets"], [{"url": "https://x.example/ru.srs", "with_ips": True}])
        self.assertEqual(z["ports"], "443, 5000-6000")
        self.assertTrue(s["ТВ"]["all_traffic"])
        self.assertEqual(s["Остальное"]["connections"][0]["type"], "wireguard")
        self.assertEqual(v2["settings"]["dns_servers"], ["https://1.1.1.1/dns-query"])
        self.assertEqual(v2["settings"]["on_failure"], "block")
        normalize(v2)  # migrated config is valid


class Generate(unittest.TestCase):
    def setUp(self):
        self.cfg = example()
        self.keys = keys_for(self.cfg)
        self.subs = {":servers/Провайдер": SUB}
        self.files = {k: "/d/rs/%s.srs" % k for k, _, _, _ in wanted_rule_sets(normalize(self.cfg))}

    def gen(self, cfg=None, files=None):
        cfg = cfg or self.cfg
        return generate_all(cfg, keys_for(cfg) if cfg is not self.cfg else self.keys, self.subs, "s",
                            rule_set_files=self.files if files is None else files)

    def test_wanted_rule_sets(self):
        w = wanted_rule_sets(normalize(self.cfg))
        self.assertEqual([k for k, _, _, _ in w], ["list-ads", "list-ru_only", "list-ru_blocked_all"])
        self.assertTrue(w[0][1].endswith("/releases/latest/download/ads.srs"))
        self.assertTrue(w[2][1].endswith("/ru-blocked-all.srs"))

    def test_rules_in_forkop_order(self):
        sb, warnings, items = self.gen()
        guard, rules = sb["route"]["rules"][:2], sb["route"]["rules"][2:]
        self.assertEqual(guard[0], {"inbound": ["in-main", "in-tv", "speed-in", "bot-in"], "invert": True, "action": "reject"})
        self.assertIn("127.0.0.0/8", guard[1]["ip_cidr"])
        self.assertEqual(rules[0], {"action": "sniff"})
        self.assertEqual(rules[1]["action"], "hijack-dns")
        self.assertEqual(rules[2], {"source_ip_cidr": ["192.168.0.250/32"], "action": "route", "outbound": "direct"})
        # 0.5.0: «Замерить скорость»: its proxy goes out only through its own selector
        self.assertEqual(rules.pop(3), {"inbound": ["speed-in"], "action": "route", "outbound": "speedtest"})
        speed = [o for o in sb["outbounds"] if o["tag"] == "speedtest"][0]
        self.assertEqual((speed["type"], speed["default"], speed["outbounds"][0]), ("selector", "direct", "direct"))
        # 0.6.0: the Telegram bot's own way out: the same servers, a selector of its own
        self.assertEqual(rules.pop(3), {"inbound": ["bot-in"], "action": "route", "outbound": "unikop-bot"})
        self.assertEqual([o for o in sb["outbounds"] if o["tag"] == "unikop-bot"][0], dict(speed, tag="unikop-bot"))
        self.assertTrue(all(t in speed["outbounds"] for t in ("Заблокированное/NL", "Заблокированное/DE")), speed["outbounds"])
        self.assertFalse([t for t in speed["outbounds"] if t.startswith(("ut:", "fo:", "s:"))])
        # 0.4.7: «Всё напрямую» (the core's Clash mode) before every section
        self.assertEqual(rules[3], {"clash_mode": "Direct", "action": "route", "outbound": "direct"})
        self.assertEqual(rules[4]["ip_is_private"], True)
        self.assertEqual(rules[5], {"protocol": "bittorrent", "action": "route", "outbound": "direct"})
        ads, ru_own, ru_list, blocked_own, blocked_list, tv = rules[6:12]
        self.assertEqual(ads, {"rule_set": ["list-ads"], "action": "reject"})
        # own domains and rule sets are separate rules, as in Forkop
        self.assertEqual(ru_own, {"domain_suffix": ["ru", "xn--p1ai"], "action": "route", "outbound": "direct"})
        self.assertEqual(ru_list, {"rule_set": ["list-ru_only"], "action": "route", "outbound": "direct"})
        self.assertEqual(blocked_own["domain_suffix"], ["example.org"])
        self.assertEqual(blocked_own["domain_keyword"], ["openai"])
        self.assertNotIn("rule_set", blocked_own)
        self.assertEqual(blocked_list, {"rule_set": ["list-ru_blocked_all"], "action": "route",
                                        "outbound": "fo:ut:Заблокированное"})
        self.assertEqual(blocked_own["outbound"], "fo:ut:Заблокированное")
        self.assertEqual(tv, {"source_ip_cidr": ["192.168.0.60/32"], "action": "route", "outbound": "fo:ТВ/NL (ТВ)"})
        self.assertEqual(sb["route"]["final"], "direct")
        self.assertEqual(warnings, [])

    def test_section_members_subscription_and_urltest(self):
        sb, _, items = self.gen()
        obs = {o["tag"]: o for o in sb["outbounds"]}
        ut = obs["ut:Заблокированное"]
        self.assertEqual(ut["outbounds"], ["Заблокированное/NL", "Заблокированное/DE",
                                           "Заблокированное/🇩🇪 Германия", "Заблокированное/🇩🇪 Германия #2",
                                           "Заблокированное/Финляндия XH"])
        self.assertEqual((ut["tolerance"], ut["idle_timeout"]), (80, "30m"))
        self.assertNotIn("Заблокированное/P 🇷🇺 Россия", obs)  # filter except /russia/
        xh = obs["Заблокированное/Финляндия XH"]
        self.assertEqual((xh["type"], xh["server_port"]), ("socks", 52080))
        self.assertEqual([(t, k) for t, k, _ in items], [("Заблокированное/Финляндия XH", "link")])
        fo = obs["fo:ut:Заблокированное"]
        self.assertEqual(fo["outbounds"], ["ut:Заблокированное", "direct"])

    def test_subscription_rename_and_patch(self):
        cfg = example()
        sub = cfg["sections"][2]["connections"][2]
        sub["rename"] = "🇩🇪 Германия => DE"
        sub["prefix"] = ""
        sub["patch"] = {"tls": {"utls": {"enabled": True, "fingerprint": "firefox"}}, "multiplex": None}
        sb, _, _ = self.gen(cfg)
        obs = {o["tag"]: o for o in sb["outbounds"]}
        de = obs["Заблокированное/DE #2"]  # «DE» is taken by the link of the same name
        self.assertEqual(de["tls"]["utls"], {"enabled": True, "fingerprint": "firefox"})
        self.assertNotIn("multiplex", de)

    def test_several_members_without_groups_make_a_selector(self):
        cfg = example()
        cfg["sections"][2]["urltest"]["enabled"] = False
        sb, _, _ = self.gen(cfg)
        sel = next(o for o in sb["outbounds"] if o["tag"] == "s:Заблокированное")
        self.assertEqual((sel["type"], sel["default"]), ("selector", "Заблокированное/NL"))

    def test_fallback_groups(self):
        cfg = example()
        cfg["sections"][2]["fallback"] = {"enabled": True, "groups": [
            {"name": "Свои", "mode": "only", "include": ["NL"]},
            {"name": "Подписка", "mode": "rest", "urltest": True},
            {"name": "Без VPN", "mode": "direct"}]}
        sb, _, _ = self.gen(cfg)
        fb = next(o for o in sb["outbounds"] if o["tag"] == "fb:Заблокированное")
        # 0.8.5: the fastest of the group «Подписка», not of the section: NL above it is not in it
        self.assertEqual(fb["outbounds"][:3], ["Заблокированное/NL", "ut:Заблокированное/Подписка", "Заблокированное/DE"])
        self.assertEqual(fb["outbounds"][-1], "direct")
        ut = [o for o in sb["outbounds"] if o["type"] == "urltest" and o["tag"].startswith("ut:Заблокированное")]
        self.assertEqual([o["tag"] for o in ut], ["ut:Заблокированное/Подписка"])
        self.assertEqual(ut[0]["outbounds"][0], "Заблокированное/DE")
        self.assertGreater(len(ut[0]["outbounds"]), 1)
        self.assertNotIn("Заблокированное/NL", ut[0]["outbounds"])
        rule = next(r for r in sb["route"]["rules"] if r.get("rule_set") == ["list-ru_blocked_all"])
        self.assertEqual(rule["outbound"], "fo:fb:Заблокированное")

    def test_devices_narrow_conditions_and_entries(self):
        cfg = example()
        s = cfg["sections"][2]
        s["devices"] = ["192.168.0.30"]
        s["entries"] = ["tv"]
        s["ports"] = "443"
        sb, _, _ = self.gen(cfg)
        own = next(r for r in sb["route"]["rules"] if r.get("domain_keyword") == ["openai"])
        self.assertEqual(own["source_ip_cidr"], ["192.168.0.30/32"])
        self.assertEqual(own["inbound"], ["in-tv"])
        self.assertEqual(own["port"], [443])
        # a rule set next to ports/devices: AND, so the set's own rules cannot widen the section
        listed = next(r for r in sb["route"]["rules"] if r.get("type") == "logical")
        self.assertEqual(listed["mode"], "and")
        self.assertEqual(listed["rules"], [{"rule_set": ["list-ru_blocked_all"]},
                                           {"port": [443], "source_ip_cidr": ["192.168.0.30/32"], "inbound": ["in-tv"]}])
        self.assertEqual(listed["outbound"], "fo:ut:Заблокированное")

    def test_missing_lists_do_not_match_everything(self):
        sb, warnings, _ = self.gen(files={})
        rules = sb["route"]["rules"][2:]  # after the two guard rules
        self.assertFalse(any(r.get("action") == "reject" for r in rules))  # Реклама: only a list -> skipped
        blocked = next(r for r in rules if r.get("domain_keyword") == ["openai"])
        self.assertNotIn("rule_set", blocked)
        self.assertNotIn("rule_set", sb["route"])
        self.assertTrue(any("ещё не скачан" in w for w in warnings))
        self.assertTrue(any("Реклама" in w and "пока не действует" in w for w in warnings))

    def test_missing_list_of_a_block_section_refuses_while_the_core_runs(self):
        with self.assertRaises(ConfigError) as cm:
            generate_all(self.cfg, self.keys, self.subs, "s", rule_set_files={}, strict_lists=True)
        self.assertIn("Реклама", str(cm.exception))
        self.assertIn("прежняя конфигурация", str(cm.exception))
        # downloaded once: a failed update keeps that file, and the section stays
        sb, _, _ = generate_all(self.cfg, self.keys, self.subs, "s", rule_set_files=self.files, strict_lists=True)
        self.assertTrue(any(r.get("action") == "reject" for r in sb["route"]["rules"][2:]))

    def test_missing_list_of_a_server_section_is_strict_only_with_on_failure_block(self):
        cfg = example()
        cfg["sections"] = [x for x in cfg["sections"] if x["name"] != "Реклама"]
        cfg.setdefault("settings", {})["on_failure"] = "direct"
        files = {k: v for k, v in self.files.items() if k != "list-ru_blocked_all"}
        _, warnings, _ = generate_all(cfg, keys_for(cfg), self.subs, "s", rule_set_files=files, strict_lists=True)
        self.assertTrue(any("работает без них" in w for w in warnings))
        cfg["settings"]["on_failure"] = "block"
        with self.assertRaises(ConfigError):
            generate_all(cfg, keys_for(cfg), self.subs, "s", rule_set_files=files, strict_lists=True)

    def test_missing_list_with_ports_matches_nothing(self):
        """Block + list + port 443, list not downloaded yet: not every HTTPS connection blocked."""
        cfg = example()
        ads = next(x for x in cfg["sections"] if x["name"] == "Реклама")
        ads["ports"] = "443"
        sb, warnings, _ = self.gen(cfg, files={})
        self.assertFalse(any(r.get("action") == "reject" for r in sb["route"]["rules"][2:]))
        self.assertTrue(any("Реклама" in w and "пока не действует" in w for w in warnings))

    def test_dns_hosts_and_detour(self):
        cfg = example()
        cfg["settings"]["dns_detour_section"] = "Заблокированное"
        cfg["settings"]["bootstrap_dns"] = ["77.88.8.8"]
        cfg["settings"]["dns_servers"] = ["https://dns.google/dns-query"]
        sb, _, _ = self.gen(cfg)
        servers = {s["tag"]: s for s in sb["dns"]["servers"]}
        self.assertEqual(servers["dns-main"], {"type": "https", "tag": "dns-main", "server": "dns.google",
                                               "domain_resolver": "bootstrap", "detour": "fo:ut:Заблокированное"})
        self.assertEqual(servers["hosts"]["predefined"], {"nas.home": ["192.168.0.20"]})
        self.assertEqual(sb["dns"]["rules"], [
            {"domain": ["nas.home"], "query_type": ["A", "AAAA"], "action": "route", "server": "hosts"},
            {"domain": ["nas.home"], "action": "predefined", "rcode": "NOERROR"}])
        self.assertEqual(sb["dns"]["final"], "dns-main")
        self.assertEqual(sb["route"]["default_domain_resolver"], "bootstrap")
        default, _, _ = self.gen(normalize({"version": 2, "sections": []}))
        self.assertEqual(default["dns"]["final"], "local")

    def test_quic_lists_via_section_and_empty_section(self):
        cfg = example()
        cfg["settings"]["disable_quic"] = True
        cfg["settings"]["lists_via_section"] = "ТВ"
        cfg["sections"].append({"name": "Пустая", "action": "connection", "destinations": "x.com"})
        sb, warnings, _ = self.gen(cfg)
        rules = sb["route"]["rules"]
        self.assertIn({"protocol": "quic", "action": "reject"}, rules)
        self.assertIn({"inbound": ["lists-in"], "action": "route", "outbound": "fo:ТВ/NL (ТВ)"}, rules)
        self.assertEqual(sb["inbounds"][0]["listen"], "127.0.0.1")
        empty = next(r for r in rules if r.get("domain_suffix") == ["x.com"])
        self.assertEqual(empty["outbound"], "direct")
        self.assertTrue(any("Пустая" in w for w in warnings))
        cfg["settings"]["on_failure"] = "block"
        sb, _, _ = self.gen(cfg)
        empty = next(r for r in sb["route"]["rules"] if r.get("domain_suffix") == ["x.com"])
        self.assertEqual(empty["action"], "reject")

    def test_disabled_section_and_all_traffic_entry(self):
        cfg = example()
        cfg["sections"][0]["enabled"] = False
        cfg["sections"][3] = {"name": "ТВ", "action": "connection", "entries": ["tv"], "all_traffic": True,
                              "connections": [{"type": "link", "name": "NL", "link": "trojan://pw@n.example:443"}]}
        sb, _, _ = self.gen(cfg)
        rules = sb["route"]["rules"]
        self.assertFalse(any(r.get("rule_set") == ["list-ads"] for r in rules))
        self.assertEqual(rules[-1], {"inbound": ["in-tv"], "action": "route", "outbound": "fo:ТВ/NL (ТВ)"})

    def test_errors_surface_as_config_errors(self):
        cfg = example()
        cfg["sections"][2]["connections"][0]["link"] = "vless://u@h.example:443?type=kcp"
        with self.assertRaises(ConfigError):
            generate(cfg, self.keys)
        cfg = example()
        cfg["sections"][2]["entries"] = ["nope"]
        with self.assertRaises(ConfigError):
            generate(cfg, self.keys)

    def test_keys_of_files(self):
        self.assertEqual(list_key("ads"), "list-ads")
        self.assertEqual(rule_set_key("https://a"), rule_set_key("https://a"))
        self.assertNotEqual(rule_set_key("https://a"), rule_set_key("https://b"))

    def test_v1_config_still_generates(self):
        sb, _, _ = generate_all(MigrateV1.V1, keys_for(MigrateV1.V1), {}, "s", rule_set_files={})
        home = next(o for o in sb["endpoints"] if o["tag"] == "Остальное/home")
        self.assertEqual(home["type"], "wireguard")
        rules = sb["route"]["rules"]
        self.assertEqual(rules[-1]["outbound"], "Остальное/home")  # on_failure: block -> no fo: wrapper
        self.assertEqual(rules[-1]["inbound"], ["in-main"])


if __name__ == "__main__":
    unittest.main()
