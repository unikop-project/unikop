"""0.7.1: what the generator writes for filters nobody matches, long check intervals, patches, DNS lines, regexes."""
import base64
import json
import unittest

from tests.test_model import keys_for
from unikop.generator import ConfigError, generate_all, patch_outbound, subscription_key
from unikop.model import ModelError, normalize

SS = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@de.example.com:8388#%s"
HY2 = "hysteria2://secret@hy.example.com:443?sni=hy.example.com#%s"
VLESS = "vless://11111111-2222-4333-8444-555555555555@v.example.com:443?security=tls&sni=v.example.com#%s"


class Case(unittest.TestCase):
    def gen(self, section, names=("NL", "DE"), links=None, settings=None, files=None, conn=None):
        """(sing-box config, warnings) for one section «S» with the subscription «P»."""
        cfg = {"version": 3, "settings": dict({"dns_servers": ["1.1.1.1"], "fakeip": False}, **(settings or {})), "sections": [dict(
            {"name": "S", "action": "connection", "destinations": "example.com",
             "connections": [dict({"type": "subscription", "name": "P", "url": "https://p.example/s"}, **(conn or {}))]},
            **section)]}
        cfg = normalize(cfg)
        subs = {subscription_key("S", "P", True): links or [SS % n for n in names]}
        sb, warnings, _ = generate_all(cfg, keys_for(cfg), subs, "s", rule_set_files=files)
        return sb, warnings

    def outbound(self, sb, tag):
        return next(o for o in sb["outbounds"] if o["tag"] == tag)


class EmptyFilters(Case):
    NL_THEN_DIRECT = {"fallback": {"enabled": True, "groups": [
        {"name": "Основные", "mode": "only", "include": ["NL"]}, {"name": "Мимо", "mode": "direct"}]}}

    def test_fallback_group_with_no_server_is_said(self):
        for on_failure in ("direct", "block"):
            sb, warnings = self.gen(self.NL_THEN_DIRECT, ("Netherlands", "DE"), settings={"on_failure": on_failure})
            self.assertEqual(self.outbound(sb, "fb:S")["outbounds"], ["direct"])  # as the owner's groups say
            self.assertTrue(any("'S'" in w and "«Основные»" in w for w in warnings), warnings)
            self.assertTrue(any("'S'" in w and "идёт напрямую" in w for w in warnings), warnings)

    def test_fallback_is_quiet_while_the_groups_have_servers(self):
        _, warnings = self.gen(self.NL_THEN_DIRECT)
        self.assertEqual(warnings, [])
        # NL is taken by the group above; «Остальные» has nobody left: neither is a renamed server
        _, warnings = self.gen({"fallback": {"enabled": True, "groups": [
            {"name": "A", "mode": "only", "include": ["NL"]}, {"name": "B", "mode": "only", "include": ["NL"]},
            {"name": "C", "mode": "rest"}]}}, ("NL",))
        self.assertEqual(warnings, [])

    def test_one_empty_group_of_two_does_not_say_direct(self):
        _, warnings = self.gen({"fallback": {"enabled": True, "groups": [
            {"name": "A", "mode": "only", "include_regex": "^FR"}, {"name": "C", "mode": "rest"}]}})
        self.assertEqual(len(warnings), 1)
        self.assertIn("«A»", warnings[0])

    def test_urltest_filter_with_no_server_is_said(self):
        section = {"urltest": {"enabled": True, "filter": {"mode": "only", "include": ["NL"]}}}
        sb, warnings = self.gen(section, ("Netherlands", "RU"))
        self.assertEqual(self.outbound(sb, "ut:S")["outbounds"], ["S/Netherlands", "S/RU"])
        self.assertTrue(any("'S'" in w and "участвуют все" in w for w in warnings), warnings)
        sb, warnings = self.gen(section, ("NL", "RU"))
        self.assertEqual(self.outbound(sb, "ut:S")["outbounds"], ["S/NL"])
        self.assertEqual(warnings, [])


    def mixed(self, links, **section):
        """A server added by hand beside the subscription «P», which has `links`: (config, warnings)."""
        cfg = normalize({"version": 3, "settings": {"dns_servers": ["1.1.1.1"], "fakeip": False}, "sections": [dict(
            {"name": "S", "action": "connection", "destinations": "example.com", "connections": [
                {"type": "subscription", "name": "P", "url": "https://p.example/s"},
                {"type": "link", "name": "own", "link": SS % "own"}]}, **section)]})
        return generate_all(cfg, keys_for(cfg), {subscription_key("S", "P", True): links}, "s")[:2]

    def test_nothing_is_renamed_before_the_subscription_loads(self):
        ut = {"urltest": {"enabled": True, "filter": {"mode": "only", "include": ["DE"]}}}
        fb = {"fallback": {"enabled": True, "groups": [{"name": "A", "mode": "only", "include": ["DE"]}, {"name": "B", "mode": "rest"}]}}
        for section in (ut, fb):
            _, warnings = self.mixed([], **section)
            self.assertEqual(len(warnings), 1, warnings)
            self.assertIn("ещё не загружена", warnings[0])
            _, warnings = self.mixed([SS % "Germany"], **section)
            self.assertTrue(len(warnings) == 1 and "переименовал" in warnings[0], warnings)
            self.assertEqual(self.mixed([SS % "DE"], **section)[1], [])
        # that a group is left with nobody and its traffic goes direct is said all the same
        _, warnings = self.mixed([], fallback={"enabled": True, "groups": [
            {"name": "A", "mode": "only", "include": ["DE"]}, {"name": "D", "mode": "direct"}]})
        self.assertTrue(any("идёт напрямую" in w for w in warnings), warnings)

    def test_a_filter_nobody_filled_in(self):
        for f in ({"mode": "only"}, {"mode": "only", "include": []}, {"mode": "only", "include": [], "include_regex": ""}):
            sb, warnings = self.gen({"urltest": {"enabled": True, "filter": f}})
            self.assertEqual((self.outbound(sb, "ut:S")["outbounds"], warnings), (["S/NL", "S/DE"], []), f)
        _, warnings = self.gen({"urltest": {"enabled": True, "filter": {"mode": "except", "exclude_regex": "."}}})
        self.assertEqual(len(warnings), 1)


class SavedDeadServer(Case):
    """A server saved by an earlier version that the core takes but that cannot answer."""
    WS = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@old.example.com:8388?type=ws&path=%2Fp&security=tls&sni=a#Old"

    def build(self, link, on_failure="direct", **conn):
        cfg = normalize({"version": 3, "settings": {"dns_servers": ["1.1.1.1"], "fakeip": False, "on_failure": on_failure}, "sections": [
            {"name": "S", "action": "connection", "destinations": "example.com", "connections": [
                {"type": "link", "name": "Good", "link": SS % "Good"}]},
            {"name": "Kids", "action": "connection", "destinations": "example.org", "connections": [
                dict({"type": "link", "name": "Old", "link": link}, **conn)]}]})
        return generate_all(cfg, keys_for(cfg), {}, "s")[:2]

    def test_the_rest_is_built_and_its_section_does_not_go_direct(self):
        vm = "vmess://" + base64.b64encode(json.dumps({"v": "2", "ps": "O", "add": "old.example.com", "port": 443, "net": "tcp", "tls": "reality",
                                                       "id": "11111111-2222-4333-8444-555555555555"}).encode()).decode()
        for link in (self.WS, vm):
            for on_failure in ("direct", "block"):
                sb, warnings = self.build(link, on_failure)
                self.outbound(sb, "S/Good")
                old = self.outbound(sb, "Kids/Old")
                self.assertEqual((old["server"], "transport" in old, "tls" in old), ("old.example.com", False, False))
                self.assertEqual(len(warnings), 1, warnings)
                self.assertTrue("«Kids»" in warnings[0] and "«Old»" in warnings[0], warnings)
                rule = next(r for r in sb["route"]["rules"] if r.get("domain_suffix") == ["example.org"])
                # as in 0.7.0: through its server, and «При сбое» is up to the check of the servers
                self.assertEqual(rule["outbound"], "fo:Kids/Old" if on_failure == "direct" else "Kids/Old")
                if on_failure == "direct":
                    self.assertEqual(self.outbound(sb, "fo:Kids/Old")["default"], "Kids/Old")

    def test_what_must_not_run_still_stops(self):
        for link in ("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@o.example:1?plugin=v2ray-plugin%3Btls%3Bcert%3D%2Fetc%2Fpasswd", "ss://bad"):
            with self.assertRaises(ConfigError):
                self.build(link)


class UrltestInterval(Case):
    def test_idle_timeout_is_never_shorter_than_the_interval(self):
        for interval, idle, want in ((None, None, "30m"), ("1h", None, "1h"), ("20m", "10m", "20m"), ("1h", "2h", "2h"),
                                     ("30m", None, "30m"), ("1h30m", "1.5h", "1.5h"), ("1801s", None, "1801s"),
                                     ("500ms", "1s", "1s")):
            ut = {"enabled": True}
            ut.update({k: v for k, v in (("interval", interval), ("idle_timeout", idle)) if v})
            sb, _ = self.gen({"urltest": ut})
            ob = self.outbound(sb, "ut:S")
            self.assertEqual((ob["interval"], ob["idle_timeout"]), (interval or "3m", want))


class Patch(Case):
    def test_fields_of_some_protocols_are_not_added_to_the_others(self):
        sb, _ = self.gen({}, links=[SS % "SS", HY2 % "HY", VLESS % "VL"], conn={"patch": {
            "multiplex": {"enabled": True}, "packet_encoding": "packetaddr", "udp_over_tcp": True, "up_mbps": 50,
            "tcp_fast_open": True}})
        fields = ("multiplex", "packet_encoding", "udp_over_tcp", "up_mbps", "tcp_fast_open")
        got = {n: [f for f in fields if self.outbound(sb, "S/" + n).get(f)] for n in ("SS", "HY", "VL")}
        self.assertEqual(got, {"SS": ["multiplex", "udp_over_tcp", "tcp_fast_open"], "HY": ["up_mbps", "tcp_fast_open"],
                               "VL": ["multiplex", "packet_encoding", "tcp_fast_open"]})

    def test_tls_of_quic_takes_no_utls(self):
        utls = {"tls": {"utls": {"enabled": True, "fingerprint": "chrome"}, "alpn": ["h3"]}, "hop_interval": "30s",
                "congestion_control": "bbr", "security": "auto"}  # the first is the example in the panel's field
        sb, _ = self.gen({}, links=[HY2 % "HY", VLESS % "VL"], conn={"patch": utls})
        hy, vl = self.outbound(sb, "S/HY"), self.outbound(sb, "S/VL")
        self.assertNotIn("utls", hy["tls"])
        self.assertEqual((hy["tls"]["alpn"], hy["hop_interval"]), (["h3"], "30s"))
        self.assertEqual([k for k in ("congestion_control", "security") if k in hy], [])
        self.assertEqual([k for k in ("congestion_control", "security", "hop_interval") if k in vl], [])

    def test_only_the_outbound_itself_is_looked_at(self):
        ob = patch_outbound({"type": "trojan", "transport": {"type": "ws"}, "flow": "x"},
                            {"transport": {"flow": "y"}, "flow": None})
        self.assertEqual(ob, {"type": "trojan", "transport": {"type": "ws", "flow": "y"}})


class DnsLines(Case):
    def servers(self, *lines):
        return normalize({"version": 3, "sections": [], "settings": {"dns_servers": list(lines)}})["settings"]["dns_servers"]

    def test_several_servers_on_one_line(self):
        self.assertEqual(self.servers("1.1.1.1, 8.8.8.8"), ["1.1.1.1", "8.8.8.8"])
        self.assertEqual(self.servers("1.1.1.1;8.8.8.8 tls://dns.google", "9.9.9.9"),
                         ["1.1.1.1", "8.8.8.8", "tls://dns.google", "9.9.9.9"])
        self.assertEqual(self.servers("https://1.1.1.1/dns-query, https://8.8.8.8/dns-query"),
                         ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"])
        self.assertEqual(self.servers("1.1.1.1 # Cloudflare", "# запасной"), ["1.1.1.1"])
        for line in ("1.1.1.1, 8.8.8.8", "1.1.1.1 # Cloudflare"):
            sb, _ = self.gen({}, settings={"dns_servers": [line]})
            self.assertEqual(next(s for s in sb["dns"]["servers"] if s["tag"] == "dns-main")["server"], "1.1.1.1")

    def test_what_loaded_before_still_loads(self):
        # one part is not a server: the line is left alone rather than refused on load
        self.assertEqual(self.servers("https:// 1.1.1.1/dns-query"), ["https:// 1.1.1.1/dns-query"])
        for one in ("2001:4860:4860::8888", "tls://dns.google", "udp://[2001:db8::1]:53", "https://dns.example/q?a=1"):
            self.assertEqual(self.servers(one), [one])
        with self.assertRaises(ModelError):
            self.servers("sdns://AgcAAAA")

    def test_a_path_without_https_is_said(self):
        for spec, said in (("1.1.1.1/dns-query", True), ("udp://1.1.1.1/dns-query", True), ("1.1.1.1", False),
                           ("https://1.1.1.1/dns-query", False), ("udp://1.1.1.1/", False), ("tls://dns.google", False)):
            _, warnings = self.gen({}, settings={"dns_servers": [spec]})
            self.assertEqual(any("без шифрования" in w for w in warnings), said, spec)

    def test_static_names_answer_other_types_with_nothing(self):
        for mode in ("unifi", "singbox"):
            sb, _ = self.gen({}, settings={"dns_mode": mode, "static_hosts": "192.168.0.20 nas.home.com"})
            self.assertEqual(sb["dns"]["rules"][:2], [
                {"domain": ["nas.home.com"], "query_type": ["A", "AAAA"], "action": "route", "server": "hosts"},
                {"domain": ["nas.home.com"], "action": "predefined", "rcode": "NOERROR"}])


class Destinations(Case):
    def test_cyrillic_keyword_and_regex_are_said(self):
        for line, part in (("keyword:госуслуги", "«keyword:госуслуги» не сработает"),
                           ("regex:\\.рф$", "«regex:\\.рф$» может не сработать")):
            sb, warnings = self.gen({"destinations": line})
            self.assertTrue(any("'S'" in w and part in w for w in warnings), warnings)
        _, warnings = self.gen({"destinations": "keyword:google\nregex:\\.xn--p1ai$\nгосуслуги.рф\n.рф"})
        self.assertEqual(warnings, [])

    def test_regex_the_core_refuses(self):
        for rx in (r"a\Z", r"(?x)a", r"(?a)x", r"(?u)a", r"(?im-sx:a)", r"\u0430", r"[\u0430]", r"\U00000430",
                   r"\N{DIGIT ONE}", r"(a)?(?(1)b|c)", r"a{1,2000}", r"a{1001}", r"a{1001,}", "a\\\\\\Z"):
            with self.assertRaises(ConfigError, msg=rx) as cm:
                self.gen({"destinations": "regex:" + rx})
            self.assertIn("'S'", str(cm.exception))
            self.assertIn("RE2", str(cm.exception))
        for rx in (r"(?i)a", r"(?i:a)b", r"(?i-s:a)b", r"(?P<n>a)", r"a\Ab", r"a{1,1000}", r"a\\Z", r"\\u0430",
                   r"\(?a:b", r"\(?(a)", r"a\{2000}", r"^ads\.[a-z]{2,}$"):
            sb, _ = self.gen({"destinations": "regex:" + rx})
            self.assertIn([rx], [r.get("domain_regex") for r in sb["route"]["rules"]])

    def test_a_switched_off_section_with_such_a_regex_still_loads(self):
        self.gen({"destinations": "regex:a\\Z", "enabled": False})


class MissingLists(Case):
    def said(self, **section):
        return self.gen(dict({"destinations": "", "lists": ["youtube"]}, **section), files={})[1]

    def test_other_conditions_are_not_called_skipped(self):
        for more in ({"all_traffic_devices": ["192.168.1.30"]}, {"all_traffic": True}, {"destinations": "a.com"}):
            text = json.dumps(self.said(**more), ensure_ascii=False)
            self.assertIn("ещё не скачан", text)
            self.assertNotIn("пропущена", text)
            text = json.dumps(self.said(action="block", connections=[], **more), ensure_ascii=False)
            self.assertIn("остальные условия секции работают", text)
            self.assertNotIn("пока не действует", text)

    def test_lists_alone_are(self):
        self.assertIn("пропущена", " ".join(self.said(ports="443")))
        self.assertIn("пока не действует", " ".join(self.said(action="block", connections=[], ports="443")))


if __name__ == "__main__":
    unittest.main()
