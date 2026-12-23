"""0.7.1: a server that does not answer the core's checks, and whose rule let the traffic through."""
import os
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, notify  # noqa: E402
from unikop.generator import rule_set_key  # noqa: E402


class SilentServer(unittest.TestCase):
    """sing-box drops the history of a server whose check failed; the panel must not read it as «не проверен»."""

    def setUp(self):
        self.px = {}
        for name, value in (("clash", lambda path, *a, **kw: {"proxies": self.px} if path == "/proxies" else {}),
                            ("read_json", lambda *a, **kw: {}), ("_silent", frozenset())):
            p = mock.patch.object(core, name, value, create=True)
            p.start()
            self.addCleanup(p.stop)

    def group(self, kind="URLTest", **ago):
        """Proxies of one group; ago: seconds since each server's last answer, None: no history."""
        def hist(s):
            return [] if s is None else [{"delay": 40, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - s))}]
        self.px = {"ut:A": {"type": kind, "now": "A/DE", "all": ["A/" + n for n in ago]}}
        self.px.update({"A/" + n: {"type": "VLESS", "history": hist(s)} for n, s in ago.items()})
        return core.runtime()

    def test_silent_beside_a_checked_neighbour(self):
        rt = self.group(DE=60, NL=None)
        self.assertEqual(rt["delays"], {"A/DE": 40, "A/NL": 0})
        self.assertEqual(rt["probed"]["A/NL"], rt["probed"]["A/DE"])

    def test_the_first_check_may_still_run(self):
        self.assertEqual(self.group(DE=3, NL=None)["delays"], {"A/DE": 40})

    def test_no_flicker_at_the_neighbours_next_check(self):
        self.group(DE=60, NL=None)
        self.assertEqual(self.group(DE=1, NL=None)["delays"].get("A/NL"), 0)
        self.assertEqual(self.group(DE=1, NL=0)["delays"]["A/NL"], 40)     # it answered
        self.assertNotIn("A/NL", self.group(DE=1, NL=None)["delays"])      # and is not remembered as silent

    def test_nobody_checked_or_chosen_by_hand(self):
        self.assertEqual(self.group(DE=None, NL=None)["delays"], {})
        self.assertEqual(self.group("Selector", DE=60, NL=None)["delays"], {"A/DE": 40})


class RuleToSection(unittest.TestCase):
    """The rules are as the core prints them (1.14.10-extended-2.7.6, GET /rules); v071_panelb.js has the same table."""
    RS = "https://x.example/list.srs"
    SECTIONS = [
        {"name": "Реклама ноутбуку", "action": "bypass", "lists": ["ads"], "devices": ["192.168.0.20 # ноутбук"]},
        {"name": "Реклама детям", "action": "block", "lists": ["ads"], "devices": ["192.168.0.45"]},
        {"name": "Реклама", "action": "block", "lists": ["ads"]},
        {"name": "Российское", "action": "bypass", "destinations": ".ru\n.рф"},
        {"name": "Сайты", "action": "bypass", "destinations": "one.example\ntwo.example\nthree.example\nfour.example\nregex:^cdn[0-9]+ x$"},
        {"name": "Почти те же", "action": "bypass", "destinations": "two.example\nfull:Пример.рф\nkeyword:bank\n10.1.2.3/16\n2001:DB8:0::1"},
        {"name": "Приставка", "action": "bypass", "all_traffic_devices": ["192.168.0.60"]},
        {"name": "Порты", "action": "block", "ports": "25, 6881-6889"},
        {"name": "Набор", "action": "bypass", "rule_sets": [{"url": RS}]},
        {"name": "ТВ", "action": "block", "all_traffic": True, "entries": ["tv"]},
        {"name": "Всё", "action": "block", "all_traffic": True},
        {"name": "Выключена", "action": "bypass", "enabled": False, "destinations": "off.example"},
    ]
    RULES = [
        ("direct|domain_suffix=[ru xn--p1ai] => route(direct)", "Российское"),
        ("direct|domain_suffix=[one.example two.example three.example...] domain_regex=^cdn[0-9]+ x$ => route(direct)", "Сайты"),
        ("direct|domain=xn--e1afmkfd.xn--p1ai domain_suffix=two.example domain_keyword=bank ip_cidr=[10.1.0.0/16 2001:db8::1/128] => route(direct)", "Почти те же"),
        ("direct|domain_suffix=two.example domain_keyword=bank => route(direct,tls-fragment)", "Почти те же"),
        ("direct|domain_suffix=off.example => route(direct)", None),
        ("direct|domain_suffix=one.example.org => route(direct)", None),  # a whole item, not a part of it
        ("block|rule_set=[list-ads list-ads-ip] => reject", "Реклама"),
        ("block|rule_set=list-ads && source_ip_cidr=192.168.0.45/32 => reject", "Реклама детям"),
        ("direct|rule_set=list-ads && source_ip_cidr=192.168.0.20/32 => route(direct)", "Реклама ноутбуку"),
        ("direct|source_ip_cidr=192.168.0.60/32 => route(direct)", "Приставка"),
        ("block|port=25 port_range=6881:6889 => reject", "Порты"),
        ("direct|rule_set=%s => route(direct)" % rule_set_key(RS), "Набор"),
        ("block|inbound=in-tv => reject", "ТВ"),
        ("block|inbound=[in-main in-tv] => reject", "Всё"),
        ("block|!(inbound=[in-main in-tv speed-in bot-in]) => reject", None),
        ("direct|inbound=lists-in => route(direct)", None),
        ("direct|ip_is_private=true => route(direct)", None),
        ("direct|clash_mode=Direct => route(direct)", None),
        ("block|protocol=quic => reject", None),
        ("direct|final", None),
        ("direct|", None),
        ("direct|domain_suffix=[ru xn--p1", "Российское"),  # History keeps 160 characters
    ]

    def test_rules(self):
        for key, name in self.RULES:
            want = name or ("Блокировать" if key.startswith("block|") else "Напрямую, без секции")
            self.assertEqual(notify._section_of(key, self.SECTIONS), want, key)

    def test_a_section_broken_over_ssh_does_not_stop_the_summary(self):
        broken = [{"name": "X", "action": "bypass", "ports": "abc", "destinations": "a b c"}] + self.SECTIONS
        self.assertEqual(notify._section_of("direct|domain_suffix=[ru xn--p1ai] => route(direct)", broken), "Российское")


if __name__ == "__main__":
    unittest.main()
