"""0.8.5: «По приоритету»: the servers of a subscription in the owner's order, and «Внутри группы — самый быстрый» of the
group alone. (The editor: tests/e2e/v085_order.js.)"""
import json
import os
import sys
import threading
import time
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from tests import test_api  # noqa: E402
from tests.test_071_generator import SS, Case  # noqa: E402
from tests.test_071_health import GSTATIC, FakeClash, Root  # noqa: E402
from unikop import bot, botctl, core, history, notify  # noqa: E402
from unikop.model import ModelError, normalize  # noqa: E402

NAMES = ("NL", "DE", "SE", "FI")


def fallback(*groups, **section):
    return dict({"fallback": {"enabled": True, "groups": list(groups)}}, **section)


class Order(Case):
    def steps(self, section, names=NAMES, **kw):
        sb, warnings = self.gen(section, names, **kw)
        self.assertEqual(warnings, [])
        self.auto = {o["tag"]: o for o in sb["outbounds"] if o["type"] == "urltest"}
        fb = self.outbound(sb, "fb:S")
        self.assertEqual(fb["default"], fb["outbounds"][0])
        return [t[2:] if t.startswith("S/") else t for t in fb["outbounds"]]

    def test_a_subscriptions_servers_go_in_the_owners_order(self):
        self.assertEqual(self.steps(fallback({"name": "Все", "mode": "rest"})), ["NL", "DE", "SE", "FI"])
        self.assertEqual(self.steps(fallback({"name": "Все", "mode": "rest", "order": ["FI", "NL", "SE", "DE"]})), ["FI", "NL", "SE", "DE"])
        # those the provider has added since come after, in its order; a server that is gone leaves no hole
        self.assertEqual(self.steps(fallback({"name": "Все", "mode": "rest", "order": ["SE", "PL", "DE", "SE"]})), ["SE", "DE", "NL", "FI"])

    def test_order_within_every_kind_of_group(self):
        self.assertEqual(self.steps(fallback(
            {"name": "A", "mode": "only", "include_regex": "^(NL|SE|FI)$", "order": ["FI", "SE"]},
            {"name": "B", "mode": "direct"}, {"name": "C", "mode": "rest", "order": ["DE", "NL"]})), ["FI", "SE", "NL", "direct", "DE"])
        self.assertEqual(self.steps(fallback({"name": "A", "mode": "except", "exclude": ["DE"], "order": ["SE"]})), ["SE", "NL", "FI"])

    def test_names_picked_one_by_one_are_the_order(self):
        # they went as the provider lists them, whatever was typed
        self.assertEqual(self.steps(fallback({"name": "A", "mode": "only", "include": ["SE", "NL"]})), ["SE", "NL"])
        # an order left from another kind of group does not contradict the list on the screen
        self.assertEqual(self.steps(fallback({"name": "A", "mode": "only", "include": ["SE", "NL"], "order": ["NL", "SE"]})), ["SE", "NL"])

    def test_servers_of_one_name_are_told_apart(self):
        links = [SS % "DE", (SS % "DE").replace("de.example", "de2.example"), SS % "NL"]
        self.assertEqual(self.steps(fallback({"name": "Все", "mode": "rest", "order": ["DE #2", "NL"]}), links=links), ["DE #2", "NL", "DE"])

    def test_the_fastest_is_of_the_group(self):
        # it was the fastest of all: «Европа» on top went through any other server that was quicker
        steps = self.steps(fallback({"name": "Европа", "mode": "only", "include": ["SE", "DE"], "urltest": True},
                                    {"name": "Прочие", "mode": "rest", "urltest": True}, urltest={"enabled": True, "interval": "5m", "tolerance": 80}))
        # and its servers one by one after it, before the next group: the way on when the core keeps to a dead one
        self.assertEqual(steps, ["ut:S/Европа", "SE", "DE", "ut:S/Прочие", "NL", "FI"])
        self.assertEqual({t: o["outbounds"] for t, o in self.auto.items()}, {"ut:S/Европа": ["S/SE", "S/DE"], "ut:S/Прочие": ["S/NL", "S/FI"]})
        for o in self.auto.values():
            self.assertEqual((o["interval"], o["tolerance"], o["url"]), ("5m", 80, GSTATIC))

    def test_the_switch_of_the_group_is_enough(self):
        # «Вручную», then «По приоритету» again: the group's switch stayed on and did nothing
        steps = self.steps(fallback({"name": "Европа", "mode": "only", "include": ["SE", "DE"], "urltest": True}, urltest={"enabled": False}))
        self.assertEqual(steps, ["ut:S/Европа", "SE", "DE"])
        # and without it no auto-select is built that nothing uses
        self.steps(fallback({"name": "Все", "mode": "rest"}, urltest={"enabled": True}))
        self.assertEqual(self.auto, {})

    def test_one_server_is_not_chosen_among(self):
        self.assertEqual(self.steps(fallback({"name": "A", "mode": "only", "include": ["SE"], "urltest": True},
                                             {"name": "B", "mode": "only", "include": ["SE"], "urltest": True},
                                             {"name": "C", "mode": "rest"})), ["SE", "NL", "DE", "FI"])
        self.assertEqual(self.auto, {})
        # but by the section's own address, if it has one: its servers may not open the common one, and a section
        # whose only server worked went past the VPN for good
        own = {"enabled": True, "url": "https://own.example/204"}
        self.assertEqual(self.steps(fallback({"name": "A", "mode": "only", "include": ["SE"], "urltest": True}, urltest=own)), ["ut:S/A", "SE"])
        self.assertEqual((self.auto["ut:S/A"]["url"], self.auto["ut:S/A"]["outbounds"]), ("https://own.example/204", ["S/SE"]))

    def test_those_that_do_not_take_part_stay_after_it(self):
        filt = {"enabled": True, "filter": {"mode": "except", "exclude": ["NL", "FI"]}}
        self.assertEqual(self.steps(fallback({"name": "Все", "mode": "rest", "urltest": True, "order": ["FI"]}, urltest=filt)),
                         ["ut:S/Все", "DE", "SE", "FI", "NL"])
        self.assertEqual(self.auto["ut:S/Все"]["outbounds"], ["S/DE", "S/SE"])
        # none of a group takes part: its servers one by one
        self.assertEqual(self.steps(fallback({"name": "A", "mode": "only", "include": ["FI", "NL"], "urltest": True}, urltest=filt)), ["FI", "NL"])

    def test_groups_without_a_name_or_of_one_name(self):
        self.assertEqual(self.steps(fallback({"mode": "only", "include": ["NL", "DE"], "urltest": True}, {"name": "2", "mode": "rest", "urltest": True})),
                         ["ut:S/1", "NL", "DE", "ut:S/2", "SE", "FI"])
        self.assertEqual(self.steps(fallback({"name": "X", "mode": "only", "include": ["NL", "DE"], "urltest": True},
                                             {"name": "X", "mode": "rest", "urltest": True})), ["ut:S/X", "NL", "DE", "ut:S/X #2", "SE", "FI"])

    def test_what_a_configuration_may_hold(self):
        def cfg(group):
            return {"version": 3, "settings": {}, "sections": [dict({"name": "S", "action": "connection", "connections": []}, **fallback(group))]}
        with self.assertRaises(ModelError):
            normalize(cfg({"name": "A", "mode": "rest", "order": "NL"}))
        self.assertEqual(normalize(cfg({"name": "A", "mode": "rest", "order": [1, "NL"]}))["sections"][0]["fallback"]["groups"][0]["order"], ["1", "NL"])

    def test_a_server_renamed_on_the_way_to_the_common_list_keeps_its_place(self):
        cfg = {"version": 2, "settings": {}, "sections": [
            {"name": "A", "action": "connection", "connections": [{"type": "link", "name": "NL", "link": SS % "NL"}]},
            dict({"name": "B", "action": "connection", "connections": [
                {"type": "link", "name": "DE", "link": SS % "DE"}, {"type": "link", "name": "NL", "link": (SS % "NL").replace("de.example", "nl.example")}]},
                **fallback({"name": "Все", "mode": "rest", "order": ["NL", "DE"]}))]}
        b = normalize(cfg)["sections"][1]
        new = b["connections"][1]["name"]
        self.assertNotEqual(new, "NL")
        self.assertEqual(b["fallback"]["groups"][0]["order"], [new, "DE"])


PX = {"fb:S": {"type": "Selector", "now": "ut:S/Европа", "all": ["ut:S/Европа", "S/DE", "S/SE", "S/NL", "direct"]},
      "ut:S/Европа": {"type": "URLTest", "now": "S/DE", "all": ["S/DE", "S/SE"]},
      "S/DE": {"type": "Trojan", "history": [{"delay": 40}]}, "S/SE": {"type": "Trojan", "history": [{"delay": 60}]},
      "S/NL": {"type": "Trojan", "history": [{"delay": 20}]}, "direct": {"type": "Direct"}}


class Running(Root):
    def setUp(self):
        super().setUp()
        self.px, self.dead = json.loads(json.dumps(PX)), set()
        self.applied({}, [{"name": "S", "action": "connection", "connections": []}])
        self.clash = FakeClash(self.px, lambda tag, url: tag not in self.dead)
        self.patch(core, "clash", self.answer)

    def answer(self, path, method="GET", body=None, timeout=5):
        if method == "PUT":
            self.px[urllib.parse.unquote(path.rsplit("/", 1)[1])]["now"] = body["name"]
            return {}
        if path == "/connections":
            return {"connections": []}
        return self.clash(path, method, body, timeout)

    def test_overview_names_the_section_of_a_groups_choice(self):
        groups = {g["tag"]: g for g in core.runtime()["groups"]}
        self.assertEqual({t: (g["section"], g["type"]) for t, g in groups.items()}, {"fb:S": ("S", "fallback"), "ut:S/Европа": ("S", "urltest")})

    def test_the_timer_leaves_a_silent_group_and_comes_back(self):
        def tick(n):
            for i in range(n):
                self.now += 30
                core.health_tick(now=self.now, log=lambda *_: None)
            return self.px["fb:S"]["now"]
        self.now = 1000
        self.patch(core, "LAST_ASKS", (0, 0, 0))
        self.assertEqual(tick(2), "ut:S/Европа")
        self.dead = {"S/DE"}
        self.assertEqual(tick(3), "ut:S/Европа")  # its neighbour answers: the group moves inside itself
        self.assertEqual(self.px["ut:S/Европа"]["now"], "S/SE")
        self.dead = {"S/DE", "S/SE"}
        self.assertEqual(tick(3), "S/NL")
        self.dead = set()
        self.assertEqual(tick(4), "ut:S/Европа")

    def tick(self, n=1):
        for _ in range(n):
            self.now += 30
            self.events += core.health_tick(now=self.now, log=lambda *_: None)
        way = ["fb:S" if "fb:S" in self.px else "fo:ut:S"]
        while (self.px.get(way[-1]) or {}).get("now"):
            way.append(self.px[way[-1]]["now"])
        return way[1:]

    def stuck(self, busy=False, plain=False, count=12):
        """The auto-select as the cores have it: it stays on a silent server for as long as it holds an old delay of it, and
        chooses by the delays it holds. busy: its check goes on for longer than the timer lives."""
        names, self.now, self.events = ["S/%d" % i for i in range(count)], 1000, []
        self.patch(core, "LAST_ASKS", (0, 0, 0))
        self.patch(core, "RETEST_WAIT", 0.1)
        ut = "ut:S" if plain else "ut:S/Все"
        self.px.clear()
        self.px.update({n: {"type": "Trojan", "history": [{"delay": 20 + i}]} for i, n in enumerate(names)}, direct={"type": "Direct"})
        self.px[ut] = {"type": "URLTest", "now": "S/0", "all": names}
        target = ut if plain else "fb:S"
        if not plain:
            self.px["fb:S"] = {"type": "Selector", "now": ut, "all": [ut] + names}
        self.px["fo:" + target] = {"type": "Selector", "now": target, "all": [target, "direct"]}
        done = threading.Event()
        self.addCleanup(done.set)

        def clash(path, method="GET", body=None, timeout=5):
            if method == "PUT" or path in ("/proxies", "/connections"):
                return json.loads(json.dumps(self.answer(path, method, body, timeout)))
            tag = urllib.parse.unquote(path.split("/")[2])
            if path.startswith("/group/"):
                if busy:
                    done.wait(3)
                    raise core.UnikopError("timed out")
                known = {n: self.px[n]["history"][-1]["delay"] for n in names if self.px[n]["history"]}
                if known:
                    self.px[ut]["now"] = min(known, key=known.get)
                return {n: 50 for n in names if n not in self.dead}
            tag = self.px[tag].get("now", tag)
            self.clash.asked.append((tag, ""))
            if tag in self.dead:
                self.px[tag]["history"] = []
                raise core.UnikopError("timeout")
            return {"delay": 50}
        self.patch(core, "clash", clash)
        return names, ut

    def test_several_servers_of_a_group_fall_silent_at_once(self):
        """The group's check named those that answer, and the timer was content: the section stood on dead servers, one after
        another, and went neither on nor direct."""
        names, ut = self.stuck()
        self.assertEqual(self.tick(), [ut, "S/0"])
        self.dead = set(names[:6])
        self.assertNotIn(self.tick()[-1], self.dead)
        self.assertEqual(self.tick(4), [ut, "S/6"])
        self.assertEqual([e for e in self.events if "напрямую" in e], [])

    def test_a_group_whose_check_goes_on_for_minutes(self):
        # the official core: ten silent servers at a time, 15 s each, and it chooses at the end
        names, ut = self.stuck(busy=True)
        self.dead = {"S/0"}
        self.assertEqual(self.tick(), ["S/1"])  # of the same group, at once
        self.dead = set(names)
        self.tick()
        self.assertEqual([e for e in self.events if "напрямую" in e], [])
        self.tick()
        self.assertEqual(self.px["fo:fb:S"]["now"], "direct")  # nobody answers: that is what the way past is for

    def test_a_plain_auto_select_leaves_its_dead_servers(self):
        names, ut = self.stuck(plain=True)
        self.dead = set(names[:6])
        self.assertEqual(self.tick(), [ut, "S/6"])
        self.assertEqual((self.tick(3), self.events), ([ut, "S/6"], []))

    def test_a_plain_auto_select_whose_check_goes_on(self):
        """The official core names nobody while it waits 15 s for the silent one: the section was half way to direct with a
        server of its own answering."""
        names, ut = self.stuck(busy=True, plain=True)
        self.dead = {"S/0"}
        self.tick(3)
        self.assertEqual((self.px["fo:ut:S"]["now"], self.events), (ut, []))
        self.dead = set(names)
        self.px["S/1"]["history"] = []
        self.tick(2)
        self.assertEqual(self.px["fo:ut:S"]["now"], "direct")

    def test_a_group_of_many_servers_is_not_asked_through(self):
        names = ["S/%d" % i for i in range(150)]
        self.px["fb:S"]["all"] = ["ut:S/Европа", "S/NL"]  # an auto-select whose servers the timer does not ask one by one
        self.px["ut:S/Европа"]["all"] = ["S/DE"] + names
        self.px.update({n: {"type": "Trojan", "history": [{"delay": 300 - i}] if i % 2 else []} for i, n in enumerate(names)})
        self.dead = {"S/DE"} | set(names)
        self.patch(core, "LAST_ASKS", (0, 0, 0))
        clock = [0.0]
        self.patch(core.time, "monotonic", lambda: clock[0])
        self.clash.on_check = lambda: clock.__setitem__(0, clock[0] + 5 / 8)  # 5 s for a silent one, eight at a time
        core.health_tick(now=1030, log=lambda *_: None)
        asked = [t for t, _ in self.clash.asked if t in names]
        self.assertEqual(sorted(asked), sorted("S/%d" % i for i in range(149, 101, -2)))  # the fastest that answered last time

    def own_address(self, answers):
        """A section with an address of its own; answers(tag, by_the_own_address)."""
        own = "https://own.example/204"
        self.now, self.events = 1000, []
        self.patch(core, "LAST_ASKS", (0, 0, 0))
        core.write_atomic(core.P.run_config, json.dumps({"outbounds": [{"type": "urltest", "tag": "ut:S/Европа", "url": own}]}))
        self.clash.answers = lambda tag, url: tag == "direct" or tag not in self.dead and answers(tag, url == own)

    def test_the_servers_are_judged_by_the_sections_own_address_too(self):
        """The common one does not open through them: alone, each of them passed for dead."""
        self.own_address(lambda tag, own: own)
        self.dead = {"S/DE", "S/SE"}
        self.assertEqual(self.tick(3), ["S/NL"])
        self.own_address(lambda tag, own: not own)  # a mistake in it: the common one is asked as before
        self.dead = set()
        self.tick(4)
        self.assertNotIn("direct", self.px["fb:S"]["now"])
        self.assertEqual([e for e in self.events if "direct" in e or "напрямую" in e], [])

    def test_a_server_that_opens_only_the_common_address(self):
        # of another section too, or of a group without the auto-select, whose address this is
        self.px["fb:S"].update(now="S/NL", all=["S/NL", "direct", "ut:S/Европа", "S/DE", "S/SE"])
        self.px["fo:S/NL"] = {"type": "Selector", "now": "S/NL", "all": ["S/NL", "direct"]}
        self.own_address(lambda tag, own: own != (tag == "S/NL"))
        self.assertEqual(self.tick(4), ["S/NL"])
        self.assertEqual((self.px["fo:S/NL"]["now"], self.events), ("S/NL", []))

    def test_one_lost_check_with_a_mistake_in_the_own_address(self):
        """The last word on a server was asked by the address that nobody answers by."""
        self.px["fb:S"].update(now="S/NL", all=["S/NL", "ut:S/Европа", "S/DE", "S/SE"])
        lost = []

        def answers(tag, own):
            if own or tag == "S/NL" and lost and lost.pop():
                return False
            return True
        self.own_address(answers)
        self.tick()
        lost.append(True)
        self.assertEqual((self.tick(), self.events), (["S/NL"], []))

    def test_many_servers_of_a_plain_auto_select_fall_silent_at_once(self):
        # only the eight fastest were asked: 18 dead of 30, and past the VPN with 12 that work
        names, ut = self.stuck(busy=True, plain=True, count=30)
        self.dead = set(names[:18])
        self.tick(3)
        self.assertEqual((self.px["fo:ut:S"]["now"], self.events), (ut, []))

    def test_a_check_by_hand_by_the_same_address(self):
        self.own_address(lambda tag, own: own)
        self.assertEqual(core.test_proxy("S/NL"), {"delay": 50})
        self.assertEqual({t: core.test_proxy(t)["delay"] for t in ("direct", "S/DE")}, {"direct": 50, "S/DE": 50})
        self.assertIn("S/NL", core.test_group("fb:S"))
        self.dead = {"S/NL"}
        self.assertEqual(core.test_proxy("S/NL"), {"delay": None})

    def test_a_check_names_the_server_behind_a_step(self):
        # the official core answers for the auto-select and not for the server it is on, which passed for silent
        def clash(path, method="GET", body=None, timeout=5):
            if not path.startswith("/group/"):
                return {"proxies": self.px}
            if answers:
                self.px["S/DE"]["history"] = [{"time": time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime()), "delay": 71}]
            return {"ut:S/Европа": 71, "S/SE": 60, "S/NL": 20}
        self.patch(core, "clash", clash)
        # sing-box-extended leaves a silent server the delay of an hour ago, and its auto-select that delay too
        self.px["S/DE"]["history"], answers = [{"time": "2026-01-01T10:00:00Z", "delay": 71}], False
        self.assertEqual(core.test_group("fb:S"), {"ut:S/Европа": 71, "S/SE": 60, "S/NL": 20})
        answers = True
        self.assertEqual(core.test_group("fb:S"), {"ut:S/Европа": 71, "S/DE": 71, "S/SE": 60, "S/NL": 20})

        def silent(path, method="GET", body=None, timeout=5):  # it waits for a silent one for as long as we do
            if path.startswith("/group/"):
                raise core.UnikopError("timed out")
            return {"delay": 44} if "delay?" in path else {"proxies": self.px}
        self.patch(core, "clash", silent)
        self.assertEqual(core.test_group("ut:S/Европа"), {"S/DE": 44, "S/SE": 44})
        with self.assertRaises(core.UnikopError):
            core.test_group("fb:S")

    def test_one_failure_is_not_three_switches(self):
        h = history.History(os.path.join(self.tmp.name, "h.json"))

        def rec(step, now, ut):
            self.px["fb:S"]["now"], self.px["ut:S/Европа"]["now"] = step, ut
            h.record(self.px, now=now)
        rec("ut:S/Европа", 1000, "S/DE")
        self.px["S/DE"]["history"] = []
        rec("S/SE", 1060, "S/NL")   # a server of the group stands in while the core checks; the auto-select has moved unused
        rec("ut:S/Европа", 1120, "S/NL")
        self.assertEqual([(e["from"], e["to"], e["reason"]) for e in h.data()["events"]],
                         [("ut:S/Европа", "S/SE", history.REASON_DOWN), ("S/SE", "ut:S/Европа", history.REASON_FASTER)])
        self.px["ut:S/Европа"]["all"].append("S/NL")
        rec("S/NL", 1180, "S/NL")
        rec("ut:S/Европа", 1240, "S/NL")
        self.assertEqual(len(h.data()["events"]), 3)  # back to the auto-select that is on the same server: nothing has changed

    def test_a_group_renamed_is_no_switch(self):
        h = history.History(os.path.join(self.tmp.name, "h.json"))
        h.record(self.px, now=1000)
        self.px["ut:S/EU"] = self.px.pop("ut:S/Европа")
        self.px["fb:S"].update(now="ut:S/EU", all=["ut:S/EU", "S/DE", "S/SE", "S/NL"])
        h.record(self.px, now=1060)
        self.assertEqual(h.data()["events"], [])
        self.px["fb:S"]["now"] = "S/NL"  # and one that is
        h.record(self.px, now=1120)
        self.assertEqual([(e["from"], e["to"]) for e in h.data()["events"]], [("ut:S/EU", "S/NL")])

    def test_a_check_right_after_the_cores_own(self):
        # the official core names only those it has asked now: whoever was checked within the interval is passed over
        asked, urls = [], {"ut:S/Европа": "https://own.example/204"}
        self.patch(core, "_urltest_urls", lambda: urls)

        def clash(path, method="GET", body=None, timeout=5):
            if path.startswith("/group/"):
                return {"S/SE": 61} if "fb%3A" not in path else {"S/NL": 20}
            if path.startswith("/proxies/"):
                asked.append((urllib.parse.unquote(path.split("/")[2]), urllib.parse.parse_qs(path.split("?")[1])["url"][0]))
                return {"delay": 44}
            return {"proxies": self.px}
        self.patch(core, "clash", clash)
        self.assertEqual(core.test_group("ut:S/Европа"), {"S/SE": 61, "S/DE": 44})
        self.assertEqual(asked, [("S/DE", "https://own.example/204")])
        self.px["S/DE"]["history"] = []  # the check that has just failed wiped it: silent, and not asked for 5 s more
        self.assertEqual(core.test_group("ut:S/Европа"), {"S/SE": 61})
        self.px["S/DE"]["history"], urls["ut:S/Европа"] = [{"delay": 40}], "http://own.example/204"
        self.assertEqual(core.test_group("ut:S/Европа"), {"S/SE": 61, "S/DE": 40})
        self.assertEqual(core.test_group("fb:S"), {"S/NL": 20})
        self.assertEqual(len(asked), 1)

    def test_a_check_of_many_does_not_wait_for_each(self):
        names, clock, asked = ["S/%d" % i for i in range(150)], [0.0], []
        self.px["ut:S/Европа"]["all"] = names
        self.px.update({n: {"type": "Trojan", "history": [{"delay": 90}]} for n in names})
        self.patch(core.time, "monotonic", lambda: clock[0])

        def clash(path, method="GET", body=None, timeout=5):
            if path.startswith("/group/"):
                return {}
            if path.startswith("/proxies/"):  # all of them have just fallen silent: 5 s each, eight at a time
                asked.append(path)
                clock[0] += 5 / 8
                raise core.UnikopError("timeout")
            return {"proxies": self.px}
        self.patch(core, "clash", clash)
        got = core.test_group("ut:S/Европа")
        self.assertLess(clock[0], 20)
        self.assertEqual(len(got), 150 - len(asked))  # of the rest, what the core found out itself within the interval

    def test_the_chat_shows_the_server_and_its_switches(self):
        self.patch(core, "failover_targets", lambda: {"fb:S"})
        self.patch(bot, "_config", lambda: {"sections": [{"name": "S"}]})
        g = botctl.groups()[0]
        self.assertEqual((g["name"], g["now"], g["delay"], g["pick"]), ("S", "S/DE", 40, False))
        self.assertEqual([t for t, _ in g["members"]], ["S/DE", "S/SE", "S/NL", "direct"])  # «Отвечают N из M» is of servers
        h = history.History(os.path.join(self.tmp.name, "h.json"))
        h.record(self.px, now=1000)
        self.px["ut:S/Европа"]["now"] = "S/SE"
        h.record(self.px, now=1060)
        self.assertEqual([(e["group"], e["from"], e["to"]) for e in h.data()["events"]], [("ut:S/Европа", "S/DE", "S/SE")])
        self.patch(notify, "_read_state", lambda: {})
        row = bot._servers(h.data(), 1100, 0)[0]
        self.assertEqual((row["name"], row["marks"]), ("S", [1060]))  # the switch inside the group was not marked


class Names(Root):
    """What the editor's list is made of: core.preview_subscription."""

    def test_the_names_are_of_the_address_in_the_draft(self):
        conn = {"type": "subscription", "name": "P", "url": "https://old.example/s"}
        core.write_atomic(core.sub_path("S/P"), "\n".join(SS % n for n in ("OLD-1", "OLD-2")))
        core.write_atomic(core._source_path("S/P"), core.source_fingerprint(conn))

        def fetch(c, *a, **k):
            asked.append(c["url"])
            return "\n".join(SS % "NEW-%d" % i for i in range(250))
        asked = []
        got = core.preview_subscription(dict(conn), "S/P", fetch=fetch)
        self.assertEqual((got["names"], got["cached"], asked), (["OLD-1", "OLD-2"], True, []))
        got = core.preview_subscription(dict(conn, url="https://new.example/s"), "S/P", fetch=fetch)
        self.assertEqual((got["names"][0], got["cached"], asked), ("NEW-0", False, ["https://new.example/s"]))
        self.assertEqual(len(got["names"]), 250)  # it was cut at 200: «Ни один сервер не подошёл» of a server that is there


class Tag(unittest.TestCase):
    setUpClass = classmethod(test_api.Api.setUpClass.__func__)
    tearDownClass = classmethod(test_api.Api.tearDownClass.__func__)
    req = test_api.Api.req

    def test_a_tag_whose_slash_a_proxy_unescaped(self):
        did = []
        old = core.test_group, core.select
        core.test_group, core.select = (lambda g, url=None: did.append(g) or {}), (lambda g, n: did.append((g, n)))
        try:
            for path in ("groups/%s/test" % urllib.parse.quote("ut:S/Европа", safe=""), "groups/%s/test" % urllib.parse.quote("ut:S/Европа")):
                self.assertEqual(self.req("POST", "/api/" + path, {})[0], 200, path)
            self.assertEqual(self.req("POST", "/api/groups/" + urllib.parse.quote("s:S") + "/select", {"name": "S/NL"})[0], 200)
            self.assertEqual(self.req("POST", "/api/groups/test", {})[0], 404)
        finally:
            core.test_group, core.select = old
        self.assertEqual(did, ["ut:S/Европа", "ut:S/Европа", ("s:S", "S/NL")])


if __name__ == "__main__":
    unittest.main()
