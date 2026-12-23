"""0.8.0: a section that goes past the VPN, or through servers left out on purpose, is said aloud."""
import json
import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from test_071_core import A, Router, config as router_config, link  # noqa: E402
from test_071_health import FakeClash, Root  # noqa: E402
from unikop import bot, bypass, core, history, notify  # noqa: E402
from unikop.generator import generate_all  # noqa: E402
from unikop.model import normalize  # noqa: E402

LINK = "vless://11111111-1111-4111-8111-111111111111@%s.example:443?security=tls&type=tcp#%s"
WG = "[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = 203.0.113.9:51820\nAllowedIPs = 0.0.0.0/0\n" % ("A" * 43 + "=", "B" * 42 + "A=")
KEYS = {"main": {"server_private": "x" * 43 + "=", "client_public": "y" * 43 + "="}}
NOW = int(time.time())


def section(name="Video", servers=("NL", "DE"), **kw):
    return dict({"name": name, "action": "connection", "destinations": "site.example",
                 "connections": [{"type": "link", "name": n, "link": LINK % (n.lower(), n)} for n in servers]}, **kw)


def config(*sections, **settings):
    return normalize({"version": 3, "entries": [{"id": "main", "port": 51821}], "settings": settings, "sections": list(sections)})


class Found(unittest.TestCase):
    """What the build notes."""

    def of(self, *sections, now=None, files=None, **settings):
        meta = {}
        generate_all(config(*sections, **settings), KEYS, {}, "x", meta=meta, now=now, rule_set_files=files)
        return meta["bypass"]

    def test_nothing_to_say(self):
        ut = {"enabled": True, "filter": {"mode": "only", "include": ["NL"]}}
        fb = {"enabled": True, "groups": [{"mode": "only", "include": ["NL"]}, {"mode": "rest"}, {"mode": "direct"}]}
        self.assertEqual(self.of(section(), section("Two", urltest=ut), section("Three", fallback=fb),
                                 {"name": "RU", "action": "bypass", "destinations": "ru"}), [])

    def test_no_servers(self):
        self.assertEqual(self.of(section(servers=())), [("Video", "empty", "")])
        self.assertEqual(self.of(section(servers=()), on_failure="block"), [("Video", "blocked", "")])
        self.assertEqual(self.of(section(servers=(), enabled=False)), [])

    def test_a_subscription_not_loaded(self):
        sub = {"type": "subscription", "name": "Prov", "url": "https://sub.example/x"}
        s = dict(section(), connections=[sub])
        self.assertEqual(self.of(s), [("Video", "unloaded", "")])
        self.assertEqual(self.of(s, on_failure="block"), [("Video", "waiting", "")])
        s = section(fallback={"enabled": True, "groups": [{"mode": "only", "include": ["US"]}, {"mode": "direct"}]})
        s["connections"].append(sub)
        self.assertEqual(self.of(s), [("Video", "unloaded", "")])  # not «выберите заново»: the choice is right
        gone = {"mode": "only", "include": ["US"], "name": "America"}
        for kw in ({"fallback": {"enabled": True, "groups": [gone, {"mode": "rest"}]}}, {"fallback": {"enabled": True, "groups": [gone]}},
                   {"urltest": {"enabled": True, "filter": gone}},
                   {"urltest": {"enabled": True, "filter": gone}, "fallback": {"enabled": True, "groups": [gone, {"mode": "rest", "urltest": True}]}}):
            s = section(**kw)
            s["connections"].append(sub)
            self.assertEqual(self.of(s), [("Video", "missing", "")], kw)  # once, and other servers do carry it

    def test_what_a_section_goes_through(self):
        meta = {}
        wg = {"type": "server", "name": "WG"}
        fb = {"enabled": True, "groups": [{"mode": "direct"}, {"mode": "rest"}]}
        cfg = normalize({"version": 3, "entries": [{"id": "main", "port": 51821}], "settings": {},
                         "servers": [{"type": "wireguard", "name": "WG", "conf": WG}],
                         "sections": [dict(section("A"), connections=[wg]), dict(section("B"), connections=[wg]),
                                      section("Two", urltest={"enabled": True}), section("Dir", fallback=fb), section("None", servers=())]})
        generate_all(cfg, KEYS, {}, "x", meta=meta)
        self.assertEqual(meta["through"], {"A": "A/WG", "B": "A/WG", "Two": "ut:Two"})

    def test_filter_and_groups_nobody_matches(self):
        gone = {"mode": "only", "include": ["US"], "name": "America"}
        self.assertEqual(self.of(section(urltest={"enabled": True, "filter": gone})), [("Video", "all", "")])
        self.assertEqual(self.of(section(fallback={"enabled": True, "groups": [gone, {"mode": "rest"}]})), [("Video", "group", "America")])
        self.assertEqual(self.of(section(fallback={"enabled": True, "groups": [gone, {"mode": "direct"}]})), [("Video", "order", "")])

    def test_direct_first_is_the_owners_choice(self):
        self.assertEqual(self.of(section(fallback={"enabled": True, "groups": [{"mode": "direct"}]})), [])

    def test_direct_came_to_the_top(self):
        gone = {"mode": "only", "include": ["US"]}
        for first in (gone, {"mode": "except", "exclude": ["NL", "DE"]}):
            fb = {"enabled": True, "groups": [first, {"mode": "direct"}, {"mode": "rest"}]}
            self.assertEqual(self.of(section(fallback=fb)), [("Video", "order", "")], first)

    def test_servers_left_out_carry_a_section_by_priority(self):
        for groups in ([{"mode": "except", "exclude": ["NL", "DE"]}], [{"mode": "only", "include": ["US"], "name": "America"}]):
            self.assertEqual(self.of(section(fallback={"enabled": True, "groups": groups})), [("Video", "all", "")], groups)

    def test_an_auto_select_that_is_not_used(self):
        ut = {"enabled": True, "filter": {"mode": "only", "include": ["US"]}}
        self.assertEqual(self.of(section(urltest=ut, fallback={"enabled": True, "groups": [{"mode": "rest"}]})), [])
        self.assertEqual(self.of(section(urltest=ut, fallback={"enabled": True, "groups": [{"mode": "rest", "urltest": True}]})),
                         [("Video", "all", "")])

    def test_a_section_off_by_its_schedule_says_nothing(self):
        day = time.localtime(NOW).tm_wday
        s = section(servers=(), schedule={"days": [(day + 3) % 7], "from": "10:00", "to": "11:00"})
        self.assertEqual(self.of(s, now=NOW), [])

    def test_a_list_not_downloaded(self):
        s = section(lists=["youtube"])
        self.assertEqual([x[:2] for x in self.of(s, files={})], [("Video", "lists")])
        self.assertEqual(self.of(dict(s, action="bypass", connections=[]), files={}), [])  # not meant for the VPN

    def test_own_rule_sets_are_named_once(self):
        s = section(rule_sets=[{"url": "https://a.example/%d.srs" % n} for n in (1, 2)])
        self.assertEqual(self.of(s, files={}), [("Video", "lists", "набор правил")])


class State(Root):
    def setUp(self):
        super().setUp()
        self.active = "active"
        self.patch(core, "service_state", lambda: self.active)
        self.patch(core, "service_restarts", lambda: None)
        self.patch(core, "subscription_info", lambda cfg: {})
        self.sent = []
        notify._write_state({})
        core.write_atomic(notify.path(), json.dumps({"token": "123456:" + "a" * 35, "chat_id": "1"}))

    def runs(self, cfg, found, now=NOW, through=None, n=[0]):
        n[0] += 1
        core.write_atomic(core.P.run_config, json.dumps({"n": n[0]}))
        core.write_atomic(core.applied_path(), json.dumps(cfg))
        if through is None:
            through = {s["name"]: "ut:" + s["name"] for s in cfg["sections"] if s.get("enabled", True) and s["action"] == "connection"}
        bypass.note(found, now, through)
        self.targets = set(through.values())
        self.patch(core, "failover_targets", lambda: self.targets)
        self.health(*self.targets)

    def health(self, *up, down=()):
        state = {"fo:" + t: {"mode": "target", "ok": 1, "fails": 0} for t in up}
        state.update({"fo:" + t: {"mode": "direct", "ok": 0, "fails": 2} for t in down})
        core.write_atomic(core.health_path(), json.dumps(state))

    def tick(self, now):
        self.sent = []
        notify.tick(now, send_fn=lambda text, *_: self.sent.append(text))
        return self.sent


class Notes(State):
    def test_a_rebuild_keeps_since_when(self):
        cfg = config(section(servers=()))
        self.runs(cfg, [("Video", "empty", "")])
        self.runs(cfg, [("Video", "empty", ""), ("Video", "lists", "YouTube")], NOW + 500)
        self.assertEqual([(i["kind"], i["since"]) for i in bypass.current()], [("empty", NOW), ("lists", NOW + 500)])

    def test_notes_of_another_config_are_not_believed(self):
        self.runs(config(section(servers=())), [("Video", "empty", "")])
        core.write_atomic(core.P.run_config, "{}")
        self.assertFalse(bypass.known())
        self.assertEqual(bypass.current(), [])

    def test_applied_by_an_older_version(self):
        core.write_atomic(core.P.run_config, "{}")
        core.write_atomic(core.P.keys, json.dumps(KEYS))
        core.write_atomic(core.applied_path(), json.dumps(config(section(servers=()))))
        bypass.ensure()
        self.assertEqual([i["kind"] for i in bypass.current()], ["empty"])
        os.utime(bypass.path(), (1, 1))
        bypass.ensure()  # once
        self.assertEqual(os.path.getmtime(bypass.path()), 1)

    def test_an_older_version_left_a_list_not_downloaded(self):
        core.write_atomic(core.P.run_config, "{}")
        core.write_atomic(core.P.keys, json.dumps(KEYS))
        core.write_atomic(core.applied_path(), json.dumps(config(section(lists=["youtube"]))))
        bypass.ensure()
        self.assertEqual([i["kind"] for i in bypass.current()], ["lists"])

    def test_status_has_it(self):
        self.runs(config(section(servers=())), [("Video", "empty", "")])
        core.write_atomic(core.P.config, json.dumps(config(section(servers=()))))
        self.assertEqual([i["kind"] for i in core.status()["bypass"]], ["empty"])
        self.active = "inactive"
        self.assertEqual(core.status()["bypass"], [])


class Step(State):
    """«По приоритету» on its step «Напрямую»."""

    def test_noted_and_forgotten(self):
        cfg = config(section(fallback={"enabled": True, "groups": [{"mode": "rest"}, {"mode": "direct"}]}))
        self.runs(cfg, [])
        up = {"NL": False, "net": True}
        clash = FakeClash({"NL": {"type": "VLESS"}, "direct": {"type": "Direct"},
                           "fb:Video": {"type": "Selector", "all": ["NL", "direct"], "now": "NL"}},
                          lambda tag, url: up["NL"] if tag == "NL" else up["net"])
        self.patch(core, "clash", clash)
        self.patch(core, "select", clash.select)
        for i in range(2):
            self.assertEqual(bypass.current(), [])
            core.health_tick(NOW + 30 * i, log=lambda *_: None)
        core.health_tick(NOW + 90, log=lambda *_: None)
        self.assertEqual([(i["section"], i["kind"], i["since"]) for i in bypass.current()], [("Video", "step", NOW + 30)])
        up["NL"] = True
        for i in range(4):
            core.health_tick(NOW + 120 + 30 * i, log=lambda *_: None)
        self.assertEqual(bypass.current(), [])

    def test_one_outage_is_one_message_and_its_end_another(self):
        cfg = config(section(fallback={"enabled": True, "groups": [{"mode": "rest"}, {"mode": "direct"}]}))
        for block in (False, True):
            self.runs(cfg, [("Video", "group", "America")], through={"Video": "fb:Video"})  # an old problem besides, told already
            notify._write_state({"seen": {"partly:Video": "group"}})
            os.remove(core.health_path())
            up = {"NL": True}
            nodes = {"NL": {"type": "VLESS"}, "direct": {"type": "Direct"},
                     "fb:Video": {"type": "Selector", "all": ["NL", "direct"], "now": "NL"}}
            if not block:
                nodes["fo:fb:Video"] = {"type": "Selector", "all": ["fb:Video", "direct"], "now": "fb:Video"}
            clash = FakeClash(nodes, lambda tag, url: tag != "NL" or up["NL"])
            self.patch(core, "clash", clash)
            self.patch(core, "select", clash.select)
            self.patch(core, "watched_targets", lambda: ["fb:Video"] if block else [])
            said = []
            for i in range(24):
                up["NL"] = not 3 <= i < 14
                core.health_tick(NOW + 1000 + 30 * i, log=lambda *_: None)
                said += self.tick(NOW + 1000 + 30 * i)
                if i == 12:
                    self.assertEqual(core.failover_health().get("fb:Video"), "down")  # for the summary and the bot
            self.assertEqual(said, ["секция «Video» идёт мимо VPN: её серверы не отвечают, работает шаг «Напрямую»",
                                    "секция «Video» снова идёт через VPN"], block)

    def test_an_apply_forgets_what_the_config_no_longer_has(self):
        fb = {"enabled": True, "groups": [{"mode": "rest"}, {"mode": "direct"}]}
        self.runs(config(section(fallback=fb), section("Gone", fallback=fb)), [])
        on = {"direct_since": NOW, "fails": 2}
        core.write_atomic(core.health_path(), json.dumps({
            "fo:fb:Gone": {"mode": "target", "ok": 1}, "fb:Gone": dict(on), "fo:fb:Video": {"mode": "target", "ok": 1}, "fb:Video": dict(on)}))
        nodes = {"fb:Video": {"type": "Selector", "all": ["NL", "direct"], "now": "direct"},
                 "fo:fb:Video": {"type": "Selector", "all": ["fb:Video", "direct"], "now": "fb:Video"}}
        clash = FakeClash(nodes, lambda tag, url: True)
        self.patch(core, "clash", clash)
        self.patch(core, "select", clash.select)
        core.reset_failover()
        self.assertEqual(core.failover_health(), {})  # a section closed by its schedule is not «не отвечает»
        self.assertIn(("Video", "step"), [(i["section"], i["kind"]) for i in bypass.current()])  # still there: true
        nodes["fb:Video"]["now"] = "NL"
        core.reset_failover()
        self.assertNotIn("Video", [i["section"] for i in bypass.current()])  # mended: «Обзор» says so at once

    def test_direct_above_the_servers_is_the_owners_choice(self):
        self.runs(config(section(fallback={"enabled": True, "groups": [{"mode": "direct"}, {"mode": "rest"}]})), [])
        clash = FakeClash({"NL": {"type": "VLESS"}, "direct": {"type": "Direct"},
                           "fb:Video": {"type": "Selector", "all": ["direct", "NL"], "now": "direct"}}, lambda tag, url: True)
        self.patch(core, "clash", clash)
        core.health_tick(NOW, log=lambda *_: None)
        self.assertEqual(bypass.current(), [])


class Alerts(State):
    def setUp(self):
        super().setUp()
        self.good = config(section())
        self.runs(self.good, [])
        self.assertEqual(self.tick(NOW), [])

    def test_said_once_and_when_it_is_over(self):
        self.runs(self.good, [("Video", "order", "")])
        self.assertEqual(self.tick(NOW + 30), [])  # it may settle by itself
        self.assertEqual(self.tick(NOW + 150), ["секция «Video» идёт мимо VPN: в группах «По приоритету» выше шага «Напрямую» не осталось серверов — "
                                                "возможно, провайдер их переименовал"])
        self.assertEqual(self.tick(NOW + 180), [])
        self.runs(self.good, [], NOW + 200)
        self.assertEqual(self.tick(NOW + 210), ["секция «Video» снова идёт через VPN"])
        self.assertEqual(self.tick(NOW + 240), [])

    def test_the_worst_of_a_section(self):
        self.runs(self.good, [("Video", "lists", "YouTube"), ("Video", "all", "")])
        self.assertIn("исключённые тоже", self.tick(NOW + 700)[0])
        self.assertEqual(len(self.sent), 1)

    def test_an_apply_under_way_is_not_the_end(self):
        self.runs(self.good, [("Video", "order", "")])
        self.tick(NOW + 150)
        core.write_atomic(core.P.run_config, "{}")  # the core has the new config, the notes are still to come
        self.assertEqual(self.tick(NOW + 180), [])
        self.active = "activating"
        self.assertEqual(self.tick(NOW + 185), [])
        self.active = "active"
        self.runs(self.good, [("Video", "order", "")], NOW + 190)
        self.assertEqual(self.tick(NOW + 210), [])
        self.runs(self.good, [], NOW + 220)
        self.assertEqual(len(self.tick(NOW + 240)), 1)

    def test_not_back_while_its_server_is_silent(self):
        self.runs(self.good, [("Video", "order", "")])
        self.tick(NOW + 150)
        self.runs(self.good, [], NOW + 200)
        self.health()  # not checked yet
        self.assertEqual(self.tick(NOW + 210), [])
        self.health(down=self.targets)
        self.assertEqual(self.tick(NOW + 240), ["сервер секции «Video» не отвечает — её трафик пошёл напрямую"])

    def test_what_never_left_the_vpn_does_not_come_back_to_it(self):
        self.runs(self.good, [("Video", "all", "")])
        self.assertEqual(len(self.tick(NOW + 150)), 1)
        self.runs(self.good, [], NOW + 200)
        self.assertEqual(self.tick(NOW + 210), ["секция «Video» снова работает, как настроена"])

    def test_direct_chosen_by_the_owner_is_not_back(self):
        self.runs(self.good, [("Video", "order", "")])
        self.tick(NOW + 150)
        self.runs(self.good, [], NOW + 200, through={})
        self.targets = {"fb:Video"}
        self.health("fb:Video")  # its step «Напрямую» answers
        self.assertEqual(self.tick(NOW + 210), [])
        self.assertEqual(notify._read_state()["seen"], {})

    def test_does_not_work_as_set_up_while_its_server_is_silent(self):
        self.runs(self.good, [("Video", "lists", "YouTube")])
        self.assertEqual(len(self.tick(NOW + 700)), 1)
        self.health(down=self.targets)
        self.assertEqual(len(self.tick(NOW + 730)), 1)
        self.runs(self.good, [], NOW + 800)
        self.health(down=self.targets)
        self.assertEqual(self.tick(NOW + 810), [])
        self.health(*self.targets)
        self.assertEqual(sorted(self.tick(NOW + 840)), ["секция «Video» снова работает, как настроена", "сервер секции «Video» снова отвечает"])

    def test_a_short_trouble_does_not_repeat_the_old_one(self):
        self.runs(self.good, [("Video", "group", "America")])
        self.assertEqual(len(self.tick(NOW + 150)), 1)
        for t in (200, 1000):
            self.runs(self.good, [("Video", "order", "")], NOW + t)
            self.assertEqual(self.tick(NOW + t + 30), [])
            self.runs(self.good, [("Video", "group", "America")], NOW + t + 60)
            self.assertEqual(self.tick(NOW + t + 90) + self.tick(NOW + t + 400), [])
        self.runs(self.good, [("Video", "order", "")], NOW + 2000)
        self.assertEqual(len(self.tick(NOW + 2200)), 1)
        self.runs(self.good, [], NOW + 2300)
        self.assertEqual(self.tick(NOW + 2310), ["секция «Video» снова идёт через VPN"])  # both are over: said once
        self.assertEqual(self.tick(NOW + 2340), [])

    def test_a_shared_server_bears_the_name_of_another_section(self):
        cfg = config(section("A"), section("B"))
        self.runs(cfg, [("B", "empty", "")], through={"A": "A/WG"})
        self.assertEqual(len(self.tick(NOW + 150)), 1)
        self.runs(cfg, [], NOW + 200, through={"A": "fb:A", "B": "A/WG"})
        self.health("fb:A")
        self.assertEqual(self.tick(NOW + 210), [])  # its own is not checked yet
        self.health("fb:A", "A/WG")
        self.assertEqual(self.tick(NOW + 240), ["секция «B» снова идёт через VPN"])

    def test_direct_put_above_a_silent_server_is_not_its_answer(self):
        fb = {"enabled": True, "groups": [{"mode": "direct"}, {"mode": "rest"}]}
        for found in ([], [("Video", "order", "")]):
            self.runs(self.good, [], through={"Video": "fb:Video"})
            self.health(down=self.targets)
            notify._write_state({"seen": {"server:fb:Video": "down"}})
            self.runs(config(section(fallback=fb)), found, NOW + 200, through={"Video": "fb:Video"} if found else {})
            self.targets = {"fb:Video"}
            self.health("fb:Video")  # answers through «Напрямую»
            self.assertEqual(self.tick(NOW + 230), [], found)

    def test_another_server_in_place_of_the_silent_one(self):
        for up in (True, False):
            self.runs(self.good, [], through={"Video": "Video/NL"})
            notify._write_state({"seen": {}})
            self.health(down=self.targets)
            self.assertEqual(len(self.tick(NOW + 30)), 1)
            self.runs(self.good, [], NOW + 60, through={"Video": "ut:Video"})
            self.health(*self.targets if up else (), down=() if up else self.targets)
            self.assertEqual(self.tick(NOW + 90), ["сервер секции «Video» снова отвечает"] if up else [])
            self.assertEqual(self.tick(NOW + 120), [])

    def test_a_silent_server_outside_the_hours(self):
        off = {"days": [(time.localtime(NOW).tm_wday + 3) % 7], "from": "10:00", "to": "11:00"}
        self.runs(self.good, [])
        self.health(down=self.targets)
        self.assertEqual(len(self.tick(NOW + 30)), 1)
        self.runs(config(section(schedule=off)), [], NOW + 60)
        self.targets = set()
        self.health()
        self.assertEqual(self.tick(NOW + 90), [])
        self.runs(self.good, [], NOW + 120)
        self.health(down=self.targets)
        self.assertEqual(self.tick(NOW + 150), [])  # not again at every opening
        self.health(*self.targets)
        self.assertEqual(self.tick(NOW + 180), ["сервер секции «Video» снова отвечает"])

    def test_from_bad_to_worse_is_not_mended(self):
        self.runs(self.good, [("Video", "group", "America")])
        self.tick(NOW + 150)
        self.runs(self.good, [("Video", "order", "")], NOW + 200)
        self.assertEqual(self.tick(NOW + 210), [])
        self.assertIn("идёт мимо VPN", self.tick(NOW + 400)[0])
        self.assertEqual(len(self.sent), 1)

    def test_the_hours_of_a_section(self):
        """Told once, not at every opening; and a rebuild that failed at the opening is not «снова идёт»."""
        day = time.localtime(NOW).tm_wday
        always = {"days": [day, (day + 1) % 7], "from": "00:00", "to": "00:00"}
        cfg = config(section(schedule=always))
        self.runs(cfg, [("Video", "order", "")])
        core.write_atomic(core.schedule_path(), json.dumps(["Video"]))
        self.assertEqual(len(self.tick(NOW + 150)), 1)
        self.runs(cfg, [], NOW + 200)
        core.write_atomic(core.schedule_path(), "[]")  # built without it, on by the clock
        self.assertEqual(self.tick(NOW + 210), [])
        self.runs(cfg, [("Video", "order", "")], NOW + 300)
        core.write_atomic(core.schedule_path(), json.dumps(["Video"]))
        self.assertEqual(self.tick(NOW + 310), [])
        self.assertEqual(self.tick(NOW + 700), [])

    def test_a_section_deleted_switched_off_or_sent_elsewhere_is_not_back(self):
        for cfg in (config(section("Other")), config(section(enabled=False)), config(section(action="bypass")), config(section(action="block"))):
            self.runs(self.good, [("Video", "order", "")])
            notify._write_state({"seen": {"bypass:Video": "order"}})
            self.runs(cfg, [])
            self.assertEqual(self.tick(NOW + 210), [])
            self.assertEqual(notify._read_state()["seen"].get("bypass:Video"), None)  # switched on again, it is news

    def test_off_by_its_schedule_is_not_news_every_day(self):
        off = {"days": [(time.localtime(NOW).tm_wday + 3) % 7], "from": "10:00", "to": "11:00"}
        notify._write_state({"seen": {"bypass:Video": "order"}})
        self.runs(config(section(schedule=off)), [])
        self.assertEqual(self.tick(NOW), [])
        self.runs(self.good, [("Video", "order", "")])
        self.assertEqual(self.tick(NOW + 700), [])

    def test_with_the_event_of_the_servers(self):
        core.write_atomic(notify.path(), json.dumps({"token": "123456:" + "a" * 35, "chat_id": "1", "events": ["dns"]}))
        self.runs(self.good, [("Video", "order", "")])
        self.assertEqual(self.tick(NOW + 150), [])


class Apply(Router):
    def test_noted_by_a_real_apply_and_by_the_timer(self):
        only = {"enabled": True, "groups": [{"mode": "only", "include": ["old.example"], "name": "Main"}, {"mode": "direct"}]}
        secs = [{"name": "V", "action": "connection", "connections": [{"type": "server", "name": "P"}],
                 "destinations": "example.com", "fallback": only}]
        self.save(router_config(sections=secs))
        self.assertTrue(bypass.known())
        self.assertEqual(bypass.current(), [])
        self.web[A] = link("renamed.example")  # the provider renames its servers: nobody presses «Применить»
        self.age()
        self.maint()
        self.assertTrue(bypass.known())
        self.assertEqual([(i["section"], i["kind"]) for i in bypass.current()], [("V", "order")])


    def test_a_second_subscription_not_downloaded_mends_nothing(self):
        gone = {"mode": "only", "include": ["US"], "name": "America"}
        for kw, kind in (({"urltest": {"enabled": True, "filter": gone}}, "all"),
                         ({"fallback": {"enabled": True, "groups": [gone, {"mode": "rest"}]}}, "group")):
            servers = [{"type": "subscription", "name": "P", "url": A}, {"type": "subscription", "name": "P2", "url": A + "2"}]
            for n, want in ((1, kind), (2, "missing")):
                self.save(router_config(servers=servers[:n], sections=[dict({
                    "name": "V", "action": "connection", "destinations": "example.com",
                    "connections": [{"type": "server", "name": s["name"]} for s in servers[:n]]}, **kw)]))
                self.assertEqual([i["kind"] for i in bypass.current()], [want])
                self.assertTrue(bypass.through()["V"])


def conn(cid, chains, rule="domain_suffix=site.example => route(x)", down=0):
    return {"id": cid, "chains": chains, "rule": rule, "upload": 0, "download": down,
            "metadata": {"sourceIP": "192.168.0.5", "host": "site.example"}}


class Bytes(State):
    def past(self, conns, cfg=None, found=(), minutes=1):
        self.runs(cfg or config(section()), list(found))
        h = history.History(os.path.join(core.P.run, "history.json"))
        h.note_bare()
        noon = time.mktime(time.localtime(NOW)[:3] + (12, 0, 0, 0, 0, -1))
        h.record_traffic([dict(c, download=0) for c in conns], noon)
        h.record_traffic(conns, noon + 10)
        h.record_traffic([], noon + 60)
        self.noon = noon
        return h, h.bypass_today(noon)

    def test_what_left_past_the_servers(self):
        h, got = self.past([conn("a", ["direct", "fo:ut:Video"], down=100), conn("b", ["direct", "fb:Video", "fo:fb:Video"], down=30),
                            conn("c", ["Video/NL", "ut:Video", "fo:ut:Video"], down=7), conn("d", ["direct"], "final", 5),
                            conn("e", ["direct"], "clash_mode=Direct => route(direct)", 9)])
        self.assertEqual(got, {"fo:ut:Video": 100, "fo:fb:Video": 30})
        self.assertEqual(notify.bypass_by_section(got), {"Video": 130})
        self.assertEqual(sum(h.days[time.strftime("%Y-%m-%d", time.localtime(self.noon))]["targets"].values()), 151)  # as before

    def test_a_section_with_no_servers_is_known_by_its_rule(self):
        cfg = config(section(servers=()), {"name": "RU", "action": "bypass", "destinations": "ru.example"})
        _, got = self.past([conn("a", ["direct"], "domain_suffix=site.example => route(direct)", 50),
                            conn("b", ["direct"], "domain_suffix=ru.example => route(direct)", 70)], cfg, [("Video", "empty", "")])
        self.assertEqual(got, {"s:Video": 50})

    def test_direct_first_by_choice_is_not_past(self):
        cfg = config(section(fallback={"enabled": True, "groups": [{"mode": "direct"}, {"mode": "rest"}]}))
        _, got = self.past([conn("a", ["direct", "fb:Video", "fo:fb:Video"], down=30)], cfg)
        self.assertEqual(got, {})

    def test_kept_over_a_restart_and_read_by_the_summary_and_the_bot(self):
        h, _ = self.past([conn("a", ["direct", "fo:ut:Video"], down=3 << 30)])
        h.save()
        self.assertEqual(history.History(h.path).bypass_today(self.noon), {"fo:ut:Video": 3 << 30})
        self.assertIn("Мимо VPN, пока серверы не отвечали или их не было:\n  Video — 3.0 ГБ", notify.summary(self.noon + 86400))
        d = bot._traffic(h.data(), "week", self.noon)
        self.assertIn("Мимо VPN: 3", d["notes"][0][0])
        self.assertIn("«Video»", d["notes"][0][0])

    def test_a_day_of_an_older_version(self):
        self.runs(config(section()), [])
        core.write_atomic(os.path.join(core.P.run, "history.json"), json.dumps(
            {"days": {time.strftime("%Y-%m-%d"): {"devices": {"192.168.0.5": [1, 2 << 30]}, "targets": {"ut:Video": 5}}}}))
        h = history.History(os.path.join(core.P.run, "history.json"))
        self.assertEqual(h.bypass_today(), {})
        self.assertNotIn("Мимо VPN", notify.summary(NOW + 86400))
        self.assertFalse([t for t, _ in bot._traffic(h.data(), "week", NOW)["notes"] if "Мимо" in t])


if __name__ == "__main__":
    unittest.main()
