"""0.7.1: Telegram: taps under several alerts, alerts that stopped or came twice, what the cards say of a stopped or
crashing service, a group that became a supergroup, outages nobody watched, small and renamed traffic."""
import contextlib
import io
import json
import os
import time
import unittest
import urllib.error
from unittest import mock

from tests import test_050 as t050
from tests import test_060 as t060
from tests import test_070 as t070
from tests import test_update as tupd
from unikop import bot, botctl, charts, core, draw, update
from unikop.i18n import set_language

G = 1024 ** 3
MONDAY_11 = t050.MONDAY_10 + 3600


class Taps(t070.Control):
    def setUp(self):
        super().setUp()
        self.px["s:Музыка"] = {"type": "Selector", "now": "Музыка/NL", "all": ["Музыка/NL", "Музыка/DE"]}
        self.px.update({"Музыка/NL": {"type": "VLESS"}, "Музыка/DE": {"type": "VLESS"}})
        self.delays = {"Видео/DE": 80, "Музыка/DE": 70}
        self.up, self.down = set(), {"s:Видео": {}, "s:Музыка": {}}
        self.cfg["sections"].append({"name": "Музыка", "action": "connection"})
        p = mock.patch.object(core, "failover_targets", lambda: {"s:Видео", "s:Музыка", "ut:ИИ"})
        p.start()
        self.patches.append(p)

    def alert(self, section, server="NL"):
        return "x:a:%s:%s" % (botctl._h("s:" + section), botctl._h("%s/%s" % (section, server)))

    def test_two_alerts_tapped_at_once(self):
        self.go(self.press(self.alert("Видео"), uid=1), self.press(self.alert("Музыка"), uid=2), self.press(self.alert("Видео"), uid=3))
        self.assertEqual(sorted(self.did), [("select", "s:Видео", "Видео/DE"), ("select", "s:Музыка", "Музыка/DE")])

    def test_both_outcomes_wait_for_telegram(self):
        call, dead = self.n._call, ["«Видео» теперь"]

        def flaky(method, body=None, *a, **kw):
            if any(x in json.dumps(body, ensure_ascii=False) for x in dead):
                raise core.UnikopError("нет связи с Telegram: timed out")
            return call(method, body, *a, **kw)
        for silent in (["«Видео» теперь"], ["«Видео» теперь", "«Музыка» теперь"]):
            self.did.clear()
            self.px["s:Видео"]["now"], self.px["s:Музыка"]["now"] = "Видео/NL", "Музыка/NL"
            dead[:] = silent
            with mock.patch.object(self.n, "_call", flaky):
                self.go(self.press(self.alert("Видео"), uid=1), self.press(self.alert("Музыка"), uid=2))
                self.assertEqual(len(self.did), 2)
                self.go()  # still silent: nothing is lost
                dead.clear()
                self.go()
                said = [str(b) for m, b, _ in self.calls if m.startswith(("send", "editMessage"))]
                self.assertEqual(["Видео" in x for x in said], [True] if len(silent) == 1 else [True, False], said)
                self.assertEqual(self.go()[0], None)  # once

    def test_a_late_outcome_is_still_true(self):
        """Another server picked, or everything else done to the VPN, since: the old «Готово» would say what is not so."""
        call = self.n._call
        self.px["s:Видео"]["all"] = ["Видео/NL", "Видео/DE", "Видео/FR"]
        self.px["Видео/FR"], self.delays["Видео/FR"] = {"type": "VLESS"}, 90

        def flaky(method, body=None, *a, **kw):
            if "теперь через «DE»" in json.dumps(body, ensure_ascii=False):
                raise core.UnikopError("нет связи с Telegram: timed out")
            return call(method, body, *a, **kw)
        pick = "x:p:%s:%s" % (botctl._h("s:Видео"), botctl._h("Видео/FR"))
        for later, kept in ((pick, False), ("x:rules", False), ("x:srv", True), (self.alert("Музыка", "?"), True)):
            self.px["s:Видео"]["now"] = "Видео/NL"
            with mock.patch.object(self.n, "_call", flaky):
                self.go(self.press(self.alert("Видео"), uid=1), self.press(later, uid=2))
            self.go()
            said = [str(b) for m, b, _ in self.calls if m.startswith(("send", "editMessage"))]
            self.assertEqual(["теперь через «DE»" in x for x in said], [True] if kept else [], (later, said))

    def test_the_menu_does_not_cancel_a_switch(self):
        self.go(self.press(self.alert("Видео"), uid=1), self.press("x:new", uid=2), self.command(uid=3))
        self.assertEqual(self.did, [("select", "s:Видео", "Видео/DE")])
        self.assertEqual(len([c for c in self.calls if c[0].startswith("send") and "Что сделать" in str(c[1])]), 1)  # the menu once

    def test_a_blocked_section_is_not_said_to_come_back_later(self):
        for watched, later in ((["s:Видео"], False), ([], True)):
            with mock.patch.object(core, "watched_targets", lambda sb=None: watched):
                for data in (self.alert("Видео"), "x:p:%s:%s" % (botctl._h("s:Видео"), botctl._h("Видео/DE"))):
                    self.px["s:Видео"]["now"] = "Видео/NL"
                    text, _ = self.go(self.press(data))
                    self.assertIn("«Видео» теперь через «DE».", text)
                    self.assertEqual("минуту-полторы" in text, later, (data, text))


class Card(t060.BotCase):
    def test_a_service_restarting_in_a_loop(self):
        self.n._write_state({"restart_log": [[self.NOW - 400, 1], [self.NOW - 10, 9]]})
        _, text = bot.status_card(bot._history(), self.NOW, "dark")
        self.assertIn("перезапускается по кругу: 8 раз", text)
        self.assertNotIn("Всё работает", text)
        self.svc = "inactive"
        with mock.patch.object(core, "stopped_path", lambda: __file__):  # stopped by the owner: the log outlives it
            _, text = bot.status_card(bot._history(), self.NOW, "dark")
        self.assertIn("VPN выключен", text)
        self.assertNotIn("по кругу", text)

    def test_a_service_that_does_not_run_is_said_once(self):
        self.svc = "failed"
        self.n._write_state({"service_down_since": self.NOW - 600})
        _, text = bot.status_card(bot._history(), self.NOW, "dark")
        self.assertEqual(text.count("лужб"), 1, text)

    def test_servers_of_a_stopped_service(self):
        self.assertEqual(bot.servers_card(bot._history(), self.NOW, "dark")[1], "Серверы: отказов сейчас нет")
        self.svc = "inactive"
        for up, down in (({"ut:Видео"}, {}), (set(), {"ut:Видео": {}})):
            self.up, self.down, seen = up, down, []
            with mock.patch.object(charts, "servers", lambda d, theme: seen.append(d)):
                _, text = bot.servers_card(bot._history(), self.NOW, "dark")
            self.assertEqual(text, "VPN не работает — серверы сейчас не проверяются")
            self.assertEqual(seen[0]["more"], text)
            self.assertEqual({(r["state"], r["value"]) for r in seen[0]["rows"]}, {(None, "—")})
        self.addCleanup(set_language, "ru")
        for lang in ("ru", "en"):
            set_language(lang)
            text = bot.servers_card(bot._history(), self.NOW, "dark")[1]
            self.assertEqual(draw.fit(text, 12, charts.W - 2 * charts.PAD), text)  # not cut on the picture

    def test_a_gap_is_not_a_short_history(self):
        hour = self.NOW - self.NOW % 3600
        slot = lambda: {"devices": {"192.168.0.5": [0, G]}, "targets": {}}
        day = lambda i: time.strftime("%Y-%m-%d", time.localtime(self.NOW - i * 86400))
        gap = {"hours": {str(hour - i * 3600): slot() for i in range(48) if i not in (22, 23, 24)},
               "days": {day(i): slot() for i in range(35) if i not in (6, 29)}}
        new = {"hours": {str(hour - i * 3600): slot() for i in range(5)}, "days": {day(i): slot() for i in range(3)}}
        for period in bot.PERIODS:
            self.assertEqual(bot._traffic(gap, period, self.NOW)["notes"], [], period)
            self.assertTrue(bot._traffic(new, period, self.NOW)["notes"], period)
            seen = []
            with mock.patch.object(charts, "devices", lambda d, theme: seen.append(d["more"])):
                bot.devices_card(gap, period, self.NOW, "dark")
                bot.devices_card(new, period, self.NOW, "dark")
            self.assertEqual([bool(x) for x in seen], [False, True], period)

    def test_small_traffic(self):
        self.addCleanup(set_language, "ru")
        for lang, want in (("ru", ("31 КБ", "1 КБ", "0 МБ", "1 МБ", "1023 КБ")), ("en", ("31 KB", "1 KB", "0 MB", "1 MB", "1023 KB"))):
            set_language(lang)
            self.assertEqual(tuple(charts.size(n) for n in (32000, 3, 0, 1024 ** 2 - 1, 1023 * 1024)), want)
        set_language("ru")
        said, text = [], draw.Canvas.text
        with mock.patch.object(draw.Canvas, "text", lambda c, x, y, s, *a, **kw: said.append(s) or text(c, x, y, s, *a, **kw)):
            for n in (32000, 3):
                t060.decode(charts.traffic({"title": "Т", "when": "", "total": n, "down": n, "up": 0, "bars": [("", 0), ("", n)], "parts": [("А", n, 1)]}))
        self.assertIn("20 КБ", said)  # the axis
        self.assertFalse([s for s in said if "МБ" in s and s != "Загрузка 31 КБ · отдача 0 МБ" and s != "Загрузка 1 КБ · отдача 0 МБ"], said)

    def test_a_renamed_section_keeps_its_traffic(self):
        self.cfg["sections"] = [{"name": "Office", "action": "connection"}]
        days = {time.strftime("%Y-%m-%d", time.localtime(self.NOW - i * 86400)):
                {"devices": {"192.168.0.5": [0, G]}, "targets": {"Office/Solo" if i < 1 else "Work/Solo" if i < 4 else "fo:s:Work": G}} for i in range(6)}
        parts = {name: (v, c) for name, v, c in bot._traffic({"days": days}, "week", self.NOW)["parts"]}
        self.assertEqual(parts, {"Office": (G, 1), "Work (секции больше нет)": (5 * G, "other")})
        for key, want in (("s:Work", "Work (секции больше нет)"), ("direct|ip_cidr=[10.0.0.0/8] => route(direct)", "Напрямую, без секции"),
                          ("ut:Office", "Office"), ("Office/A/B", "Office"), ("что-то", "Другое"), ("", "Другое")):
            self.assertEqual(self.n._traffic_of(key, self.cfg["sections"]), want)
        with open(os.path.join(core.P.run, "history.json"), "w") as f:
            json.dump({"days": days}, f)
        text = self.n.summary(self.NOW + 86400)
        self.assertIn("Work (секции больше нет) — 5.0 ГБ", text)
        self.assertNotIn("Другое", text)


    def running(self, *names):
        return mock.patch.object(core, "applied_config", lambda: {"sections": [{"name": n, "action": "connection"} for n in names]})

    def test_a_section_that_still_runs_is_not_gone(self):
        """config.json with a typo; a section renamed or deleted, saved and not applied yet."""
        day = time.strftime("%Y-%m-%d", time.localtime(self.NOW - 86400))
        days = {day: {"devices": {"192.168.0.5": [0, G]}, "targets": {"fo:ut:Видео": G}}}
        with open(os.path.join(core.P.run, "history.json"), "w") as f:
            json.dump({"days": days}, f)

        def said():
            text = self.n.summary(self.NOW)
            self.assertIn(" — 1.0 ГБ", text)
            return bot._traffic({"days": days}, "week", self.NOW)["parts"][0][0], next(x for x in text.splitlines() if "Видео" in x)
        with self.running("Видео"):
            with mock.patch.object(core, "load_config", side_effect=core.UnikopError("некорректный JSON")):
                self.assertEqual(said(), ("Видео", "  Видео — 1.0 ГБ"))
                self.assertEqual([r["name"] for r in bot._servers({}, self.NOW, 0)], ["Видео"])
            self.cfg["sections"] = [{"name": "Кино", "action": "connection"}]
            self.assertEqual(said(), ("Видео", "  Видео — 1.0 ГБ"))
        with self.running("Кино"):
            self.assertEqual(said(), ("Видео (секции больше нет)", "  Видео (секции больше нет) — 1.0 ГБ"))


class Alerts(t050.Telegram):
    def setUp(self):
        super().setUp()
        self.n.save(token=self.TOKEN, chat_id="42", events=[e for e in self.n.EVENTS if e != "summary"])
        os.makedirs(core.P.run, exist_ok=True)

    def state(self, **kw):
        self.n._write_state(dict(self.n._read_state(), **kw))

    def test_running_out_and_then_over(self):
        end = 1_000_000 + 2 * 86400
        plan = lambda used: {"Видео/Моя": {"userinfo": {"total": 100 * G, "used": used * G, "expire": end}}}
        self.subs = plan(10)
        self.tick(1_000_000 - 5 * 86400)
        self.subs = plan(91)
        self.tick()
        self.assertEqual(len(self.sent), 2)
        self.subs = plan(100)
        for t in (60, 120):
            self.tick(1_000_000 + t)
        self.assertEqual(self.sent[2:], ["подписка «Моя»: трафик закончился"])
        for t in (30, 60):
            self.tick(end + t)
        self.assertEqual(self.sent[3:], ["подписка «Моя»: срок истёк"])

    def test_what_070_has_said_is_not_said_again(self):
        self.subs = {"Видео/Моя": {"userinfo": {"total": 100, "used": 100, "expire": 5}}, "Видео/Другая": {"userinfo": {"total": 100, "used": 95}}}
        self.state(seen={"quota:Видео/Моя": "low", "expire:Видео/Моя": "soon", "quota:Видео/Другая": "low"})
        self.tick()
        self.tick(1_000_030)
        self.assertEqual(self.sent, [])
        self.subs["Видео/Другая"]["userinfo"]["used"] = 100
        self.tick(1_000_060)
        self.assertEqual(self.sent, ["подписка «Другая»: трафик закончился"])

    def test_070_reads_what_is_written(self):
        """Back to 0.7.0 and here again: 0.7.0 has one word for «running out» and «over»."""
        def tick_070(now):
            """What 0.7.0's tick says and leaves in the state."""
            st, cur = self.n._read_state(), {}
            for key, i in self.subs.items():
                u = i["userinfo"]
                if u["total"] - u["used"] < u["total"] / 10:
                    cur["quota:" + key] = "low"
                if u.get("expire") and u["expire"] - now < 3 * 86400:
                    cur["expire:" + key] = "soon"
            news = [k for k, v in cur.items() if (st.get("seen") or {}).get(k) != v]
            self.state(seen=cur)
            return news
        over, low = {"total": 100, "used": 100, "expire": 5}, {"total": 100, "used": 95}
        self.tick(999_000)
        self.subs = {"Видео/Моя": {"userinfo": dict(over)}, "Видео/Другая": {"userinfo": dict(low)}}
        self.tick()
        self.assertEqual(len(self.sent), 3)
        self.assertEqual(tick_070(1_000_030), [])
        self.tick(1_000_060)
        self.assertEqual(len(self.sent), 3)
        self.subs["Видео/Новая"] = {"userinfo": dict(over)}  # its whole life under 0.7.0
        self.assertEqual(tick_070(1_000_090), ["quota:Видео/Новая", "expire:Видео/Новая"])
        self.subs["Видео/Другая"]["userinfo"]["used"] = 100  # ended there without a word: said here
        self.assertEqual(tick_070(1_000_120), [])
        for t in (150, 180):
            self.tick(1_000_000 + t)
        self.assertEqual(self.sent[3:], ["подписка «Другая»: трафик закончился"])

    def test_renewed_under_070(self):
        """Over here, renewed and running out again under 0.7.0, which leaves our note as it was: 0.7.0 has said
        that it runs out, and nobody that it is over once more."""
        plan = lambda used: {"Видео/Моя": {"userinfo": {"total": 100, "used": used}}}
        self.tick(999_000)
        self.subs = plan(100)
        self.tick()
        self.assertEqual(self.sent, ["подписка «Моя»: трафик закончился"])
        for seen in ({}, {"quota:Видео/Моя": "low"}):  # what 0.7.0 writes
            self.state(seen=seen)
        self.subs = plan(95)
        self.tick(1_000_060)
        self.assertEqual(len(self.sent), 1)
        self.subs = plan(100)
        self.tick(1_000_090)
        self.assertEqual(self.sent[1:], ["подписка «Моя»: трафик закончился"])

    def test_a_config_that_cannot_be_read_repeats_nothing(self):
        self.subs = {}
        self.tick(999_000)
        plan = {"Видео/Моя": {"userinfo": {"total": 100, "used": 100}}}
        with mock.patch.object(core, "subscription_info", lambda cfg: plan if cfg.get("sections") else {}), \
                mock.patch.object(core, "applied_config", lambda: {"sections": [{"name": "Видео"}]}):
            with mock.patch.object(core, "load_config", lambda: {"sections": [{"name": "Видео"}]}):
                self.tick()
            with mock.patch.object(core, "load_config", side_effect=core.UnikopError("некорректный JSON")):
                self.tick(1_000_030)
            with mock.patch.object(core, "load_config", lambda: {"sections": [{"name": "Видео"}]}):
                self.tick(1_000_060)
        self.assertEqual(self.sent, ["подписка «Моя»: трафик закончился"])

    def test_a_plan_that_never_ends(self):
        for never in ("9223372036854775807", "1e300", "1797242400000"):
            self.assertEqual(core.parse_userinfo("upload=1; download=2; total=10; expire=" + never), {"used": 3, "total": 10, "expire": 0})
            self.assertIsNone(core.parse_userinfo("upload=1; expire=" + never))
        self.assertEqual(core.parse_userinfo("expire=4000000000")["expire"], 4000000000)
        with mock.patch.object(core, "_meta_path", lambda key: os.path.join(core.P.run, "x.meta")):
            with open(core._meta_path(""), "w") as f:  # saved by the version before
                json.dump({"userinfo": {"used": 1, "total": 10, "expire": 2 ** 63}, "at": 5}, f)
            self.assertEqual(core._sub_meta("x"), {"userinfo": {"used": 1, "total": 10, "expire": 0}, "at": 5})

    def test_a_summary_that_fails_does_not_stop_the_alerts(self):
        self.n.save(events=["server", "summary"])
        self.tick(MONDAY_11 - 86400)
        self.down = {"ut:Видео": {}}
        with mock.patch.object(self.n, "summary", side_effect=OverflowError("x")), contextlib.redirect_stderr(io.StringIO()) as err:
            self.tick(MONDAY_11)
        self.assertEqual(len(self.sent), 1)
        self.assertIn("«Видео» не отвечает", self.sent[0])
        self.assertIn("OverflowError", err.getvalue())
        with mock.patch.object(self.n, "summary", lambda now=None: "сводка"):  # not lost: the week is not marked
            self.tick(MONDAY_11 + 30)
        self.assertEqual(self.sent[1:], ["сводка"])

    def outages(self):
        return self.n._read_state()["outages"]

    def test_a_stop_ends_an_outage(self):
        self.tick(1000)
        self.down = {"ut:Видео": {}}
        self.tick(1030)
        self.tick(1330)
        self.svc = "inactive"
        with mock.patch.object(core, "stopped_path", lambda: __file__):
            for t in range(1360, 1360 + 48 * 3600, 580):
                self.tick(t)
        self.svc, self.down, self.up = "active", {}, {"ut:Видео"}
        self.tick(1360 + 48 * 3600)
        self.assertEqual(self.outages(), [["ut:Видео", 1030, 1360]])

    def test_a_crash_for_long_ends_it_a_restart_does_not(self):
        self.tick(1000)
        self.down = {"ut:Видео": {}}
        self.tick(1030)
        self.svc = "failed"
        self.tick(1060)
        self.assertEqual(self.outages(), [["ut:Видео", 1030, 0]])
        self.tick(1060 + self.n.SERVICE_GRACE)
        self.assertEqual(self.outages(), [["ut:Видео", 1030, 1060]])

    def test_a_router_that_was_off(self):
        self.tick(1000)
        self.down = {"ut:Видео": {}}
        self.tick(1030)
        self.tick(1060)
        self.tick(1060 + 30 * 3600)  # still dead: another outage, not thirty hours of the first
        self.assertEqual(self.outages(), [["ut:Видео", 1030, 1060], ["ut:Видео", 1060 + 30 * 3600, 0]])


class Group(t050.Telegram):
    """A basic group that became a supergroup: Telegram says its new id once, in the refusal."""

    def setUp(self):
        super().setUp()
        self.asked, self.always = [], False

        def open_(req, timeout=None):
            body = json.loads(req.data.decode())
            self.asked.append(body.get("chat_id"))
            if body.get("chat_id") == "-42" or self.always:
                raise urllib.error.HTTPError("u", 400, "x", {}, io.BytesIO(json.dumps(
                    {"ok": False, "description": "Bad Request: group chat was upgraded to a supergroup chat",
                     "parameters": {"migrate_to_chat_id": -10042 - len(self.asked)}}).encode()))
            return contextlib.nullcontext(mock.Mock(read=lambda n: b'{"ok": true, "result": {}}'))
        self.p = mock.patch.object(self.n, "_ways", lambda own=False: iter([(("direct", None), contextlib.nullcontext(mock.Mock(open=open_)))]))
        self.p.start()
        self.write(chat_id="-42", chat_type="group", quiet="23-8")

    def tearDown(self):
        self.p.stop()
        super().tearDown()

    def write(self, **kw):
        os.makedirs(core.P.root, exist_ok=True)
        with open(self.n.path(), "w") as f:
            json.dump(dict({"token": self.TOKEN, "menu": True}, **kw), f)

    def test_the_alert_arrives_and_the_id_is_kept(self):
        self.n.send("проверка")
        self.assertEqual(self.asked, ["-42", "-10043"])
        s = self.n.settings()
        self.assertEqual((s["chat_id"], s["chat_type"], s["quiet"]), ("-10043", "supergroup", "23-8"))
        self.n.send("ещё")
        self.assertEqual(self.asked[2:], ["-10043"])

    def test_no_endless_moving(self):
        self.always = True
        with self.assertRaises(self.n.TelegramRefused):
            self.n.send("проверка")
        self.assertEqual(self.asked, ["-42", "-10043"])

    def test_a_chat_chosen_meanwhile_stays(self):
        s = self.n.settings()
        self.write(chat_id="-77", chat_type="group")
        with self.assertRaises(self.n.TelegramRefused):
            self.n.send("проверка", s=s)
        self.assertEqual((self.asked, self.n.settings()["chat_id"]), (["-42"], "-77"))

    def test_the_bot_hears_of_it_itself(self):
        s, chat = self.n.settings(), {"id": -42, "type": "group"}
        bot.Bot().answer([{"update_id": 1, "message": {"chat": dict(chat, id=-5), "migrate_to_chat_id": -9}},
                          {"update_id": 2, "message": {"chat": chat, "migrate_to_chat_id": -10043}}], s)
        self.assertEqual(self.n.settings()["chat_id"], "-10043")


class Release(tupd.Root):
    def setUp(self):
        super().setUp()
        self.bad = False
        for name, value in (("fetch_bytes", self.fetch), ("service_state", lambda: "active"), ("service_restarts", lambda: None),
                            ("failover_health", dict), ("run_dns_port", lambda: None), ("load_config", dict)):
            p = mock.patch.object(core, name, value)
            p.start()
            self.addCleanup(p.stop)  # undone in the reverse order, after tearDown: none is the fixture's but fetch_bytes
        p = mock.patch.dict(os.environ, {"UNIKOP_UPDATE_CHECK": "1"})
        p.start()
        self.addCleanup(p.stop)

    def fetch(self, req, limit, timeout, deadline, via_proxy=False):
        if self.bad:
            raise urllib.error.URLError("timed out")
        return json.dumps([tupd.release("99.0.0")]).encode()

    def test_a_failed_check_forgets_nothing(self):
        from unikop import notify
        with open(notify.path(), "w") as f:
            json.dump({"token": t050.Telegram.TOKEN, "chat_id": "42"}, f)
        sent, now = [], 1_000_000
        tick = lambda: notify.tick(now=now, send_fn=lambda text, *a: sent.append(text))
        tick()
        self.assertIn("99.0.0", update.maint(now))
        tick()
        for bad in (True, False, True, True, False):
            self.bad, now = bad, now + update.CHECK_EVERY
            self.assertEqual(update.maint(now) is None, bad)  # the journal does not repeat it at every retry
            tick()
            c = update.cached()
            self.assertEqual((c["newer"], c["latest"]["version"], bool(c["error"])), (True, "99.0.0", bad))
        self.assertEqual(sent, ["доступна unikop 99.0.0 — обновить: Настройки → Система"])
        self.bad = True
        update.set_channel("dev")
        self.assertIsNone(update.check(now)["latest"])  # the other channel's is not taken over


if __name__ == "__main__":
    unittest.main()
