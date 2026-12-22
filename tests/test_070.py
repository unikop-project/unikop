"""0.7.0: the VPN from the Telegram chat: who may, what is asked first, what each button does."""
import contextlib
import json
import os
import re
import time
import unittest
from unittest import mock

from tests.test_060 import BotCase
from unikop import applycheck, bot, botctl, core, fixes


class Control(BotCase):
    PX = {"s:Видео": {"type": "Selector", "now": "Видео/NL", "all": ["Видео/NL", "Видео/DE", "Видео/US"]},
          "ut:ИИ": {"type": "URLTest", "now": "ИИ/US", "all": ["ИИ/US", "ИИ/FR"]},
          "Видео/NL": {"type": "VLESS", "history": [{"delay": 50}]}, "Видео/DE": {"type": "VLESS", "history": [{"delay": 90}]},
          "Видео/US": {"type": "VLESS", "history": []}, "ИИ/US": {"type": "VLESS", "history": [{"delay": 130}]}, "ИИ/FR": {"type": "VLESS"}}

    def tearDown(self):
        for p in reversed(self.patches):  # before the fixture puts the real functions back, or its own stay
            p.stop()
        super().tearDown()

    def setUp(self):
        super().setUp()
        self.patches = []
        self.b, self.did, self.px = bot.Bot(), [], json.loads(json.dumps(self.PX))
        self.delays = {"Видео/DE": 80, "Видео/US": 60}
        self.up = {"s:Видео", "ut:ИИ"}
        botctl.PENDING.clear()
        self.on()

        def select(group, name):
            self.did.append(("select", group, name))
            self.px[group]["now"] = name
        for target, name, value in (
                (core, "clash", lambda path, *a, **kw: {"proxies": self.px}), (core, "select", select),
                (core, "failover_targets", lambda: {"s:Видео", "ut:ИИ"}),
                (core, "test_proxy", lambda tag, url=None: {"delay": self.delays.get(tag)}),
                (core, "test_group", lambda g, url=None: self.did.append(("test", g))),
                (core, "speed_test", lambda tag, seconds=8: {"tag": tag, "mbps": 85.0, "ttfb_ms": 120}),
                (core, "service_control", lambda a: self.did.append(("service", a))),
                (fixes, "set_direct", lambda m, now=None: self.did.append(("direct", m))),
                (bot.time, "sleep", lambda s: None)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.patches.append(p)

    def on(self, **kw):
        self.write(dict({"token": self.TOKEN, "chat_id": "42", "menu": True, "control": True}, **kw))

    def press(self, data, sender=42, kind="private", chat=42, uid=1):
        u = self.tap(data, chat=chat, uid=uid)
        u["callback_query"]["from"] = {"id": sender}
        u["callback_query"]["message"]["chat"]["type"] = kind
        return u

    def go(self, *updates):
        """What the bot shows after these: (text, {button text: data}) of the last screen."""
        self.calls.clear()
        self.updates = list(updates)
        self.b.step()
        shown = [c for c in self.calls if c[0].startswith(("send", "editMessage"))]
        if not shown:
            return None, {}
        body = shown[-1][1]
        text = body.get("caption") or body.get("text") or body["media"]["caption"]
        keys = {b["text"]: b["callback_data"] for row in body["reply_markup"]["inline_keyboard"] for b in row}
        self.assertTrue(all(len(d.encode()) <= 64 for d in keys.values()), keys)
        return text, keys

    def find(self, keys, part):
        return next(d for t, d in keys.items() if part in t)

    def command(self, text="/control", sender=42, **kw):
        u = self.text(text, **kw)
        u["message"]["from"] = {"id": sender}
        return u


class Who(Control):
    def test_off_until_said(self):
        for s in ({"control": False}, {"control": None}, {"control": 1}, {"menu": False}):
            self.on(**s)
            text, keys = self.go(self.press("x:rules"), self.command(uid=2))
            self.assertFalse(any(d.startswith("x:") for d in keys.values()), s)
            self.assertTrue(text is None or "выключено" in text, s)
        self.assertEqual(self.did, [])
        self.on(control=False)
        self.assertNotIn("Управление", str(self.go(self.text("/status"))[1]))
        self.on()
        self.assertIn("🎛 Управление", self.go(self.text("/status"))[1])

    def test_only_the_owner_in_the_private_chat(self):
        for u in (self.press("x:rules", chat=666, sender=666), self.press("x:rules", kind="group"), self.press("x:rules", kind="channel"),
                  self.command(chat=666, sender=666)):
            self.assertEqual(self.go(u), (None, {}))
        self.go(self.press("x:rules", sender=666))
        u = self.press("x:rules")
        del u["callback_query"]["from"]
        self.go(u)
        self.on(chat_id="-100", chat_type="group")
        for kind in ("group", "supergroup", "private"):
            self.go(self.press("x:rules", chat=-100, kind=kind))
        self.assertEqual(self.did, [])

    def test_the_switch(self):
        self.write({"token": self.TOKEN, "chat_id": "42", "menu": True})
        with mock.patch.object(self.n, "_ask_name", lambda s: None):
            self.assertEqual([self.n.info()[k] for k in ("control", "can_control")], [False, True])
            self.assertTrue(self.n.save(control=True)["control"])
            self.assertTrue(self.n.save(theme="light")["control"])
            self.assertFalse(self.n.save(chat_id="43")["control"])  # another person
            self.n.save(control=True)
            self.assertFalse(self.n.save(menu=False)["control"])
            self.assertFalse(self.n.save(menu=True)["control"])  # not back by itself
            self.n.save(control=True)
            self.assertFalse(self.n.save(token="987654321:" + "B" * 35, chat_id="43")["control"] and self.n.settings().get("chat_id") != "43")
            self.n.save(chat_id="-100123")
            for wrong in ({"control": True}, {"chat_id": "@channel", "control": True}, {"chat_id": "42", "menu": False, "control": True}):
                with self.assertRaises(core.UnikopError):
                    self.n.save(**wrong)

    def test_another_chat_found_by_the_code(self):
        self.on(bind_code="123456")
        m = self.text("123456", chat=77)["message"]
        bot.STATE.update(listening=self.TOKEN, codes=[m])
        self.n.find_chat()
        self.assertEqual(self.n.info()["control"], False)

    def test_the_list_of_commands_follows_the_switch(self):
        self.go()
        names = [[c["command"] for c in b["commands"]] for m, b, _ in self.calls if m == "setMyCommands"]
        self.assertIn("control", names[0])
        self.go()
        self.assertNotIn("setMyCommands", [c[0] for c in self.calls])
        self.on(control=False)
        self.go()
        self.assertNotIn("control", str(self.calls[-1][1]))


class Asked(Control):
    def test_nothing_happens_before_yes_and_it_works_once(self):
        _, keys = self.go(self.command())
        for part, want in (("15 мин", ("direct", 15)), ("1 час", ("direct", 60)), ("Перезапустить", ("service", "restart"))):
            text, asked = self.go(self.press(self.find(keys, part)))
            self.assertIn("?", text)
            self.assertEqual(self.did, [])
            yes = self.find(asked, "Да")
            self.assertIn("Готово", self.go(self.press(yes, uid=1), self.press(yes, uid=2))[0])
            self.assertEqual(self.did, [want])
            self.assertEqual(self.go(self.press(yes))[0], None)  # «Готово» stays on the screen
            self.assertEqual(self.did, [want])
            self.did.clear()

    def test_yes_expires(self):
        _, asked = self.go(self.press("x:ask:restart"))
        with mock.patch.object(botctl.time, "monotonic", lambda t=time.monotonic(): t + botctl.ASK + 5):
            self.assertIn("устарела", self.go(self.press(self.find(asked, "Да")))[0])
        self.assertEqual(self.did, [])

    def test_a_tap_that_waited_out_an_outage(self):
        self.refuse["answerCallbackQuery"] = self.n.TelegramRefused("Telegram ответил 400: Bad Request: query is too old and response timeout expired or query ID is invalid")
        self.assertIn("устарела", self.go(self.press("x:rules"))[0])
        self.assertIn("устарела", self.go(self.press("x:a:1:2"))[0])
        self.assertNotIn(7, [b.get("message_id") for _, b, _ in self.calls])  # the alert stays
        self.refuse["answerCallbackQuery"] = core.UnikopError("нет связи с Telegram: timed out")
        self.assertIn("устарела", self.go(self.press("x:rules"))[0])  # cannot tell how old
        self.assertEqual(self.did, [])

    def test_turned_off_while_an_action_ran(self):
        _, asked = self.go(self.press("x:ask:restart"))
        with mock.patch.object(core, "service_control", lambda a: self.on(control=False)):
            self.go(self.press(self.find(asked, "Да"), uid=1), self.press("x:rules", uid=2))
        self.assertEqual(self.did, [])

    def test_the_outcome_waits_for_telegram(self):
        _, asked = self.go(self.press("x:ask:restart"))
        busy = self.n.TelegramBusy("Telegram ответил 502: —")
        for m in ("editMessageMedia", "editMessageCaption", "sendMessage", "sendPhoto"):
            self.refuse[m] = busy
        self.go(self.press(self.find(asked, "Да")))
        self.assertEqual(self.did, [("service", "restart")])
        self.refuse.clear()
        self.assertIn("Готово", self.go()[0])
        self.assertEqual(self.go()[0], None)  # once

    def test_a_stopped_service_is_not_called_on(self):
        with mock.patch.object(core, "service_state", lambda: "inactive"):
            text, _ = self.go(self.press("x:rules"))
        self.assertNotIn("Готово", text)
        self.assertEqual(self.did, [])

    def test_busy_is_not_a_refusal(self):
        import io
        import urllib.error
        for code, body, kind, wait in ((502, b"<html>", self.n.TelegramBusy, 3), (429, b'{"parameters": {"retry_after": 7}}', self.n.TelegramBusy, 7),
                                       (400, b'{"description": "no"}', self.n.TelegramRefused, None)):
            err = urllib.error.HTTPError("u", code, "x", {}, io.BytesIO(body))
            with mock.patch.object(self.n, "_ways", lambda own=False: iter([(("direct", None), contextlib.nullcontext(mock.Mock(open=mock.Mock(side_effect=err))))])):
                with self.assertRaises(kind) as caught:
                    self.real_call("getUpdates", {})
            self.assertEqual(getattr(caught.exception, "wait", None), wait)

    def test_yes_is_not_lost_behind_a_later_tap(self):
        _, asked = self.go(self.press("x:ask:restart"))
        self.go(self.press(self.find(asked, "Да"), uid=1), self.press("c:traffic:day", uid=2))
        self.assertEqual(self.did, [("service", "restart")])

    def test_invented_buttons(self):
        for data in ("x:do:0123456789ab", "x:do", "x:ask:direct:9999", "x:ask:rm", "x:p:zz:zz", "x:g:zz:0", "x:zzz", "x:v", "x:a"):
            self.go(self.press(data))
        self.assertEqual(self.did, [])

    def test_the_outcome_is_said_when_the_way_comes_back(self):
        _, asked = self.go(self.press("x:ask:restart"))
        fails, call = [3], self.call

        def flaky(method, *a, **kw):
            if self.did and method.startswith(("edit", "send")) and fails[0]:
                fails[0] -= 1
                raise core.UnikopError("нет связи с Telegram: timed out")
            return call(method, *a, **kw)
        self.n._call = flaky
        self.assertIn("Готово", self.go(self.press(self.find(asked, "Да")))[0])

    def test_what_went_wrong_is_said(self):
        _, asked = self.go(self.press("x:ask:restart"))
        with mock.patch.object(core, "service_control", side_effect=core.UnikopError("сервис не запустился")):
            self.assertIn("Не получилось: сервис не запустился", self.go(self.press(self.find(asked, "Да")))[0])
        with mock.patch.object(fixes, "set_direct", side_effect=ValueError("секрет")):
            text, _ = self.go(self.press("x:rules"))
        self.assertIn("Не получилось", text)
        self.assertNotIn("секрет", text)


class Servers(Control):
    def test_choose_a_server(self):
        _, keys = self.go(self.press("x:srv"))
        text, keys = self.go(self.press(self.find(keys, "Видео")))
        self.assertIn("«Видео»: NL · 50 мс", text)
        self.assertIn("✓ NL · 50 мс", keys)
        text, keys = self.go(self.press(keys["DE · 90 мс"]))
        self.assertEqual(self.did, [("select", "s:Видео", "Видео/DE")])
        self.assertIn("Готово: «Видео» теперь через «DE»", text)
        text, _ = self.go(self.press(self.find(keys, "NL")))
        self.assertIn("не ответил", text)  # switched as asked, and said

    def test_where_the_checks_choose_there_is_nothing_to_tap(self):
        text, keys = self.go(self.press("x:g:" + botctl._h("ut:ИИ")))
        self.assertIn("выбирает проверка", text)
        self.assertFalse([d for d in keys.values() if d.startswith("x:p:")])
        self.go(self.press("x:p:%s:%s" % (botctl._h("ut:ИИ"), botctl._h("ИИ/FR"))))
        self.assertEqual(self.did, [])

    def test_many_servers_are_in_pages(self):
        all_ = ["Видео/%d" % i for i in range(30)]
        self.px["s:Видео"].update(all=all_, now="Видео/20")
        key = "x:g:" + botctl._h("s:Видео")
        _, keys = self.go(self.press(key))
        self.assertIn("✓ 20", keys)
        self.assertEqual(self.find(keys, "/ 4"), key + ":2")
        seen = set()
        for page in range(6):
            _, keys = self.go(self.press("%s:%d" % (key, page)))
            seen |= {d for d in keys.values() if d.startswith("x:p:")}
        self.assertEqual(len(seen), 30)

    def test_speed_and_delay(self):
        text, _ = self.go(self.press("x:v:" + botctl._h("ut:ИИ")))
        self.assertIn("Скорость через «US»: 85 Мбит/с", text)
        text, _ = self.go(self.press("x:t:" + botctl._h("s:Видео")))
        self.assertIn("Отвечают 2 из 3", text)
        self.assertEqual(self.did, [("test", "s:Видео")])

    def test_the_button_under_an_alert(self):
        self.assertIsNone(botctl.alert_row("server:s:Видео"))  # it answers
        self.up, self.down = set(), {"s:Видео": {}, "ut:ИИ": {}}
        self.assertIsNone(botctl.alert_row("server:ut:ИИ"))
        self.assertIsNone(botctl.alert_row("dns"))
        first = self.n._buttons(self.n.settings(), "server:s:Видео")[0][0]
        self.assertIn("другой", first["text"])
        text, _ = self.go(self.press(first["callback_data"]))
        self.assertEqual(self.did, [("select", "s:Видео", "Видео/US")])  # the fastest that answers now
        self.assertIn("Готово: «Видео» теперь через «US»", text)
        self.assertNotIn("Сервер не отвечает", text)  # the check has not looked at the new one yet
        self.assertNotIn(7, [b.get("message_id") for _, b, _ in self.calls])  # the alert itself stays
        self.did.clear()
        self.assertIn("ничего не менял", self.go(self.press(first["callback_data"]))[0])  # a second tap
        self.px["s:Видео"]["now"], self.delays = "Видео/NL", {"Видео/NL": 40, "Видео/DE": 80}
        self.assertIn("снова отвечает", self.go(self.press(first["callback_data"]))[0])  # yesterday's alert
        self.delays = {}
        self.assertIn("ни один не отвечает", self.go(self.press(first["callback_data"]))[0])
        self.assertEqual(self.did, [])
        self.on(control=False)
        self.go(self.press(first["callback_data"]))
        self.assertNotIn(7, [b.get("message_id") for _, b, _ in self.calls])
        self.assertNotIn("x:", str(self.n._buttons(self.n.settings(), "server:s:Видео")))


class Back(Control):
    def setUp(self):
        super().setUp()
        self.old = {"sections": [{"name": "Старая"}], "settings": {}}
        self.now_ = {"sections": [{"name": "Новая"}], "settings": {}}
        self.rev, self.snaps = "r1", {"1797242000": self.old}
        for target, name, value in (
                (core, "applied_config", lambda: self.now_), (core, "applied_revision", lambda: self.rev),
                (core, "list_snapshot_ids", lambda: sorted(self.snaps, key=int, reverse=True)), (core, "snapshot", lambda sid: self.snaps[sid]),
                (core, "load_config", lambda: self.now_), (core, "save_snapshot", lambda cfg, now=None, draft=False: self.did.append(("draft" if draft else "kept", cfg))),
                (core, "save_and_apply", lambda cfg, log=None: self.did.append(("apply", cfg)) or {"snapshot": "5"}),
                (applycheck, "probe", lambda: {"gateway": True}), (applycheck, "start", lambda *a: self.did.append(("watch", a[1])))):
            p = mock.patch.object(target, name, value)
            p.start()
            self.patches.append(p)

    def test_back_and_watched(self):
        text, asked = self.go(self.press("x:ask:back"))
        self.assertIn("Вернутся секции: «Старая»", text)
        self.assertIn("Пропадут секции: «Новая»", text)
        self.assertIn("Готово", self.go(self.press(self.find(asked, "Да")))[0])
        self.assertEqual(self.did, [("apply", self.old), ("watch", "5")])

    def test_applied_meanwhile(self):
        _, asked = self.go(self.press("x:ask:back"))
        self.rev = "r2"
        self.assertIn("изменили", self.go(self.press(self.find(asked, "Да")))[0])
        self.assertEqual(self.did, [])

    def test_edits_not_applied_are_kept(self):
        with mock.patch.object(core, "load_config", lambda: {"sections": [{"name": "Правки"}], "settings": {}}):
            applycheck.back("1797242000", "r1")
        self.assertEqual(self.did[0][0], "draft")

    def test_not_to_the_config_that_broke_the_internet(self):
        os.makedirs(core.P.run, exist_ok=True)
        with open(applycheck.state_path(), "w") as f:
            json.dump({"state": "rolled_back", "snapshot": "1797242060", "broke": "1797242070"}, f)
        broken = {"sections": [{"name": "Сломанная"}], "settings": {}}
        self.snaps = {"1797242050": broken, "1797242060": self.now_, "1797242070": broken}  # asked for from the chat, so older too
        self.assertIsNone(botctl.previous())
        self.snaps["1797241000"] = {"sections": [{"name": "Ещё раньше"}], "settings": {}}
        self.assertEqual(botctl.previous()[0], "1797241000")

    def test_edits_that_never_ran_are_not_what_ran(self):
        self.snaps["1797242100"] = {"sections": [{"name": "Черновик"}], "settings": {}}
        with mock.patch.object(core, "snapshot_is_draft", lambda sid: sid == "1797242100"):
            self.assertEqual(botctl.previous()[0], "1797242000")

    def test_the_language_and_the_core_stay(self):
        self.now_ = {"sections": [], "settings": {"language": "en"}, "core": "extended"}
        self.snaps["1797242000"] = {"sections": [{"name": "Старая"}], "settings": {"language": "ru", "x": 1}, "core": "sing-box"}
        applycheck.back("1797242000", "r1")
        self.assertEqual(self.did[0][1], {"sections": [{"name": "Старая"}], "settings": {"language": "en", "x": 1}, "core": "extended"})

    def test_the_cores_words_stay_in_the_journal(self):
        _, asked = self.go(self.press("x:ask:back"))
        with mock.patch.object(core, "save_and_apply", side_effect=core.UnikopError("outbound 203.0.113.7: bad")):
            text, _ = self.go(self.press(self.find(asked, "Да")))
        self.assertIn("Не получилось", text)
        self.assertNotIn("203.0.113.7", text)


class English(Control):
    def test_no_russian(self):
        from unikop.i18n import set_language
        self.addCleanup(set_language, "ru")
        self.px = json.loads(json.dumps(self.px, ensure_ascii=False).replace("Видео", "Video").replace("ИИ", "AI"))
        self.cfg["sections"] = [{"name": "Video", "action": "connection"}, {"name": "AI", "action": "connection"}]
        with mock.patch.object(core, "configured_language", lambda: "en"), \
                mock.patch.object(core, "failover_targets", lambda: {"s:Video", "ut:AI"}):
            for data in ("x:menu", "x:srv", "x:ask:restart", "x:ask:direct:15", "x:ask:back", "x:rules", "x:do:1",
                         "x:g:" + botctl._h("s:Video"), "x:g:" + botctl._h("ut:AI"), "x:t:" + botctl._h("ut:AI"), "x:v:" + botctl._h("s:Video")):
                text, keys = self.go(self.press(data))
                self.assertFalse(re.search("[а-яё]", text + str(list(keys)), re.I), (data, text, keys))


if __name__ == "__main__":
    unittest.main()
