"""0.6.0: the Telegram bot: pictures drawn without a library, the cards, who is answered and how."""
import contextlib
import json
import os
import struct
import time
import unittest
import urllib.error
import zlib
from unittest import mock

from tests.test_0511 import Resp, Telegram
from unikop import bot, charts, core, draw
from unikop.history import KEEP_DAYS, KEEP_HOURS, History

G = 1024 ** 3


def decode(png):
    """(width, height, rows of RGB) of a PNG as unikop writes it; fails on anything malformed."""
    assert png[:8] == b"\x89PNG\r\n\x1a\n"
    at, parts = 8, {}
    while at < len(png):
        n, kind = struct.unpack(">I4s", png[at:at + 8])
        data = png[at + 8:at + 8 + n]
        assert struct.unpack(">I", png[at + 8 + n:at + 12 + n])[0] == zlib.crc32(kind + data) & 0xffffffff
        parts[kind] = parts.get(kind, b"") + data
        at += 12 + n
    w, h = struct.unpack(">II", parts[b"IHDR"][:8])
    raw = zlib.decompress(parts[b"IDAT"])
    assert len(raw) == h * (1 + 3 * w) and b"IEND" in parts
    return w, h, [raw[y * (1 + 3 * w) + 1:(y + 1) * (1 + 3 * w)] for y in range(h)]


class Drawing(unittest.TestCase):
    def test_shapes_cover_what_they_should(self):
        c = draw.Canvas(20, 10, "#000000", 2)
        c.rect(5, 2, 4, 3, "#ff0000")
        c.rect(12, 2, 0.25, 1, "#ffffff")  # half a pixel wide: half as bright
        w, h, rows = decode(c.png())
        self.assertEqual((w, h), (40, 20))
        red = [(x, y) for y in range(h) for x in range(w) if rows[y][3 * x:3 * x + 3] == b"\xff\0\0"]
        self.assertEqual((min(red), max(red), len(red)), ((10, 4), (17, 9), 48))
        self.assertAlmostEqual(rows[4][3 * 24], 128, delta=1)

    def test_what_overlaps_is_painted_once(self):
        c = draw.Canvas(40, 10, "#000000", 1)
        c.line([(5, 5), (20, 5), (35, 5)], "#ffffff", 4, 0.5)
        self.assertEqual({c.rows[5][3 * x] for x in range(6, 34)}, {128})

    def test_text(self):
        self.assertEqual(draw.known("Apple TV 📺  Ёлка"), "Apple TV Ёлка")
        self.assertEqual(draw.fit("Коротко", 13, 300), "Коротко")
        cut = draw.fit("Очень длинное имя устройства в гостиной", 13, 100)
        self.assertTrue(cut.endswith("…") and draw.width(cut, 13) <= 100, cut)
        c = draw.Canvas(60, 20, "#000000", 2)
        c.text(2, 15, "Щ", 13, "#ffffff")
        self.assertTrue(any(max(r) > 200 for r in c.rows))
        c.text(-500, 15, "за краем", 13, "#ffffff")  # off the canvas: nothing breaks

    def test_every_message_of_a_picture_can_be_drawn(self):
        from unikop.i18n_en import EN
        g = draw._glyphs(400)
        src = ""
        for m in (charts, bot):
            with open(m.__file__, encoding="utf-8") as f:
                src += f.read()
        for ru, en in EN.items():
            if '"%s"' % ru in src:
                self.assertEqual([c for c in ru + en if c not in g and c != "\n"], [], ru)


class HistoryKeeps(unittest.TestCase):
    def conn(self, down, chain="ut:A", kind="tun/in-main"):
        return {"id": "a", "upload": 0, "download": down, "chains": [chain], "metadata": {"sourceIP": "192.168.0.5", "type": kind}}

    def test_hours(self):
        h, t0 = History(), 1797242400
        for i in range(60):
            h.record_traffic([self.conn(i * 100)], now=t0 + i * 3600)
        self.assertEqual(len(h.hours), KEEP_HOURS)
        self.assertEqual(h.hours[str(t0 + 57 * 3600)]["devices"], {"192.168.0.5": [0, 100]})
        self.assertGreaterEqual(KEEP_DAYS, 31)
        h.forget_clients(ip="192.168.0.5")
        self.assertFalse([1 for x in h.hours.values() if x["devices"]])

    def test_the_bots_own_requests_are_no_device(self):
        for chain, kind in (("unikop-bot", "tun/in-main"), ("ut:A", "mixed/bot-in")):
            h = History()
            for i in range(20):
                h.record_traffic([self.conn(i * 100, chain, kind)], now=1797242400 + i * 60)
            self.assertEqual([d["devices"] for d in h.days.values() if d["devices"]], [], chain)

    def test_a_single_servers_delay(self):
        h = History()
        px = {"A": {"type": "VLESS", "history": [{"delay": 40}]}, "ut:B": {"type": "URLTest", "now": "A"},
              "unikop-bot": {"type": "Selector", "now": "A"}}
        h.record(px, now=60, singles={"A", "ut:B", "gone"})
        px["A"]["history"] = []
        h.record(px, now=120, singles={"A"})
        self.assertEqual(h.singles, {"A": [[60, "A", 40], [120, "A", None]]})
        self.assertEqual(list(h.series), ["ut:B"])  # the bot's selector is no section's group
        self.assertEqual(h.data()["singles"], h.singles)
        h.record({}, now=180)
        self.assertEqual(h.singles, {})


class BotCase(Telegram):
    NOW = 1797242400 + 7200

    def setUp(self):
        super().setUp()
        self.n._call = self.call
        self.calls, self.updates, self.refuse = [], [], {}
        self.cfg = {"sections": [{"name": "Видео", "action": "connection", "color": 3}, {"name": "ИИ", "action": "connection"}]}
        core.load_config = lambda: self.cfg
        self.up = {"ut:Видео"}
        self.saved_state = dict(bot.STATE)
        bot.STATE.update(error=None, codes=[], listening=None, history=None)
        self.addCleanup(lambda: bot.STATE.update(self.saved_state))
        self.write({"token": self.TOKEN, "chat_id": "42", "bot_name": "home_bot", "bind_code": "123456", "menu": True})
        os.makedirs(core.P.run, exist_ok=True)
        day = lambda k: {"devices": {"192.168.0.5": [k * G, 9 * k * G], "192.168.0.6": [0, k * G]}, "targets": {"ut:Видео": 9 * k * G, "direct|": 2 * k * G}}
        hist = {"days": {time.strftime("%Y-%m-%d", time.localtime(self.NOW - i * 86400)): day(1) for i in range(10)},
                "hours": {str(self.NOW - self.NOW % 3600 - i * 3600): day(.1) for i in range(5)},
                "series": {"ut:Видео": [[self.NOW - 60 * i, "Видео/NL", 50] for i in range(100, -1, -1)]},
                "events": [{"ts": self.NOW - 600, "group": "ut:Видео", "from": "Видео/DE", "to": "Видео/NL"}], "clients": {}}
        with open(os.path.join(core.P.run, "history.json"), "w") as f:
            json.dump(hist, f)

    def write(self, s):
        os.makedirs(os.path.dirname(self.n.path()), exist_ok=True)
        with open(self.n.path(), "w") as f:
            json.dump(s, f)

    def call(self, method, body=None, s=None, timeout=10, photo=None, own=False):
        self.calls.append((method, body, photo))
        if method in self.refuse:
            raise self.refuse[method]
        if method == "getUpdates":
            got, self.updates = self.updates, []
            return got
        return {}

    def text(self, text, chat=42, uid=1, **kw):
        return {"update_id": uid, "message": {"chat": {"id": chat, "type": "private"}, "date": int(time.time()), "text": text, **kw}}

    def tap(self, data, chat=42, uid=1, message=7):
        return {"update_id": uid, "callback_query": {"id": str(uid), "data": data, "message": {"message_id": message, "chat": {"id": chat}}}}

    def out(self):
        return [c for c in self.calls if c[0] in ("sendPhoto", "editMessageMedia", "sendMessage")]


class Cards(BotCase):
    def test_every_card_in_both_themes_and_languages(self):
        from unikop.i18n import set_language
        self.addCleanup(set_language, "ru")
        for lang in ("ru", "en"):
            set_language(lang)
            for theme in ("dark", "light"):
                for tab in bot.TABS:
                    for period in bot.PERIODS:
                        png, text = bot.card(tab, period, self.NOW, theme)
                        w, h, rows = decode(png)
                        self.assertEqual(w, 1280)
                        self.assertTrue(350 < h < 6000 and text, (tab, h))
                        self.assertEqual(tuple(rows[0][:3]), draw.rgb(charts.THEMES[theme]["bg"]))

    def test_nothing_known_yet(self):
        os.unlink(os.path.join(core.P.run, "history.json"))
        self.up, self.cfg = set(), {}
        for tab in bot.TABS:
            for period in bot.PERIODS:
                decode(bot.card(tab, period, self.NOW, "dark")[0])

    def test_traffic_adds_up(self):
        d = bot._traffic(bot._history(), "week", self.NOW)
        self.assertEqual((d["total"], d["down"], d["up"]), (77 * G, 70 * G, 7 * G))
        self.assertEqual([round(v / G) for _, v in d["bars"]], [11] * 7)
        self.assertEqual({n: (v, c) for n, v, c in d["parts"]}, {"Видео": (63 * G, 3), "Напрямую, без секции": (14 * G, "direct")})
        self.assertEqual(d["notes"], [])
        month = bot._traffic(bot._history(), "month", self.NOW)
        self.assertEqual((month["total"], len(month["bars"])), (110 * G, 30))
        self.assertTrue(month["notes"])  # it says that there is less than a month of it
        self.assertAlmostEqual(bot._traffic(bot._history(), "day", self.NOW)["total"] / G, 5.5, 2)

    def test_servers(self):
        r, = bot._servers(bot._history(), self.NOW, self.NOW - 86400)
        self.assertEqual((r["name"], r["server"], r["value"], r["state"], len(r["marks"])), ("Видео", "NL", "50 мс", "green", 1))
        self.up, self.down = set(), {"ut:Видео": {}}
        self.n._write_state({"outages": [["ut:Видео", self.NOW - 300, 0]]})
        r, = bot._servers(bot._history(), self.NOW, self.NOW - 86400)
        self.assertEqual((r["value"], r["state"], r["bands"]), ("не отвечает", "red", [(self.NOW - 300, self.NOW)]))

    def test_days_a_subscription_lasts(self):
        q, D = self.n.quota_days, 86400
        self.assertAlmostEqual(q([["a", 0, 0], ["b", 2 * D, 20], ["c", 4 * D, 40]], 100), 10)
        self.assertIsNone(q([["a", 0, 0], ["b", D, 20]], 100))  # one day says nothing
        self.assertIsNone(q([], 100))
        self.assertAlmostEqual(q([["a", 0, 900], ["b", D, 5], ["c", 3 * D, 25]], 100), 10)  # a new month began
        self.assertIsNone(q([["a", 0, 7], ["b", 5 * D, 7]], 100))

    def test_quota_is_noted_once_a_day(self):
        self.subs = {"Видео/Моя": {"userinfo": {"total": 100, "used": 10}, "userinfo_at": 5}}
        st = {}
        self.n._note_quota(st, self.NOW)
        self.subs["Видео/Моя"]["userinfo"]["used"] = 12
        self.n._note_quota(st, self.NOW + 60)
        self.assertEqual(st["quota"]["Видео/Моя"][0][2], 10)  # not every 30 seconds
        self.n._note_quota(st, self.NOW + 700)
        self.n._note_quota(st, self.NOW + 86400)
        self.assertEqual([x[2] for x in st["quota"]["Видео/Моя"]], [12, 12])


class Chat(BotCase):
    def setUp(self):
        super().setUp()
        self.b = bot.Bot()

    def test_a_command_gets_a_card_with_buttons(self):
        self.updates = [self.text("/traffic@home_bot")]
        self.b.step()
        self.assertEqual([c[0] for c in self.calls], ["getUpdates", "sendPhoto", "setMyCommands"])
        body, photo = self.out()[0][1:]
        self.assertEqual(body["chat_id"], "42")
        decode(photo)
        data = [b["callback_data"] for row in body["reply_markup"]["inline_keyboard"] for b in row]
        self.assertTrue({"c:traffic:week", "c:devices:day", "c:status:day"} <= set(data), data)
        self.assertTrue(all(len(x) <= 64 for x in data))
        self.b.step()
        self.assertEqual(self.calls[-1][1]["offset"], 2)  # said to Telegram: this one is done

    def test_a_button_redraws_its_message_and_the_last_tap_counts(self):
        self.updates = [self.tap("c:traffic:day", uid=1), self.tap("c:devices:month", uid=2)]
        self.b.step()
        self.assertEqual([c[0] for c in self.calls[1:-1]], ["answerCallbackQuery"] * 2 + ["editMessageMedia"])
        body = self.out()[0][1]
        self.assertEqual((body["message_id"], body["media"]["media"]), (7, "attach://photo"))
        self.assertIn("Устройства за месяц", body["media"]["caption"])

    def test_a_deleted_message_is_sent_again_an_unchanged_one_is_not(self):
        self.refuse["editMessageMedia"] = self.n.TelegramRefused("Telegram ответил 400: message is not modified")
        self.updates = [self.tap("c:status:day")]
        self.b.step()
        self.assertEqual([c[0] for c in self.out()], ["editMessageMedia"])
        self.refuse["editMessageMedia"] = self.n.TelegramRefused("Telegram ответил 400: message to edit not found")
        self.updates = [self.tap("c:status:day")]
        self.b.step()
        self.assertEqual([c[0] for c in self.out()][1:], ["editMessageMedia", "sendPhoto"])

    def test_strangers_and_other_bots_get_silence(self):
        self.updates = [self.text("/status", chat=666), self.tap("c:status:day", chat=666), self.text("/status@other_bot"),
                        self.tap("c:reboot:day"), self.tap("c:status:year"), self.text("/status", date=int(time.time()) - 3600),
                        {"update_id": 9, "message": None}, {"update_id": 10, "callback_query": {"id": "1"}}, {"update_id": "x"}, 7]
        self.b.step()
        self.assertEqual([c[0] for c in self.calls], ["getUpdates", "setMyCommands"])
        self.assertEqual(self.b.offset, 11)

    def test_talk_in_a_group_is_not_answered_but_a_word_in_private_is(self):
        group = self.text("всем привет")
        group["message"]["chat"]["type"] = "group"
        self.updates = [group]
        self.b.step()
        self.assertEqual(self.out(), [])
        self.updates = [self.text("привет")]
        self.b.step()
        self.assertEqual(len(self.out()), 1)

    def test_a_channel_is_not_answered(self):
        taps = [self.tap("n:devices:month"), self.text("/status", uid=2)]
        for u, m in ((taps[0], taps[0]["callback_query"]["message"]), (taps[1], taps[1]["message"])):
            m["chat"]["type"] = "channel"
        self.updates = taps
        self.b.step()
        self.assertEqual(self.out(), [])
        for chat, kind, buttons in (("42", None, True), ("-100", None, False), ("-100", "channel", False), ("-100", "supergroup", True), ("@news", None, False)):
            self.assertEqual(bool(self.n._buttons({"menu": True, "chat_id": chat, "chat_type": kind})), buttons, (chat, kind))
        self.assertIsNone(self.n._buttons({"chat_id": "42"}))

    def test_a_button_under_an_alert_leaves_the_alert(self):
        data = [b["callback_data"] for row in self.n._buttons({"menu": True, "chat_id": "42"}) for b in row]
        self.updates = [self.tap(data[0])]
        self.b.step()
        self.assertEqual([c[0] for c in self.out()], ["sendPhoto"])

    def test_words_when_the_picture_does_not_get_through(self):
        self.refuse["sendPhoto"] = self.refuse["editMessageMedia"] = core.UnikopError("нет связи с Telegram: timed out")
        self.updates = [self.text("/status"), self.tap("c:traffic:week", uid=2)]
        self.b.step()
        self.assertEqual([c[0] for c in self.out()], ["sendPhoto", "sendMessage", "editMessageMedia", "sendMessage"])

    def test_another_programs_bot_is_left_as_it_is(self):
        self.write({"token": self.TOKEN, "chat_id": "42"})  # saved before 0.6.0
        self.assertFalse(self.n.info()["menu"])
        self.b.step()
        self.assertEqual(self.calls, [])
        self.write({"token": self.TOKEN, "chat_id": "42", "menu": True})
        self.refuse["getUpdates"] = self.n.TelegramRefused("Telegram ответил 409: Conflict: can't use getUpdates method while webhook is active")
        self.b.step()
        self.assertEqual([c[0] for c in self.calls], ["getUpdates"])  # its list of commands is not replaced
        os.unlink(self.n.path())
        self.assertTrue(self.n.save(token=self.TOKEN)["menu"])  # a bot added now

    def test_a_proxy_that_does_not_hold_the_question(self):
        self.b.step()
        self.assertEqual(self.b.step(), 3)

    def test_the_loop_notices_what_changed_meanwhile(self):
        was = bot._seen()
        self.write({"token": self.TOKEN, "chat_id": "43", "menu": True, "x": 1})
        t0 = time.monotonic()
        bot._pause(30, was)
        self.assertLess(time.monotonic() - t0, 4)
        with mock.patch.object(bot.os, "stat", side_effect=FileNotFoundError):
            self.assertEqual(bot._seen(), [0, 0])

    def test_off(self):
        self.write({"token": self.TOKEN, "chat_id": "42", "menu": False})
        self.assertEqual(self.b.step(), bot.IDLE)
        self.write({"token": self.TOKEN})
        self.assertEqual(self.b.step(), bot.IDLE)
        self.assertEqual(self.calls, [])

    def test_a_chat_changed_during_the_long_question(self):
        self.updates = [self.text("/status")]
        call = self.call

        def slow(method, *a, **kw):
            r = call(method, *a, **kw)
            if method == "getUpdates":
                self.write({"token": self.TOKEN, "chat_id": "43", "menu": True})
            return r
        self.n._call = slow
        self.b.step()
        self.assertEqual(self.out(), [])  # 42 is no longer the owner's chat

    def test_failures_wait_longer_and_are_said(self):
        self.b.step()
        self.assertEqual(self.calls[0][1]["timeout"], 0)
        self.b.step()
        self.assertEqual(self.calls[-1][1]["timeout"], bot.POLL)
        self.refuse["getUpdates"] = core.UnikopError("нет связи с Telegram: timed out")
        waits = [self.b.step() for _ in range(6)]
        self.assertEqual(waits, [5, 10, 20, 40, 60, 60])
        self.assertEqual(self.calls[-1][1]["timeout"], 0)  # a short question while the way is unsure
        self.assertIn("нет связи", self.n.info()["bot_error"])
        self.refuse["getUpdates"] = self.n.TelegramRefused("Telegram ответил 409: Conflict: terminated by other getUpdates request")
        self.assertEqual([self.b.step() for _ in range(4)], [60, 240, 900, 900])  # the other program is left alone
        self.assertEqual(self.calls[-1][1]["timeout"], bot.POLL)  # no short question between its own ones
        self.assertIn("другая программа", self.n.info()["bot_error"])
        self.refuse.clear()
        self.b.step()
        self.assertIsNone(self.n.info()["bot_error"])

    def test_find_chat_takes_the_code_the_bot_heard(self):
        self.b.step()
        self.updates = [self.text("/start 123456", chat=77, uid=5)]
        self.b.step()
        before = len(self.calls)
        self.assertEqual(self.n.find_chat()["chat_id"], "77")
        self.assertNotIn("getUpdates", [c[0] for c in self.calls[before:]])  # two at once would cut each other off
        self.write(dict(self.n.settings(), token="987654321:" + "B" * 35))  # another bot: the loop still hears the old one
        with self.assertRaises(core.UnikopError):
            self.n.find_chat()
        self.assertEqual(self.calls[-1][0], "getUpdates")


class News(BotCase):
    def test_a_dead_server_comes_with_its_hour(self):
        self.n.tick(self.NOW - 60)
        self.up, self.down = set(), {"ut:Видео": {}}
        self.assertEqual(self.n.tick(self.NOW), 1)
        (method, body, photo), = self.out()
        self.assertEqual(method, "sendPhoto")
        self.assertIn("не отвечает", body["caption"])
        decode(photo)

    def test_the_words_go_when_the_picture_does_not(self):
        self.n.tick(self.NOW - 60)
        self.up, self.down = set(), {"ut:Видео": {}}
        self.refuse["sendPhoto"] = self.n.TelegramRefused("Telegram ответил 400: not enough rights to send photos")
        self.assertEqual(self.n.tick(self.NOW), 1)
        self.assertEqual([c[0] for c in self.out()], ["sendPhoto", "sendMessage"])
        with mock.patch.object(bot, "news_picture", side_effect=ZeroDivisionError):
            self.calls.clear()
            self.n.send_news("server:ut:Видео", "текст", self.NOW)
        self.assertEqual([c[0] for c in self.out()], ["sendMessage"])

    def test_after_a_failed_try_the_words_alone(self):
        self.n.tick(self.NOW - 60)
        self.up, self.down = set(), {"ut:Видео": {}}
        self.refuse["sendPhoto"] = core.UnikopError("нет связи с Telegram: timed out")
        self.assertEqual(self.n.tick(self.NOW), 0)
        self.assertEqual(self.n.tick(self.NOW + 120), 1)
        self.assertEqual([c[0] for c in self.out()], ["sendPhoto", "sendMessage"])

    def test_the_summary_has_a_picture_and_a_caption_that_fits(self):
        with mock.patch("time.time", lambda: float(self.NOW)):
            self.n.send_summary()
        (method, body, photo), = self.out()
        self.assertEqual(method, "sendPhoto")
        self.calls.clear()
        long = "первая\n" + "строка\n" * 300
        self.n.send_news("summary", long, self.NOW)
        self.assertEqual([c[0] for c in self.out()], ["sendMessage"] + ["sendPhoto"] * bool(photo))
        self.assertIn(long, self.out()[0][1]["text"])  # nothing cut off
        self.assertLessEqual(len(self.n.clip("строка 😀\n" * 500).encode("utf-16-le")) // 2, 1024)
        self.assertEqual(self.n.clip("коротко"), "коротко")


class Ways(BotCase):
    def setUp(self):
        super().setUp()
        self.n._call = self.real_call
        self.own, self.used = True, []

        def way(name):
            @contextlib.contextmanager
            def f(tag, wait=0):
                self.used.append(name)
                yield mock.Mock(open=lambda req, timeout: Resp(b'{"ok": true, "result": []}'))
            return f
        blocked = mock.Mock(open=mock.Mock(side_effect=urllib.error.URLError("timed out")))
        for target, name, value in ((core.urllib.request, "build_opener", lambda *a: blocked), (core, "_proxy_opener", lambda: None),
                                    (core, "through_server", way("speed")), (core, "bot_way", way("own")),
                                    (core, "working_servers", lambda: ["NL"]), (core, "has_bot_way", lambda: self.own)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_the_open_question_never_takes_the_speed_tests_way(self):
        self.n._call("getUpdates", {}, own=True)
        self.assertEqual(self.used, ["own"])
        self.n._call("sendMessage", {})  # an alert, from the timer's process: never the bot's selector
        self.assertEqual(self.used.pop(), "speed")
        self.assertFalse(self.n.info()["need_apply"])
        self.own = False  # updated, nothing applied yet
        self.n._call("sendMessage", {})
        self.assertEqual(self.used, ["own", "speed"])
        with self.assertRaises(core.UnikopError):
            self.n._call("getUpdates", {}, own=True)
        self.assertEqual(self.used, ["own", "speed"])
        self.assertTrue(self.n.info()["need_apply"])

    def test_an_answer_that_is_not_telegrams(self):
        with mock.patch.object(core, "bot_way", lambda tag: contextlib.nullcontext(mock.Mock(open=lambda req, timeout: Resp(b"{}")))):
            with self.assertRaises(core.UnikopError):
                self.n._call("getUpdates", {}, own=True)

    def test_from_the_panel_the_words_at_once(self):
        with mock.patch.object(self.n, "_call", self.call):
            self.refuse["sendPhoto"] = core.UnikopError("нет связи с Telegram: timed out")
            self.n.test()
        self.assertEqual([c[0] for c in self.out()], ["sendPhoto", "sendMessage"])

    def test_settings(self):
        with mock.patch.object(self.n, "_ask_name", lambda s: None):
            info = self.n.save(menu=False, theme="light")
        self.assertEqual((info["menu"], info["theme"]), (False, "light"))
        with self.assertRaises(core.UnikopError):
            self.n.save(theme="pink")


if __name__ == "__main__":
    unittest.main()
