"""0.5.0: the chat bound by a code, a service that restarts in a loop, servers watched in «Блокировать»,
the weekly summary, a speed test through a server, section schedules, export and import."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unikop import core  # noqa: E402
from tests import test_048 as t048  # noqa: E402
from tests import test_resilience as tres  # noqa: E402


class Telegram(t048.Root):
    """The fixture of 0.4.8's alerts (stubbed core, no real Bot API), without its tests."""
    TOKEN = t048.Telegram.TOKEN
    setUp = t048.Telegram.setUp
    tearDown = t048.Telegram.tearDown
    tick = t048.Telegram.tick

    def updates(self, *msgs):
        self.n._call = lambda method, *a, **kw: [{"update_id": i, "message": m} for i, m in enumerate(msgs)]


class ChatCode(Telegram):
    def test_only_the_chat_that_sent_the_code(self):
        self.n.save(token=self.TOKEN)
        code = self.n.info()["code"]
        self.assertRegex(code, r"^\d{6}$")
        stranger = {"chat": {"id": 666, "first_name": "Чужой"}, "text": "/start"}
        self.updates({"chat": {"id": 42, "first_name": "Аня"}, "text": "/start " + code}, stranger)
        self.assertEqual(self.n.find_chat()["chat_id"], "42")  # not the stranger, who wrote last
        self.assertNotEqual(self.n.info()["code"], code)  # used once

    def test_no_code_no_chat(self):
        self.n.save(token=self.TOKEN)
        code = self.n.info()["code"]
        self.updates({"chat": {"id": 666, "first_name": "Чужой"}, "text": "привет"},
                     {"chat": {"id": 667}, "text": "/start " + str((int(code) + 1) % 10 ** 6).zfill(6)})
        with self.assertRaises(core.UnikopError) as e:
            self.n.find_chat()
        self.assertIn(code, str(e.exception))
        self.assertEqual(self.n.info()["chat_id"], "")

    def test_the_newest_messages_are_read(self):
        # review of 0.5.0: without an offset Telegram gives the oldest 100 of the last 24 h
        self.n.save(token=self.TOKEN)
        code, asked = self.n.info()["code"], []

        def call(method, body=None, *a, **kw):
            asked.append(body)
            return [{"update_id": 1, "message": {"chat": {"id": 42}, "text": code}}]
        self.n._call = call
        self.n.find_chat()
        self.assertEqual(asked[0]["offset"], -100)

    def test_forms_of_the_code(self):
        for text, ok in (("123456", True), ("/start 123456", True), ("/start@home_bot 123456", True), (" 123456 ", True),
                         ("1234567", False), ("/start 1234560", False), ("code 123456", False), ("", False), (None, False)):
            self.assertEqual(self.n._code_in(text, "123456"), ok, text)

    def test_a_bot_saved_before_codes_gets_one(self):
        os.makedirs(core.P.root, exist_ok=True)
        with open(self.n.path(), "w") as f:
            json.dump({"token": self.TOKEN, "chat_id": "42"}, f)
        self.assertRegex(self.n.info()["code"], r"^\d{6}$")
        self.assertEqual(self.n.info()["chat_id"], "42")  # kept: the chat bound before stays

    def test_a_webhook_is_said_in_words(self):
        self.n.save(token=self.TOKEN)

        def conflict(*a, **kw):
            raise core.UnikopError("Telegram ответил 409: Conflict: can't use getUpdates method while webhook is active")
        self.n._call = conflict
        with self.assertRaises(core.UnikopError) as e:
            self.n.find_chat()
        self.assertIn("webhook", str(e.exception))
        self.assertIn("отдельного бота", str(e.exception))


class RestartLoop(Telegram):
    def test_a_core_that_keeps_coming_back_is_news(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        self.restarts = 7
        self.tick(1000)
        for t, n in ((1030, 8), (1060, 9)):
            self.restarts = n
            self.tick(t)
        self.assertEqual(self.sent, [])  # two restarts: it happens
        self.restarts = 10
        self.tick(1090)
        self.assertIn("перезапускается по кругу: 3 раз", self.sent[-1])
        self.tick(1120)
        self.assertEqual(len(self.sent), 1)  # said once
        # quiet for 10 minutes: said that it stopped
        self.tick(1090 + self.n.LOOP_WINDOW + 30)
        self.assertIn("больше не перезапускается", self.sent[-1])

    def test_restarts_by_unikop_or_a_reset_counter_are_not_a_loop(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        for t, n in ((1000, 5), (1030, 0), (1060, 1), (1090, 2)):  # reset-failed: the counter starts again
            self.restarts = n
            self.tick(t)
        self.assertEqual(self.sent, [])
        self.restarts = None  # systemctl cannot say: nothing changes
        self.tick(1120)
        self.assertEqual(self.sent, [])

    def test_the_counter_from_systemd(self):
        saved = core.run
        self.addCleanup(setattr, core, "run", saved)
        core.run = lambda *a, **kw: type("P", (), {"stdout": "NRestarts=12\n"})()
        self.assertEqual(t048.core.service_restarts.__name__, "<lambda>")  # stubbed by the fixture
        self.assertEqual(self.saved_core[-1](), 12)
        core.run = lambda *a, **kw: type("P", (), {"stdout": ""})()
        self.assertIsNone(self.saved_core[-1]())



class BlockModeWatch(tres.Root):
    """«Блокировать трафик секции»: no fo: selector, the server is watched all the same."""
    setUp = tres.Health.setUp
    tearDown = tres.Health.tearDown
    tick = tres.Health.tick

    def block_config(self):
        self.proxies = {"ut:Заблокированное": {"type": "URLTest", "now": "nl", "all": ["nl"]}, "nl": {"type": "VLESS"},
                        "direct": {"type": "Direct"}}
        self.alive = {"ut:Заблокированное": True, "nl": True}
        os.makedirs(core.P.run, exist_ok=True)
        core.write_atomic(core.P.run_config, json.dumps({"route": {"rules": [
            {"action": "sniff"}, {"rule_set": ["x"], "action": "route", "outbound": "ut:Заблокированное"},
            {"action": "route", "outbound": "direct"}]}}))

    def test_a_section_with_one_server_is_watched_too(self):
        # review of 0.5.0: one server is routed to by its own tag, not ut:/fb:/s: — the usual setup
        from unikop.generator import generate
        from tests.test_model import example, keys_for
        cfg = example()
        cfg["settings"]["on_failure"] = "block"
        cfg["sections"][3]["connections"] = cfg["sections"][3]["connections"][:1]  # «ТВ»: one server
        sb, _ = generate(cfg, keys_for(cfg))
        watched = core.watched_targets(sb)
        self.assertTrue(any(t.startswith("ТВ/") for t in watched), watched)
        self.assertNotIn("direct", watched)
        self.assertNotIn("speedtest", watched)

    def test_down_and_back_without_switching_anything(self):
        self.block_config()
        self.assertEqual(core.watched_targets(), ["ut:Заблокированное"])
        self.tick(1)
        self.assertEqual(core.failover_health(), {"ut:Заблокированное": "up"})
        self.alive["ut:Заблокированное"] = False
        self.tick(2)
        self.assertEqual(core.watch_down(), {})  # one miss is not enough
        events = self.tick(3)
        self.assertIn("блокируется", events[0])
        self.assertEqual(core.failover_health(), {"ut:Заблокированное": "down"})
        self.assertEqual(core.watch_down(), {"ut:Заблокированное": {"since": 3}})
        self.assertEqual(self.proxies["ut:Заблокированное"]["now"], "nl")  # nothing was switched
        self.assertEqual(core.failover_targets(), {"ut:Заблокированное"})
        self.alive["ut:Заблокированное"] = True
        self.tick(4)
        self.tick(5)
        self.assertEqual(core.watch_down() != {}, True)  # back after three good checks
        self.assertIn("снова доступен", self.tick(6)[0])
        self.assertEqual(core.watch_down(), {})

    def test_no_internet_no_verdict_and_an_apply_starts_afresh(self):
        self.block_config()
        self.alive["ut:Заблокированное"] = False
        self.internet = False
        for t in (1, 2, 3, 4):
            self.tick(t)
        self.assertEqual(core.failover_health(), {})  # the internet is gone, not the server
        self.internet = True
        self.tick(5)
        self.tick(6)
        self.assertEqual(list(core.watch_down()), ["ut:Заблокированное"])
        core.reset_failover()
        self.assertEqual(core.failover_health(), {})

    def test_the_direct_mode_is_not_watched_twice(self):
        self.assertEqual(core.watched_targets({"route": {"rules": [{"outbound": "fo:ut:A"}, {"outbound": "direct"},
                                                                     {"outbound": "s:One"}, {"outbound": "fb:B"}]}}),
                         ["s:One", "fb:B"])


class BlockModeAlert(Telegram):
    def test_the_alert_says_the_traffic_is_blocked(self):
        saved = core.watched_targets
        self.addCleanup(setattr, core, "watched_targets", saved)
        core.watched_targets = lambda sb=None: ["s:VPN"]
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick(1000)
        self.down = {"s:VPN": {"mode": "down"}}
        self.tick(1030)
        self.assertIn("«VPN» не отвечает — её трафик блокируется", self.sent[-1])

MONDAY_10 = __import__("time").mktime((2026, 12, 14, 10, 5, 0, 0, 0, -1))  # a Monday, 10:05 local


class WeeklySummary(Telegram):
    CFG = {"sections": [
        {"name": "Российское", "action": "bypass", "lists": ["ru_only"], "destinations": ".ru\nyandex.ru"},
        {"name": "Реклама", "action": "block", "lists": ["ads"]},
        {"name": "Заблокированное", "action": "connection", "connections": []}]}

    def setUp(self):
        Telegram.setUp(self)
        core.load_config = lambda: self.CFG
        os.makedirs(core.P.run, exist_ok=True)

    def history(self, days):
        with open(os.path.join(core.P.run, "history.json"), "w", encoding="utf-8") as f:
            json.dump({"days": days}, f)

    def test_days_are_summed_and_kept(self):
        from unikop.history import History, KEEP_DAYS
        h = History(os.path.join(core.P.run, "history.json"))
        t0 = MONDAY_10 - MONDAY_10 % 60

        def conn(cid, ip, up, down, chain, rule=""):
            return {"id": cid, "upload": up, "download": down, "chains": chain, "rule": rule,
                    "metadata": {"sourceIP": ip, "host": "example.org"}}
        h.record_traffic([conn("a", "192.168.0.5", 0, 0, ["ut:Заблокированное"])], now=t0)
        h.record_traffic([conn("a", "192.168.0.5", 100, 1000, ["ut:Заблокированное"]),
                          conn("b", "192.168.0.6", 5, 50, ["direct"], "rule_set=list-ru_only => route(direct)")], now=t0 + 10)
        h.record_traffic([], now=t0 + 70)  # the next minute: the first is flushed
        day = h.days[__import__("time").strftime("%Y-%m-%d", __import__("time").localtime(t0))]
        self.assertEqual(day["devices"], {"192.168.0.5": [100, 1000], "192.168.0.6": [5, 50]})
        self.assertEqual(day["targets"]["ut:Заблокированное"], 1100)
        h.save()
        again = History(h.path)
        self.assertEqual(again.days, h.days)  # kept across a restart of the panel API
        again.forget_clients(ip="192.168.0.6")
        self.assertNotIn("192.168.0.6", again.days[next(iter(again.days))]["devices"])
        for i in range(KEEP_DAYS + 3):
            again.days["2020-01-%02d" % (i + 1)] = {"devices": {}, "targets": {}}
        again.bucket_minute = None
        again._flush(t0 + 120)
        self.assertEqual(len(again.days), KEEP_DAYS)
        self.assertIn(next(k for k in h.days), again.days)  # the newest stay

    def test_targets_are_said_as_sections(self):
        secs = self.CFG["sections"]
        self.assertEqual(self.n._section_of("ut:Заблокированное", secs), "Заблокированное")
        self.assertEqual(self.n._section_of("fo:ut:Заблокированное", secs), "Заблокированное")
        self.assertEqual(self.n._section_of("direct|rule_set=[list-ru_only] => route(direct)", secs), "Российское")
        self.assertEqual(self.n._section_of("direct|domain_suffix=[yandex.ru] => route(direct)", secs), "Российское")
        self.assertEqual(self.n._section_of("block|rule_set=[list-ads] => reject", secs), "Реклама")
        self.assertEqual(self.n._section_of("direct|", secs), "Напрямую, без секции")
        self.assertEqual(self.n._section_of("s:Удалённая", secs), "Другое")

    def test_a_list_is_found_by_its_rule_set_name(self):
        # 0.5.0: a list id with ":" is list-v2fly-google in the rules, and list-ru is not list-ru-blocked
        secs = [{"name": "Гугл", "action": "bypass", "lists": ["v2fly:google"]},
                {"name": "Свои", "action": "bypass", "lists": ["ru"]},
                {"name": "Обход", "action": "block", "lists": ["ru-blocked"]}]
        s = self.n._section_of
        self.assertEqual(s("direct|rule_set=[list-v2fly-google] => route(direct)", secs), "Гугл")
        self.assertEqual(s("direct|rule_set=[list-v2fly-google-ip] => route(direct)", secs), "Гугл")
        self.assertEqual(s("block|rule_set=[list-ru-blocked] => reject", secs), "Обход")
        self.assertEqual(s("direct|rule_set=[list-ru-ip] => route(direct)", secs), "Свои")

    def test_the_message(self):
        G = 1024 ** 3
        self.history({"2026-12-10": {"devices": {"192.168.0.5": [G, 10 * G], "192.168.0.6": [0, G // 2]},
                                     "targets": {"ut:Заблокированное": 9 * G, "direct|rule_set=[list-ru_only] => route(direct)": 2 * G}},
                      "2026-11-01": {"devices": {"192.168.0.9": [0, 99 * G]}, "targets": {}}})  # older than a week
        self.n.save_names({"192.168.0.5": "Телевизор", "bad ip": "x", "192.168.0.7": ""})
        self.assertEqual(self.n.device_names(), {"192.168.0.5": "Телевизор"})
        st = self.n._read_state()
        st["outages"] = [["ut:Заблокированное", MONDAY_10 - 3 * 86400, MONDAY_10 - 3 * 86400 + 1800],
                         ["ut:Заблокированное", MONDAY_10 - 86400, MONDAY_10 - 86400 + 600]]
        self.n._write_state(st)
        self.subs = {"Заблокированное/Провайдер": {"userinfo": {"total": 200 * G, "used": 80 * G, "expire": MONDAY_10 + 20 * 86400}}}
        text = self.n.summary(MONDAY_10)
        self.assertIn("Трафик за неделю: 11.5 ГБ", text)
        self.assertNotIn("192.168.0.9", text)  # last week's
        self.assertIn("Телевизор (192.168.0.5) — 11.0 ГБ", text)
        self.assertIn("192.168.0.6 — 512 МБ", text)
        self.assertLess(text.index("Заблокированное — 9.0 ГБ"), text.index("Российское — 2.0 ГБ"))
        self.assertIn("«Заблокированное» — 2 раз, всего 40 мин", text)
        self.assertIn("«Провайдер» — осталось 120.0 ГБ из 200.0 ГБ, до ", text)

    def test_nothing_to_tell(self):
        self.history({})
        self.assertIsNone(self.n.summary(MONDAY_10))
        with self.assertRaises(core.UnikopError):
            self.n.send_summary()

    def test_once_a_week_on_monday(self):
        G = 1024 ** 3
        self.history({"2026-12-13": {"devices": {"192.168.0.5": [0, G]}, "targets": {}}})
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick(MONDAY_10 - 86400)  # Sunday: the first look notes the state
        self.tick(MONDAY_10 - 3600)   # Monday 9:05: not yet
        self.assertEqual(self.sent, [])
        failing = [True]

        def flaky(text, now, s):
            if failing[0]:
                raise core.UnikopError("нет связи с Telegram")
            self.sent.append(text)
        self.n.tick(now=MONDAY_10, send_fn=flaky)  # Telegram away: not marked as sent
        failing[0] = False
        st = self.n._read_state()
        st.pop("retry_at", None)
        self.n._write_state(st)
        self.n.tick(now=MONDAY_10 + 600, send_fn=flaky)
        self.assertEqual(len(self.sent), 1)
        self.assertIn("сводка за неделю", self.sent[0])
        self.tick(MONDAY_10 + 1200)
        self.tick(MONDAY_10 + 86400)  # Tuesday
        self.assertEqual(len(self.sent), 1)
        self.n.save(events=["server"])
        self.tick(MONDAY_10 + 7 * 86400)  # next Monday, the summary switched off
        self.assertEqual(len(self.sent), 1)

    def test_a_monday_without_telegram_is_caught_up(self):
        # review of 0.5.0: due for the rest of the week, not only on Monday
        G = 1024 ** 3
        self.history({"2026-12-13": {"devices": {"192.168.0.5": [0, G]}, "targets": {}}})
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick(MONDAY_10 - 86400)

        def away(text, now, s):
            raise core.UnikopError("нет связи с Telegram")
        self.n.tick(now=MONDAY_10, send_fn=away)
        st = self.n._read_state()
        st.pop("retry_at", None)
        self.n._write_state(st)
        self.tick(MONDAY_10 + 2 * 86400)  # Wednesday
        self.assertEqual(len(self.sent), 1)
        self.assertIn("сводка за неделю", self.sent[0])

    def test_the_week_is_last_monday_to_sunday(self):
        # review of 0.5.0: today (Monday morning) was counted, and again next week
        G = 1024 ** 3
        self.history({"2026-12-14": {"devices": {"192.168.0.5": [0, 5 * G]}, "targets": {}},
                      "2026-12-07": {"devices": {"192.168.0.5": [0, G]}, "targets": {}},
                      "2026-12-06": {"devices": {"192.168.0.5": [0, 7 * G]}, "targets": {}},
                      "x": [], "2026-12-08": {"devices": [], "targets": None},
                      "2026-12-09": {"devices": {"192.168.0.6": ["a", 1]}, "targets": {"t": "x"}}})
        text = self.n.summary(MONDAY_10)
        self.assertIn("Трафик за неделю: 1.0 ГБ", text)

    def test_outages_are_noted(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick(1000)
        self.down = {"ut:Заблокированное": {"mode": "direct"}}
        self.tick(1030)
        self.tick(1060)
        self.down, self.up = {}, {"ut:Заблокированное"}
        self.tick(1630)
        self.assertEqual(self.n._read_state()["outages"], [["ut:Заблокированное", 1030, 1630]])

    def test_an_apply_does_not_split_an_outage(self):
        # review of 0.5.0: an apply (one by the schedule too) forgets the checks; the server is still watched
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick(1000)
        self.down = {"ut:Заблокированное": {"mode": "direct"}}
        self.tick(1030)
        self.down, self.watched = {}, {"ut:Заблокированное"}  # not checked yet since the apply
        self.tick(1060)
        self.down = {"ut:Заблокированное": {"mode": "direct"}}
        self.tick(1090)
        self.down, self.up = {}, {"ut:Заблокированное"}
        self.tick(1630)
        self.assertEqual(self.n._read_state()["outages"], [["ut:Заблокированное", 1030, 1630]])
        self.up, self.watched = set(), set()  # the section is gone: its outage would end here
        self.down = {"ut:Заблокированное": {"mode": "direct"}}
        self.tick(2000)
        self.down = {}
        self.tick(2030)
        self.assertEqual(self.n._read_state()["outages"][-1], ["ut:Заблокированное", 2000, 2030])


class SpeedTest(unittest.TestCase):
    """«Замерить скорость»: the selector set to the server for the test, back to direct after it, always."""

    def setUp(self):
        import http.server
        import threading
        served = self.served = []

        class Proxy(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # a proxy gets the whole URL; it serves the test file itself
                served.append(self.path)
                body = b"x" * 300000
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Proxy)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.saved = (core.service_state, core.clash, core.SPEED_PORT, core.SPEED_URL, core.core_host)
        self.calls, self.all = [], ["direct", "Заблокированное/NL"]
        core.service_state = lambda: "active"
        core.core_host = lambda: "127.0.0.1"
        core.SPEED_PORT = self.srv.server_address[1]
        core.SPEED_URL = "http://speed.example/__down?bytes=%d"

        def clash(path, method="GET", body=None, timeout=5):
            self.calls.append((method, path, body))
            return {"all": self.all, "now": "direct"} if method == "GET" else {}
        core.clash = clash

    def tearDown(self):
        (core.service_state, core.clash, core.SPEED_PORT, core.SPEED_URL, core.core_host) = self.saved
        self.srv.shutdown()
        self.srv.server_close()

    def puts(self):
        return [b["name"] for m, _, b in self.calls if m == "PUT"]

    def test_through_the_server_and_back(self):
        r = core.speed_test("Заблокированное/NL", seconds=1)
        self.assertEqual(self.puts(), ["Заблокированное/NL", "direct"])
        self.assertEqual(r["bytes"], 300000)
        self.assertGreater(r["mbps"], 0)
        self.assertTrue(self.served[0].startswith("http://speed.example/__down?bytes="))
        self.assertIn("/proxies/speedtest", self.calls[1][1])

    def test_unknown_server_is_not_selected(self):
        with self.assertRaises(core.UnikopError):
            core.speed_test("Чужой/X")
        self.assertEqual(self.puts(), [])

    def test_a_failed_download_still_goes_back_to_direct(self):
        self.srv.shutdown()
        self.srv.server_close()
        import socket
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        core.SPEED_PORT = s.getsockname()[1]
        s.close()  # nothing listens there now
        self.srv = type("Done", (), {"shutdown": lambda self: None, "server_close": lambda self: None})()
        with self.assertRaises(core.UnikopError) as e:
            core.speed_test("Заблокированное/NL", seconds=1)
        self.assertIn("не скачался", str(e.exception))
        self.assertEqual(self.puts(), ["Заблокированное/NL", "direct"])

    def test_one_at_a_time_and_only_with_the_service(self):
        self.assertTrue(core._speed_lock.acquire(blocking=False))
        try:
            with self.assertRaises(core.UnikopError) as e:
                core.speed_test("direct")
            self.assertIn("уже идёт", str(e.exception))
        finally:
            core._speed_lock.release()
        core.service_state = lambda: "inactive"
        with self.assertRaises(core.UnikopError):
            core.speed_test("direct")
        self.assertEqual(self.puts(), [])


def at(day, hh, mm=0):
    """Local time on 2026-12-14 (a Monday) + day days."""
    import time
    return time.mktime((2026, 12, 14 + day, hh, mm, 0, 0, 0, -1))


class Schedule(unittest.TestCase):
    def sec(self, **sch):
        from unikop.model import normalize
        from tests.test_model import example
        cfg = example()
        cfg["sections"][2]["schedule"] = sch  # «Заблокированное»
        return normalize(cfg)

    def test_checked(self):
        from unikop.model import ModelError
        for bad in ({"days": [], "from": "09:00", "to": "18:00"}, {"days": [7], "from": "09:00", "to": "18:00"},
                    {"days": [True], "from": "09:00", "to": "18:00"}, {"days": [0], "from": "9:00", "to": "18:00"},
                    {"days": [0], "from": "09:00", "to": "24:00"}):
            with self.assertRaises(ModelError, msg=bad):
                self.sec(**bad)
        cfg = self.sec(days=[4, 0, 0], **{"from": "09:00", "to": "18:00"})
        self.assertEqual(cfg["sections"][2]["schedule"], {"days": [0, 4], "from": "09:00", "to": "18:00"})

    def test_windows(self):
        from unikop.model import schedule_on
        work = {"schedule": {"days": [0, 1, 2, 3, 4], "from": "09:00", "to": "18:00"}}
        self.assertTrue(schedule_on(work, at(0, 9)))
        self.assertFalse(schedule_on(work, at(0, 18)))   # the end is not in
        self.assertFalse(schedule_on(work, at(5, 12)))   # Saturday
        night = {"schedule": {"days": [4], "from": "22:00", "to": "07:00"}}  # Friday night
        self.assertTrue(schedule_on(night, at(4, 23)))
        self.assertTrue(schedule_on(night, at(5, 6, 59)))  # Saturday morning: still Friday's window
        self.assertFalse(schedule_on(night, at(5, 7)))
        self.assertFalse(schedule_on(night, at(3, 23)))
        allday = {"schedule": {"days": [6], "from": "00:00", "to": "00:00"}}
        self.assertTrue(schedule_on(allday, at(6, 0)) and schedule_on(allday, at(6, 23, 59)))
        self.assertFalse(schedule_on(allday, at(0, 0)))
        self.assertTrue(schedule_on({}, at(0, 3)))

    def test_off_routes_nothing_but_keeps_its_servers(self):
        from unikop.generator import generate
        from tests.test_model import keys_for
        cfg = self.sec(days=[0], **{"from": "09:00", "to": "18:00"})
        on, _ = generate(cfg, keys_for(cfg), now=at(0, 10))
        off, _ = generate(cfg, keys_for(cfg), now=at(0, 19))
        routed = lambda sb: [r.get("outbound") for r in sb["route"]["rules"]]
        self.assertTrue(any(str(t).endswith("Заблокированное") for t in routed(on)))
        self.assertFalse(any(str(t).endswith("Заблокированное") for t in routed(off)))
        tags = lambda sb: {o["tag"] for o in sb["outbounds"]}
        self.assertIn("ut:Заблокированное", tags(off))  # DNS or the lists may go through it
        self.assertEqual(sorted(r["tag"] for r in on["route"]["rule_set"]), sorted(r["tag"] for r in off["route"]["rule_set"]))


class ScheduleTimer(t048.Root):
    def setUp(self):
        t048.Root.setUp(self)
        os.makedirs(core.P.run, exist_ok=True)
        self.saved = (core.applied_config, core.service_state, core.apply, core.applied_revision)
        self.cfg = {"sections": [{"name": "Работа", "action": "connection",
                                  "schedule": {"days": [0], "from": "09:00", "to": "18:00"}}]}
        self.applied, self.fail_with = [], None
        core.applied_config = lambda: self.cfg
        core.service_state = lambda: "active"
        core.applied_revision = lambda: "r1"

        def apply(cfg=None, if_revision=False, **kw):
            if self.fail_with:
                raise core.UnikopError(self.fail_with)
            self.applied.append(if_revision)
            core.write_atomic(core.schedule_path(), json.dumps(core.scheduled_on(cfg, self.now)))
        core.apply = apply

    def tearDown(self):
        (core.applied_config, core.service_state, core.apply, core.applied_revision) = self.saved
        t048.Root.tearDown(self)

    def tick(self, now):
        self.now = now
        return core.schedule_tick(now)

    def test_rebuilds_when_a_window_opens_and_closes(self):
        core.write_atomic(core.schedule_path(), "[]")  # applied before 9:00
        self.assertIsNone(self.tick(at(0, 8, 59)))
        self.assertIn("включена «Работа»", self.tick(at(0, 9)))
        self.assertIsNone(self.tick(at(0, 12)))
        self.assertIn("выключена «Работа»", self.tick(at(0, 18)))
        self.assertEqual(self.applied, ["r1", "r1"])

    def test_a_failed_rebuild_waits_for_a_change(self):
        core.write_atomic(core.schedule_path(), "[]")
        self.fail_with = "порт занят"
        with self.assertRaises(core.UnikopError):
            self.tick(at(0, 9))
        self.assertIsNone(self.tick(at(0, 9, 1)))  # not again every 30 s
        self.fail_with = None
        core.applied_revision = lambda: "r2"  # applied from the panel meanwhile
        self.assertIsNotNone(self.tick(at(0, 9, 2)))
        self.assertEqual(self.applied, ["r2"])

    def test_a_failure_is_retried_later_and_never_freezes_the_schedule(self):
        # review of 0.5.0: the marker outlived the window, and the same edge next week was never tried
        core.write_atomic(core.schedule_path(), "[]")
        self.fail_with = "подписка не скачалась"
        with self.assertRaises(core.UnikopError):
            self.tick(at(0, 9))
        self.assertIsNone(self.tick(at(0, 9, 5)))
        self.fail_with = None
        self.assertIsNotNone(self.tick(at(0, 9, 10)))  # ten minutes on: tried again, and it works
        self.assertEqual(self.applied, ["r1"])
        # failing, then the window closing back to what runs: the next opening is tried at once
        self.cfg["sections"][0]["schedule"]["days"] = [0, 1]
        core.write_atomic(core.schedule_path(), "[]")
        self.fail_with = "порт занят"
        with self.assertRaises(core.UnikopError):
            self.tick(at(1, 9))
        self.assertIsNone(self.tick(at(1, 18)))  # closed: nothing to do, the marker goes
        self.fail_with = None
        core.write_atomic(core.schedule_path(), "[]")
        self.assertIsNotNone(self.tick(at(7, 9)))  # next Monday

    def test_not_while_stopped_or_without_schedules(self):
        core.write_atomic(core.schedule_path(), "[]")
        with open(core.stopped_path(), "w"):
            pass
        self.assertIsNone(self.tick(at(0, 10)))
        os.unlink(core.stopped_path())
        self.cfg["sections"][0]["schedule"] = None
        self.assertIsNone(self.tick(at(0, 10)))
        self.assertEqual(self.applied, [])


class SingboxCheckScenarios(unittest.TestCase):
    """tools/singbox-check.py: every scenario is a valid config that turns its feature on (CI then
    runs the cores on them; here, without a core, that they still build after a model change)."""

    def test_scenarios_build(self):
        import importlib.util
        from unikop.generator import generate
        from unikop.wgkeys import keypair
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "singbox-check.py")
        spec = importlib.util.spec_from_file_location("singbox_check", path)
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        keys = {e["id"]: dict(zip(("server_private", "server_public"), keypair()),
                              **dict(zip(("client_private", "client_public"), keypair())))
                for e in tool.base()["entries"]}
        seen, rules = {}, {}
        for title, cfg in tool.scenarios():
            # 0.5.3: as the tool builds them for sing-box-extended, with the subscription downloaded
            sb, _ = generate(dict(cfg, core="extended"), keys, tool.example_subs(), now=tool.NOW)
            seen[title] = json.dumps(sb)
            rules[title] = len(sb["route"]["rules"])
        self.assertGreaterEqual(len(seen), 10)
        self.assertIn('"tls_record_fragment": true', seen["dpi-record"])
        self.assertIn('"tls_fragment": true', seen["dpi-tcp"])
        self.assertIn("fakeip", seen["fakeip"])
        self.assertNotIn("fakeip", seen["dns-singbox"])
        self.assertEqual(len(set(seen.values())), len(seen))  # each scenario changes the config
        self.assertLess(rules["schedule-off"], rules["example"])  # off now: no rules to its sections
        self.assertIn('"tag": "ut:', seen["schedule-off"])  # ...and still their servers
        # «REALITY для новых серверов» for all of the subscription, then for all but P-RE
        pq_on = lambda title: {o["tag"].split("/")[-1]: o["tls"]["reality"].get("support_x25519mlkem768", False)
                               for o in json.loads(seen[title])["outbounds"]
                               if o["tag"].endswith("/P-RE") and "reality" in o.get("tls", {})}
        self.assertEqual(pq_on("reality-pq"), {"P-RE": True})
        self.assertEqual(pq_on("reality-pq-some"), {"P-RE": False})


if __name__ == "__main__":
    unittest.main()
