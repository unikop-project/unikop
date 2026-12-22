"""0.5.11: Telegram alerts where the provider blocks Telegram: through the sections' servers by themselves."""
import contextlib
import fcntl
import json
import os
import time
import unittest
import urllib.error
from unittest import mock

from tests import test_048 as t048
from unikop import core


class Telegram(t048.Root):  # the fixture of test_048 without its tests
    TOKEN = t048.Telegram.TOKEN
    setUp = t048.Telegram.setUp
    tearDown = t048.Telegram.tearDown


class Resp:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        return self.body


class ThroughServers(Telegram):
    def setUp(self):
        super().setUp()
        self.opened, self.works, self.tags = [], {"NL"}, ["DE", "NL", "FI", "SE", "US"]

        def opener(name):
            def open_(req, timeout=None):
                self.opened.append(name)
                if name not in self.works:
                    raise urllib.error.URLError(TimeoutError("timed out: " + name))
                return Resp(json.dumps({"ok": True, "result": {"username": "home_bot"}}).encode())
            return mock.Mock(open=open_)

        @contextlib.contextmanager
        def through(tag, wait=0):
            yield opener(tag)
        for target, name, value in ((core.urllib.request, "build_opener", lambda *a: opener("direct")),
                                    (core, "_proxy_opener", lambda: None), (core, "through_server", through),
                                    (core, "working_servers", lambda: self.tags)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        self.n._call = self.real_call

    def test_a_blocked_telegram_is_reached_and_the_way_kept(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        self.assertEqual(self.opened, ["direct", "DE", "NL"])
        self.assertEqual((self.n.info()["bot_name"], self.n.info()["way"]), ("home_bot", "server"))
        self.opened.clear()
        self.n.send("x")
        self.assertEqual(self.opened, ["NL"])  # no wait for the direct way and the dead DE this time
        self.opened.clear()
        self.works = {"direct"}  # the servers fell, or the VPN is off: back to the direct way
        self.n.send("x")
        self.assertEqual(self.opened, ["NL", "DE", "FI", "direct"])
        self.assertEqual(self.n.info()["way"], "direct")

    def test_nothing_answers(self):
        self.works = set()
        self.n.save(token=self.TOKEN, chat_id="42")
        self.opened.clear()
        with self.assertRaises(core.UnikopError) as cm:
            self.n.send("x")
        self.assertIn("нет связи с Telegram", str(cm.exception))
        self.assertEqual(self.opened, ["direct", "DE", "NL", "FI"])  # not every server of a long subscription

    def test_a_long_wait_starts_no_other_way(self):
        self.works = set()
        self.n.save(token=self.TOKEN, chat_id="42")
        self.opened.clear()
        clock = iter(range(0, 1000, 20))
        with mock.patch.object(self.n.time, "monotonic", lambda: next(clock)), self.assertRaises(core.UnikopError):
            self.n.send("x")
        self.assertEqual(self.opened, ["direct"])

    def test_a_stopped_core_leaves_the_direct_way(self):
        self.svc, self.works = "inactive", {"direct"}
        self.n.save(token=self.TOKEN, chat_id="42")
        self.works = set()
        self.opened.clear()
        with self.assertRaises(core.UnikopError):
            self.n.send("x")
        self.assertEqual(self.opened, ["direct"])


class Servers(Telegram):
    def setUp(self):
        super().setUp()
        self.puts = []
        self.proxies = {
            "speedtest": {"all": ["direct", "ИИ/US", "Блок/NL", "Блок/DE", "Блок/FI"]},
            "fo:fb:Блок": {"now": "fb:Блок"}, "fb:Блок": {"now": "ut:Блок"}, "ut:Блок": {"now": "Блок/DE"},
            "fo:ИИ/US": {"now": "direct"}}

        def clash(path, method="GET", body=None, timeout=5):
            if method == "PUT":
                self.puts.append(body["name"])
            return {"proxies": self.proxies}
        p = mock.patch.object(core, "clash", clash)
        p.start()
        self.addCleanup(p.stop)
        os.makedirs(core.P.run, exist_ok=True)
        with open(core.P.run_config, "w") as f:
            json.dump({"route": {"rules": [{"action": "sniff"}, {"outbound": "speedtest"}, {"outbound": "direct"},
                                           {"outbound": "fo:ИИ/US"}, {"outbound": "fo:fb:Блок"}]}}, f)

    def test_the_server_a_section_uses_goes_first_a_dead_one_last(self):
        self.assertEqual(core.working_servers(), ["ИИ/US", "Блок/DE", "Блок/NL", "Блок/FI"])
        self.down = {"ИИ/US": {}}
        self.assertEqual(core.working_servers(), ["Блок/DE", "Блок/NL", "Блок/FI", "ИИ/US"])

    def test_no_servers(self):
        self.proxies = {"speedtest": {"all": ["direct"]}}
        self.assertEqual(core.working_servers(), [])

    def test_not_under_a_speed_test_of_another_process(self):
        with open(os.path.join(core.P.run, "speed.lock"), "a") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            t0 = time.monotonic()
            with self.assertRaises(core.UnikopError):
                with core.through_server("Блок/DE", wait=0.5):
                    self.fail("the selector was switched under a running test")
            self.assertLess(time.monotonic() - t0, 3)
            self.assertEqual(self.puts, [])
        with core.through_server("Блок/DE"):
            self.assertEqual(self.puts, ["Блок/DE"])
        self.assertEqual(self.puts, ["Блок/DE", "direct"])
        with self.assertRaises(ValueError):
            with core.through_server("Блок/DE"):
                raise ValueError
        self.assertEqual(self.puts[-1], "direct")
        self.assertTrue(core._speed_lock.acquire(blocking=False))
        core._speed_lock.release()


if __name__ == "__main__":
    unittest.main()
