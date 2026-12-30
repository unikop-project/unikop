"""0.8.5: what the timer finds out about servers, DNS and the internet: an outage, a dead DNS server, a damaged file, a full disk;
what the panel says of a silent server; a switch of cores that failed; two installs at once; memory."""
import errno
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import tests  # noqa: E402
from tests import test_081_path, test_tunnels  # noqa: E402
from tests.test_071_core import Checked, Router, config  # noqa: E402
from tests.test_071_health import Root  # noqa: E402
from unikop import applycheck, cli, core, i18n, mirror, notify, sidecar, system  # noqa: E402

NOW = 1767080000
DEAD = "Dom/FI"


def delay(at):
    return [{"delay": 40, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))}]


class World(Root):
    """The real health_tick, dns_health_tick and alerts on a clock of their own; a core with the groups of `proxies`.
    internet: is there any; dns: does the DNS server of the settings answer; dead: servers that do not;
    test_url: does the provider let the test URL through for the router and for "direct"; None: it opens nowhere at all."""
    dns_down_kills = ()  # the servers named by a domain: the core cannot find them without that DNS server
    dns_down_names = ()  # WireGuard by an address: carries everything, but the core cannot find the name of the test URL

    def setUp(self):
        super().setUp()
        self.now, self.internet, self.dns, self.dead, self.test_url, self.telegram = NOW, True, True, set(), True, True
        self.lost = {}  # server: how many of its next checks get no answer in time
        self.blocked = ()  # addresses that do not open through the servers: their hoster closes them
        self.proxies = {"fo:" + DEAD: {"type": "Selector", "now": DEAD, "all": [DEAD, "direct"]}, DEAD: {"type": "VLESS"}, "direct": {"type": "Direct"}}
        self.said, self.selected, self.restarted, self.lock = [], [], [], threading.Lock()
        self.applied({"dns_mode": "singbox"})
        core.write_atomic(core.P.run_config, json.dumps({"outbounds": [{"type": "selector", "tag": t} for t in self.proxies if t.startswith("fo:")]}))
        for obj, name, value in ((core, "clash", self.clash), (core, "run_dns_port", lambda: 5399), (core, "service_state", lambda: "active"),
                                 (core, "dns_redirect", lambda **kw: None), (core, "dns_probe", lambda port, **kw: self.internet and self.dns),
                                 (core, "restart", lambda *a, **kw: self.restarted.append(self.now)), (core, "service_restarts", lambda: 0),
                                 (applycheck, "_gateway_ok", lambda url, timeout=4: self.internet and self.test_url),
                                 (time, "time", lambda: self.now)):
            self.patch(obj, name, value)
        for name, value in ((core, "_internet"), None), ((applycheck, "_known_answers"), lambda *a, **kw: self.internet):
            p = mock.patch.object(*name, value, create=True)
            p.start()
            self.addCleanup(p.stop)
        core.write_atomic(notify.path(), json.dumps({"token": "123456789:" + "A" * 35, "chat_id": "77"}))

    def answers(self, tag, url):
        p = self.proxies.get(tag) or {}
        if p.get("all"):
            return self.answers(p["now"], url)
        if not self.internet or tag in self.dead or not self.dns and tag in self.dns_down_kills:
            return False
        if url != core.HEALTH_URL:
            return url not in self.blocked
        if not self.dns and tag in self.dns_down_names:
            return False
        return self.test_url is not None and (tag != "direct" or self.dns and self.test_url)  # its name is resolved by that same server

    def clash(self, path, method="GET", body=None, timeout=5):
        if path == "/proxies":
            return {"proxies": json.loads(json.dumps(self.proxies))}
        if path == "/connections":
            return {}
        path = urllib.parse.urlsplit(path)
        part, url = [urllib.parse.unquote(x) for x in path.path.split("/")], dict(urllib.parse.parse_qsl(path.query)).get("url")
        if method == "PUT":
            self.selected.append((part[2], body["name"]))
            self.proxies[part[2]]["now"] = body["name"]
            return {}
        asked = self.proxies[part[2]]["all"] if part[1] == "group" else [part[2]]
        through = part[2]
        while (self.proxies.get(through) or {}).get("type") == "Selector":
            through = self.proxies[through]["now"]
        with self.lock:
            if self.lost.get(through):
                self.lost[through] -= 1
                raise core.UnikopError("Clash API: 504")
        got = {t: 40 for t in asked if self.answers(t, url)}
        for t in asked:  # the core forgets the delay of a server whose check failed
            while (self.proxies.get(t) or {}).get("all"):
                t = self.proxies[t]["now"]
            if t in self.proxies:
                self.proxies[t]["history"] = delay(self.now) if self.answers(t, url) else []
        if part[1] == "group":
            return got
        if not got:
            raise core.UnikopError("Clash API: 504")
        return {"delay": 40}

    def send(self, text, now, s):
        if not (self.internet and self.telegram):
            raise core.UnikopError("нет связи с Telegram: timed out")
        self.said.append(text)

    def tick(self, n=1):
        for _ in range(n):
            core.health_tick(log=lambda *_: None)
            core.dns_health_tick()
            notify.tick(send_fn=self.send)
            self.now += 30

    def state(self):
        return self.proxies["fo:" + DEAD]["now"], core.dns_suspended()


class Outage(World):
    def test_twenty_minutes_without_internet(self):
        self.tick(4)
        for minutes in (2, 3, 20):
            self.internet = False
            self.tick(minutes * 2)
            self.assertEqual(self.state(), (DEAD, False), minutes)
            self.assertEqual((core.failover_health(), core.dns_health()), ({DEAD: "up"}, "up"), minutes)
            self.internet = True
            self.tick(80)  # 40 minutes: the pause after messages that did not go out is over
            self.assertEqual((self.said, self.selected, self.restarted), ([], [], []), minutes)

    def test_it_ends_with_something_dead(self):
        """Counted from the moment the internet is back, and said once."""
        for gone, state, said in ((("dns", False), (DEAD, True), "DNS ядра для устройств перестал отвечать"),
                                  (("dead", {DEAD}), ("direct", False), "не отвечает — её трафик пошёл напрямую")):
            with self.subTest(gone):
                self.tick(4)
                self.internet = False
                self.tick(20)
                self.assertEqual(self.state(), (DEAD, False))
                self.internet = True
                self.said.clear()
                setattr(self, *gone)
                self.now += 3600
                self.tick(1)
                self.assertEqual((self.state(), self.said), ((DEAD, False), []))
                self.tick(3)
                self.assertEqual(self.state(), state)
                self.assertEqual(len(self.said), 1, self.said)
                self.assertIn(said, self.said[0])
                self.assertNotIn(" с ", self.said[0].split("(")[-1])
                self.dns, self.dead = True, set()
                self.tick(4)
                self.assertEqual(self.state(), (DEAD, False))

    def test_a_section_that_blocks_and_one_by_priority(self):
        self.proxies = {"fb:Tv": {"type": "Selector", "now": "Tv/A", "all": ["Tv/A", "Tv/B", "direct"]}, "Tv/A": {"type": "VLESS"}, "Tv/B": {"type": "VLESS"},
                        "fo:fb:Tv": {"type": "Selector", "now": "fb:Tv", "all": ["fb:Tv", "direct"]}, "Work/C": {"type": "VLESS"}, "direct": {"type": "Direct"}}
        core.write_atomic(core.P.run_config, json.dumps({"route": {"rules": [{"outbound": "Work/C"}]}, "outbounds": [{"type": "selector", "tag": "fo:fb:Tv"}]}))
        self.tick(4)
        self.internet = False
        self.tick(40)
        self.internet = True
        self.tick(80)
        self.assertEqual((self.said, self.selected, core.watch_down()), ([], [], {}))


class Counted(World):
    """The table in the docstring of core.health_tick()."""
    dns_down_kills = (DEAD,)

    def test_the_dns_server_of_the_settings_is_dead(self):
        """And the section's server is named by a domain: nothing answers in the core, "direct" neither."""
        self.tick(4)
        self.dns = False
        self.tick(1)
        self.assertEqual(self.state(), (DEAD, False))  # one miss is not enough
        self.tick(2)
        self.assertEqual(self.state(), ("direct", True))
        self.assertEqual(len(self.said), 2, self.said)
        self.dns = True
        self.tick(3)
        self.assertEqual(self.state(), (DEAD, False))

    def test_the_provider_blocks_the_test_url(self):
        """For the router and for «Напрямую»; it opens through the servers."""
        self.test_url = False
        for what, state in (("server", ("direct", False)), ("dns", (DEAD, True)), ("both", ("direct", True))):
            with self.subTest(what):
                self.tick(4)
                self.assertEqual(self.state(), (DEAD, False))
                if what != "dns":
                    self.dead = {DEAD}
                if what != "server":
                    self.dns, self.dns_down_kills = False, () if what == "dns" else (DEAD,)
                self.tick(3)
                self.assertEqual(self.state(), state)
                self.dns, self.dead = True, set()
                self.tick(3)

    def test_the_test_url_opens_nowhere(self):
        """Mistyped, or its site is down: that is no reason to send every section past its server."""
        self.test_url = None
        self.proxies.update({"fb:Tv": {"type": "Selector", "now": "Tv/A", "all": ["Tv/A", "Tv/B"]}, "Tv/A": {"type": "VLESS"}, "Tv/B": {"type": "VLESS"},
                             "fo:fb:Tv": {"type": "Selector", "now": "fb:Tv", "all": ["fb:Tv", "direct"]}})
        self.tick(10)
        self.assertEqual((self.said, self.selected, core.failover_health()), ([], [], {DEAD: "up", "fb:Tv": "up"}))
        self.dead = {DEAD, "Tv/A"}
        self.tick(2)
        self.assertEqual((self.state(), self.proxies["fb:Tv"]["now"], self.proxies["fo:fb:Tv"]["now"]), (("direct", False), "Tv/B", "fb:Tv"))

    def test_nor_a_known_address(self):
        """The hoster of the server closes 1.1.1.1: another one is asked before the section is sent past it."""
        self.test_url, known = None, applycheck.KNOWN_URLS
        for blocked in (known[:1], known[:2], known[1:]):
            self.blocked = blocked
            self.tick(5)
            self.assertEqual((self.said, self.selected), ([], []), blocked)
        self.blocked = known  # nothing at all opens through it
        self.tick(2)
        self.assertEqual(self.state(), ("direct", False))
        self.blocked = known[:1]  # and it comes back by any of them
        self.tick(3)
        self.assertEqual(self.state(), (DEAD, False))

    def test_a_dead_auto_select_and_a_closed_test_url(self):
        """Every look at the group waits for its servers, 5 s each time: a tick took longer than the 30 s between two of them."""
        self.test_url, self.dead, asked = False, {"Tv/A", "Tv/B"}, []
        self.proxies.update({"ut:Tv": {"type": "URLTest", "now": "Tv/A", "all": ["Tv/A", "Tv/B"]}, "Tv/A": {"type": "VLESS"}, "Tv/B": {"type": "VLESS"},
                             "fo:ut:Tv": {"type": "Selector", "now": "ut:Tv", "all": ["ut:Tv", "direct"]}})
        self.patch(core, "clash", lambda path, *a, **kw: asked.append(path) or self.clash(path, *a, **kw))
        self.tick(2)
        self.assertEqual(self.proxies["fo:ut:Tv"]["now"], "direct")
        self.assertEqual(self.state(), (DEAD, False))
        self.assertEqual(len([p for p in asked if p.startswith("/group/")]), 2)

    def test_no_section_through_a_server(self):
        self.proxies = {"direct": {"type": "Direct"}}
        self.dns = self.internet = False
        self.tick(5)
        self.assertFalse(core.dns_suspended())
        self.internet = True
        self.tick(3)
        self.assertTrue(core.dns_suspended())

    def test_a_dns_that_died_before_the_outage(self):
        self.tick(4)
        self.dns = False
        self.tick(4)
        self.said.clear()
        self.internet = False
        self.tick(40)
        self.assertTrue(core.dns_suspended())
        self.internet = self.dns = True
        self.tick(80)
        self.assertFalse(core.dns_suspended())
        self.assertEqual([t for t in self.said if "DNS" in t], ["DNS ядра для устройств снова отвечает"])

    def test_the_router_online(self):
        for url, known, want in ((True, (), "test"), (True, ("1.1.1.1",), "test"), (False, ("77.88.8.8",), "known"), (False, (), "")):
            with mock.patch.object(applycheck, "_gateway_ok", lambda u: url), \
                    mock.patch.object(applycheck, "_known_answers", lambda address, name: address in known):
                self.assertEqual(applycheck.online(), want)

    def test_a_stub_answers_a_plain_http_test_url(self):
        """An http:// address of an older version: the core asks HEALTH_URL in its place, and so must the router."""
        self.applied({"dns_mode": "singbox", "latency_test_url": "http://check.example/204"})
        self.assertEqual(core.health_url(), "http://check.example/204")
        asked = []
        with mock.patch.object(applycheck, "_gateway_ok", lambda url: asked.append(url) or url.startswith("http://")), \
                mock.patch.object(applycheck, "_known_answers", lambda *a: False):
            self.assertEqual((applycheck.online(), asked), ("", [core.HEALTH_URL]))

    def test_a_providers_stub_is_no_internet(self):
        """«Пополните счёт»: any connection is taken, and answered by somebody else."""
        real, connect = tests._SAVED[applycheck, "_known_answers"], socket.create_connection
        with socket.socket() as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)

            def stub():
                c, _ = srv.accept()
                c.recv(4096)
                c.sendall(b"HTTP/1.1 302 Found\r\nLocation: http://pay.example/\r\n\r\n")
                c.close()
            t = threading.Thread(target=stub)
            t.start()
            with mock.patch.object(socket, "create_connection", lambda address, timeout: connect(srv.getsockname(), timeout)):
                self.assertIs(real("192.0.2.1", "dns.example"), False)
            t.join(5)
        with mock.patch.object(socket, "create_connection", side_effect=socket.timeout("timed out")):
            self.assertIs(real("192.0.2.1", "dns.example"), False)


class Lossy(World):
    """The way to a server loses packets: a check of 5 s fails now and then, two in a row every half an hour. Its section
    went past it for a minute and a half, and the chat was told that the server does not answer."""

    def slow(self, tag, times):
        self.lost = {tag: times}
        self.tick()

    def test_two_lost_checks_in_a_row(self):
        for asked_again in (0, 1, 2):  # the answer comes to the first, the second or the last of the further checks
            with self.subTest(asked_again):
                self.slow(DEAD, 1)
                self.slow(DEAD, 1 + asked_again)
                self.tick(3)
                self.assertEqual((self.said, self.selected, core.failover_health()), ([], [], {DEAD: "up"}))

    def test_a_dead_server_is_left_as_soon_as_before(self):
        self.dead = {DEAD}
        self.tick()
        self.assertEqual(self.selected, [])
        self.tick()
        self.assertEqual((self.selected, len(self.said)), ([("fo:" + DEAD, "direct")], 1))

    def test_a_section_that_blocks(self):
        self.proxies = {"Work/C": {"type": "VLESS"}, "direct": {"type": "Direct"}}
        core.write_atomic(core.P.run_config, json.dumps({"route": {"rules": [{"outbound": "Work/C"}]}, "outbounds": []}))
        self.assertEqual(core.watched_targets(), ["Work/C"])
        self.slow("Work/C", 1)
        self.slow("Work/C", 3)
        self.tick()
        self.assertEqual((self.said, core.watch_down()), ([], {}))
        self.dead = {"Work/C"}
        self.tick(2)
        self.assertEqual((len(self.said), list(core.watch_down())), (1, ["Work/C"]))

    def test_by_priority(self):
        """The first server that answers: it was left for the second one after a single lost check."""
        self.proxies = {"fb:Tv": {"type": "Selector", "now": "Tv/A", "all": ["Tv/A", "Tv/B", "direct"]}, "Tv/A": {"type": "VLESS"},
                        "Tv/B": {"type": "VLESS"}, "fo:fb:Tv": {"type": "Selector", "now": "fb:Tv", "all": ["fb:Tv", "direct"]}, "direct": {"type": "Direct"}}
        for _ in range(3):
            self.slow("Tv/A", 2)
            self.tick(3)
        self.assertEqual((self.said, self.selected), ([], []))
        self.dead = {"Tv/A"}
        self.tick()
        self.assertEqual(self.selected, [("fb:Tv", "Tv/B")])

    def test_the_server_moved_to_is_not_blamed(self):
        """Both checks through the first server were lost, it dies half a minute later, the second one answers: the section
        moved to it and was sent past the VPN in the same tick."""
        self.proxies = {"fb:Tv": {"type": "Selector", "now": "Tv/A", "all": ["Tv/A", "Tv/B"]}, "Tv/A": {"type": "VLESS"}, "Tv/B": {"type": "VLESS"},
                        "fo:fb:Tv": {"type": "Selector", "now": "fb:Tv", "all": ["fb:Tv", "direct"]}, "direct": {"type": "Direct"}}
        self.slow("Tv/A", 2)
        self.dead = {"Tv/A"}
        self.tick(4)
        self.assertEqual((self.selected, self.said), ([("fb:Tv", "Tv/B")], []))
        self.dead = {"Tv/A", "Tv/B"}
        self.tick(2)
        self.assertEqual(self.proxies["fo:fb:Tv"]["now"], "direct")


class NoNames(World):
    """The DNS server of the settings is blocked. WireGuard and AmneziaWG find names on this side, so the test URL opens
    through none of them; the servers themselves are alive, and the devices are about to get UniFi's DNS."""
    dns_down_names = (DEAD, "Tv/A", "Tv/B")

    def setUp(self):
        super().setUp()
        self.proxies.update({"fb:Tv": {"type": "Selector", "now": "Tv/A", "all": ["Tv/A", "Tv/B"]}, "Tv/A": {"type": "WireGuard"}, "Tv/B": {"type": "WireGuard"},
                             "fo:fb:Tv": {"type": "Selector", "now": "fb:Tv", "all": ["fb:Tv", "direct"]}})

    def test_the_sections_stay_on_their_servers(self):
        for other in (False, True):  # another section, whose server finds names by itself
            with self.subTest(other):
                if other:
                    self.proxies.update({"fo:Work/C": {"type": "Selector", "now": "Work/C", "all": ["Work/C", "direct"]}, "Work/C": {"type": "VLESS"}})
                self.tick(4)
                self.dns = False
                self.tick(6)
                self.assertEqual((self.selected, self.state()), ([], (DEAD, True)))
                self.assertEqual(len(self.said), 1, self.said)
                self.assertIn("DNS", self.said[0])
                self.dns = True
                self.tick(3)
                self.said.clear()

    def test_a_dead_one_among_them(self):
        self.tick(4)
        self.dns, self.dead = False, {DEAD}
        self.tick(3)
        self.assertEqual((self.selected, self.state()), ([("fo:" + DEAD, "direct")], ("direct", True)))


class Damaged(World):
    """0.8.0 wrote its first health.json without fsync: after a power cut it was there and empty, for good."""
    TEXTS = ("", "[]", "null", "\0" * 80, '{"fo:%s": 5, "watch:x": null}' % DEAD, '{"fo:')

    def test_the_checks_go_on(self):
        for text in self.TEXTS:
            with self.subTest(text):
                with open(core.health_path(), "w") as f:
                    f.write(text)
                self.assertEqual((core.failover_state(), core.failover_health(), core.watch_down()), ({}, {}, {}))
                self.dead = {DEAD}
                self.tick(2)
                self.assertEqual(self.state()[0], "direct")
                self.dead = set()
                self.tick(3)
                self.assertEqual(self.state()[0], DEAD)

    def test_an_apply_gives_the_sections_their_servers_back(self):
        for text in self.TEXTS:
            with self.subTest(text):
                with open(core.health_path(), "w") as f:
                    f.write(text)
                self.proxies["fo:" + DEAD]["now"] = "direct"
                core.reset_failover()
                self.assertEqual(self.state()[0], DEAD)
                self.assertEqual(core.read_json(core.health_path()), {})


class DamagedApply(Router):
    def test_an_apply_goes_through_to_its_end(self):
        self.save(config())
        with open(core.health_path(), "w"):
            pass
        res = self.save(config(settings={"log_level": "info"}))
        self.assertTrue(res["applied"])
        self.assertIn("dns_lifted", res)  # the last of its steps


class FullDisk(World):
    """/data is full: no new file can be written."""

    def full(self, code=errno.ENOSPC):
        return mock.patch.object(core.tempfile, "mkstemp", side_effect=OSError(code, os.strerror(code)))

    def test_a_dead_server_and_a_dead_dns(self):
        self.tick(4)
        full = self.full()
        full.start()
        self.addCleanup(full.stop)
        self.dead = {DEAD}
        self.tick(2)
        self.assertEqual(self.state(), ("direct", False))
        self.assertEqual(len(self.said), 1, self.said)
        self.dns = False
        self.tick(3)
        self.assertEqual(self.state(), ("direct", True))
        self.assertEqual(len(self.said), 2, self.said)
        self.dns, self.dead = True, set()
        self.tick(3)
        self.assertEqual(self.state(), (DEAD, False))
        self.assertEqual(len(self.said), 4, self.said)

    def test_a_message_is_not_repeated(self):
        """The counters of notify.json just fitted before the message was sent, and did not with what it added to them."""
        path = notify.state_path()
        self.tick(4)
        for size in (900, 1900, 2000, 2060, 2900, 3000, 3060, 3100, 4000, 4050, 4090, 4130):  # its block holds 4096
            st = core.read_json(path)
            st["seen"], st["outages"], st["pad"] = {}, [], ""
            st["pad"] = "x" * (size - len(json.dumps(st, ensure_ascii=False).encode()))
            core.write_atomic(path, json.dumps(st, ensure_ascii=False))
            self.said.clear()
            with self.full():
                self.dead = {DEAD}
                for _ in range(8):
                    try:
                        self.tick()
                    except OSError:  # as cli._maint_step
                        self.now += 30
            self.dead = set()
            self.assertIn(len(self.said), (0, 1) if size > 2900 else (1,), (size, self.said[:3]))
            self.tick(4)

    def test_over_the_old_text(self):
        path = os.path.join(core.P.run, "state.json")

        def read():
            with open(path, "rb") as f:
                return f.read()
        core.write_state(path, json.dumps({"a": "x" * 500}))
        with self.full():
            for value in ({"a": 1}, {"a": "ж" * 200}, {"a": "x" * 900}):  # shorter, and longer than the old one
                core.write_state(path, json.dumps(value, ensure_ascii=False))
                self.assertEqual(core.read_json(path), value)
            room = os.stat(path).st_blocks * 512
            was = read()
            for big in ("x" * (room + 1), "ж" * (room // 2 + 1)):  # does not fit: the old one stays whole
                with self.assertRaises(OSError):
                    core.write_state(path, big)
                self.assertEqual(read(), was)
            with self.assertRaises(OSError):
                core.write_state(path + ".other", "{}")  # no file, no room
            self.assertFalse(os.path.exists(path + ".other"))
        with self.full(errno.EROFS), self.assertRaises(OSError):
            core.write_state(path, "{}")
        self.assertEqual(read(), was)
        core.write_state(path, "{}")
        self.assertEqual((read(), os.stat(path).st_mode & 0o777), (b"{}", 0o600))


class SilentServers(World):
    """The core forgets a server whose check failed. The timer checks them every 30 s, and yet they were «не проверен»."""

    def setUp(self):
        super().setUp()
        px = {"direct": {"type": "Direct"}}
        for name in ("Pri/1", "Pri/2", "Pri/3", "Man/1", "Man/2", "One/1", "Auto/1", "Auto/2"):
            px[name] = {"type": "VLESS", "history": delay(NOW)}  # the core has looked at them at its start
        px["fb:Pri"] = {"type": "Selector", "now": "Pri/1", "all": ["Pri/1", "Pri/2", "Pri/3", "direct"]}
        px["s:Man"] = {"type": "Selector", "now": "Man/1", "all": ["Man/1", "Man/2"]}
        px["ut:Auto"] = {"type": "URLTest", "now": "Auto/1", "all": ["Auto/1", "Auto/2"]}
        for target in ("fb:Pri", "s:Man", "One/1"):
            px["fo:" + target] = {"type": "Selector", "now": target, "all": [target, "direct"]}
        self.proxies = px
        # «Блокировать»: no fo: selector, watched all the same
        core.write_atomic(core.P.run_config, json.dumps({"route": {"rules": [{"outbound": "ut:Auto"}]}, "outbounds": []}))
        self.patch(core, "_silent", frozenset())

    def silent(self):
        rt = core.runtime()
        return {t: self.now - rt["probed"][t] for t, d in rt["delays"].items() if d == 0}

    def test_each_kind_of_section(self):
        self.tick()
        self.assertEqual(self.silent(), {})
        self.dead = {"Pri/1", "Man/1", "One/1"}
        self.tick()
        self.assertEqual(self.silent(), {"Pri/1": 30, "Man/1": 30, "One/1": 30})
        self.tick(3)  # the sections have moved on: the servers are still asked
        self.assertEqual((self.proxies["fb:Pri"]["now"], self.proxies["fo:One/1"]["now"]), ("Pri/2", "direct"))
        self.now += 7
        self.assertEqual(self.silent(), {"Pri/1": 37, "Man/1": 37, "One/1": 37})
        self.dead = set()
        self.tick()
        self.assertEqual(self.silent(), {})

    def test_below_the_one_in_use(self):
        self.dead = {"Pri/3"}
        self.tick()
        self.assertEqual(self.silent(), {"Pri/3": 30})

    def test_the_whole_auto_select(self):
        self.dead = {"Auto/1", "Auto/2"}
        self.tick()
        self.assertEqual(self.silent(), {"Auto/1": 30, "Auto/2": 30})

    def test_a_server_just_picked_by_hand(self):
        self.dead = {"Man/1"}
        self.tick(2)
        self.proxies["s:Man"]["now"] = "Man/2"  # nobody has asked it yet
        self.assertEqual(self.silent(), {"Man/1": 30})
        self.tick()
        self.assertEqual(self.silent(), {})  # it answers, and nobody asks the other one any more

    def test_an_apply_is_no_check(self):
        """It rewrites the file: the time of the check must not be the time of the file."""
        self.dead = {"One/1"}
        self.tick()
        self.now += 300
        core.write_atomic(core.health_path(), json.dumps(core.read_json(core.health_path())))
        self.assertEqual(self.silent(), {"One/1": 330})
        core.reset_failover()  # another config: another server may bear this name now
        self.assertEqual(self.silent(), {})

    def test_an_outage_says_nothing_of_the_servers(self):
        self.tick()
        self.internet = False
        self.tick(5)
        self.assertEqual(self.silent(), {})


class DnsAnswersAgain(Checked):
    def test_while_the_timer_still_waits(self):
        """The new DNS server was slow to start: the timer has taken the devices off it and waits for two good answers."""
        self.patch((core, "run_dns_port", lambda: 5399), (core, "dns_suspended", lambda: True))
        for answers, state in ((False, None), (True, "ok")):
            st = applycheck._write(dict(self.st, state="failed", failed=["dns"], deadline=time.time() + 60))
            with mock.patch.object(applycheck, "_dns_ok", lambda: answers):
                got = applycheck.tick(st)
            self.assertEqual(got and got["state"], state)
        self.assertTrue(got["recovered"])


class FailedSwitch(test_081_path.Router):
    """The other core passes its check, starts, greets UniFi's client and dies."""

    def setUp(self):
        super().setUp()
        self.wg, self.key = {}, None
        run = core.run
        self.patch((core, "run", lambda *a, **kw: self.wg_tool(a[1:]) if a[0] == "wg" else run(*a, **kw)))

    def wg_tool(self, args):
        if args[0] == "set":  # wg set IFACE peer KEY endpoint HOST:PORT
            self.wg[args[1]] = args[5]
        rows = {"endpoints": ["%s %s %s" % (i, self.key, e) for i, e in self.wg.items()]}.get(args[-1], ["40404"])
        return mock.Mock(returncode=0, stdout="\n".join(rows) + "\n")

    def start(self):
        with mock.patch.object(sidecar, "drop_stale_flows", lambda *a, **kw: None):
            cli.cmd_guard(mock.Mock(remove=False))

    def test_the_client_is_called_back(self):
        self.save(config())
        self.start()
        self.key = core.read_json(core.P.keys)["main"]["server_public"]
        with open(core.P.run_config) as f:
            in_namespace = f.read()
        ours = "127.0.0.1:51821"
        for greeted in ("127.0.0.1:36235", "127.0.0.1:41414"):
            core.select_core_link("sing-box")
            core.write_atomic(core.P.run_config, in_namespace.replace("169.254.77.2:9090", "127.0.0.1:9090"))
            self.start()
            self.wg = {"wgclt1": greeted}  # without the conntrack program it leaves from a port the kernel gave
            for _ in range(2):  # the way back inside apply(): the old config, still with the wrong core
                core.write_atomic(core.P.run_config, in_namespace)
                self.start()
            core.select_core_link("extended")
            self.assertEqual(core.applied_config()["core"], "extended")  # the switch was never applied
            self.start()
            self.assertEqual(self.wg, {"wgclt1": ours})
        # and once: a client that has the entry's old port in its .conf is left alone
        self.wg = {"wgclt1": "127.0.0.1:51800"}
        self.start()
        self.assertEqual(self.wg, {"wgclt1": "127.0.0.1:51800"})

    def test_no_room_for_the_mark(self):
        self.save(config())
        core.select_core_link("sing-box")
        self.wg, self.key = {"wgclt1": "127.0.0.1:51821"}, core.read_json(core.P.keys)["main"]["server_public"]
        said = mock.Mock()
        with mock.patch.object(core, "write_atomic", side_effect=OSError(errno.ENOSPC, "No space left on device")), \
                mock.patch.object(core, "rewrite_run_config", said):
            self.start()
        self.assertEqual(said.call_count, 1)  # the client's port, for the core that starts now


class WhatAFailedSwitchSays(Router):
    def setUp(self):
        super().setUp()
        self.addCleanup(i18n.set_language, i18n.language())
        for c in ("sing-box", "extended"):
            core.write_atomic(core.core_path(c), "#!/bin/sh\n", 0o755)

    def switch(self, was, to, comes_back=True):
        core.select_core_link(was)
        self.save(dict(config(), core=was))

        def restart(*a, **kw):  # neither core runs the other one's config
            built = "extended" if core.read_json(core.P.run_config)["experimental"]["clash_api"]["external_controller"].startswith("169.254.") else "sing-box"
            if not (core.current_core() == was == built and comes_back):
                raise core.UnikopError(core.tr("сервис не запустился или перезапускается, смотрите: journalctl -u %s -n 50") % core.SERVICE)
        with mock.patch.object(core, "restart", restart), self.assertRaises(core.UnikopError) as failed:
            core.use_core(to, log=lambda *_: None)
        self.assertEqual((core.current_core(), core.applied_config()["core"], core.load_config()["core"]), (was, was, was))
        return str(failed.exception)

    def test_the_old_one_is_back(self):
        for was, to in (("extended", "sing-box"), ("sing-box", "extended")):
            i18n.set_language("ru")
            said = self.switch(was, to)
            self.assertIn("сервис не запустился", said)
            self.assertNotIn("и он не запустился", said)
            self.assertTrue(said.endswith("Прежнее ядро и конфигурация возвращены"), said)
            i18n.set_language("en")
            said = self.switch(was, to)
            self.assertNotRegex(said, "[а-яё]")
            self.assertTrue(said.endswith("The previous core and configuration are back"), said)

    def test_the_old_one_does_not_start_either(self):
        i18n.set_language("ru")
        said = self.switch("extended", "sing-box", comes_back=False)
        self.assertIn("Прежний восстановлен, но и он не запустился", said)
        self.assertNotIn("возвращены", said)


class TwoInstalls(Root):
    def test_at_once(self):
        """The panel's and one over SSH. The disk is slow, as a gateway's is."""
        blob = test_tunnels._tgz({"pkg/sing-box": b"#!/bin/sh\necho 'sing-box version 1.2.3'\n"})
        self.patch(core, "CORES", dict(core.CORES, extended=dict(core.CORES["extended"], sha256=hashlib.sha256(blob).hexdigest())))
        self.patch(mirror, "fetch_pinned", lambda *a, **kw: blob)
        self.patch(os, "fsync", lambda fd, sleep=time.sleep: sleep(.3))
        got = []

        def install():
            try:
                got.append(core.install_core("extended", log=lambda *_: None))
            except Exception as exc:
                got.append(exc)
        threads = [threading.Thread(target=install) for _ in range(2)]
        for t in threads:
            t.start()
            time.sleep(.1)
        for t in threads:
            t.join(20)
        self.assertEqual(got, ["sing-box version 1.2.3"] * 2)
        self.assertEqual(core.installed_version("extended"), "1.2.3")
        self.assertFalse(os.path.exists(core.core_path("extended") + ".new"))


class Memory(Root):
    """Out of memory, the kernel took the biggest process: UniFi's."""

    def test_the_cores_go_first(self):
        os.makedirs(core.P.bin)
        for name in ("extended", "sing-box"):
            core.select_core_link(name)
            self.assertIn("\nOOMScoreAdjust=200\n", core_section(system.core_unit_text()), name)
        self.assertIn("\nOOMScoreAdjust=200\n", core_section(sidecar.unit_text()))
        for name, text in system.unit_files().items():
            if name != core.SERVICE + ".service":
                self.assertNotIn("OOM", text, name)

    def test_an_update_brings_it_without_a_restart(self):
        """install.sh runs install-units: systemd reads the new unit, the core takes it at its next start."""
        os.makedirs(core.P.bin)
        core.select_core_link("extended")
        units, ran = tempfile.mkdtemp(dir=self.tmp.name), []
        self.patch(system, "SYSTEMD_DIR", units)
        self.patch(system, "BIN_LINK", os.path.join(self.tmp.name, "link", "unikop"))
        self.patch(system, "ON_BOOT_DIR", os.path.join(self.tmp.name, "none"))
        self.patch(system, "ensure_persist", lambda log: None)
        self.patch(system, "run", lambda *a, **kw: ran.append(" ".join(a)))
        path = os.path.join(units, core.SERVICE + ".service")
        core.write_atomic(path, system.core_unit_text().replace("OOMScoreAdjust=200\n", ""))
        system.install_units(log=lambda *_: None)
        with open(path) as f:
            self.assertIn("\nOOMScoreAdjust=200\n", f.read())
        self.assertIn("systemctl daemon-reload", ran)
        self.assertEqual([c for c in ran if "restart" in c or "--now %s.service" % core.SERVICE in c], [])


def core_section(unit):
    return unit.split("[Service]")[1].split("[Install]")[0]


if __name__ == "__main__":
    unittest.main()
