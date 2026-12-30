"""0.8.1: «Логи» beside a torrent; a provider blamed for the outage of the internet; one late answer of the core; what a
clock that ran ahead left behind."""
import http.client
import io
import json
import os
import random
import re
import sys
import tarfile
import time
import unittest
import urllib.error
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from test_071_core import config as router_config, link  # noqa: E402
from test_071_health import Root  # noqa: E402
from test_080_bypass import State  # noqa: E402
from unikop import api, core, diag, history, i18n, logs, notify, update  # noqa: E402
from unikop.history import History  # noqa: E402

NOW = 1798599000.0
CORE, MAINT = "unikop.service", "unikop-maint.service"
SAID = "connection: open connection to %s using outbound/%s: %s %s: %s"
FAILED = SAID % ("www.site.example:443", "vless[Видео/NL]", "dial tcp", "203.0.113.7:443", "connect: connection refused")


def silent(addr, out="direct[direct]", said="dial tcp", why="i/o timeout", dialled=None):
    return SAID % (addr, out, said, dialled or addr, why)


class Journal:
    """journalctl of Debian 11 (247; its -n, --since, --reverse and --grep were tried on 245 and 249): of the lines --since
    a moment -n gives the first ones, unless --reverse; nothing found is 1 without a word. What it says to stderr is in
    stdout: core.run has both in one."""

    def __init__(self, rows, grep=True, says=""):
        self.rows, self.grep, self.says, self.asked = sorted(rows, key=lambda r: r[0]), grep, says, []

    def run(self, *args, check=True, timeout=None):
        self.asked.append(args)
        opt, rows = {a: args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-n", "--since", "--until", "--grep")}, self.rows
        if "--grep" in opt and not self.grep:
            return mock.Mock(returncode=1, stdout="journalctl: unrecognized option '--grep'\n", stderr=None)
        units = {args[i + 1] for i, a in enumerate(args) if a == "-u"}
        at = {k: float(opt[k][1:]) for k in ("--since", "--until") if k in opt}
        rows = [r for r in rows if r[1] in units and at.get("--since", 0) <= r[0] <= at.get("--until", 1e12)]
        if "--grep" in opt:
            self.pattern = re.compile(opt["--grep"])
            rows = [r for r in rows if self.pattern.search(r[2])]
        n = int(opt["-n"])
        rows = rows[::-1][:n] if "--reverse" in args else rows[:n] if "--since" in opt else rows[-n:]
        out = [json.dumps({"__REALTIME_TIMESTAMP": str(int(t * 1e6)), "PRIORITY": "6", "_SYSTEMD_UNIT": unit,
                           "MESSAGE": list(text.encode()) if "\x1b" in text else text}, ensure_ascii=False) for t, unit, text in rows]
        return mock.Mock(returncode=0 if out else 1, stdout=self.says + "".join(x + "\n" for x in out), stderr=None)


def line(t, text, n=[0], level="\x1b[31mERROR"):
    n[0] += 1
    return t, CORE, "+0300 2026-12-04 10:00:00 %s\x1b[0m [\x1b[38;5;32m%d\x1b[0m 5.0s] %s" % (level, n[0], text)


def torrent(seconds, rate=50, end=NOW):
    """Every address is another one: 192.0.2.1 and the like are nobody's, and no torrent has them."""
    rnd = random.Random(5)
    return [line(end - seconds + i / rate, silent("%d.%d.%d.%d:%d" % (rnd.choice((5, 31, 46, 77, 91, 94, 109, 176, 188, 213)), rnd.randint(1, 250), rnd.randint(1, 250),
                                                                      rnd.randint(1, 250), rnd.choice((6881, 51413, rnd.randint(10000, 65000)))),
                                                  why=rnd.choice(("i/o timeout", "connect: connection refused", "connect: no route to host"))))
            for i in range(int(seconds * rate))]


class Logs(Root):
    """load-2: of the server that failed two minutes ago there was no line, on no level and in no archive."""

    def journal(self, *rows, **kw):
        self.j = Journal([r for some in rows for r in some], **kw)
        self.patch(core, "run", self.j.run)

    def texts(self, *args, **kw):
        self.got = logs.read(*args, **kw)
        return [e["text"].split("] ", 1)[-1] for e in self.got["entries"]]

    def test_a_failed_server_beside_a_torrent(self):
        for secs in (120, 300):
            self.journal([line(NOW - secs - 20 + i, FAILED) for i in range(3)], [(NOW - 60, MAINT, "ошибка: нет места")], torrent(secs))
            for args in ((None, "error", 500), (None, "info", 500), (["core"], "error", 500), (["core"], "warning", 1), (None, "info", 1500)):
                want = [FAILED] * 3 + ["ошибка: нет места"] * (args[0] is None)
                self.assertEqual(self.texts(*args), want[-args[2]:], (secs, args))
                times = [e["ts"] for e in self.got["entries"]]
                self.assertEqual(times, sorted(times))
                # the lines of the first scan are counted; since when they are left out is not where it began
                self.assertEqual((self.got["peers"]["more"], self.got["peers"]["since"]), (True, NOW - .02 - 900))
                self.assertIn(self.got["peers"]["lines"], (4999, 5000))

    def test_counted_exactly_while_one_scan_holds_them(self):
        peers = torrent(60)
        self.journal([line(NOW - 90, FAILED)], peers)
        self.assertEqual(self.texts(), [FAILED])
        self.assertEqual(self.got["peers"], {"lines": len(peers), "since": NOW - 60, "more": False})
        self.assertEqual(len(self.j.asked), 1)

    def test_nothing_but_the_torrent(self):
        """The first scan holds 100 seconds of it, but all of the quarter of an hour was looked at."""
        for says in ("", "Journal file /var/log/journal/1/system@2.journal is truncated, ignoring file.\n"):  # a power cut
            self.journal(torrent(200), says=says)
            self.assertEqual(self.texts(["core"], "error"), [])
            self.assertEqual((self.got["peers"]["more"], self.got["peers"]["since"]), (True, NOW - .02 - 900), says)

    def test_a_core_that_writes_more_than_errors(self):
        """At its level «info» three more lines of each attempt filled the scan: «Записей нет» beside a server that failed."""
        peers = torrent(200, 25)
        said = [line(r[0] - .01, "outbound/direct[direct]: outbound connection to " + word, level=level) for r in peers for word, level in (
            ("a", "\x1b[36mINFO"), ("b", "\x1b[36mINFO"), ("c", "\x1b[37mDEBUG"))]
        warned = line(NOW - 170, "slow", level="\x1b[33mWARN")
        self.journal([line(NOW - 180 + i, FAILED) for i in range(3)], [warned], peers, said)
        for level, want in (("error", [FAILED] * 3), ("warning", [FAILED] * 3 + ["slow"])):
            self.assertEqual(self.texts(level=level), want)
            self.assertEqual((self.got["peers"]["lines"], self.got["peers"]["more"], self.got["peers"]["since"]), (1250, True, NOW - .04 - 900))
        self.assertEqual(self.texts(level="error", find="203.0.113.7"), [FAILED] * 3)
        self.assertEqual((len(self.texts(lines=500)), len(self.j.asked)), (500, 7))  # what is asked for is there: one scan

    def test_the_cost_does_not_grow_with_the_addresses(self):
        """As alternatives of the pattern 280 of them were tried at every letter of every line: more than journalctl's 15 s."""
        rnd, took = random.Random(7), []
        rows = torrent(110)
        for n in (0, 300):
            self.journal(rows)
            self.texts(needed={"%d.%d.%d.%d:%d" % (rnd.randint(1, 99), rnd.randint(0, 255), rnd.randint(0, 255), rnd.randint(1, 254), rnd.randint(10000, 65000)) for _ in range(n)})
            best = []
            for _ in range(3):
                t = time.process_time()
                self.assertFalse(any(self.j.pattern.search(r[2]) for r in rows[:500]))
                best.append(time.process_time() - t)
            took.append(min(best))
        self.assertLess(took[1], took[0] * 8, took)

    def test_a_real_failure_is_never_left_out(self):
        real = [FAILED, silent("149.154.167.51:443"), silent("91.108.56.100:5222"), silent("5.20.30.40:8443"), silent("192.168.0.42:32400"), silent("77.88.8.8:853"),
                silent("site.example:9999"), silent("46.1.2.3:51413", "vless[Видео/NL]", dialled="203.0.113.7:443"),
                silent("46.1.2.3:51413", "wireguard[Видео/WG]", "connect tcp"), "dns: exchange failed for site.example. IN A: context deadline exceeded"]
        for grep in (True, False):
            for ago in (150, 15):  # past the scan, and in it
                self.journal([line(NOW - ago + i, x) for i, x in enumerate(real)], torrent(200), grep=grep)
                self.assertEqual(self.texts(), real if grep or ago == 15 else [], (grep, ago))

    def test_an_address_somebody_needs(self):
        own = silent("45.130.1.2:25565")
        for begun, n in ((290, 15), (85, 5)):  # asked for again and again: from before the torrent, and beside it
            self.journal([line(NOW - begun + 20 * i, own) for i in range(n)], torrent(100, 40))
            self.assertEqual(self.texts(), [own] * n)
        self.journal([line(NOW - 400, own), line(NOW - 40, own)], torrent(300))
        self.assertEqual(self.texts(), [])
        self.assertEqual(self.texts(needed={"45.130.1.2:25565"}), [own] * 2)  # the journal of «Трафик» knows more

    def test_what_is_searched_for(self):
        own = silent("45.130.1.2:51413")
        self.journal([line(NOW - 400, own), line(NOW - 40, own)], torrent(300))
        for find in ("45.130.1.2", "130.1.2:5", "45.130.1.2:51413"):
            self.assertEqual(self.texts(find=find), [own] * 2, find)
        self.assertEqual(self.texts(find="45.130.1.3"), [])

    def test_the_debug_level_has_them_all(self):
        rows = torrent(200)
        self.journal(rows)
        self.assertEqual(self.texts(level="debug", lines=500), [r[2].split("] ", 1)[1] for r in rows[-500:]])
        self.assertEqual((self.got["peers"], len(self.j.asked)), (None, 1))

    def test_a_journalctl_without_grep(self):
        self.journal([line(NOW - 300, FAILED), line(NOW - 50, FAILED)], torrent(200), grep=False)
        self.assertEqual(self.texts(), [FAILED])
        self.assertEqual(self.got["peers"], {"lines": 4999, "since": NOW - 99.98, "more": False})
        self.assertIsNone(self.got.get("error"))

    def test_without_a_torrent_nothing_changes(self):
        few = [line(NOW - 4000 + 300 * i, silent("%d.1.2.3:%d" % (20 + i, 20000 + i))) for i in range(13)]
        self.journal(few)
        self.assertEqual(len(self.texts()), 13)
        one = [line(NOW - 30 + i / 10, silent("5.45.%d.%d:10443" % (i % 2, i % 30))) for i in range(300)]  # a service on an unusual port
        self.journal(one)
        self.assertEqual((len(self.texts()), self.got["peers"]), (300, None))
        self.assertEqual([len(self.j.asked), "--grep" in self.j.asked[0], "--reverse" in self.j.asked[0]], [1, False, False])
        self.journal([(NOW - 600 + i / 10, MAINT, "проход %d" % i) for i in range(6000)], torrent(10))  # not they fill the scan
        self.assertEqual((self.texts(level="error"), self.got["peers"]["lines"], len(self.j.asked)), ([], 500, 1))

    def test_the_newest_lines_after_a_clear(self):
        """«Очистить» left the first 5000 lines after it on the page for good: -n of Debian 11 counts on from --since."""
        rows = [(NOW - 9000 + i, MAINT, "проход %d" % i) for i in range(9000)]
        self.journal(rows)
        logs.clear(NOW - 8000)
        self.assertEqual(self.texts(lines=2), ["проход 8998", "проход 8999"])
        self.journal([line(NOW - 700, FAILED), line(NOW - 400, FAILED)], torrent(300))
        logs.clear(NOW - 500)
        self.assertEqual(self.texts(), [FAILED])
        self.assertEqual(self.got["peers"]["since"], NOW - 500)

    def test_the_archive_says_what_it_left_out(self):
        self.journal([line(NOW - 250, FAILED)], torrent(200))
        first, second = diag.logs_text().strip().split("\n")
        self.assertRegex(first, r"^\(не вошли строки о попытках торрентов, на которые никто не ответил: не меньше 5000, с 20\d\d-\d\d-\d\d \d\d:\d\d:\d\d\)$")
        self.assertIn("vless[Видео/NL]", second)
        i18n.set_language("en")
        try:
            self.assertRegex(diag.logs_text(), r"^\(left out: the lines about a torrent's attempts that nobody answered: at least 5000, since 20")
        finally:
            i18n.set_language("ru")

    def test_the_page_asks_with_what_the_other_journal_knows(self):
        own = "45.130.1.2:25565"
        self.journal([line(NOW - 400, silent(own))], torrent(300))
        h = History()
        h.record_log({"type": "error", "payload": "[1 5.0s] " + silent(own)}, now=NOW - 400)
        for path, hist, n in (("", None, 0), ("", h, 1), ("&find=45.130.1.2", None, 1)):
            handler = mock.Mock(path="/api/logs?level=error&lines=500" + path, server=mock.Mock(history=hist))
            api.Handler.h_get_logs(handler, [])
            code, got = handler.send.call_args[0]
            self.assertEqual((code, len(got["entries"])), (200, n), path)

    def test_a_named_site_on_an_unusual_port(self):
        """The core's line has the address alone; «Трафик» knows the name by the connection."""
        h = History()
        h.open = {"1": {"host": "nas.example.com", "ip": "5.45.60.70", "port": "5001", "start": NOW - 500, "source": "192.168.0.42"}}
        h.record_log({"type": "error", "payload": "[1 5.0s] " + silent("5.45.60.70:5001")}, now=NOW - 400)
        self.assertNotIn("lone", h.connlog()["errors"][0])
        self.patch(core, "status", lambda: {})
        for ago in (400, 40):  # past the first scan, and in it
            self.journal([line(NOW - ago, silent("5.45.60.70:5001"))], torrent(300))
            handler = mock.Mock(path="/api/logs?level=error&lines=500", server=mock.Mock(history=h))
            api.Handler.h_get_logs(handler, [])
            self.assertEqual([e["text"].split("] ", 1)[-1] for e in handler.send.call_args[0][1]["entries"]], [silent("5.45.60.70:5001")], ago)
            handler.path = "/api/diag"
            api.Handler.h_get_diag(handler, [])
            with tarfile.open(fileobj=io.BytesIO(handler.send.call_args[0][1])) as tar:
                body = next(tar.extractfile(m).read().decode() for m in tar.getmembers() if m.name.endswith("logs.txt"))
            self.assertEqual(body.count(":5001 using outbound/direct"), 1, body[:500])

    def test_a_torrent_after_its_server_died(self):
        """Through the server its peers failed by the server's fault; then the section went direct, and they are silent themselves."""
        h, server = History(), "vless[Dom/FI]"
        h.record_log({"type": "error", "payload": "[1 5.0s] " + silent("5.45.60.70:51413", server, dialled="203.0.113.7:443")}, now=NOW - 400)
        self.assertIn("why", h.connlog()["errors"][0])
        self.patch(core, "status", lambda: {})
        self.journal([line(NOW - 400, silent("5.45.60.70:51413", server, dialled="203.0.113.7:443")), line(NOW - 300, silent("5.45.60.70:51413"))], torrent(300))
        handler = mock.Mock(path="/api/logs?level=error&lines=500", server=mock.Mock(history=h))
        api.Handler.h_get_logs(handler, [])
        self.assertEqual([server in e["text"] for e in handler.send.call_args[0][1]["entries"]], [True])

    def test_the_pattern_is_the_rule(self):
        """journalctl and _lone say the same of every address and port."""
        rnd, rx = random.Random(3), re.compile(History.PEER_LINE)
        ports = sorted(history.SERVICE_PORTS) + [1, 22, 80, 443, 853, 999, 1000, 1009, 1019, 1023, 1024, 1025, 6881, 8081, 44433, 65535]
        hosts = ["%d.%d.%d.%d" % (a, rnd.randint(0, 255), rnd.randint(0, 255), rnd.randint(1, 254)) for a in range(1, 224) for _ in range(3)] + [
            "10.1.2.3", "100.63.9.9", "100.64.0.1", "100.127.1.1", "100.128.0.1", "127.0.0.1", "169.254.1.1", "169.253.1.1", "172.15.1.1", "172.16.0.1", "172.31.9.9",
            "172.32.0.1", "192.168.0.42", "192.167.0.42", "192.169.0.1", "198.17.1.1", "198.18.0.1", "198.19.9.9", "198.20.0.1", "198.51.100.7", "198.51.101.7",
            "203.0.113.9", "203.0.114.9", "240.0.0.1", "255.255.255.255"]
        for i, host in enumerate(hosts):
            for port in (ports if i % 20 == 0 else rnd.sample(ports, 3)):
                text = "[1 5.0s] " + silent("%s:%d" % (host, port))
                self.assertEqual(rx.search(text) is not None, History._lone(host, port), text)
        for text in (silent("5.6.7.8:6881", "vless[a]"), silent("5.6.7.8:6881", dialled="5.6.7.9:6881"), silent("5.6.7.8:6881", dialled="5.6.7.8:68")):
            self.assertIsNone(rx.search(text), text)


class Blamed(State):
    """journey-5: the internet was gone, and the first words after it were «подписка не скачалась»."""

    def setUp(self):
        super().setUp()
        self.patch(core, "subscription_info", REAL_INFO)
        self.now = float(int(time.time()))
        self.patch(core.time, "time", lambda: self.now)
        self.cfg = core.validate(router_config())[0]
        core.write_atomic(core.P.config, json.dumps(self.cfg))
        self.key = core.section_subscriptions(self.cfg)[0][0]
        self.internet, self.telegram, self.provider, self.said = True, True, None, []
        self.go(60)
        self.assertEqual(self.said, [])

    def fetch(self, conn):
        if not self.internet or self.provider == "dead":
            raise urllib.error.URLError(TimeoutError("timed out"))
        if self.provider:
            raise urllib.error.HTTPError("https://sub.example", self.provider, "x", {}, None)
        return link("nl.example")

    def send(self, text, *_):
        if not self.internet or not self.telegram:
            raise core.UnikopError("нет связи с Telegram")
        self.said.append(text)

    def go(self, seconds):
        """The timer: the subscriptions, then what there is to tell. Every minute, to be done sooner."""
        for _ in range(int(seconds // 60)):
            self.now += 60
            path, was = core.sub_path(self.key), None
            if os.path.exists(path):
                was = os.path.getmtime(path)
            core.refresh_subscriptions(self.cfg, fetch=self.fetch)
            if os.path.exists(path) and os.path.getmtime(path) != was:
                os.utime(path, (self.now,) * 2)
            notify.tick(self.now, send_fn=self.send)

    def test_an_outage_is_not_the_providers_fault(self):
        for minutes in (4, 20, 95):
            self.go(3600 - self.age() - 120)
            self.internet = False
            self.go(minutes * 60)  # the hourly refresh falls into it
            self.assertIn("error", core.subscription_info(self.cfg)[self.key])  # the panel shows it
            self.internet = True
            self.go(3700)
            self.assertEqual(self.said, [], minutes)
            self.assertNotIn("error", core.subscription_info(self.cfg)[self.key])

    def age(self):
        return max(0, int(self.now - os.path.getmtime(core.sub_path(self.key))))

    def test_a_provider_that_fails_is_told_of(self):
        for how, words in (("dead", "сервер не ответил вовремя"), (503, "сервер ответил 503"), (404, "сервер ответил 404")):
            self.said, self.provider = [], how
            self.go(3700)
            self.assertEqual([words in x for x in self.said], [True], how)
            self.go(3 * 3600)
            self.assertEqual(len(self.said), 1)
            self.provider = None
            self.go(3700)

    def test_one_that_died_with_the_internet(self):
        self.internet, self.provider = False, "dead"
        self.go(2 * 3600)
        self.internet = True
        self.go(3700)
        self.assertEqual(["сервер не ответил вовремя" in x for x in self.said], [True])

    def test_what_the_provider_answered_does_not_wait(self):
        """Only Telegram was away: a refusal of the provider's own is told as soon as it is back."""
        self.telegram, self.provider = False, 404
        self.go(3700)
        self.telegram, self.provider = True, "dead"
        self.go(33 * 60)
        self.assertEqual(["сервер ответил 404" in x or "вовремя" in x for x in self.said], [True])

    def test_told_once(self):
        """An outage after it: the same failure is no news again."""
        self.provider = "dead"
        self.go(3700)
        self.assertEqual(len(self.said), 1)
        for _ in range(3):
            self.internet = False
            self.go(1200)
            self.internet = True
            self.go(5000)
        self.telegram = False  # something else could not be said
        self.runs(self.cfg, [], self.now)
        self.go(60)
        self.health(down=("ut:V",))
        self.go(600)
        self.telegram = True
        self.go(5000)
        self.assertEqual(sum("не скачалась" in x for x in self.said), 1, self.said)

    def test_a_clock_that_ran_ahead(self):
        self.now += 30 * 86400
        self.internet = False
        self.go(300)
        self.now -= 30 * 86400
        self.internet, self.provider = True, "dead"
        self.go(2 * 3600)
        self.assertEqual(sum("не скачалась" in x for x in self.said), 1)

    def test_what_counts_as_no_answer(self):
        for exc, silent_ in ((urllib.error.URLError(OSError("no route")), True), (TimeoutError("timed out"), True), (ConnectionResetError(), True),
                             (http.client.RemoteDisconnected(), True), (urllib.error.HTTPError("u", 503, "x", {}, None), False), (ValueError("пустая подписка"), False)):
            core.refresh_subscriptions(self.cfg, True, fetch=mock.Mock(side_effect=exc))
            self.assertEqual(core.subscription_info(self.cfg)[self.key]["unreached"], silent_, exc)


REAL_INFO = core.subscription_info


class LateAnswer(unittest.TestCase):
    """journey-6: one answer of the core that came too late closed every connection."""

    def setUp(self):
        self.h, self.state, self.t = History(), "active", 1000 * 60
        for p in (mock.patch.object(core, "service_state", lambda: self.state), mock.patch.object(core.time, "time", lambda: self.t),
                  mock.patch.object(core, "clash", self.clash)):
            p.start()
            self.addCleanup(p.stop)

    def clash(self, path, *a, **k):
        if self.conns is None:
            raise core.UnikopError("timed out")
        return {"connections": self.conns}

    def read(self, n, gen="a"):
        self.t += 10
        self.conns = n if n is None or isinstance(n, list) else [
            {"id": gen + str(i), "chains": ["Видео/NL", "ut:Видео"], "rule": "r", "upload": 0, "download": n * 1000, "start": "2026-12-04T10:00:00Z",
             "metadata": {"sourceIP": "192.168.0.%d" % (42 + i), "destinationIP": "203.0.113.7", "destinationPort": "443", "host": "s%d.example" % i, "network": "tcp"}}
            for i in range(3)]
        self.h.tick_traffic()

    def counted(self):
        self.h._flush(self.h.bucket_minute)
        return {ip: sum(p[2] for p in c["series"]) for ip, c in self.h.clients.items()}

    def test_the_core_runs_on(self):
        for n in (100, 200):
            self.read(n)
        self.assertEqual(self.h.live["192.168.0.42"]["down"], 10000)
        self.read(None)
        self.assertEqual((len(self.h.open), self.h.closed, self.h.live), (3, [], {}))  # nor are the old speeds of now
        for n in (400, 500, []):
            self.read(n)
        self.assertEqual([c["host"] for c in self.h.closed], ["s0.example", "s1.example", "s2.example"])
        self.assertEqual(self.counted(), {"192.168.0.%d" % i: 400000 for i in (42, 43, 44)})

    def test_a_core_that_started_again(self):
        for step in (100, 200, None):
            self.read(step)
        self.read(50, "b")
        self.assertEqual((len(self.h.open), len(self.h.closed)), (3, 3))
        self.assertEqual(self.counted(), {"192.168.0.%d" % i: 150000 for i in (42, 43, 44)})

    def test_a_service_that_stopped(self):
        self.read(100)
        self.state = "failed"
        self.read(None)
        self.assertEqual((self.h.open, len(self.h.closed), self.h.conn_seen, self.h.live), ({}, 3, None, {}))


class ClockAhead(State):
    """journey-7: a clock that ran a month ahead for a few minutes: no summary and no look for updates in that month."""

    def monday(self):
        t = time.localtime()
        return time.mktime((t.tm_year, t.tm_mon, t.tm_mday - t.tm_wday, 0, 0, 0, 0, 0, -1))

    def summaries(self, *times):
        out = []
        for t in times:
            self.tick(t)
            out.append(sum("сводка" in x for x in self.sent))
        return out

    def test_the_weekly_summary(self):
        self.patch(notify, "summary", lambda now=None: "сводка")
        mon, day = self.monday(), 86400
        self.summaries(mon - 6 * day)  # alerts turned on
        self.assertEqual(self.summaries(mon + 11 * 3600, mon + 3 * day), [1, 0])
        self.assertEqual(self.summaries(mon + 33 * day), [1])  # ahead: said at once
        self.assertEqual(self.summaries(mon + 3 * day + 360, mon + 6 * day), [0, 0])
        self.assertEqual(self.summaries(*(mon + 7 * day * n + h * 3600 for n in (1, 2, 3) for h in (9, 10.5, 40))), [0, 1, 0] * 3)

    def test_set_right_on_a_monday_morning(self):
        self.patch(notify, "summary", lambda now=None: "сводка")
        mon = self.monday()
        self.summaries(mon - 6 * 86400, mon + 40 * 86400)
        self.assertEqual(self.summaries(mon + 9 * 3600, mon + 11 * 3600, mon + 12 * 3600), [0, 1, 0])

    def test_a_clock_that_is_behind_for_minutes(self):
        """After a start, until NTP sets it: the summary of the week was sent again after every such start."""
        self.patch(notify, "summary", lambda now=None: "сводка")
        mon, day = self.monday(), 86400
        self.summaries(mon - 6 * day)
        self.assertEqual(self.summaries(mon + 11 * 3600), [1])
        for behind in (7 * day, 365 * day):
            start = mon + 2 * day + 15 * 3600
            self.assertEqual(self.summaries(start - behind, start - behind + 120, start + 180, start + 240), [0] * 4, behind)

    def test_the_look_for_updates(self):
        asked = []
        self.patch(core, "fetch_bytes", lambda *a, **k: asked.append(1) or b"[]")
        with mock.patch.dict(os.environ, {"UNIKOP_UPDATE_CHECK": "1"}):
            now = time.time()
            for t in (now, now + 30 * 86400, now + 360, now + 720, now + 90000):
                update.maint(now=t)
                asked.append(0)
        self.assertEqual(asked, [1, 0, 1, 0, 1, 0, 0, 1, 0])


if __name__ == "__main__":
    unittest.main()
