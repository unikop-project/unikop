"""0.8.5: the journal under a torrent, the reasons of switches, what Telegram was not told, one server in two sections."""
import json
import os
import random
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from test_080_bypass import KEYS, NOW, WG, State, config, section  # noqa: E402
from unikop import bot, botctl, bypass, core, history, i18n, notify  # noqa: E402
from unikop.generator import generate_all  # noqa: E402
from unikop.history import History  # noqa: E402
from unikop.model import normalize  # noqa: E402

T = 1798599000
TORRENT, PHONE = "192.168.0.77", "192.168.0.20"


def failed(h, ip, port, now, out="direct[direct]", said="dial tcp", why="i/o timeout", dialled=None):
    h.record_log({"type": "error", "payload": "[123 5.0s] connection: open connection to %s:%s using outbound/%s: %s %s: %s"
                                              % (ip, port, out, said, dialled or "%s:%s" % (ip, port), why)}, now=now)


def conn(ip, port, src, start, chain=("direct",), down=0, host="", n=[0]):
    n[0] += 1
    return {"id": "c%d" % n[0], "chains": list(chain), "rule": "final", "upload": 68, "download": down,
            "start": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(start)),
            "metadata": {"sourceIP": src, "destinationIP": ip, "destinationPort": str(port), "host": host, "network": "tcp", "type": "wireguard/in-main"}}


class Torrent:
    """What a torrent does to the core: `rate` new addresses a second, each asked `tries` times in a row (Windows: 3).
    extra: [(every, source, ip, port)], failures of others among it. Read every 10 s, as the router reads."""

    def __init__(self, h, seconds, rate=17, tries=2, extra=(), src=TORRENT, start=T, seen=.5, out="direct[direct]", said="dial tcp", chain=("direct",), errors=True, dialled=None):
        rnd, live, reads, self.asked, self.lines = random.Random(5), [], 0, set(), 0
        todo = []  # (when, what)
        for i in range(int(seconds * rate)):
            ip = "%d.%d.%d.%d" % (rnd.choice((5, 31, 46, 77, 91, 94, 109, 176, 188, 213)), rnd.randint(1, 250), rnd.randint(1, 250), rnd.randint(1, 250))
            port, t = rnd.choice((6881, 51413, rnd.randint(10000, 65000))), start + i / rate
            self.asked.add((ip, port))
            c = conn(ip, port, src, t, chain) if rnd.random() < seen else None  # the refused ones are gone before a read
            for k in range(tries):
                todo.append((t + 5 * (k + 1), "peer", ip, port, None))
            if c:
                todo += [(t, "open", c, None, None), (t + 5 * tries, "close", c, None, None)]
        for every, source, ip, port in extra:
            c = conn(ip, port, source, start) if source else None
            t = start + 20
            while t < start + seconds:
                if c:
                    todo += [(t - 5, "open", c, None, None), (t + 1, "close", c, None, None)]
                todo.append((t, "real", ip, port, None))
                t += every
        for t, what, a, b, _ in sorted(todo, key=lambda x: x[0]):
            while t >= start + 10 * reads:
                h.record_traffic(live, now=start + 10 * reads)
                reads += 1
            if what == "open":
                live.append(a)
            elif what == "close":
                live.remove(a)
            elif what == "real":
                failed(h, a, b, t)
            elif errors:
                self.lines += 1
                failed(h, a, b, t, out, said, dialled=dialled)
        h.record_traffic(live, now=start + 10 * reads)


def journal(h):
    """{"address:port": attempts} of the errors."""
    out = {}
    for e in h.connlog()["errors"]:
        k = "%s:%s" % (e["host"], e["port"])
        out[k] = out.get(k, 0) + e.get("repeat", 1)
    return out


class Peers(unittest.TestCase):
    """bot-1: 300 errors were the last 18 seconds of a torrent."""

    def setUp(self):
        self.h = History()
        self.h.record_traffic([], now=T - 10)

    def test_real_failures_outlive_a_torrent(self):
        h = self.h
        h.record_traffic([conn("142.250.1.1", 443, PHONE, T - 9, ("nl", "ut:Видео"), 900000, "video.example")], now=T - 9)
        h.record_traffic([], now=T - 8)
        failed(h, "149.154.167.51", 443, T - 5)
        failed(h, "157.240.205.174", 443, T - 4, "vless[Видео/NL]", dialled="203.0.113.7:443")
        t = Torrent(h, 300, tries=3)
        log = h.connlog()
        self.assertEqual([(e["host"], e["outbound"]) for e in log["errors"]], [("149.154.167.51", "direct"), ("157.240.205.174", "Видео/NL")])
        self.assertEqual([c["host"] for c in log["closed"]], ["video.example"])  # nor do the peers' empty connections push it out
        (p,) = log["peers"]
        self.assertEqual((p["outbound"], p["attempts"], p["addresses"], list(p["devices"])), ("direct", t.lines, 5000, [TORRENT]))
        self.assertEqual((len(t.asked) > 5000, p["more"]), (True, True))  # more than it remembers: said so

    def test_the_numbers_are_the_torrents_own(self):
        t = Torrent(self.h, 60)
        (p,) = self.h.connlog()["peers"]
        self.assertEqual((p["attempts"], p["addresses"], p["more"]), (t.lines, len(t.asked), False))
        self.assertEqual(self.h.connlog()["errors"], [])

    def test_a_blocked_service_on_the_same_device(self):
        """Never below 1024 nor a service's port; and addresses that take turns are a line each."""
        real = [("149.154.167.%d" % n, p) for n, p in ((41, 443), (50, 80), (51, 5222), (91, 443))] + [("91.108.56.%d" % n, 443) for n in (100, 130)] + \
            [("%d.20.30.40" % n, 8443) for n in range(20, 45)]
        Torrent(self.h, 200, extra=[(9, TORRENT, ip, port) for ip, port in real])
        self.assertEqual(journal(self.h), {"%s:%s" % x: 20 for x in real})
        self.assertEqual(len(self.h.connlog()["errors"]), len(real))

    def test_an_address_somebody_needs(self):
        own = "45.130.1.2", 25565
        for source in (TORRENT, ""):  # asked for again and again, from the torrent's own device or nobody knows whose
            h = History()
            Torrent(h, 300, extra=[(5, source) + own])
            self.assertGreater(journal(h).get("%s:%s" % own, 0), 30, source)
            self.assertEqual(len(h.connlog()["errors"]), 1)
        h = History()
        Torrent(h, 300, extra=[(200, PHONE) + own])  # another device: the torrent does not explain its failure
        self.assertEqual(journal(h), {"%s:%s" % own: 2})

    def test_a_service_on_an_unusual_port(self):
        for i in range(300):
            failed(self.h, "5.45.%d.%d" % (i % 2, i % 30), 10443, T + i)
        self.assertEqual((len(journal(self.h)), self.h.connlog()["peers"]), (30, []))

    def test_a_dead_server_is_not_a_torrent(self):
        for i in range(60):
            failed(self.h, "%d.1.1.1" % (i + 20), 20000 + i, T + i, "vless[Видео/NL]", dialled="203.0.113.7:443")
        self.assertEqual((len(journal(self.h)), self.h.connlog()["peers"]), (60, []))

    def test_through_a_wireguard_server(self):
        Torrent(self.h, 60, out="wireguard[Видео/Home]", said="connect tcp", chain=("Видео/Home", "fo:Видео/Home"))
        self.assertEqual(self.h.connlog()["errors"], [])
        self.assertEqual([p["outbound"] for p in self.h.connlog()["peers"]], ["Видео/Home"])

    def test_through_a_server_that_says_nothing_of_them(self):
        """VLESS and the like: the core logs no error, a peer that is off is a connection without a byte back."""
        h = self.h
        h.record_traffic([conn("142.250.1.1", 443, PHONE, T - 9, ("nl",), 900000, "video.example"), conn("5.6.7.8", 51413, TORRENT, T - 9, ("nl",), 500)], now=T - 9)
        t = Torrent(h, 200, tries=1, seen=1, errors=False, chain=("Видео/NL", "ut:Видео"))
        h.record_traffic([], now=T + 300)
        (p,) = h.connlog()["peers"]
        self.assertEqual(p["outbound"], "Видео/NL")
        self.assertGreater(p["addresses"], len(t.asked) * .4)  # those a reading has seen: 5 s of life, a reading in 10 s
        self.assertEqual([c["host"] for c in h.connlog()["closed"]][:2], ["video.example", "5.6.7.8"])  # one that did answer stays
        self.assertLess(len(h.connlog()["closed"]), 40)

    DEAD = {"out": "vless[Видео/NL]", "dialled": "203.0.113.7:443", "chain": ("Видео/NL", "ut:Видео")}

    def test_through_a_server_that_does_not_answer(self):
        """Every peer had a line of the server's failure: 300 of them in 18 seconds, and nothing else in the journal."""
        h = self.h
        failed(h, "149.154.167.51", 443, T - 5)
        failed(h, "video.example", 443, T - 4, "vless[Видео/NL]", dialled="203.0.113.7:443")
        t = Torrent(h, 300, tries=1, **self.DEAD)
        log = h.connlog()
        self.assertEqual([e["host"] for e in log["errors"][:2]], ["149.154.167.51", "video.example"])
        self.assertLess(len(log["errors"]), 70)
        self.assertEqual(sum(journal(h).values()), t.lines + 2)  # not one is lost from the count
        self.assertGreater(log["errors"][-1]["ts"], T + 300)
        h.record_traffic([conn("45.130.1.2", 25565, PHONE, T + 305, self.DEAD["chain"])], now=T + 305)
        failed(h, "45.130.1.2", 25565, T + 306, "vless[Видео/NL]", dialled="203.0.113.7:443")  # another device's is its own line
        failed(h, "45.130.1.2", 25565, T + 307, "vless[Видео/NL]", dialled="203.0.113.7:443", why="connection refused")  # and another reason
        self.assertEqual([(e["host"], e["source"]) for e in h.connlog()["errors"][-2:]], [("45.130.1.2", PHONE)] * 2)

    def test_a_server_whose_connections_are_cut(self):
        for i in range(300):  # the router's own port is new in every line
            self.h.record_log({"type": "error", "payload": "[1 0.1s] connection: open connection to %d.1.1.%d:40000 using outbound/vless[Видео/NL]: read tcp 100.64.0.2:%d->"
                               "203.0.113.7:443: read: connection reset by peer" % (i % 90 + 20, i % 7 + 1, 30000 + i)}, now=T + i / 10)
        self.assertLess(len(self.h.connlog()["errors"]), 70)

    def test_an_xhttp_server(self):
        """The address of the request, with a number of its own, is in every line: none was like another."""
        failed(self.h, "video.example", 443, T - 4, "vless[Видео/NL]", dialled="127.0.0.1:9126", why="connection refused")
        for i in range(400):
            self.h.record_log({"type": "error", "payload": "[1 0.1s] connection: open connection to %d.1.%d.1:40000 using outbound/vless[Видео/NL]: Get \"https://www.example.com/x/"
                               "82934d57-f538-44e1-a54d-%012x\": dial tcp 127.0.0.1:9126: connect: connection refused" % (i % 90 + 20, i % 251, i)}, now=T + i / 17)
        log = self.h.connlog()["errors"]
        self.assertEqual((log[0]["host"], len(log), log[-1]["repeat"]), ("video.example", 1 + history.KEEP_UNSERVED, 400 - history.KEEP_UNSERVED + 1))

    def test_a_count_of_many_addresses_says_so(self):
        for i in range(100):
            failed(self.h, "%d.1.1.1" % (i + 20), 40000, T + i / 10, "vless[Видео/NL]", dialled="203.0.113.7:443")
        failed(self.h, "149.154.167.51", 443, T + 20)
        failed(self.h, "149.154.167.51", 443, T + 21)
        (many, same) = [e for e in self.h.connlog()["errors"] if e.get("repeat", 1) > 1]
        self.assertEqual((many.get("others"), many["repeat"], same.get("others"), same["repeat"]), (True, 100 - history.KEEP_UNSERVED + 1, None, 2))

    def test_a_dead_servers_failures_are_not_the_peers(self):
        """«Не сбой и не блокировка» was said of what the server failed to do."""
        h = self.h
        Torrent(h, 300, tries=1, **self.DEAD)
        self.assertEqual(h.connlog()["peers"], [])
        for i in range(60):  # two connections to a peer at once
            two = [conn("%d.2.2.2" % (i + 20), 40000 + i, TORRENT, T + 310, self.DEAD["chain"]) for _ in "ab"]
            h.record_traffic(two, now=T + 310)
            for _ in two:
                failed(h, "%d.2.2.2" % (i + 20), 40000 + i, T + 315, "vless[Видео/NL]", dialled="203.0.113.7:443")
            h.record_traffic([], now=T + 320)
        self.assertEqual(h.connlog()["peers"], [])
        self.assertLess(len(h.connlog()["closed"]), 40)  # nor do they push the others out of this list
        t = Torrent(h, 60, tries=1, seen=1, errors=False, start=T + 400, chain=self.DEAD["chain"])  # it answers again, some peers do not
        (p,) = h.connlog()["peers"]
        self.assertEqual(p["outbound"], "Видео/NL")
        self.assertTrue(len(t.asked) * .4 < p["addresses"] == p["attempts"] <= len(t.asked), p)

    def test_a_few_connections_through_a_dead_server_stay_in_the_list(self):
        c = conn("45.130.1.2", 25565, PHONE, T, self.DEAD["chain"])
        self.h.record_traffic([c], now=T)
        failed(self.h, "45.130.1.2", 25565, T + 5, "vless[Видео/NL]", dialled="203.0.113.7:443")
        self.h.record_traffic([], now=T + 10)
        self.assertEqual([x["host"] for x in self.h.connlog()["closed"]], ["45.130.1.2"])

    def test_a_few_silent_addresses_are_told_from_blocked_sites(self):
        for i in range(5):
            failed(self.h, "%d.1.1.1" % (i + 20), 50000 + i, T + i)
        failed(self.h, "149.154.167.51", 443, T + 9)
        self.h.record_traffic([conn("77.1.2.3", 9999, PHONE, T + 10, host="own.example")], now=T + 10)
        failed(self.h, "77.1.2.3", 9999, T + 11)  # the core knows its name
        failed(self.h, "192.168.7.7", 9999, T + 12)
        self.assertEqual([bool(e.get("lone")) for e in self.h.connlog()["errors"]], [True] * 5 + [False] * 3)

    def test_it_ends(self):
        Torrent(self.h, 60)
        self.h.record_traffic([], now=T + 1100)
        self.assertEqual((self.h.connlog()["peers"], self.h.peers), ([], {}))
        Torrent(self.h, 60, start=T + 1200)
        self.assertTrue(self.h.connlog()["peers"])
        self.h.clear_connlog()
        self.assertEqual(self.h.connlog()["peers"], [])

    def test_a_line_does_not_look_through_all_the_others(self):
        Torrent(self.h, 300)
        self.h.record_traffic([conn("8.8.%d.%d" % (i // 250, i % 250), 443, PHONE, T + 400) for i in range(1500)], now=T + 400)
        t0 = time.process_time()
        for i in range(2000):
            failed(self.h, "46.%d.%d.7" % (i % 250, i // 250), 40000, T + 401 + i / 50)
        self.assertLess(time.process_time() - t0, 1.5)  # 0.1 s here; with a look at 5000 addresses on each line it was 2


class Errors(unittest.TestCase):
    def test_brackets_in_a_servers_name(self):  # bot-4
        h = History()
        for i, name in enumerate(("[VIP] NL", "NL [1]", "NL")):
            failed(h, "1.1.1.%d" % i, 443, T + i, "shadowsocks[Видео/%s]" % name, dialled="203.0.113.7:8388")
        h.record_log({"type": "warning", "payload": "outbound/vless[Видео/DE] says something"}, now=T + 9)
        self.assertEqual([e["outbound"] for e in h.connlog()["errors"]], ["Видео/[VIP] NL", "Видео/NL [1]", "Видео/NL", "Видео/DE"])


class Reasons(unittest.TestCase):
    """bot-3: why a server was changed."""

    def reasons(self, *steps, tag="ut:S", kind="URLTest"):
        h = History()
        for i, (now, delays) in enumerate(steps):
            p = {t: {"type": "VLESS", "history": [{"delay": d}] if d else []} for t, d in delays.items()}
            h.record(dict(p, **{tag: {"type": kind, "now": now, "all": list(delays)}}), now=1000 + 60 * i)
        return [(e["from"], e["to"], e["reason"]) for e in h.events]

    def test_after_a_start(self):
        up, new = {"D0": 0, "S1": 50}, {"D0": 0, "S1": 0}
        self.assertEqual(self.reasons(("S1", up), ("D0", new), ("S1", up)),
                         [("S1", "D0", history.REASON_START), ("D0", "S1", history.REASON_START)])
        # a failure after it is a failure again
        self.assertEqual(self.reasons(("S1", up), ("D0", new), ("S1", up), ("D0", {"D0": 70, "S1": 0}))[2], ("S1", "D0", history.REASON_DOWN))
        self.assertEqual(self.reasons(("S1", up), ("D0", new), ("D0", {"D0": 90, "S1": 50}), ("S1", {"D0": 90, "S1": 50}))[1:], [("D0", "S1", history.REASON_FASTER)])

    def test_a_server_renamed_by_the_provider(self):
        for tag, kind in (("ut:S", "URLTest"), ("fb:S", "Selector"), ("s:S", "Selector")):
            self.assertEqual(self.reasons(("NL 1", {"NL 1": 50, "DE": 60}), ("NL-1", {"NL-1": 50, "DE": 60}), tag=tag, kind=kind), [("NL 1", "NL-1", history.REASON_GONE)])
        self.assertEqual(self.reasons(("old", {"D0": 0, "old": 50}), ("D0", {"D0": 0, "new": 0}), ("new", {"D0": 0, "new": 50})),
                         [("old", "D0", history.REASON_GONE), ("D0", "new", history.REASON_START)])


class Missed(State):
    """bot-2: an outage that began and ended while Telegram could not be reached."""

    def go(self, since, until, ok=True):
        out = []

        def send(text, *_):
            if not ok:
                raise core.UnikopError("нет связи с Telegram")
            out.append(text)
        for t in range(since, until, 30):
            notify.tick(NOW + t, send_fn=send)
        return out

    def ready(self):
        self.runs(config(section()), [])
        self.assertEqual(self.go(0, 30), [])

    def clock(self, t):
        return time.strftime("%d.%m %H:%M", time.localtime(NOW + t))

    def test_said_once_when_it_is_over(self):
        self.ready()
        self.health(down=("ut:Video",))
        self.assertEqual(self.go(30, 7230, ok=False), [])
        self.health("ut:Video")
        (said,) = self.go(7230, 14400)
        self.assertIn("не отвечает", said)
        self.assertIn("(с %s до %s; сообщить сразу не вышло: не было связи с Telegram)" % (self.clock(30), self.clock(7230)), said)

    def test_the_ordinary_messages_are_as_they_were(self):
        self.ready()
        self.health(down=("ut:Video",))
        self.assertEqual(self.go(30, 60, ok=False), [])
        down = self.go(60, 600)
        self.health("ut:Video")
        self.assertEqual((down, self.go(600, 1200)), (["сервер секции «Video» не отвечает — её трафик пошёл напрямую"], ["сервер секции «Video» снова отвечает"]))

    def test_all_of_it_inside_a_pause(self):
        """After a failed try nothing is sent for up to 32 minutes: what began and ended meanwhile was not even noted."""
        self.runs(config(section(), section("Two")), [])
        self.go(0, 30)
        self.health("ut:Two", down=("ut:Video",))
        self.go(30, 3000, ok=False)
        pause = notify._read_state()["retry_at"] - NOW
        self.assertGreater(pause, 3000 + 600)
        tried = mock.Mock(side_effect=AssertionError("no try during the pause"))
        for t, down in ((3000, "ut:Two"), (3300, None)):
            self.health(*({"ut:Two", "ut:Video"} - {down}), down=(down,) if down else ())
            for k in range(0, 300, 30):
                self.assertEqual(notify.tick(NOW + t + k, send_fn=tried), 0)
        self.assertEqual(notify._read_state()["error"], "нет связи с Telegram")  # the panel goes on saying it
        said = self.go(pause, pause + 600)
        self.assertEqual(sorted(x.split("«")[1].split("»")[0] for x in said), ["Two", "Video"])
        self.assertIn("с %s до %s" % (self.clock(3000), self.clock(3300)), next(x for x in said if "Two" in x))

    def test_many_at_once_are_all_said(self):
        names = ["S%d" % i for i in range(9)]
        self.runs(config(*(section(n) for n in names)), [])
        self.go(0, 30)
        self.health(down=["ut:" + n for n in names])
        self.go(30, 600, ok=False)
        self.health(*("ut:" + n for n in names))
        first = notify._read_state()["retry_at"] - NOW
        got = [self.go(first, first + 30), self.go(first + 30, first + 60), self.go(first + 60, first + 3600)]
        self.assertTrue(all(len(x) <= notify.MAX_PER_TICK for x in got))
        self.assertEqual(sorted(x.split("«")[1].split("»")[0] for x in sum(got, [])), names)

    def test_the_service_itself(self):
        self.ready()
        self.patch(core, "applied_revision", lambda: "r")
        self.active = "failed"
        self.go(30, 7200, ok=False)
        self.active = "active"
        (said,) = self.go(9000, 9600)
        self.assertIn("служба unikop не работает", said)

    def test_what_was_said_gets_its_end(self):
        """Other news of the section, never sent, took the place of what the chat had read: no «снова …» came."""
        gone = [("Video", "unloaded", "")]
        for said, meanwhile, back in ((gone, [], "секция «Video» снова идёт через VPN"), ([], gone, "сервер секции «Video» снова отвечает")):
            notify._write_state({})
            self.ready()

            def trouble(found):
                self.runs(config(section()), found)
                if not found:
                    self.health(down=("ut:Video",))
            trouble(said)
            self.assertEqual(len(self.go(30, 300)), 1)
            self.runs(config(section()), [])
            self.assertEqual(self.go(300, 1300, ok=False), [])
            trouble(meanwhile)
            self.go(1300, 1600, ok=False)
            self.runs(config(section()), [])
            got = self.go(1600, 3600)
            self.assertEqual((got[0], len(got)), (back, 2))
            self.assertIn("не было связи с Telegram", got[1])

    def test_nor_is_it_lost_while_the_section_has_no_servers(self):
        """The way past the VPN is said only when it lasts: in that time what was said of the server was forgotten."""
        for minutes in (1, 15):
            notify._write_state({})
            self.ready()
            self.health(down=("ut:Video",))
            self.assertEqual(len(self.go(30, 600)), 1)
            self.runs(config(section()), [("Video", "empty", "")], NOW + 600, {})
            self.assertEqual(self.go(600, 600 + 60 * minutes, ok=False), [])
            self.runs(config(section()), [], NOW + 600 + 60 * minutes)
            self.assertEqual(self.go(600 + 60 * minutes, 6000)[0], "сервер секции «Video» снова отвечает")
        self.health(down=("ut:Video",))  # with Telegram there: the news of the section takes its place
        self.assertEqual(len(self.go(6000, 6600)), 1)
        self.runs(config(section()), [("Video", "empty", "")], NOW + 6600, {})
        self.assertIn("нет ни одного сервера", *self.go(6600, 7500))
        self.runs(config(section()), [], NOW + 7500)
        self.assertEqual(self.go(7500, 9000), ["секция «Video» снова идёт через VPN"])

    def test_the_next_one_goes_on(self):
        """The first one, of an hour and a half, was never mentioned."""
        self.ready()
        self.health(down=("ut:Video",))
        self.go(30, 5400, ok=False)
        self.health("ut:Video")
        self.go(5400, 6900, ok=False)
        self.health(down=("ut:Video",))
        self.go(6900, 7650, ok=False)
        (said,) = self.go(7650, 12000)
        self.assertEqual(said, "сервер секции «Video» не отвечает — её трафик пошёл напрямую (с %s, с перерывами; сообщить сразу не вышло: "
                               "не было связи с Telegram)" % self.clock(30))
        self.health("ut:Video")
        self.assertEqual(self.go(12000, 13000), ["сервер секции «Video» снова отвечает"])

    def test_two_short_failures_are_not_one_long(self):
        self.ready()
        later = 4 * 3600
        for t in (30, later):
            self.health(down=("ut:Video",))
            self.go(t, t + 300, ok=False)
            self.health("ut:Video")
            self.go(t + 300, later if t == 30 else t + 330, ok=False)
        (said,) = self.go(later + 330, later + 2400)
        self.assertIn("(с %s до %s, с перерывами; сообщить" % (self.clock(30), self.clock(later + 300)), said)

    def test_an_apply_is_no_break(self):
        self.ready()
        self.health(down=("ut:Video",))
        self.go(30, 330, ok=False)
        core.write_atomic(core.health_path(), "{}")
        self.go(330, 390, ok=False)
        self.health(down=("ut:Video",))
        self.go(390, 600, ok=False)
        self.health("ut:Video")
        (said,) = self.go(600, 2400)
        self.assertIn("(с %s до %s; сообщить" % (self.clock(30), self.clock(600)), said)

    def test_the_hours_nobody_looked(self):
        """The router was off, or the owner stopped the service: the weekly summary does not count that time either."""
        for stop in (False, True):
            for again in (False, True):
                notify._write_state({})
                self.ready()
                self.health(down=("ut:Video",))
                self.go(30, 330, ok=False)
                core.write_atomic(core.health_path(), "{}")
                on = 330 + 3600
                if stop:
                    self.active = "inactive"
                    core.write_atomic(core.stopped_path(), "{}")
                    self.go(330, on, ok=False)
                    self.active = "active"
                    os.unlink(core.stopped_path())
                self.go(on, on + 60, ok=False)
                until = 330 if stop else 300  # the last look
                if again:
                    self.health(down=("ut:Video",))
                    until = on + 600
                    self.go(on + 60, until, ok=False)
                self.health("ut:Video")
                (said,) = self.go(on + 600, on + 4200)
                self.assertIn("(с %s до %s%s; сообщить" % (self.clock(30), self.clock(until), ", с перерывами" if again else ""), said)

    def test_the_clock_is_set_back(self):
        """The pause ended two days later, and nothing was said until then."""
        ahead = 2 * 86400
        self.ready()
        self.health(down=("ut:Video",))
        self.go(ahead, ahead + 90, ok=False)
        self.assertEqual(self.go(120, 150), ["сервер секции «Video» не отвечает — её трафик пошёл напрямую"])
        # one that is over by then is told by the right clock
        notify._write_state({})
        self.ready()
        self.health(down=("ut:Video",))
        self.go(ahead, ahead + 600, ok=False)
        self.health("ut:Video")
        (said,) = self.go(600, 630)
        self.assertIn("(с %s до %s; сообщить" % (self.clock(30), self.clock(600)), said)
        # and the service that is down
        self.patch(core, "applied_revision", lambda: "r")
        self.active = "failed"
        self.go(ahead, ahead + 60)
        self.assertEqual(self.go(660, 900), ["служба unikop не работает — трафик не идёт через секции"])

    def test_a_server_not_checked_yet_is_not_over(self):
        self.ready()
        self.health(down=("ut:Video",))
        self.go(30, 60, ok=False)
        core.write_atomic(core.health_path(), "{}")
        self.assertEqual(self.go(120, 600), [])
        self.health("ut:Video")
        self.assertEqual(len(self.go(600, 1200)), 1)


class BypassClock(unittest.TestCase):
    def test_noted_by_a_clock_that_ran_ahead(self):
        """It was "starting", that is unsaid, until the clock got there again."""
        now = 1_000_000
        for since, kind in ((now + 86400, "server"), (now - 5, "starting"), (now - 3600, "server")):
            note = {"section": "V", "kind": "server", "what": "", "since": since}
            with mock.patch.object(bypass, "current", lambda: [note]), mock.patch.object(bypass, "text", lambda i: "t"):
                self.assertEqual(bypass.facts(now), {"bypass:V": (kind, "t")}, since)


class SharedServer(State):
    """bot-5: one WireGuard server in two sections."""

    def setUp(self):
        super().setUp()
        self.wg = {"type": "server", "name": "Home"}
        self.cfg = normalize({"version": 3, "entries": [{"id": "main", "port": 51821}], "settings": {},
                              "servers": [{"type": "wireguard", "name": "Home", "conf": WG}],
                              "sections": [dict(section(n, servers=()), destinations=d, connections=[self.wg]) for n, d in (("Видео", "video.example"), ("Работа", "work.example"))]})
        self.meta = {}
        self.sb = generate_all(self.cfg, KEYS, {}, "x", meta=self.meta)[0]
        self.runs(self.cfg, [], through=self.meta["through"])

    def test_each_section_goes_under_its_own_name(self):
        out = {r["domain_suffix"][0]: r["outbound"] for r in self.sb["route"]["rules"] if str(r.get("outbound")).startswith("fo:")}
        self.assertEqual(out, {"video.example": "fo:Видео/Home", "work.example": "fo:s:Работа"})
        self.assertEqual(sum(e.get("tag") == "Видео/Home" for e in self.sb["endpoints"]), 1)
        self.assertEqual(self.meta["through"], {"Видео": "Видео/Home", "Работа": "s:Работа"})

    def test_traffic_and_alerts(self):
        h, chain = History(), ["Видео/Home", "s:Работа", "fo:s:Работа"]
        for down, t in ((0, 0), (700, 10), (700, 70)):
            h.record_traffic([conn("1.2.3.4", 443, PHONE, T, chain, down)], now=T + t)
        (day,) = h.days.values()
        self.assertEqual({notify._traffic_of(k, self.cfg["sections"]): n for k, n in day["targets"].items()}, {"Работа": 768})
        self.tick(NOW)
        self.health(down=self.targets)
        self.assertEqual(sorted(x.split("»")[0].split("«")[1] for x in self.tick(NOW + 30)), ["Видео/Home", "Работа"])

    def test_there_is_nothing_to_choose(self):
        proxies = {"Видео/Home": {"type": "WireGuard", "history": [{"delay": 40}]}, "s:Работа": {"type": "Selector", "now": "Видео/Home", "all": ["Видео/Home"]},
                   "s:Two": {"type": "Selector", "now": "Two/A", "all": ["Two/A", "Two/B"]}}
        self.patch(core, "clash", lambda path, *_, **k: {"proxies": proxies} if path == "/proxies" else {"connections": []})
        self.assertEqual([g["tag"] for g in core.runtime()["groups"]], ["s:Two"])
        self.assertEqual(core._groups(self.sb), {})
        h = History()
        for now in ("Видео/Home", "Кино/Home"):  # the other section was renamed: no switch of this one's
            h.record({now: proxies["Видео/Home"], "s:Работа": {"type": "Selector", "now": now, "all": [now]}}, now=1000)
        self.assertEqual(h.events, [])
        g = next(g for g in botctl.groups() if g["name"] == "Работа")
        self.assertEqual((g["pick"], botctl._name(g, g["now"])), (False, "Home"))
        self.assertEqual(bot._server("Работа/a/b", "Работа"), "a/b")


class Words(State):
    def test_the_last_megabytes_of_a_plan(self):  # bot-6
        mb = 1024 ** 2
        for total, left, said in ((500 * mb, 40 * mb, "40 МБ"), (102400 * mb, 30 * mb, "30 МБ"), (102400 * mb, 5 * 1024 * mb, "5.0 ГБ"), (500 * mb, 1000, "1 МБ")):
            self.patch(core, "subscription_info", lambda cfg: {"X/T": {"userinfo": {"total": total, "used": total - left}}})
            self.assertEqual(notify.facts(NOW)["quota:X/T"], ("low", "подписка «T»: осталось %s трафика" % said))

    def test_a_list_noted_before_the_language_was_changed(self):  # bot-7
        s, meta = section(rule_sets=[{"url": "https://a.example/1.srs"}], lists=["ru_blocked_all"]), {}
        self.addCleanup(i18n.set_language, "ru")
        for built, now, said in (("ru", "en", "rule set"), ("en", "ru", "набор правил")):
            i18n.set_language(built)
            generate_all(config(s), KEYS, {}, "x", meta=meta, rule_set_files={})
            self.runs(config(s), meta["bypass"])
            i18n.set_language(now)
            (i,) = bypass.current()
            self.assertTrue(i["what"].endswith(", " + said), i)
            self.assertTrue(bypass.text(i).endswith(", " + said))
            self.assertEqual(json.loads(json.dumps(core.status()["bypass"]))[0]["what"], i["what"])  # the panel's


if __name__ == "__main__":
    unittest.main()
