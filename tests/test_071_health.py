"""0.7.1: the checks of servers and DNS, the firewall guard, lists kept on the router, «Проверить и включить»."""
import contextlib
import io
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import cli, core, history, notify, srcip  # noqa: E402
from unikop.model import normalize  # noqa: E402

GSTATIC = "https://www.gstatic.com/generate_204"


class Root(unittest.TestCase):
    """A root of its own; patch() is undone before the folder goes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.run)
        self.patched = []

    def patch(self, obj, name, value):
        self.patched.append((obj, name, getattr(obj, name)))
        setattr(obj, name, value)

    def tearDown(self):
        for obj, name, value in reversed(self.patched):
            setattr(obj, name, value)
        self.tmp.cleanup()

    def applied(self, settings, sections=()):
        core.write_atomic(core.applied_path(), json.dumps({"version": 3, "settings": settings, "sections": list(sections)}))


class FakeClash:
    """The Clash API of a core with the groups of `proxies`; answers(tag, url): does this check go through?"""

    def __init__(self, proxies, answers):
        self.proxies, self.answers, self.asked, self.retests = proxies, answers, [], []
        self.on_check = None

    def __call__(self, path, method="GET", body=None, timeout=5):
        if path == "/proxies":
            return {"proxies": json.loads(json.dumps(self.proxies))}
        part = urllib.parse.urlsplit(path)
        kind, tag = part.path.split("/")[1], urllib.parse.unquote(part.path.split("/")[2])
        url = urllib.parse.parse_qs(part.query)["url"][0]
        if kind == "group":
            self.retests.append((tag, url))
            alive = [m for m in self.proxies[tag]["all"] if self.answers(m, url)]
            if alive:
                self.proxies[tag]["now"] = alive[0]
            return {m: 50 for m in alive}
        self.asked.append((tag, url))
        if self.on_check:
            self.on_check()
        real = tag
        while self.proxies.get(real, {}).get("now"):
            real = self.proxies[real]["now"]
        if not self.answers(real, url):
            raise core.UnikopError("timeout")
        return {"delay": 50}

    def select(self, group, name):
        self.proxies[group]["now"] = name


class HealthTick(Root):
    def clash(self, answers, extra=None):
        c = FakeClash(dict({"fo:ut:A": {"type": "Selector", "now": "ut:A", "all": ["ut:A", "direct"]},
                            "ut:A": {"type": "URLTest", "now": "A/1", "all": ["A/1", "A/2"]},
                            "A/1": {"type": "VLESS"}, "A/2": {"type": "VLESS"}, "direct": {"type": "Direct"}}, **(extra or {})), answers)
        self.patch(core, "clash", c)
        self.patch(core, "select", c.select)
        return c

    def run_config(self, url):
        core.write_atomic(core.P.run_config, json.dumps({"outbounds": [
            {"type": "urltest", "tag": "ut:A", "outbounds": ["A/1", "A/2"], "url": url}, {"type": "direct", "tag": "direct"}]}))

    def tick(self, now):
        return core.health_tick(now=now, log=lambda *_: None)

    def test_a_group_that_works_is_checked_by_its_server(self):
        """A probe of the group is traffic to sing-box: it kept testing every server whatever idle_timeout says."""
        c = self.clash(lambda tag, url: True)
        self.tick(1)
        self.assertEqual(c.asked, [("A/1", GSTATIC)])
        self.assertEqual(c.retests, [])

    def test_a_dead_member_is_replaced_not_the_section(self):
        c = self.clash(lambda tag, url: tag != "A/1")
        for t in (1, 2, 3):
            self.assertEqual(self.tick(t), [])
        self.assertEqual((c.proxies["ut:A"]["now"], c.proxies["fo:ut:A"]["now"]), ("A/2", "ut:A"))
        self.assertEqual(len(c.retests), 1)

    def test_the_group_inside_a_fallback(self):
        fb = {"fb:B": {"type": "Selector", "now": "ut:A", "all": ["ut:A", "B/x"]}, "B/x": {"type": "Trojan"}}
        c = self.clash(lambda tag, url: tag != "A/1", fb)
        self.tick(1)
        # asleep, nobody else would replace its dead server: the retest does, and the group keeps its place
        self.assertEqual((c.proxies["ut:A"]["now"], c.proxies["fb:B"]["now"]), ("A/2", "ut:A"))
        c.asked.clear()
        self.tick(2)
        self.assertNotIn("ut:A", [t for t, _ in c.asked])

    def test_all_dead_still_goes_direct(self):
        c = self.clash(lambda tag, url: tag == "direct")
        self.tick(1)
        self.assertTrue(self.tick(2))
        self.assertEqual(c.proxies["fo:ut:A"]["now"], "direct")

    def test_a_section_is_judged_by_its_own_address(self):
        self.run_config("https://own.example/204")
        c = self.clash(lambda tag, url: tag == "direct" or url == "https://own.example/204")
        for t in (1, 2, 3):
            self.assertEqual(self.tick(t), [])
        self.assertEqual(c.proxies["fo:ut:A"]["now"], "ut:A")
        # and both its own checks go there once it is down; direct is asked by the common one
        c.answers = lambda tag, url: tag == "direct"
        c.asked.clear()
        self.tick(4)
        self.tick(5)
        self.assertEqual(c.proxies["fo:ut:A"]["now"], "direct")
        self.assertEqual({u for t, u in c.asked if t != "direct"} | {u for _, u in c.retests}, {"https://own.example/204"})
        self.assertEqual({u for t, u in c.asked if t == "direct"}, {GSTATIC})

    def test_an_address_the_api_does_not_take_is_not_used(self):
        """What a config built before holds: no scheme fails every check, http:// is swapped for gstatic."""
        self.applied({"latency_test_url": "https://cp.example/204"})
        for url in ("own.example/204", "http://own.example/204"):
            self.run_config(url)
            c = self.clash(lambda tag, url: url == "https://cp.example/204")
            self.tick(1)
            self.tick(2)
            self.assertEqual(c.proxies["fo:ut:A"]["now"], "ut:A", url)

    def test_a_section_with_an_http_address_is_judged_by_its_group(self):
        """Its servers do not open the common address. The API asks gstatic for http://, the group asks its own."""
        own = "http://own.example/204"
        self.run_config(own)
        c = self.clash(lambda tag, url: tag == "direct")
        alive = ["A/2"]
        real = c.__call__

        def clash(path, *a, **kw):
            got = real(path, *a, **kw)
            return {m: 7 for m in alive} if path.startswith("/group/") else got
        self.patch(core, "clash", clash)
        for t in (1, 2, 3):
            self.assertEqual(self.tick(t), [])
        self.assertEqual((c.proxies["fo:ut:A"]["now"], core.failover_health()), ("ut:A", {"ut:A": "up"}))
        self.assertEqual(core.failover_state(), {})
        # a check that fails wipes the server's delay, and the group moves off it: the common address is not tried again
        self.assertEqual([t for t, _ in c.asked], ["A/1", "ut:A"])
        # nobody answers there either: direct, after two ticks as always
        alive.clear()
        self.assertEqual(self.tick(4), [])
        self.assertTrue(self.tick(5))
        self.assertEqual(c.proxies["fo:ut:A"]["now"], "direct")
        # and back once one does
        alive.append("A/1")
        for t in range(6, 6 + core.OKS_TO_RETURN):
            self.tick(t)
        self.assertEqual(c.proxies["fo:ut:A"]["now"], "ut:A")
        # an https:// address of its own: asked by it like any
        self.run_config("https://own.example/204")
        c.answers = lambda tag, url: True
        c.asked.clear()
        self.tick(20)
        self.assertEqual(c.asked, [("A/1", "https://own.example/204")])

    def test_an_http_section_whose_servers_open_the_common_address_may_sleep(self):
        self.run_config("http://own.example/204")
        c = self.clash(lambda tag, url: tag != "A/1")
        for t in (1, 2, 3):
            self.assertEqual(self.tick(t), [])
        self.assertEqual((c.proxies["ut:A"]["now"], len(c.retests)), ("A/2", 1))  # one dead server is no reason to test all

    def test_an_auto_select_with_its_own_address_inside_a_fallback(self):
        """«По приоритету» was asked by the common address, which its servers do not open: direct for good."""
        for own in ("https://own.example/204", "http://own.example/204"):
            self.run_config(own)
            c = self.clash(lambda tag, url: tag == "direct" or url == own)
            c.proxies.update({"fb:A": {"type": "Selector", "now": "ut:A", "all": ["ut:A"]},
                              "fo:fb:A": {"type": "Selector", "now": "fb:A", "all": ["fb:A", "direct"]}})
            del c.proxies["fo:ut:A"]
            real, alive = c.__call__, ["A/1"]  # the group asks its own address whatever we ask for
            self.patch(core, "clash", lambda path, *a, **kw: {m: 7 for m in alive}
                       if path.startswith("/group/") else real(path, *a, **kw))
            for t in (1, 2, 3):
                self.assertEqual(self.tick(t), [], own)
            self.assertEqual(c.proxies["fo:fb:A"]["now"], "fb:A")
            alive.clear()
            c.answers = lambda tag, url: tag == "direct"
            self.tick(4)
            self.assertTrue(self.tick(5))
            self.assertEqual(c.proxies["fo:fb:A"]["now"], "direct")
            os.unlink(core.health_path())

    def test_an_http_section_whose_group_is_busy_with_its_own_check(self):
        """The core names no server while its own check runs, 15 s when one server is silent: with a short interval
        that is at most ticks, and the section went direct past a server that works."""
        self.run_config("http://own.example/204")
        c = self.clash(lambda tag, url: tag == "direct")
        real = c.__call__
        self.patch(core, "clash", lambda path, *a, **kw: {} if path.startswith("/group/") else real(path, *a, **kw))
        c.proxies["A/2"]["history"] = [{"delay": 40, "time": "2026-01-01T00:00:00Z"}]  # by its last finished check
        for t in (1, 2, 3, 4):
            self.assertEqual(self.tick(t), [])
        self.assertEqual(c.proxies["fo:ut:A"]["now"], "ut:A")
        # that check found nobody: the delay is wiped, and it is direct after two ticks as always
        c.proxies["A/2"]["history"] = []
        self.assertEqual(self.tick(5), [])
        self.assertTrue(self.tick(6))
        self.assertEqual(c.proxies["fo:ut:A"]["now"], "direct")

    def test_an_http_section_whose_servers_died_again(self):
        """0.8.1: a check that ran into its time limit leaves the old delay: the section stayed on its dead servers."""
        self.run_config("http://own.example/204")
        c, clock = self.clash(lambda tag, url: tag == "direct"), [100.0]
        real = c.__call__

        def silent(path, *a, **kw):
            if path.startswith("/group/"):
                clock[0] += 5
                return {}
            return real(path, *a, **kw)
        self.patch(core, "clash", silent)
        self.patch(core.time, "monotonic", lambda: clock[0])
        core.write_atomic(core.health_path(), json.dumps({"ut:A": {"by_group": True}}))
        c.proxies["A/2"]["history"] = [{"delay": 40, "time": "2026-01-01T00:00:00Z"}]
        self.assertEqual(self.tick(1), [])
        self.assertTrue(self.tick(2))
        self.assertEqual(c.proxies["fo:ut:A"]["now"], "direct")

    def test_direct_forgotten_once_the_section_is_on_its_server(self):
        """An apply during the check gives the section its server back; the check then wrote «direct» over it."""
        c = self.clash(lambda tag, url: True)
        core.write_atomic(core.health_path(), json.dumps({"fo:ut:A": {"fails": 9, "mode": "direct", "since": 5}}))
        c.proxies["fo:ut:A"]["now"] = "direct"
        c.on_check = core.reset_failover
        self.tick(100)
        c.on_check = None
        self.tick(130)
        self.assertEqual(c.proxies["fo:ut:A"]["now"], "ut:A")
        self.assertEqual(core.failover_state(), {})
        self.assertEqual(core.failover_health(), {"ut:A": "up"})


class SilentTime(Root):
    """When a server that does not answer was last checked: the timer's checks of its neighbour are not its own."""

    def setUp(self):
        super().setUp()
        self.now = 1750000000
        self.patch(core, "_silent", frozenset())
        self.patch(core.time, "time", lambda: self.now)

    def proxies(self, checked, fb=()):
        """checked: {server: when it answered, None: it has no history}; the first is the group's current one."""
        px = {"ut:A": {"type": "URLTest", "now": next(iter(checked)), "all": list(checked)}}
        if fb:
            px["fb:A"] = {"type": "Selector", "now": "ut:A", "all": ["ut:A"] + list(fb)}
        for m, at in checked.items():
            px[m] = {"type": "VLESS", "history": [] if at is None else [
                {"delay": 40, "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(at))}]}
        return px

    def shown(self, checked, **kw):
        px = self.proxies(checked, **kw)
        self.patch(core, "clash", lambda path, *a, **k: {"proxies": px} if path == "/proxies" else {})
        rt = core.runtime()
        return rt["delays"].get("A/2"), rt["probed"].get("A/2")

    def test_asleep_with_one_neighbour(self):
        start = self.now
        self.now = start + 30
        self.assertEqual(self.shown({"A/1": start, "A/2": None}), (0, start))
        for hours in (1, 8):  # the timer checks A/1 every 30 s, nobody checks A/2
            self.now = start + hours * 3600
            self.assertEqual(self.shown({"A/1": self.now - 20, "A/2": None}), (0, start))
        self.assertEqual(self.shown({"A/1": self.now, "A/2": self.now}), (40, self.now))
        self.now += 100  # it missed a check again: a new time, not the old one
        self.assertEqual(self.shown({"A/1": self.now - 25, "A/2": None}), (0, self.now - 25))

    def test_neighbours_checked_with_the_group(self):
        start = self.now
        self.now = start + 8 * 3600  # first looked at in the morning
        self.assertEqual(self.shown({"A/1": self.now - 20, "A/2": None, "A/3": start}), (0, start))
        self.assertEqual(self.shown({"A/1": self.now - 20, "A/2": None, "A/3": self.now - 60}), (0, self.now - 60))  # awake

    def test_by_priority_the_timer_checks_it_too(self):
        self.shown({"A/1": self.now - 60, "A/2": None}, fb=["A/1", "A/2"])
        self.now += 3600
        self.assertEqual(self.shown({"A/1": self.now - 20, "A/2": None}, fb=["A/1", "A/2"]), (0, self.now - 20))

    def test_a_neighbour_the_timer_checks_by_name(self):
        """«По приоритету» lists the auto-select and one of its servers: that one's time is not the others' either."""
        start = self.now
        self.now = start + 30
        self.shown({"A/1": start, "A/2": None, "A/3": start}, fb=["A/3"])
        self.now = start + 3600
        self.assertEqual(self.shown({"A/1": self.now - 20, "A/2": None, "A/3": self.now - 20}, fb=["A/3"]), (0, start))

    def test_seen_with_the_panel_closed(self):
        start = self.now
        self.now = start + 60
        px = self.proxies({"A/1": start + 30, "A/2": None})
        self.patch(core, "clash", lambda path, *a, **k: {"proxies": px})
        history.History().tick()
        self.now = start + 8 * 3600
        self.assertEqual(self.shown({"A/1": self.now - 20, "A/2": None}), (0, start + 30))


class TestAddress(Root):
    def test_the_scheme_is_added(self):
        cfg = normalize({"version": 3, "settings": {"latency_test_url": " cp.cloudflare.com/generate_204 "},
                         "sections": [{"name": "A", "urltest": {"enabled": True, "url": "own.example/204"}},
                                      {"name": "B", "urltest": {"enabled": True, "url": ""}}]})
        self.assertEqual(cfg["settings"]["latency_test_url"], "https://cp.cloudflare.com/generate_204")
        self.assertEqual([s["urltest"].get("url") for s in cfg["sections"]], ["https://own.example/204", ""])

    def test_what_was_saved_loads(self):
        for url in ("cp.example/204", "http://cp.example/204", "https://cp.example/204", "", None, "что угодно"):
            self.applied({"latency_test_url": url}, [{"name": "A", "urltest": {"enabled": True, "url": url}}])
            self.assertIsNotNone(core.applied_config(), url)
            self.assertTrue(core.health_url(), url)
        self.applied({"latency_test_url": "http://cp.example/204"})
        self.assertEqual(core.health_url(), "http://cp.example/204")  # not changed behind the owner's back
        self.applied({"latency_test_url": "cp.example/204"})
        self.assertEqual(core.health_url(), "https://cp.example/204")


class DnsProbe(Root):
    def asked_for(self, url):
        """The name dns_probe asks a DNS that, like any, has no address for a numeric name."""
        self.applied({"latency_test_url": url})
        self.patch(core, "core_host", lambda: "127.0.0.1")
        names = []
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.settimeout(3)

            def serve():
                try:
                    data, addr = srv.recvfrom(512)
                except OSError:
                    return
                labels, i = [], 12
                while data[i]:
                    labels.append(data[i + 1:i + 1 + data[i]].decode())
                    i += data[i] + 1
                names.append(".".join(labels))
                known = not labels[-1].isdigit()
                srv.sendto(data[:2] + struct.pack(">HHHHH", 0x8180 if known else 0x8183, 1, int(known), 0, 0) + data[12:], addr)
            t = threading.Thread(target=serve)
            t.start()
            try:
                ok = core.dns_probe(srv.getsockname()[1], timeout=2)
            finally:
                t.join()
        return names, ok

    def test_a_name_dns_can_answer(self):
        self.assertEqual(self.asked_for("https://cp.example/204"), (["cp.example"], True))
        for url in ("https://1.1.1.1/cdn-cgi/trace", "https://[2606:4700:4700::1111]/x"):
            self.assertEqual(self.asked_for(url), (["www.gstatic.com"], True), url)

    def test_a_name_outside_ascii(self):
        self.assertEqual(self.asked_for("https://проверка.рф/204"), (["www.gstatic.com"], True))

    def test_one_step_does_not_stop_the_timer(self):
        with contextlib.redirect_stdout(io.StringIO()) as said:
            cli._maint_step(lambda: 1 / 0)
        self.assertIn("ZeroDivisionError", said.getvalue())


class DnsStays(Root):
    """«Если DNS через sing-box не отвечает» → «Не переключать»: a dead DNS is said, not only logged."""

    def setUp(self):
        super().setUp()
        self.applied({"dns_fallback": "none"})
        self.patch(core, "_internet", True)  # without it nothing is counted
        self.patch(core, "run_dns_port", lambda: 5399)
        self.patch(core, "service_state", lambda: "active")
        self.patch(core, "dns_redirect", lambda **kw: None)
        self.patch(core, "tunnels", lambda: {})
        self.patch(core, "ipv6_lan", lambda: [])
        self.patch(core, "service_since", lambda: None)

    def ticks(self, ok, n):
        for _ in range(n):
            core.dns_health_tick(probe=lambda port: ok)

    def test_down_is_said_and_taken_back(self):
        self.ticks(False, core.DNS_FAILS_TO_DROP - 1)
        self.assertIsNone(core.dns_health())
        self.ticks(False, 1)
        self.assertEqual(core.dns_health(), "down")
        self.assertFalse(core.dns_suspended())  # the devices stay on it
        value, text = notify.facts()["dns"]
        self.assertEqual(value, "down")
        self.assertIn("не переключать", text)
        self.assertNotIn("DNS UniFi", text)
        st = core.status()
        self.assertEqual((st["dns_failing"], st["dns_suspended"]), (True, False))
        self.ticks(True, core.DNS_OKS_TO_RETURN)
        self.assertEqual(core.dns_health(), "up")
        self.assertEqual(notify.facts()["dns"], ("up", None))
        self.assertFalse(core.status()["dns_failing"])

    def test_with_the_way_back_the_words_are_the_old_ones(self):
        self.applied({"dns_fallback": "unifi"})
        self.ticks(False, core.DNS_FAILS_TO_DROP)
        self.assertIn("DNS UniFi", notify.facts()["dns"][1])
        st = core.status()
        self.assertEqual((st["dns_failing"], st["dns_suspended"]), (False, True))


class FallbackReason(unittest.TestCase):
    def reasons(self, tag, *steps):
        h = history.History()
        for n, (now, delays) in enumerate(steps):
            p = {tag: {"type": "Selector", "now": now, "all": ["a", "b", "direct"]}, "direct": {"type": "Direct"}}
            p.update({k: {"type": "VLESS", "history": [{"delay": d}] if d else []} for k, d in delays.items()})
            h.record(p, now=n * 60)
        return [e["reason"] for e in h.events]

    def test_nobody_chose_it(self):
        both, dead_a = {"a": 50, "b": 60}, {"a": 0, "b": 60}
        self.assertEqual(self.reasons("fb:S", ("a", both), ("b", dead_a), ("a", both)), [history.REASON_DOWN, history.REASON_BACK])
        self.assertEqual(self.reasons("fb:S", ("a", both), ("b", both)), [history.REASON_DOWN])  # answers again by now
        self.assertEqual(self.reasons("fb:S", ("direct", {"a": 0, "b": 0}), ("a", both)), [history.REASON_BACK])
        self.assertEqual(self.reasons("s:S", ("b", both), ("a", both)), [history.REASON_MANUAL])


class TimeZone(unittest.TestCase):
    def test_a_changed_zone_is_seen(self):
        """The panel's process lives for weeks; the zone of the console changes under it."""
        code = ("import os, sys; sys.path.insert(0, %r)\n"
                "from unikop.model import schedule_on\n"
                "s = {'schedule': {'days': list(range(7)), 'from': '09:00', 'to': '18:00'}}\n"
                "at = 1750003200\n"  # 16:00 UTC
                "a = schedule_on(s, at); os.environ['TZ'] = 'MSK-3'; b = schedule_on(s, at); print(a, b)" % os.path.dirname(HERE))
        out = subprocess.run([sys.executable, "-c", code], env=dict(os.environ, TZ="UTC0"), stdout=subprocess.PIPE, timeout=30)
        self.assertEqual(out.stdout.decode().split(), ["True", "False"])


class SrcipCheck(Root):
    """The timer, another process, comes by while «Проверить и включить» has the exemption on."""

    def setUp(self):
        super().setUp()
        core.save_config(normalize({"version": 3, "settings": {"preserve_source_ip": False}, "sections": []}))
        self.on = False
        self.patch(srcip, "entry_interfaces", lambda ports=None: {"wgclt1": 51821})
        self.patch(srcip, "apply", self.apply)
        self.t = 0

    def apply(self, on, ifaces=None):
        self.on = on

    def clash(self, path):
        ip = "192.168.1.5" if self.on else "10.77.1.2"  # what sing-box sees with the exemption and without it
        return {"connections": [{"metadata": {"inboundName": "in-main", "sourceIP": ip}}] if self.t >= 6 else []}

    def sleep(self, n):
        self.t += n
        srcip.maint()

    def test_the_timer_leaves_it_on(self):
        r = srcip.check(10, clash=self.clash, sleep=self.sleep, clock=lambda: self.t)
        self.assertEqual(r["verdict"], "preserved")
        self.assertFalse(self.on)
        self.assertEqual([x for x in os.listdir(core.P.run) if "srcip" in x], [])

    def test_the_command_too(self):
        class Args:
            action, wait = "check", 0.2
        said = []
        self.patch(core, "clash", lambda path: self.clash(path))
        self.patch(srcip, "_rules", lambda: [])
        self.patch(cli.sys, "stdout", open(os.devnull, "w"))
        self.addCleanup(cli.sys.stdout.close)
        self.patch(time, "sleep", lambda n: said.append((srcip.maint(), self.on)[1]))
        t = iter(range(10 ** 6))
        self.patch(time, "time", lambda start=time.time(): start + next(t) * 0.05)
        cli.cmd_srcip(Args)
        self.assertTrue(said and all(said))
        self.assertFalse(self.on)

    def test_a_killed_check_is_cleaned_up_after(self):
        srcip.hold(20)
        self.on = True
        srcip.maint()
        self.assertTrue(self.on)
        srcip.hold(-60)  # its time is over
        srcip.maint()
        self.assertFalse(self.on)


class Guard(Root):
    """Our own DNS checks reach the core on 127.0.0.1; anything else only through the redirect."""

    def setUp(self):
        super().setUp()
        core.write_atomic(core.P.config, '{"version": 2, "entries": [{"id": "main", "port": 51821}], "sections": []}')
        core.write_atomic(core.P.run_config, json.dumps({"inbounds": [{"type": "direct", "tag": "dns-in", "listen_port": 5399}]}))
        from unikop import sidecar
        self.chains, self.edits = {"INPUT": []}, []
        self.patch(core.shutil, "which", lambda tool: "/sbin/" + tool if tool == "iptables" else None)
        self.patch(core, "ns_core", lambda name=None: False)
        self.patch(core, "ensure_first_jump", lambda *a, **k: False)
        self.patch(sidecar, "main_firewall", lambda ports, on=True: None)
        self.patch(core, "run", self.run_)

    def run_(self, *args, check=True, timeout=None):
        op, chain, rest = args[2], args[3], list(args[4:])
        rules = self.chains.get(chain)
        if op == "-N":
            self.chains[chain] = []
        elif op == "-I":
            self.edits.append(args)
            rules.insert(int(rest[0]) - 1, rest[1:])
        elif op == "-D":
            self.edits.append(args)
            del rules[int(rest[0]) - 1]

        class R:
            returncode = 0 if op != "-S" or rules is not None else 1
            stdout = "".join("-A %s %s\n" % (chain, " ".join(r)) for r in rules or []) if op == "-S" else ""
        return R

    def verdict(self, iface, proto, dport, ctstate):
        """ACCEPT or DROP of the guard chain for a packet, "pass" when no rule takes it."""
        for r in self.chains[core.GUARD_CHAIN]:
            i, neg, ok = 0, False, True
            while i < len(r):
                if r[i] == "!":
                    neg, i = True, i + 1
                    continue
                key, val = r[i], r[i + 1]
                i += 2
                if key == "-m":
                    continue
                if key == "-j":
                    if ok:
                        return val
                    break
                hit = {"-i": lambda: iface == val, "-p": lambda: proto == val, "--dport": lambda: str(dport) == val,
                       "--ctstate": lambda: ctstate in val.split(","), "-s": lambda: False}[key]()
                ok, neg = ok and hit != neg, False
        return "pass"

    def test_who_reaches_the_dns_port(self):
        core.guard()
        for proto in ("udp", "tcp"):
            self.assertEqual(self.verdict("lo", proto, 5399, "NEW"), "pass", proto)
            self.assertEqual(self.verdict("lo", proto, 5399, "ESTABLISHED"), "pass", proto)
            for iface in ("br0", "eth4", "wgclt1"):
                self.assertEqual(self.verdict(iface, proto, 5399, "NEW"), "DROP", (iface, proto))
                self.assertEqual(self.verdict(iface, proto, 5399, "ESTABLISHED"), "DROP", (iface, proto))
            self.assertEqual(self.verdict("br0", proto, 5399, "DNAT"), "pass", proto)  # our redirect of port 53
        self.assertEqual(self.verdict("br0", "udp", 51821, "NEW"), "DROP")
        n = len(self.edits)
        core.guard()
        self.assertEqual(len(self.edits), n)  # written as `iptables -S` prints it: the timer finds nothing to change

    def test_the_rules_of_the_version_before_are_replaced(self):
        old = "-p udp -m udp --dport 5399 -m conntrack ! --ctstate DNAT -j DROP".split()
        self.chains[core.GUARD_CHAIN] = [old]
        core.guard()
        self.assertNotIn(old, self.chains[core.GUARD_CHAIN])
        self.assertEqual(self.verdict("lo", "udp", 5399, "NEW"), "pass")
        self.assertEqual(self.verdict("br0", "udp", 5399, "NEW"), "DROP")


class LocalList(Root):
    CFG = {"version": 3, "settings": {"dns_devices": ["192.168.1.0/24"], "update_interval": "6h"},
           "sections": [{"name": "A", "rule_sets": [{"url": "/data/lists/mine.lst"}]}]}

    def setUp(self):
        super().setUp()
        self.src = os.path.join(self.tmp.name, "mine.lst")
        self.reads = 0
        self.edit(b"a.example\n")
        self.patch(core, "read_local", self.read)
        real = core._local_changed if hasattr(core, "_local_changed") else None
        if real:
            self.patch(core, "_local_changed", lambda path, since: real(self.src, since))
            self.patch(core, "LOCAL_SETTLE", 0)
        self.cfg = normalize(self.CFG)

    def edit(self, body):
        with open(self.src, "wb") as f:
            f.write(body)

    def read(self, path, limit):
        self.reads += 1
        with open(self.src, "rb") as f:
            return f.read()

    def refresh(self, **kw):
        """A tick of the timer: {the list and its copy: (inode, time, contents)}."""
        files, warnings, _ = core.refresh_rule_sets(self.cfg, **kw)
        self.assertEqual(warnings, [])
        out = {}
        for tag, path in files.items():
            with open(path) as f:
                out[tag] = (os.stat(path).st_ino, os.stat(path).st_mtime_ns, f.read())
        self.assertEqual(len(out), 2)
        return out

    def settle(self):
        """The timer comes 30 s later: here, once the file system's clock has moved on from the edit."""
        time.sleep(0.05)
        self.refresh()
        time.sleep(0.05)

    def test_untouched_it_is_not_written_again(self):
        self.settle()
        before, n = self.refresh(), self.reads
        self.assertEqual(self.refresh(), before)
        self.assertEqual(self.reads, n)
        # an edit is still seen at the next tick, whatever the interval
        self.edit(b"a.example\nb.example\n")
        self.assertTrue(all("b.example" in body for _, _, body in self.refresh().values()))
        # «Обновить сейчас» reads it anyway
        n = self.reads
        self.refresh(force=True)
        self.assertEqual(self.reads, n + 1)

    def test_read_again_at_the_interval_and_when_the_clock_went_back(self):
        self.settle()
        path = core.refresh_rule_sets(self.cfg)[0]
        path = next(p for t, p in path.items() if not p.endswith(core.DNS_TWIN_EXT))
        n = self.reads
        # _local_changed knows nothing of a folder swapped for another: the interval catches it
        self.patch(core, "_local_changed", lambda p, since: False)
        for age, reads in ((3600, 0), (7 * 3600, 1), (-3600, 2)):
            os.utime(path, (time.time() - age, time.time() - age))
            core.refresh_rule_sets(self.cfg)
            self.assertEqual(self.reads - n, reads, age)

    def test_edited_while_it_was_being_read(self):
        """An edit between the reading and the writing: the list on the router is newer, our copy older."""
        core.LOCAL_SETTLE = 60  # as it is
        path = next(p for p in core.refresh_rule_sets(self.cfg)[0].values() if not p.endswith(core.DNS_TWIN_EXT))
        self.edit(b"late.example\n")
        core.write_atomic(path, "{}")  # what a reading before the edit would have left, written after it
        self.assertTrue(core._local_changed(self.src, os.path.getmtime(path)))

    def swappable(self):
        """The list as the core really finds it, in a folder of its own."""
        folder = os.path.join(self.tmp.name, "lists")
        os.mkdir(folder)
        self.src = os.path.join(folder, "mine.lst")
        self.edit(b"one.example\n")
        real = getattr(core, "_local_source", None)
        if real:
            self.patch(core, "_local_source", lambda path: real(self.src))
        self.settle()
        return folder

    def said(self):
        return core.lists_status(self.cfg)["items"][0]["error"]

    def test_a_folder_moved_away_and_back(self):
        folder = self.swappable()
        os.rename(folder, folder + ".old")
        core.refresh_rule_sets(self.cfg)
        self.assertTrue(self.said())
        os.rename(folder + ".old", folder)
        time.sleep(0.05)
        self.refresh()
        self.assertIsNone(self.said())
        n = self.reads
        self.refresh()
        self.assertEqual(self.reads, n)

    def test_a_folder_swapped_for_another(self):
        folder = self.swappable()
        os.mkdir(folder + ".new")
        with open(os.path.join(folder + ".new", "mine.lst"), "wb") as f:
            f.write(b"two.example\n")
        time.sleep(0.05)
        self.refresh(force=True)  # our copy is newer than the prepared file
        time.sleep(0.05)
        os.rename(folder, folder + ".old")
        os.rename(folder + ".new", folder)
        self.assertTrue(all("two.example" in body for _, _, body in self.refresh().values()))

    def test_a_broken_list_is_not_read_at_every_tick(self):
        self.swappable()
        self.edit(b"not a domain!\n")
        core.refresh_rule_sets(self.cfg)
        time.sleep(0.05)
        path = next(p for p in core.refresh_rule_sets(self.cfg)[0].values() if not p.endswith(core.DNS_TWIN_EXT))
        os.utime(path)  # our copy, newer than the broken file
        n = self.reads
        core.refresh_rule_sets(self.cfg)
        self.assertEqual(self.reads, n)
        self.assertTrue(self.said())

    def test_the_log_of_the_version_before(self):
        self.swappable()
        key = core.lists_status(self.cfg)["items"][0]["key"]
        for old in ('{"%s": {"at": 5, "error": "No such file"}}' % key, '{"%s": 5}' % key, "[]", "{"):
            with open(core._rs_log_path(), "w") as f:
                f.write(old)
            self.refresh()
            self.assertIsNone(self.said())

    def test_a_list_that_went_away_is_said_every_time(self):
        self.refresh()
        os.unlink(self.src)
        for _ in range(2):
            files, warnings, _ = core.refresh_rule_sets(self.cfg)
            self.assertEqual((len(files), len(warnings)), (2, 1))


if __name__ == "__main__":
    unittest.main()
