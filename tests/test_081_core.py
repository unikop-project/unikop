"""0.8.1: downloads that break off or never begin, a power cut, a clock that is wrong, the way back after «Применить»."""
import base64
import contextlib
import email.message
import http.server
import io
import json
import os
import socket
import subprocess
import threading
import time
import unittest
import urllib.error
import urllib.request
import urllib.response
import zlib
from unittest import mock

from tests import test_071_platform
from tests.test_071_core import A, Checked, Router, config, link
from unikop import applycheck, catalog, cli, core, diag, i18n, system
from unikop.generator import rule_set_key

SRS = b"SRS\x03" + zlib.compress(os.urandom(50000))
ONE, TWO, ELSE = "https://lists.example/one.srs", "https://lists.example/two.srs", "https://other.example/three.srs"
SILENT = urllib.error.URLError(socket.timeout("timed out"))
WIREGUARD = {"type": "wireguard", "name": "WG", "conf": "[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = 203.0.113.9:51820\nAllowedIPs = 0.0.0.0/0\n"
             % ((base64.b64encode(b"k" * 32).decode(),) * 2)}


def lists(*urls, action="block", settings=None, url=A):
    """A section through a server and one with rule sets."""
    cfg = config(url, settings=settings)
    cfg["sections"].append({"name": "Lists", "action": action, "destinations": "own.example", "rule_sets": [{"url": u} for u in urls]})
    return cfg


def alone(base):
    """A class of another file to build on, without its tests."""
    return type(base.__name__, (base,), {name: None for name in dir(base) if name.startswith("test_")})


def key(url):
    return rule_set_key(url, False)


class Web(Router):
    """Lists come from self.lists: a body, or what goes wrong; every request takes self.takes seconds."""

    def setUp(self):
        super().setUp()
        self.lists, self.got, self.takes, self.clock = {}, [], 0, [1000.0]
        self.patch((core, "_open", self.open), (core.time, "monotonic", lambda: self.clock[0]))

    def open(self, req, timeout, via_proxy=False, opener=None):
        if via_proxy and self.state != "active":
            raise core.NotYet("ядро не запущено")
        self.got.append(req.full_url)
        body = self.lists.get(req.full_url, SILENT)
        self.clock[0] += min(self.takes, timeout)
        if isinstance(body, Exception):
            raise body
        return contextlib.closing(io.BytesIO(body))

    def asked_for(self, fn, *args, **kw):
        n = len(self.got)
        fn(*args, **kw)
        return self.got[n:]

    def sets(self):
        with open(core.P.run_config) as f:
            return {r["tag"] for r in json.load(f)["route"].get("rule_set") or []}

    def file(self, url):
        return os.path.join(core.P.root, "rulesets", key(url) + ".srs")

    def old(self, *urls, hours=25):
        for u in urls:
            os.utime(self.file(u), (time.time() - hours * 3600,) * 2)

    def errors(self):
        return {i["url"]: i["error"] for i in core.lists_status()["items"]}


class Cut(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        said, sent = (int(x) for x in self.path[1:].split("/"))
        self.send_response(200)
        if said:
            self.send_header("Content-Length", str(said))
        self.end_headers()
        self.wfile.write(b"x" * sent)


class BrokenOff(unittest.TestCase):
    def test_half_a_file_is_not_a_file(self):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Cut)
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        def fetch(said, sent, limit=300000):
            req = urllib.request.Request("http://127.0.0.1:%d/%d/%d" % (srv.server_address[1], said, sent))
            return len(core.fetch_bytes(req, limit, 5, 5))
        with self.assertRaises(ValueError) as ctx:
            fetch(200000, 70000)
        self.assertIn("оборвалась", str(ctx.exception))
        self.assertEqual(fetch(200000, 200000), 200000)
        self.assertEqual(fetch(0, 70000), 70000)  # a server that does not say the length
        self.assertEqual(fetch(200000, 200000, limit=1000), 1001)  # over the limit: the caller says so

    def test_what_the_core_would_not_start_with(self):
        self.assertEqual(core.convert_rule_set(SRS, True), (SRS, "srs"))
        for body in (SRS[:-1], SRS[:30000], SRS[:4], b"SRS\x03DATA", b'{"message": "rate limit exceeded"}',
                     b'{"version": "3", "rules": []}', b'{"version": 3, "rules": {"a": 1}}'):
            for with_ips in (True, False):
                with self.assertRaises(ValueError):
                    core.convert_rule_set(body, with_ips)
        good = b'{"version": 3, "rules": [{"domain": ["a.example"]}]}'
        self.assertEqual(json.loads(core.convert_rule_set(good, False)[0]), json.loads(good))
        for empty in (b'{"version": 3, "rules": null}', b'{"version": 3, "rules": []}'):  # the core takes both
            self.assertEqual(json.loads(core.convert_rule_set(empty, False)[0])["rules"], [])


class StoredList(Web):
    def test_a_bad_download_keeps_the_good_file(self):
        self.lists[ONE] = SRS
        self.save(lists(ONE))
        for bad in (SRS[:20000], b'{"message": "rate limit exceeded"}'):
            self.lists[ONE] = bad
            self.old(ONE)
            self.assertIn("не обновлён (используется прежний)", self.maint())
            with open(self.file(ONE), "rb") as f:
                self.assertEqual(f.read(), SRS)
            self.assertFalse(os.path.exists(self.file(ONE)[:-4] + ".json"))
            os.unlink(core._retry_path())

    def test_a_stub_does_not_keep_the_core_down(self):
        """Left by the version before: the core restarts in a circle and the lists come only through the core."""
        self.lists[ONE] = SRS
        self.save(lists(ONE))
        self.save(lists(ONE, settings={"lists_via_section": "V"}))
        for stub in (SRS[:20000], b""):
            with open(self.file(ONE), "wb") as f:
                f.write(stub)
            self.state, n = "activating", self.restarted
            self.maint()
            self.assertEqual((self.restarted, self.sets()), (n + 1, set()))
            self.state = "active"  # with the core comes the way to the list, and the list
            self.maint()
            self.assertEqual((self.restarted, self.sets()), (n + 2, {key(ONE)}))
            with open(self.file(ONE), "rb") as f:
                self.assertEqual(f.read(), SRS)
            self.assertEqual((self.maint(), self.restarted), ("", n + 2))

    def test_a_stub_is_downloaded_again_by_an_apply(self):
        self.lists[ONE] = SRS
        self.save(lists(ONE))
        with open(self.file(ONE), "wb") as f:
            f.write(SRS[:20000])
        self.assertEqual(self.asked_for(self.maint), [])  # the core runs with the whole one: at the next apply
        self.assertEqual(self.asked_for(self.save, lists(ONE, settings={"log_level": "info"})), [ONE])
        self.assertFalse(core._unreadable(self.file(ONE)))


class SilentServer(Web):
    def setUp(self):
        super().setUp()
        self.takes = 1
        self.lists = {ONE: SRS, TWO: SRS, ELSE: SRS}
        self.save(lists(ONE, TWO, ELSE))
        self.old(ONE, TWO, ELSE)
        self.old(TWO, hours=26)
        self.takes = 100  # until the request is given up

    def test_the_timer_asks_it_once(self):
        self.lists.update({ONE: SILENT, TWO: SILENT})
        self.lists[ELSE] = SRS
        began = self.clock[0]
        self.assertEqual(self.asked_for(self.maint), [TWO])  # the oldest one
        self.assertLessEqual(self.clock[0] - began, 25)
        self.assertEqual({u: bool(e) for u, e in self.errors().items()}, {ONE: False, TWO: True, ELSE: False})
        # remembered: the next ticks go past it to the rest
        self.takes = 1
        self.assertEqual([self.asked_for(self.maint), self.asked_for(self.maint)], [[ELSE], []])
        self.assertGreater({i["url"]: i["next_at"] for i in core.lists_status()["items"]}[ONE], time.time() + 200)
        # and it is asked again once the pause is over
        self.lists.update({ONE: SRS, TWO: SRS})
        state = core._retry_state()
        with open(core._retry_path(), "w") as f:
            json.dump({k: dict(v, at=v["at"] - 301) for k, v in state.items()}, f)
        self.assertEqual(self.asked_for(self.maint), [TWO, ONE])
        self.assertEqual((core._retry_state(), any(self.errors().values())), ({}, False))

    def test_the_time_of_a_tick(self):
        self.takes = 9  # slow, but it answers
        self.assertEqual(self.asked_for(self.maint), [TWO, ONE])
        self.assertEqual(self.asked_for(self.maint), [ELSE])
        self.assertFalse(any(self.errors().values()))

    def test_one_address_that_hangs_does_not_hold_the_others(self):
        self.lists[TWO] = socket.timeout("timed out")  # connected, and then nothing
        self.assertEqual(self.asked_for(self.maint), [TWO])
        self.takes = 1
        self.assertEqual(self.asked_for(self.maint), [ONE, ELSE])

    def test_an_error_page_is_an_answer(self):
        self.takes = 1
        self.lists[TWO] = urllib.error.HTTPError(TWO, 404, "x", {}, None)
        self.assertEqual(sorted(self.asked_for(self.maint)), [ONE, TWO, ELSE])

    def test_through_a_section_it_is_another_way(self):
        self.lists.update({ONE: SILENT, TWO: SILENT})
        self.maint()
        self.assertGreater(core._paused("x", ONE), 0)
        self.assertEqual(core._paused("x", ONE, via_proxy=True), 0)

    def test_update_now_says_what_was_not_updated(self):
        self.lists.update({ONE: SILENT, TWO: SILENT, ELSE: SILENT})
        n, began = len(self.got), self.clock[0]
        said = core.update_lists(log=lambda *_: None)["warnings"]
        self.assertEqual((self.got[n:], len(said)), ([TWO, ELSE], 3))
        self.assertLessEqual(self.clock[0] - began, 60)  # nginx: 120
        self.assertTrue(all(self.errors().values()))

    def test_an_apply_stays_far_from_the_timeout_of_nginx(self):
        many = ["https://h%d.example/x.srs" % i for i in range(9)]
        began = self.clock[0]
        self.save(lists(ONE, TWO, ELSE, *many, action="bypass"))
        self.assertLessEqual(self.clock[0] - began, 60)  # nginx: 120
        self.assertTrue(self.restarted)

    def test_subscriptions_share_the_time(self):
        """The real fetch_subscription: a server that is not there takes its part, and is not asked twice."""
        subs = [{"type": "subscription", "name": n, "url": "https://dead.example/" + n} for n in "PQ"]
        cfg = config(servers=subs, sections=[{"name": "V", "action": "connection", "destinations": "example.com",
                                              "connections": [{"type": "server", "name": n} for n in "PQ"]}])
        self.patches[[p.attribute for p in self.patches].index("fetch_subscription")].stop()
        core.write_atomic(core.applied_path(), json.dumps(core.validate(cfg)[0]))
        self.assertEqual(self.asked_for(self.maint), ["https://dead.example/P"])
        self.assertEqual(self.asked_for(self.maint), [])
        info = core.subscription_info(core.applied_config())
        self.assertEqual([bool(info[":servers/" + n].get("error")) for n in "PQ"], [True, False])


class SentOn(Web):
    """github.com/…/raw/… sends the download on to raw.githubusercontent.com, and that one is closed."""
    OPEN = staticmethod(core._open)

    def setUp(self):
        super().setUp()
        test = self

        class Stops(io.BytesIO):
            def read1(self, n=-1):
                raise test.dead

        class Https(urllib.request.HTTPSHandler):
            def https_open(self, req):
                test.got.append(req.full_url)
                test.clock[0] += 1
                if "dead.example" in req.full_url and not test.half:
                    raise test.dead
                headers = email.message.Message()
                if "dead.example" in req.full_url and test.half:  # it answers, and stops half-way
                    r = urllib.response.addinfourl(Stops(), headers, req.full_url, 200)
                    r.msg = ""
                    return r
                if req.full_url == ONE:
                    headers["Location"] = "https://dead.example/one.srs"
                r = urllib.response.addinfourl(io.BytesIO(SRS), headers, req.full_url, 302 if req.full_url == ONE else 200)
                r.msg = ""
                return r
        self.patch((core, "_open", self.OPEN), (core, "_ShortConnect", Https))

    def test_the_others_of_the_first_server_go_on(self):
        for self.dead, self.half in ((urllib.error.URLError("refused"), False),  # not reached; reached, and then nothing
                                     (socket.timeout("timed out"), False), (socket.timeout("timed out"), True)):
            self.save(config())
            self.got.clear()
            cfg = lists(ONE, TWO, action="bypass")
            self.save(cfg)
            self.assertTrue(os.path.exists(self.file(TWO)))
            self.assertEqual(self.got[-1], TWO)
            self.assertGreater(core._paused("rs:" + key(ONE), ONE), 0)  # the address has a pause of its own
            self.assertEqual(core._paused("x", TWO), 0)                 # the server has none
            os.unlink(self.file(TWO))
            os.unlink(core._retry_path())


class BigList(Web):
    """Over a slow line: data comes all the time."""

    def body(self, seconds):
        test, left = self, [seconds]

        class Slow(io.BytesIO):
            def read1(self, n=-1):
                test.clock[0] += 1
                left[0] -= 1
                return (SRS if left[0] == 0 else b"") if left[0] <= 0 else b"x"
        return Slow()

    def fetch(self, seconds, budget, whole):
        with mock.patch.object(core, "_open", lambda *a: contextlib.closing(self.body(seconds))), core.download_time(budget, whole):
            return core._download(urllib.request.Request(ONE), 1 << 20, 30, 120)

    def test_the_timer_lets_it_finish_an_apply_does_not(self):
        self.assertTrue(self.fetch(100, core.TIMER_DOWNLOADS, False))
        with self.assertRaisesRegex(core.Skipped, "за минуту"):
            self.fetch(100, core.APPLY_DOWNLOADS, True)
        self.assertTrue(self.fetch(40, core.APPLY_DOWNLOADS, True))
        self.assertEqual(core._retry_state(), {})


class Connect(unittest.TestCase):
    def test_every_address_gets_a_little(self):
        clock, given = [0.0], []

        def connect(addr, timeout, source=None):
            given.append((addr[0], timeout))
            if addr[0] == works:
                return mock.Mock()
            clock[0] += timeout
            raise socket.timeout("timed out")
        ips = ["203.0.113.%d" % i for i in range(1, 9)]
        with mock.patch.object(socket, "getaddrinfo", lambda *a: [(2, 1, 6, "", (ip, 443)) for ip in ips]), \
                mock.patch.object(socket, "create_connection", connect), mock.patch.object(core.time, "monotonic", lambda: clock[0]):
            works = ips[2]
            core._connect(("raw.example", 443), 20).settimeout.assert_called_with(20)
            self.assertEqual((given, clock[0]), ([(ip, core.CONNECT_TIMEOUT) for ip in ips[:3]], 12))
            works, clock[0] = None, 0
            with self.assertRaises(socket.timeout):
                core._connect(("raw.example", 443), 20)
            self.assertEqual(clock[0], 20)

    def test_downloads_use_it(self):
        seen = []
        with mock.patch.object(core, "_connect", lambda *a: seen.append(a) or (_ for _ in ()).throw(socket.timeout("timed out"))), \
                mock.patch.dict(os.environ, {k: "" for k in os.environ if k.lower().endswith("_proxy")}):
            with self.assertRaises(urllib.error.URLError):
                core._open(urllib.request.Request("https://raw.example/x"), 7)
        self.assertEqual(seen[0][:2], (("raw.example", 443), 7))


class NeverDownloaded(Web):
    """A «Блокировать» section whose list was not there at the first start: the core runs without it."""

    def setUp(self):
        super().setUp()
        self.state = "inactive"
        self.assertTrue(self.save(lists(ONE))["warnings"])
        self.state = "active"

    def test_the_timer_goes_on(self):
        self.web[A] = link("new.example")
        self.age()
        self.assertNotIn("ERR", self.maint())
        self.assertEqual(self.runs(), ["new.example"])

    def test_edits_go_through(self):
        self.save(lists(ONE, settings={"log_level": "info"}))
        self.save(lists(ONE, settings={"lists_via_section": "V"}))
        self.lists[ONE] = SRS  # and once it is there, it is not let go of
        core.update_lists(log=lambda *_: None)
        self.assertEqual(self.sets(), {key(ONE)})
        os.unlink(self.file(ONE))
        self.lists[ONE] = SILENT
        with self.assertRaises(core.UnikopError):
            self.save(lists(ONE))

    def test_a_block_that_would_be_new_is_refused(self):
        for cfg in (lists(ONE, TWO), lists(TWO)):
            with self.assertRaises(core.UnikopError):
                self.save(cfg)
        self.save(lists(ONE, action="bypass"))
        with self.assertRaises(core.UnikopError):  # it is this apply that makes a block of it
            self.save(lists(ONE))


class AskedAgain(Web):
    def setUp(self):
        super().setUp()
        self.save(config())

    def refused(self, cfg):
        with self.assertRaises(core.UnikopError) as ctx:
            self.save(cfg)
        self.assertIn("не скачан", str(ctx.exception))

    def test_a_press_asks_for_the_list_it_is_refused_for(self):
        self.assertEqual([self.asked_for(self.refused, lists(ONE, TWO)) for _ in range(2)], [[ONE], [ONE]])
        self.lists.update({ONE: SRS, TWO: SRS})
        self.assertEqual(self.asked_for(self.save, lists(ONE, TWO)), [ONE, TWO])

    def test_the_refusal_names_the_list_and_why(self):
        with self.assertRaises(core.UnikopError) as ctx:
            self.save(lists(ONE, TWO))
        self.assertIn("one.srs: сервер не ответил вовремя", str(ctx.exception))
        self.assertTrue(all(core._rs_log()[key(u)]["error"] for u in (ONE, TWO)))
        # it comes all the time, but is too big for the minute the panel waits
        too_long = core.Skipped("не успевает скачаться")
        with mock.patch.object(core, "_download", side_effect=too_long), self.assertRaises(core.UnikopError) as ctx:
            self.save(lists(ONE))
        self.assertIn("one.srs: не успевает скачаться", str(ctx.exception))
        for what, said in ((SILENT, "сервер не ответил вовремя"), (urllib.error.HTTPError(ONE, 404, "Not Found", {}, None), "сервер ответил 404"),
                           (urllib.error.HTTPError(ONE, 302, "редирект отклонён", {}, None), "редирект отклонён")):
            self.lists[ONE] = what
            with self.assertRaises(core.UnikopError) as ctx:
                self.save(lists(ONE))
            self.assertTrue(str(ctx.exception).endswith(said), str(ctx.exception))
            self.assertNotIn("urlopen", self.errors().get(ONE) or "")

    def test_a_list_too_big_for_the_panels_minute(self):
        """What the README says to do."""
        size = len(SRS) // 89

        def slow(req, *_):
            self.got.append(req.full_url)
            parts = [SRS[i:i + size] for i in range(0, len(SRS), size)]

            def read1(n=-1):
                self.clock[0] += 1
                return parts.pop(0) if parts else b""
            return contextlib.closing(mock.Mock(spec=["read", "read1", "close"], read1=read1))
        ssh = mock.Mock(refresh=False, dry_run=False)
        with mock.patch.object(core, "_open", slow), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for _ in range(2):
                with self.assertRaisesRegex(core.UnikopError, "one.srs: не успевает скачаться за минуту"):
                    self.save(lists(ONE))
            self.save(lists(ONE, action="bypass"))  # a new one: into a «Напрямую» section, and the timer has the time
            self.assertFalse(os.path.exists(self.file(ONE)))
            self.maint()
            self.assertTrue(os.path.exists(self.file(ONE)))
            self.save(lists(ONE))
            self.assertEqual(self.sets(), {key(ONE)})
            self.old(ONE, hours=2)  # one that is there: «Обновить сейчас» has no time for it either
            core.update_lists(log=lambda *_: None)
            self.assertIn("не успевает", self.errors()[ONE])
            ssh.refresh = True
            self.assertEqual(self.asked_for(cli.cmd_apply, ssh), [ONE])
            self.assertIsNone(self.errors()[ONE])

    def test_that_list_goes_first(self):
        cfg = lists(ELSE, action="bypass")
        cfg["sections"].append(dict(lists(ONE)["sections"][1], name="Block"))
        self.lists[ONE] = SRS
        self.assertEqual(self.asked_for(self.save, cfg), [ONE, ELSE])

    def test_not_for_one_it_goes_through_without(self):
        """GitHub blocked for good: no «Применить» pays for it each time."""
        self.assertEqual([self.asked_for(self.save, lists(ONE, TWO, action="bypass", settings={"log_level": level}))
                          for level in ("info", "warn")], [[ONE], []])
        state = core._retry_state()  # silent for days, last asked six minutes ago
        with open(core._retry_path(), "w") as f:
            json.dump({k: {"at": v["at"] - 360, "n": 9} for k, v in state.items()}, f)
        self.assertEqual(self.asked_for(self.maint), [])
        self.assertEqual(self.asked_for(self.save, lists(ONE, TWO, action="bypass")), [TWO])


class BadAddress(Web):
    def test_it_stops_nothing_else(self):
        """The model takes an address the parser does not."""
        bad = "https://[bad/x"
        self.save(lists(bad, action="bypass"))
        self.web[A] = link("new.example")
        self.age()
        self.assertNotIn("ERR", self.maint())
        self.assertEqual((self.runs(), core.lists_status()["items"][0]["url"]), (["new.example"], bad))


class PowerCut(Router):
    def test_the_pauses_file_is_empty(self):
        self.save(config())
        open(core._retry_path(), "w").close()
        self.web[A] = link("new.example")
        self.age()
        self.assertNotIn("ERR", self.maint())
        self.assertEqual(self.runs(), ["new.example"])
        for text in ("", "[]", '{"x": 1}'):
            with open(core._retry_path(), "w") as f:
                f.write(text)
            self.assertEqual(core._retry_wait("x"), 0)

    def test_a_new_file_is_on_the_disk_before_its_name(self):
        did = []
        real = os.replace
        path = os.path.join(core.P.root, "new.json")
        with mock.patch.object(os, "fsync", lambda fd: did.append("sync")), \
                mock.patch.object(os, "replace", lambda a, b: did.append("name") or real(a, b)):
            core.write_atomic(path, "one")
            core.write_atomic(path, "two")  # the file system sees to it by itself, and the timer writes a lot
        self.assertEqual(did, ["sync", "name", "name"])

    def test_an_empty_core_is_installed_again(self):
        core.write_atomic(core.core_path("sing-box"), "", 0o755)
        real, installed = subprocess.run, []
        self.patch((core, "run", lambda *a, **k: mock.Mock(returncode=real(list(a)[:2], capture_output=True).returncode, stdout="")
                    if a[0].startswith(core.P.bin) else mock.Mock(returncode=0, stdout="")),
                   (core, "install_core", lambda name, **k: installed.append(name)))
        self.save(config())
        self.assertIsNone(core.installed_version("sing-box"))
        core.use_core("sing-box", log=lambda *_: None)
        self.assertEqual(installed, ["sing-box"])

    def test_a_first_install_begins_again(self):
        core.set_root(os.path.join(self.tmp.name, "first"))
        os.makedirs(core.P.root)
        for path in (core.P.config, core.P.keys, core.P.secret):
            open(path, "w").close()
        core.init(log=lambda *_: None)
        self.assertEqual([e["id"] for e in core.load_config()["entries"]], ["main"])
        self.assertTrue(core.read_json(core.P.keys)["main"] and core.clash_secret())
        # later on an empty config.json is not taken for a new install: there is a copy of the one before
        with open(core.P.config + ".prev", "w") as f:
            f.write("{}")
        open(core.P.config, "w").close()
        with self.assertRaises(core.UnikopError):
            core.init(log=lambda *_: None)


class Fsync(alone(test_071_platform.CoreUpdate)):
    def test_the_core_is_on_the_disk_before_its_name(self):
        did = []
        with mock.patch.object(os, "fsync", lambda fd: did.append(os.readlink("/proc/self/fd/%d" % fd))):
            self.ensure()
        self.assertEqual(did, [core.core_path("extended") + ".new"])


class WrongClock(Router):
    def setUp(self):
        super().setUp()
        self.now = time.time()
        self.patch((core.time, "time", lambda: self.now))
        self.save(config())

    def test_the_snapshot_just_taken_stays(self):
        for i in range(12):
            self.now += 60
            self.save(config(settings={"log_level": ("info", "warn")[i % 2]}))
        self.now -= 86400
        sid = self.save(config(settings={"log_level": "error"}))["snapshot"]
        self.assertEqual(core.list_snapshot_ids()[0], sid)
        self.assertEqual(core.snapshot(sid)["settings"]["log_level"], "warn")
        self.assertEqual(core.snapshots()[0]["at"], int(self.now))
        self.assertEqual(len(core.list_snapshot_ids()), core.SNAPSHOTS_KEEP)

    def test_a_failure_noted_ahead_of_time(self):
        self.now += 30 * 86400
        core._retry_note("x", True)
        self.assertGreater(core._retry_wait("x"), 0)
        self.now -= 30 * 86400
        self.assertEqual(core._retry_wait("x"), 0)

    def test_files_from_the_future(self):
        self.age(-48)
        self.asked.clear()
        core.refresh_subscriptions(core.applied_config())
        self.assertEqual(self.asked, [A])
        cfg = core.validate(lists(ONE))[0]
        got = []
        fetch = lambda url: got.append(url) or SRS  # noqa: E731
        path = core.refresh_rule_sets(cfg, fetch=fetch)[0][key(ONE)]
        os.utime(path, (self.now + 86400,) * 2)
        core.refresh_rule_sets(cfg, fetch=fetch)
        self.assertEqual(got, [ONE, ONE])


class DeadDns(Checked):
    def test_the_timers_own_way_out_is_no_recovery(self):
        after = {"gateway": True, "core": True, "dns": False}
        self.patch((core, "run_dns_port", lambda: 5399), (core, "dns_suspended", lambda: self.suspended), (applycheck, "_dns_ok", lambda: False))
        for self.suspended, dns, state in ((False, False, None), (True, None, None), (False, True, "ok")):
            st = applycheck._write(dict(self.st, state="failed", failed=["dns"], deadline=time.time() + 60))
            got = applycheck.tick(st, probe_fn=lambda: dict(after, dns=dns))
            self.assertEqual(got and got["state"], state, self.suspended)
        # what failed was not the DNS: taking the devices off it says nothing
        st = applycheck._write(dict(self.st, state="failed", failed=["core"], deadline=time.time() + 60))
        self.suspended = True
        self.assertEqual(applycheck.tick(st, probe_fn=lambda: dict(after, dns=None))["state"], "ok")


class English(Checked):
    def setUp(self):
        super().setUp()
        self.addCleanup(i18n.set_language, i18n.language())

    def test_why_the_way_back_failed(self):
        self.failing = 9
        self.patch((core, "restart", mock.Mock(side_effect=core.UnikopError(core.tr(
            "сервис не запустился или перезапускается, смотрите: journalctl -u %s -n 50") % core.SERVICE))))
        for asked_in in ("ru", "en"):
            i18n.set_language(asked_in)
            applycheck._write(dict(self.st, state="failed", failed=["core"], deadline=0))
            self.assertEqual(applycheck.rollback(self.st)["state"], "rollback_failed")
            i18n.set_language("en")
            said = applycheck.shown()["error"]
            self.assertNotRegex(said, "[а-яё]")
            self.assertEqual(said.count("service failed to start"), 2, said)
            i18n.set_language("ru")
            self.assertIn("Прежний восстановлен, но и он не запустился: сервис", applycheck.shown()["error"])

    def test_the_titles_of_the_lists(self):
        for lid, item in catalog.LISTS.items():
            i18n.set_language("ru")
            self.assertTrue(catalog.title(lid).startswith(item["title"]))
            i18n.set_language("en")
            self.assertNotRegex(catalog.title(lid), "[а-яё]")


class AfterUpdate(Router):
    """The core goes on with what the older unikop built, and with nothing changed there was no «Применить» to press."""
    def test_the_panel_offers_an_apply(self):
        self.save(config())
        self.assertIs(core.status()["rebuild"], False)
        sb = core.read_json(core.P.run_config)
        for e in sb["endpoints"]:
            e["address"] = e["address"][-1:]  # 0.8.0
        core.write_atomic(core.P.run_config, json.dumps(sb))
        st = core.status()
        self.assertEqual((st["rebuild"], st["config_changed"]), (True, False))
        self.state = "inactive"
        self.assertIs(core.status()["rebuild"], False)  # its own button is there
        self.state = "active"
        self.save(core.load_config())
        self.assertIs(core.status()["rebuild"], False)
        self.save(config(sections=[{"name": "in-home", "action": "connection", "destinations": "example.com", "connections": [WIREGUARD]}]))
        self.assertIn(["10.9.0.2/32"], [e["address"] for e in core.read_json(core.P.run_config)["endpoints"]])
        self.assertIs(core.status()["rebuild"], False)  # a server of a section with such a name is no entry point
        for odd in ("{", "[]", '{"endpoints": [{"tag": "in-main"}, {"tag": "S/WireGuard", "address": ["10.8.0.2/32"]}, null]}'):
            with open(core.P.run_config, "w") as f:
                f.write(odd)
            self.assertIsInstance(core.rebuild_wanted(), bool, odd)


class Boot(Router):
    def test_edits_nobody_applied_stay_edits(self):
        self.patch((system, "install_units", lambda: None))
        self.save(config())
        self.web["https://b.example/s"] = link("edited.example")
        core.save_config(config("https://b.example/s"))
        self.assertTrue(core.config_pending())
        with contextlib.redirect_stdout(io.StringIO()):
            cli.cmd_boot(None)
        self.assertEqual((self.runs(), core.config_pending()), (["old.example"], True))


class Install(alone(test_071_platform.Install)):
    def test_the_disk_before_the_names(self):
        """`sync` notes what is there at its moment."""
        for sh in self.each():
            with open(os.path.join(self.dir, "fakebin", "sync"), "w") as f:
                f.write('#!/bin/sh\necho "sync: $(cd "%s" && ls -d app* config.json 2>/dev/null | tr "\\n" " ")" >> "%s/calls"\n'
                        % (self.root, self.root))
            os.chmod(f.name, 0o755)
            self.assertEqual(self.install("1.0.0", sh), 0, self.out)
            self.assertEqual(self.install("2.0.0", sh), 0, self.out)
            self.assertEqual([c.rstrip() for c in self.calls if c.startswith("sync")],
                             ["sync: app app.new config.json", "sync: app app.prev config.json"])
            self.assertLess(self.calls.index("app init"), len(self.calls) - 1 - self.calls[::-1].index(
                next(c for c in self.calls[::-1] if c.startswith("sync"))))


class Archive(unittest.TestCase):
    def test_the_rest_of_the_secrets(self):
        servers = [
            {"type": "vless", "encryption": "mlkem768x25519plus.native.0rtt.SECRET", "transport": {
                "type": "ws", "path": "/x", "headers": {"Host": "front.example", "Authorization": "Bearer SECRET", "X-My": ["SECRET"]}}},
            {"type": "ssh", "user": "SECRET", "private_key_passphrase": "SECRET", "host_key": ["ssh-ed25519 SECRET"]},
            {"type": "hysteria", "obfs": "SECRET"}, {"type": "hysteria2", "obfs": {"type": "salamander", "password": "SECRET"}},
            {"type": "http", "headers": {"proxy-authorization": "Basic %s" % base64.b64encode(b"SECRET").decode(), "Cookie": "SECRET"},
             "tls": {"client_key": ["SECRET"], "client_certificate": "SECRET"}}]
        cfg = {"servers": [{"type": "subscription", "name": "P", "url": "https://me:SECRET@sub.example/x"}] +
               [{"type": "outbound", "name": str(i), "outbound": ob} for i, ob in enumerate(servers)], "sections": []}
        for out in (diag.tree({"outbounds": servers}), diag.config(cfg)):
            text = json.dumps(out)
            self.assertNotIn("SECRET", text)
            self.assertNotIn(base64.b64encode(b"SECRET").decode(), text)
            for kept in ("salamander", "/x", "hysteria"):
                self.assertIn(kept, text)
        self.assertIn("front.example", json.dumps(diag.tree(servers)))
        self.assertEqual(diag.mask_url("https://me:SECRET@sub.example/x"), "https://sub.example/…")


if __name__ == "__main__":
    unittest.main()
