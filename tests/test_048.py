"""0.4.8: a mirror and proxy for GitHub's files, Telegram alerts, TLS fragmentation, screenshot mode."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unikop import core, mirror  # noqa: E402


class Root(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved_root, self.saved_fetch = core.P.root, core.fetch_bytes
        core.set_root(os.path.join(self.tmp.name, "root"))
        self.env = {k: os.environ.pop(k) for k in ("UNIKOP_MIRROR", "UNIKOP_PROXY") if k in os.environ}

    def tearDown(self):
        core.set_root(self.saved_root)
        core.fetch_bytes = self.saved_fetch
        os.environ.update(self.env)
        self.tmp.cleanup()


class Mirror(Root):
    def test_settings_are_checked(self):
        self.assertEqual(mirror.save("https://gh-proxy.com", " 192.168.1.10:3128 "),
                         {"mirror": "https://gh-proxy.com/", "proxy": "http://192.168.1.10:3128"})
        for bad in ("http://gh-proxy.com/", "https://u:p@m.example/", "ftp://x/", "https://m.example/?a=1"):
            with self.assertRaises(core.UnikopError, msg=bad):
                mirror.save(mirror=bad)
        for bad in ("http://u:p@h:1", "socks5://h:1080", "http://h", "http://h:1/path"):
            with self.assertRaises(core.UnikopError, msg=bad):
                mirror.save(proxy=bad)
        self.assertEqual(mirror.save("", ""), {"mirror": "", "proxy": ""})
        self.assertFalse(os.path.exists(mirror.path()))  # nothing set: nothing kept

    def test_environment_wins(self):
        mirror.save("https://a.example/", "")
        os.environ["UNIKOP_MIRROR"] = "https://b.example/"
        self.addCleanup(os.environ.pop, "UNIKOP_MIRROR", None)
        self.assertEqual(mirror.get()["mirror"], "https://b.example/")
        # review: saving one value keeps the other from the file, not the shell's unchecked one
        os.environ["UNIKOP_PROXY"] = "socks5://nope:1"
        self.addCleanup(os.environ.pop, "UNIKOP_PROXY", None)
        mirror.save(mirror="https://c.example/")
        with open(mirror.path(), encoding="utf-8") as f:
            self.assertEqual(json.load(f), {"mirror": "https://c.example/", "proxy": ""})

    def test_mirror_only_after_github_and_only_for_github_files(self):
        self.assertEqual(mirror.candidates("https://github.com/o/r/x.tgz"), ["https://github.com/o/r/x.tgz"])
        mirror.save("https://m.example/")
        self.assertEqual(mirror.candidates("https://github.com/o/r/x.tgz"),
                         ["https://github.com/o/r/x.tgz", "https://m.example/https://github.com/o/r/x.tgz"])
        self.assertEqual(mirror.candidates("https://example.com/x"), ["https://example.com/x"])

    def test_the_hash_decides(self):
        good, bad = b"the core", b"something else"
        want = hashlib.sha256(good).hexdigest()
        mirror.save("https://m.example/")
        seen = []

        def fetch(req, limit, timeout, deadline, **kw):
            seen.append(req.full_url)
            if req.full_url.startswith("https://github.com/"):
                raise OSError("blocked")
            return self.answer
        core.fetch_bytes = fetch
        self.answer = good
        self.assertEqual(mirror.fetch_pinned("https://github.com/o/r/c.tgz", 100, 1, 1, want), good)
        self.assertEqual(seen, ["https://github.com/o/r/c.tgz", "https://m.example/https://github.com/o/r/c.tgz"])
        self.answer = bad  # a mirror that hands out another file
        with self.assertRaises(core.UnikopError):
            mirror.fetch_pinned("https://github.com/o/r/c.tgz", 100, 1, 1, want)

    def test_an_oversized_file_never_leaves_unchecked(self):
        mirror.save("https://m.example/")
        core.fetch_bytes = lambda req, *a, **kw: b"x" * 101
        with self.assertRaises(core.UnikopError) as cm:
            mirror.fetch_pinned("https://github.com/o/r/c.tgz", 100, 1, 1, hashlib.sha256(b"x" * 101).hexdigest())
        self.assertIn("МБ", str(cm.exception))

    def test_without_a_mirror_the_error_is_githubs(self):
        def fetch(req, *a, **kw):
            raise OSError("blocked")
        core.fetch_bytes = fetch
        with self.assertRaises(OSError):
            mirror.fetch_pinned("https://github.com/o/r/c.tgz", 100, 1, 1, "0" * 64)

    def test_proxy_goes_to_every_request(self):
        mirror.save(proxy="http://10.0.0.2:3128")
        got = {}

        def fetch(req, limit, timeout, deadline, **kw):
            got.update(kw)
            return b"[]"
        core.fetch_bytes = fetch
        from unikop import update
        update._github("https://api.github.com/x", 10, 1)
        handlers = [h for h in got["opener"].handlers if h.__class__.__name__ == "ProxyHandler"]
        self.assertEqual(handlers[0].proxies, {"http": "http://10.0.0.2:3128", "https": "http://10.0.0.2:3128"})

    def test_core_download_falls_back_to_the_mirror(self):
        name = core.DEFAULT_CORE
        saved = dict(core.CORES[name])
        self.addCleanup(core.CORES.__setitem__, name, saved)
        blob = b"not really a core"
        core.CORES[name] = dict(saved, sha256=hashlib.sha256(blob).hexdigest())
        mirror.save("https://m.example/")
        urls = []

        def fetch(req, limit, timeout, deadline, **kw):
            urls.append(req.full_url)
            if not req.full_url.startswith("https://m.example/"):
                raise OSError("blocked")
            return blob
        core.fetch_bytes = fetch
        with self.assertRaises(Exception):  # past the download and the hash: the blob is no archive
            core.install_core(name, log=lambda *_: None)
        self.assertEqual(urls, [saved["url"], "https://m.example/" + saved["url"]])

    def test_status_shows_the_settings(self):
        mirror.save("https://m.example/", "http://h:8080")
        from unikop import update
        self.assertEqual(json.loads(json.dumps(update._download_info()))["proxy"], "http://h:8080")


class TlsFragment(Root):
    def gen(self, **sec):
        from unikop.generator import generate_all
        from unikop.model import normalize
        cfg = normalize({"version": 3, "sections": [dict({"name": "A", "destinations": "a.example"}, **sec)]})
        rules = generate_all(cfg, core.ensure_keys(cfg), {}, "x")[0]["route"]["rules"]
        return cfg, [r for r in rules if r.get("domain_suffix") == ["a.example"] or r.get("domain") == ["a.example"]
                     or "a.example" in json.dumps(r)][0]

    def test_record_and_tcp(self):
        _, rule = self.gen(action="bypass", tls_fragment="record")
        self.assertEqual((rule["outbound"], rule.get("tls_record_fragment"), rule.get("tls_fragment")), ("direct", True, None))
        _, rule = self.gen(action="bypass", tls_fragment="tcp")
        self.assertEqual((rule.get("tls_record_fragment"), rule.get("tls_fragment")), (None, True))
        _, rule = self.gen(action="bypass")
        self.assertNotIn("tls_fragment", rule)
        self.assertNotIn("tls_record_fragment", rule)

    def test_only_for_direct_and_only_known_values(self):
        from unikop.model import ModelError, normalize
        cfg, rule = self.gen(action="block", tls_fragment="record")  # switched to «Блокировать» later
        self.assertNotIn("tls_fragment", cfg["sections"][0])
        self.assertNotIn("tls_record_fragment", rule)
        with self.assertRaises(ModelError):
            normalize({"version": 3, "sections": [{"name": "A", "action": "bypass", "destinations": "a.example", "tls_fragment": "yes"}]})


class InstallArgs(unittest.TestCase):
    """0.4.8: install.sh checks --mirror/--proxy before downloading anything (review: a value curl takes
    but unikop refuses stopped the install after the old version was gone)."""
    HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def run_args(self, *args, env=None):
        with open(os.path.join(self.HERE, "install.sh"), encoding="utf-8") as f:
            text = f.read()
        head = text[:text.index('ROOT="/data/unikop"')]
        # the script runs from main() (a piped download is read whole first): its start, then the values
        script = head + 'printf "%s|%s|%s|%s" "$UNIKOP_MIRROR" "$UNIKOP_PROXY" "$MIRROR_GIVEN" "$PROXY_GIVEN"\n}\nmain "$@"\n'
        e = {k: v for k, v in os.environ.items() if not k.startswith("UNIKOP_")}
        e.update(env or {})
        r = subprocess.run(["sh", "-c", script, "install.sh", *args], capture_output=True, text=True, env=e)
        return r.returncode, r.stdout

    def test_good_values_pass_and_only_given_ones_are_saved(self):
        self.assertEqual(self.run_args(), (0, "||0|0"))
        self.assertEqual(self.run_args("--mirror", "https://gh-proxy.com"), (0, "https://gh-proxy.com/||1|0"))
        self.assertEqual(self.run_args("--proxy=192.168.1.5:3128"), (0, "|http://192.168.1.5:3128|0|1"))
        self.assertEqual(self.run_args("--proxy", "http://proxy.lan:8080/"), (0, "|http://proxy.lan:8080/|0|1"))
        self.assertEqual(self.run_args("--proxy", "h:65535")[0], 0)
        self.assertEqual(self.run_args("--proxy", "h:0080")[0], 0)  # Python reads it as 80 too
        self.assertEqual(self.run_args(env={"UNIKOP_MIRROR": ""}), (0, "||1|0"))  # an empty value clears it

    def test_values_unikop_would_refuse_stop_at_once(self):
        for args in (["--mirror", "http://gh-proxy.com/"], ["--mirror", "https://u:p@x.com/"], ["--mirror", "https://x.com/?a=1"],
                     ["--mirror", "-K/etc/passwd"], ["--proxy", "socks5://h:1080"], ["--proxy", "http://u:p@h:3128"],
                     ["--proxy", "h"], ["--proxy", "h:"], ["--proxy", "h:80x"], ["--proxy", "http://h:3128/path"],
                     ["--proxy", "h:0"], ["--proxy", "h:000"], ["--proxy", "h:65536"], ["--proxy", "h:99999999999"], ["--mirror"]):
            code, out = self.run_args(*args)
            self.assertEqual(code, 2, (args, out))
            if args != ["--mirror"]:
                from unikop import mirror
                with self.assertRaises(core.UnikopError, msg=args):  # the same verdict as unikop's own
                    (mirror.clean_mirror if args[0] == "--mirror" else mirror.clean_proxy)(args[1])


class Health(Root):
    """0.4.8: what the alerts read: only checks that happened count as «up»."""

    def test_servers_and_dns_after_a_check_and_after_a_wipe(self):
        os.makedirs(core.P.run, exist_ok=True)
        self.assertEqual((core.failover_health(), core.dns_health()), ({}, None))  # nothing checked yet
        core.write_atomic(core.health_path(), json.dumps({
            "fo:ut:A": {"mode": "direct", "fails": 3}, "fo:ut:B": {"mode": "target", "ok": 2},
            "fo:ut:C": {"mode": "target", "fails": 1}, "fb:x": {"ok": {}, "fails": {}}}))
        self.assertEqual(core.failover_health(), {"ut:A": "down", "ut:B": "up"})
        core.write_atomic(core.health_path(), json.dumps(["not", "a", "dict"]))
        self.assertEqual(core.failover_health(), {})  # a broken file does not stop the alerts
        self.assertEqual(core.failover_targets(), set())
        core.write_atomic(core.P.run_config, json.dumps({"outbounds": [{"tag": "fo:ut:A", "type": "selector"}, {"tag": "ut:A"}, {"tag": "direct"}]}))
        self.assertEqual(core.failover_targets(), {"ut:A"})
        core.write_atomic(os.path.join(core.P.run, "dns-health.json"), json.dumps({"oks": 0, "fails": 1}))
        self.assertIsNone(core.dns_health())
        core.write_atomic(os.path.join(core.P.run, "dns-health.json"), json.dumps({"down": True, "oks": 1}))
        self.assertEqual(core.dns_health(), "down")
        core.write_atomic(os.path.join(core.P.run, "dns-health.json"), json.dumps({"down": False, "oks": 2}))
        self.assertEqual(core.dns_health(), "up")


class Telegram(Root):
    TOKEN = "123456789:AAH" + "x" * 32

    def setUp(self):
        Root.setUp(self)  # 0.5.0: test_050 borrows this fixture
        from unikop import notify
        self.n = notify
        self.saved_core = (core.service_state, core.failover_health, core.run_dns_port, core.dns_health,
                           core.applied_revision, core.load_config, core.subscription_info, core.failover_targets,
                           core.service_restarts)
        # down: servers the health check found dead; up: checked and answering; neither: not checked yet
        self.svc, self.down, self.up, self.subs, self.dns = "active", {}, set(), {}, None
        core.service_state = lambda: self.svc
        core.failover_health = lambda: dict({t: "up" for t in self.up}, **{t: "down" for t in self.down})
        self.dns_on = False  # DNS of the devices through the core
        core.run_dns_port = lambda: 53 if self.dns_on else None
        core.dns_health = lambda: self.dns
        # servers the running config watches: those checked, plus self.watched (not checked yet)
        self.watched = set()
        core.failover_targets = lambda: set(self.down) | set(self.up) | self.watched
        self.restarts = None  # 0.5.0: systemd's NRestarts
        core.service_restarts = lambda: self.restarts
        core.applied_revision = lambda: "r"
        core.load_config = lambda: {}
        core.subscription_info = lambda cfg: self.subs
        from unikop import update
        self.saved_cached = update.cached
        update.cached = lambda: None
        self.sent = []
        # no real Bot API in tests: getMe (asked when a token is saved) answers from here
        self.real_call, self.me = self.n._call, None

        def call(method, body=None, s=None, timeout=10, **kw):
            if method == "getMe":
                if self.me is None:
                    raise core.UnikopError("нет связи с Telegram")
                return self.me
            return self.real_call(method, body, s, timeout, **kw)
        self.n._call = call

    def tearDown(self):
        self.n._call = self.real_call
        (core.service_state, core.failover_health, core.run_dns_port, core.dns_health,
         core.applied_revision, core.load_config, core.subscription_info, core.failover_targets,
         core.service_restarts) = self.saved_core
        from unikop import update
        update.cached = self.saved_cached
        Root.tearDown(self)

    def tick(self, now=1_000_000):
        return self.n.tick(now=now, send_fn=lambda text, now, s: self.sent.append(text))

    def test_token_is_checked_and_never_shown(self):
        with self.assertRaises(core.UnikopError):
            self.n.save(token="hunter2")
        info = self.n.save(token=self.TOKEN, chat_id="42", quiet="23-8")
        self.assertNotIn(self.TOKEN, json.dumps(info))
        self.assertEqual((info["bot"], info["chat_id"], info["quiet"]), ("123456789", "42", "23-8"))
        for bad in ({"chat_id": "x y"}, {"quiet": "8-8"}, {"quiet": "25-3"}, {"events": ["nope"]}, {"api": "http://x"}):
            with self.assertRaises(core.UnikopError, msg=bad):
                self.n.save(**bad)
        self.assertEqual(self.n.save(token="")["set"], False)
        self.assertFalse(os.path.exists(self.n.path()))

    def test_another_bot_forgets_the_chat_and_quiet_hours_are_numbers(self):
        # review of 0.4.8: a new bot has never talked to the old chat; «08-8» is «8-8», not a whole-day mute
        self.n.save(token=self.TOKEN, chat_id="42")
        same_bot = self.TOKEN.split(":")[0] + ":" + "C" * 35  # revoked and reissued: the same bot
        self.assertEqual(self.n.save(token=same_bot)["chat_id"], "42")
        info = self.n.save(token="987654321:" + "B" * 35)
        self.assertEqual(info["chat_id"], "")
        self.assertEqual(self.n.save(token=self.TOKEN, chat_id="43")["chat_id"], "43")  # both at once: kept
        with self.assertRaises(core.UnikopError):
            self.n.save(quiet="08-8")
        self.assertFalse(self.n._quiet_now("08-8", 1_000_000))

    def test_only_changes_and_not_the_first_look(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        self.down = {"ut:Old": {"mode": "direct"}}
        self.assertEqual(self.tick(), 0)  # just turned on: what is, is noted
        self.down = {"ut:Old": {"mode": "direct"}, "ut:Заблокированное": {"mode": "direct"}}
        self.assertEqual(self.tick(), 1)
        self.assertIn("«Заблокированное» не отвечает", self.sent[-1])
        self.assertEqual(self.tick(), 0)  # the same state: nothing new
        self.down = {"ut:Old": {"mode": "direct"}}
        self.up = {"ut:Заблокированное"}
        self.tick()
        self.assertIn("«Заблокированное» снова отвечает", self.sent[-1])

    def test_back_only_from_a_check_that_went_through(self):
        # review of 0.4.8: a core crash or an apply wipes the health state; a dead server is not «снова отвечает»
        self.n.save(token=self.TOKEN, chat_id="42")
        self.dns, self.dns_on = "up", True
        self.tick(1000)
        self.down, self.dns = {"ut:VPN": {"mode": "direct"}}, "down"
        self.assertEqual(self.tick(1030), 2)
        self.svc = "failed"  # the core crashed: nothing is checked
        self.down, self.dns = {}, None
        self.tick(1060)
        self.svc, self.watched = "active", {"ut:VPN"}  # restarted (or applied): the health state is empty
        self.tick(1090)
        self.assertEqual(len(self.sent), 2, self.sent)
        self.down = {"ut:VPN": {"mode": "direct"}}  # checked again: still dead, and that is no news
        self.tick(1120)
        self.assertEqual(len(self.sent), 2, self.sent)
        self.down, self.up, self.dns = {}, {"ut:VPN"}, "up"  # a check went through
        self.assertEqual(self.tick(1150), 2)
        self.assertIn("«VPN» снова отвечает", " ".join(self.sent[-2:]))

    def test_a_server_nothing_watches_any_more_is_forgotten(self):
        # review of 0.4.8: a section set to «Блокировать» (or deleted) while its server was down; back to
        # «Напрямую» with the server still dead, the alert comes again — not «снова отвечает» weeks later
        self.n.save(token=self.TOKEN, chat_id="42")
        self.dns, self.dns_on = "up", True
        self.tick(1000)
        self.down, self.dns = {"ut:VPN": {"mode": "direct"}}, "down"
        self.assertEqual(self.tick(1030), 2)
        self.down, self.dns, self.dns_on = {}, None, False  # «Блокировать», and DNS on UniFi's: nothing watches them
        self.tick(1060)
        self.assertNotIn("server:ut:VPN", self.n._read_state()["seen"])
        self.assertNotIn("dns", self.n._read_state()["seen"])
        self.down, self.dns, self.dns_on = {"ut:VPN": {"mode": "direct"}}, "down", True  # back: still dead
        self.assertEqual(self.tick(1090), 2)
        self.assertIn("«VPN» не отвечает", " ".join(self.sent[-2:]))

    def test_subscriptions_and_events_filter(self):
        self.n.save(token=self.TOKEN, chat_id="42", events=["server"])
        self.tick()
        self.subs = {":servers/P": {"error": "HTTP 403"}}
        self.assertEqual(self.tick(), 0)  # subscription alerts are off
        self.n.save(events=["subscription"])
        self.subs = {":servers/P": {"error": "HTTP 403"}, ":servers/Q": {"userinfo": {"used": 95, "total": 100, "expire": 0}}}
        self.tick()
        self.assertEqual(len(self.sent), 1)  # P was noted while off; Q is new
        self.assertIn("«Q»", self.sent[0])

    def test_a_stopped_service_is_not_news_a_dead_one_is(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick(1000)
        self.svc = "failed"
        self.tick(1010)
        self.assertEqual(self.sent, [])  # a restart takes a few seconds
        self.tick(1010 + self.n.SERVICE_GRACE)
        self.assertIn("не работает", self.sent[-1])
        self.svc = "active"
        self.tick(1300)
        self.assertIn("снова работает", self.sent[-1])

    def test_failed_send_is_tried_again(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick()
        self.down = {"ut:A": {"mode": "direct"}}

        def boom(*a):
            raise core.UnikopError("нет связи с Telegram")
        self.assertEqual(self.n.tick(now=1, send_fn=boom), 0)
        self.assertTrue(self.n.info()["last_error"])
        self.assertEqual(self.tick(), 1)

    def test_the_bot_and_the_chat_have_names(self):
        self.me = {"id": 1, "username": "my_home_bot"}
        info = self.n.save(token=self.TOKEN)
        self.assertEqual(info["bot_name"], "my_home_bot")
        self.me = None
        self.assertEqual(self.n.save(token=self.TOKEN)["bot_name"], "my_home_bot")  # the same bot: kept
        code = self.n.info()["code"]  # 0.5.0: the chat is the one that sent this router's code
        self.n._call = lambda method, *a, **kw: [{"message": {"chat": {"id": 42, "first_name": "Аня"}, "text": "/start " + code}}]
        self.assertEqual(self.n.find_chat()["name"], "Аня")
        self.assertEqual((self.n.info()["chat_id"], self.n.info()["chat_name"]), ("42", "Аня"))

    def test_a_test_that_went_through_clears_the_error(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick()
        self.down = {"ut:A": {"mode": "direct"}}

        def boom(*a):
            raise core.UnikopError("Telegram ответил 403: Forbidden: bot was blocked by the user")
        self.n.tick(now=1000, send_fn=boom)
        self.assertTrue(self.n.info()["last_error"])
        self.n._call = lambda *a, **kw: {}
        self.assertIsNone(self.n.test()["last_error"])

    def test_finding_the_chat_again_clears_the_error_and_the_pause(self):
        # review of 0.4.8: the panel suggests «Найти чат заново» for «chat not found»
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick()
        self.down = {"ut:A": {"mode": "direct"}}

        def boom(*a):
            raise core.UnikopError("Telegram ответил 400: Bad Request: chat not found")
        self.n.tick(now=1000, send_fn=boom)
        self.assertTrue(self.n.info()["last_error"])
        code = self.n.info()["code"]
        self.n._call = lambda method, *a, **kw: [{"message": {"chat": {"id": 43, "first_name": "Аня"}, "text": code}}]
        self.n.find_chat()
        self.assertIsNone(self.n.info()["last_error"])
        self.assertEqual(self.tick(1001), 1)  # at once, not after the pause

    def test_after_a_partial_send_the_rest_comes_next_time(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick()
        self.down = {"ut:A": {"mode": "direct"}, "ut:B": {"mode": "direct"}, "ut:C": {"mode": "direct"}}
        calls = []

        def one_then_429(text, now, s):
            calls.append(text)
            if len(calls) > 1:
                raise core.UnikopError("Telegram ответил 429")
        self.assertEqual(self.n.tick(now=1000, send_fn=one_then_429), 1)
        self.assertEqual(self.tick(), 2)  # the two that did not go out, not lost
        self.assertEqual(len(set(calls[:1] + self.sent)), 3)

    def test_a_slow_telegram_does_not_hold_the_timer(self):
        # review of 0.4.8: each send may take 10 s; the rest wait for the next run, not lost
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick()
        self.down = {"ut:A": {"mode": "direct"}, "ut:B": {"mode": "direct"}, "ut:C": {"mode": "direct"}}
        clock = [0.0]
        real = self.n.time.monotonic
        self.n.time.monotonic = lambda: clock[0]
        self.addCleanup(setattr, self.n.time, "monotonic", real)

        def slow(text, now, s):
            clock[0] += self.n.SEND_BUDGET - 5
            self.sent.append(text)
        self.assertEqual(self.n.tick(now=1000, send_fn=slow), 2)
        self.assertIsNone(self.n.info()["last_error"])
        self.assertEqual(self.tick(1030), 1)
        self.assertEqual(len(set(self.sent)), 3)

    def test_a_silent_telegram_is_not_asked_on_every_run(self):
        self.n.save(token=self.TOKEN, chat_id="42")
        self.tick(1000)
        self.down = {"ut:A": {"mode": "direct"}}
        calls = []

        def down(text, now, s):
            calls.append(now)
            raise core.UnikopError("нет связи с Telegram")
        self.n.tick(now=2000, send_fn=down)
        self.n.tick(now=2030, send_fn=down)  # the next run, half a minute later: not tried
        self.assertEqual(calls, [2000])
        self.n.tick(now=2061, send_fn=down)
        self.n.tick(now=2100, send_fn=down)  # the second pause is longer
        self.assertEqual(calls, [2000, 2061])
        self.n.save(api="https://bot.example")  # a new way: tried at once
        self.assertEqual(self.tick(2110), 1)

    def test_a_strange_answer_is_an_error_not_a_crash(self):
        import http.client
        import urllib.request
        self.n.save(token=self.TOKEN, chat_id="42")
        opened = []

        class Resp:
            def __init__(self, body): self.body = body
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return self.body

        class Op:
            def __init__(self, what): self.what = what
            def open(self, req, timeout=None):
                opened.append(self.what)
                if isinstance(self.what, Exception):
                    raise self.what
                return Resp(self.what)
        saved = (urllib.request.build_opener, core._proxy_opener)
        self.addCleanup(lambda: (setattr(urllib.request, "build_opener", saved[0]), setattr(core, "_proxy_opener", saved[1])))
        urllib.request.build_opener = lambda *a: Op(b"[1, 2]")
        core._proxy_opener = lambda: Op(b"[1, 2]")
        with self.assertRaises(core.UnikopError):
            self.n.find_chat()
        # cut mid-answer: the message may be out already, so the other way does not send it again
        urllib.request.build_opener = lambda *a: Op(http.client.IncompleteRead(b""))
        opened.clear()
        with self.assertRaises(core.UnikopError):
            self.n.send("x")
        self.assertEqual(len(opened), 1)
        # a read-only call tries the other way
        opened.clear()
        with self.assertRaises(core.UnikopError):
            self.n.find_chat()
        self.assertEqual(len(opened), 2)

    def test_maintenance_goes_on_when_alerts_break(self):
        from unikop import cli
        saved = self.n.tick
        self.addCleanup(setattr, self.n, "tick", saved)

        def broken(*a, **kw):
            raise AttributeError("'list' object has no attribute 'get'")
        self.n.tick = broken
        with self.assertRaises(core.UnikopError):
            cli._notify_tick()
        out = []
        import builtins
        real = builtins.print
        builtins.print = lambda *a, **kw: out.append(" ".join(map(str, a)))
        try:
            cli._maint_step(cli._notify_tick)
        finally:
            builtins.print = real
        self.assertTrue(out and "AttributeError" in out[0])

    def test_quiet_hours_are_silent(self):
        def at(hour):
            import time as t
            return t.mktime((2026, 12, 10, hour, 0, 0, 0, 0, -1))
        self.assertTrue(self.n._quiet_now("23-8", at(2)))
        self.assertTrue(self.n._quiet_now("23-8", at(23)))
        self.assertFalse(self.n._quiet_now("23-8", at(12)))
        self.assertTrue(self.n._quiet_now("0-8", at(7)))
        self.assertFalse(self.n._quiet_now("", at(2)))

    def test_errors_never_carry_the_token(self):
        self.n.save(token=self.TOKEN, chat_id="42", api="https://127.0.0.1:9")
        saved = core._proxy_opener
        core._proxy_opener = lambda: None
        self.addCleanup(setattr, core, "_proxy_opener", saved)
        with self.assertRaises(core.UnikopError) as cm:
            self.n.send("x")
        self.assertNotIn(self.TOKEN.split(":")[1], str(cm.exception))


if __name__ == "__main__":
    unittest.main()
