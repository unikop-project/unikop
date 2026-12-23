"""0.7.1: what reaches the core and what comes back: subscriptions, the check after «Применить», a full disk,
a change of cores, the hand-picked server."""
import contextlib
import errno
import io
import json
import os
import shutil
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
from unittest import mock

from unikop import api, applycheck, cli, core, fixes, notify, sidecar, srcip, system, uipatch, update

A, B, K = "https://a.example/s", "https://b.example/s", ":servers/P"
WG = ("[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = wg.example:51820\nAllowedIPs = 0.0.0.0/0\n"
      % ("A" * 43 + "=", "B" * 43 + "="))
FULL = OSError(errno.ENOSPC, "No space left on device")


def link(host, name=None):
    return "trojan://pw@%s:443?security=tls&sni=%s#%s\n" % (host, host, name or host)


def config(url=A, sections=None, settings=None, servers=None):
    return {"version": 3, "settings": dict({"dns_mode": "unifi"}, **(settings or {})),
            "servers": servers or [{"type": "subscription", "name": "P", "url": url}],
            "sections": sections or [{"name": "V", "action": "connection", "connections": [{"type": "server", "name": "P"}],
                                      "destinations": "example.com"}]}


class Router(unittest.TestCase):
    """The real apply, timer and subscriptions; systemd, iptables, the core and the network are not there."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = core.P.root
        core.set_root(os.path.join(self.tmp.name, "r"))
        os.makedirs(core.P.run)
        os.makedirs(core.P.bin)
        core.select_core_link("extended")
        self.web, self.asked, self.state, self.failing = {A: link("old.example")}, [], "active", 0
        self.restarted, self.nrestarts, self.proxies, self.selected = 0, 0, {}, []
        none = lambda *a, **k: None  # noqa: E731
        self.patches = []
        self.addCleanup(self.unpatch)  # also after a setUp that failed: nothing leaks into other modules
        self.patch((core, "service_state", lambda: self.state), (core, "restart", self.restart), (core, "guard", none),
                   (core, "check_ports", lambda *a, **k: []), (core, "singbox_check", none), (core, "udp_listening", lambda *a: False),
                   (core, "run", lambda *a, **k: mock.Mock(returncode=0, stdout="")), (core, "dns_redirect", lambda *a, **k: True),
                   (core, "service_restarts", lambda: self.nrestarts), (core, "clash", self.clash), (core.time, "sleep", none),
                   (core, "fetch_subscription", self.fetch), (sidecar, "apply", lambda *a, **k: []), (sidecar, "touched", lambda: False),
                   (sidecar, "maint", none), (srcip, "apply", none), (srcip, "maint", none), (uipatch, "maint", none),
                   (system, "maint_web", none), (system, "install_core_unit", none), (update, "maint", none), (notify, "tick", none),
                   (fixes, "maint", none), (core, "health_tick", none), (core, "dns_health_tick", none))

    def patch(self, *what):
        for target, name, value in what:
            p = mock.patch.object(target, name, value)
            p.start()
            self.patches.append(p)

    def unpatch(self):
        while self.patches:
            self.patches.pop().stop()

    def tearDown(self):
        self.unpatch()
        core.set_root(self.root)
        self.tmp.cleanup()

    def restart(self, *a, **k):
        if self.failing:
            self.failing -= 1
            raise core.UnikopError("сервис не запустился")
        self.restarted += 1

    def fetch(self, conn, via_proxy=False, meta=None):
        self.asked.append(conn["url"])
        body = self.web.get(conn["url"])
        if body is None:
            raise urllib.error.HTTPError(conn["url"], 403, "x", {}, None)
        return body

    def clash(self, path, method="GET", body=None, timeout=5):
        if method == "PUT":
            self.selected.append((urllib.parse.unquote(path.rsplit("/", 1)[1]), body["name"]))
        return {"proxies": self.proxies}

    def save(self, cfg, **kw):
        return core.save_and_apply(json.loads(json.dumps(cfg)), log=lambda *_: None, **kw)

    def runs(self):
        with open(core.P.run_config) as f:
            return sorted(o["server"] for o in json.load(f)["outbounds"] if "server" in o)

    def age(self, hours=2):
        for n in os.listdir(core.P.subs):
            if n.endswith(".txt"):
                os.utime(os.path.join(core.P.subs, n), (time.time() - hours * 3600,) * 2)

    def maint(self, later=0):
        now, out = time.time() + later, io.StringIO()
        with contextlib.redirect_stdout(out), mock.patch.object(cli, "time", mock.Mock(time=lambda: now), create=True):
            try:
                cli.cmd_maint(None)
            except core.UnikopError as exc:
                print("ERR", exc)
        return out.getvalue().strip()


class ListsReachTheCore(Router):
    def setUp(self):
        super().setUp()
        self.save(config())
        self.assertEqual(self.runs(), ["old.example"])

    def test_a_rebuild_that_failed_is_tried_again_later(self):
        self.web[A] = link("new.example")
        self.age()
        self.failing = 1
        self.assertIn("ERR", self.maint())
        self.assertEqual(self.runs(), ["old.example"])
        self.assertEqual((self.maint(), self.maint(later=300)), ("", ""))  # not at every tick: each try restarts the core
        self.maint(later=700)
        self.assertEqual(self.runs(), ["new.example"])
        n = self.restarted
        self.assertEqual((self.maint(later=730), self.maint(later=5000), self.restarted), ("", "", n))  # and quiet again

    def test_the_pause_grows(self):
        self.web[A] = link("new.example")
        self.age()
        self.failing = 99
        said = [bool(self.maint(later=t)) for t in (0, 500, 700, 1400, 2000, 4000, 4500)]
        self.assertEqual(said, [True, False, True, False, True, False, True])

    def test_the_panel_refresh_and_the_check_command(self):
        self.web[A] = link("new.example")
        _, _, changed = core.refresh_subscriptions(core.load_config(), True, only=K)
        self.assertTrue(changed)
        self.maint()
        self.assertEqual(self.runs(), ["new.example"])
        self.web[A] = link("third.example")
        self.age()
        with contextlib.redirect_stdout(io.StringIO()):
            cli.cmd_check(mock.Mock(print=False))
        self.maint()
        self.assertEqual(self.runs(), ["third.example"])

    def test_a_rotated_sid_and_another_address_are_no_change(self):
        n = self.restarted
        self.web[A] = link("old.example").replace("&sni", "&sid=1860f059&sni")
        self.save(config(), force_subs=True)
        for sid in ("0d8d6c6d", "11111111"):
            self.web[A] = link("old.example").replace("&sni", "&sid=%s&sni" % sid)
            self.age()
            self.maint()
        self.assertEqual(self.restarted, n + 1)
        # saved with another address, not applied: its list is not the running config's business
        self.web[B] = link("b.example")
        core.refresh_subscriptions(core.validate(config(B))[0], True, only=K)
        del self.web[A]
        self.maint()
        self.assertEqual((self.restarted, self.runs()), (n + 1, ["old.example"]))

    def test_after_an_update_from_an_older_version(self):
        with contextlib.suppress(OSError):
            os.unlink(core.subs_applied_path())
        core.write_atomic(os.path.join(core.P.run, "maint-failed"), "ab" * 32)  # its mark: a bare hash
        n = self.restarted
        self.maint()
        self.assertEqual(self.restarted, n)
        self.web[A] = link("new.example")
        self.age()
        self.failing = 1
        self.maint()
        self.maint(later=700)
        self.assertEqual(self.runs(), ["new.example"])

    def test_a_list_the_older_version_failed_to_apply_reaches_the_core(self):
        # 0.7.0: downloaded, the rebuild failed; then the update: the cache is not what runs
        self.web[A] = link("new.example")
        self.age()
        self.failing = 1
        self.maint()
        for name in ("subs-applied.json", "maint-failed"):
            os.unlink(os.path.join(core.P.run, name))
        n = self.restarted
        self.failing = 1
        self.assertIn("ERR", self.maint())
        self.assertEqual(self.maint(later=30), "")  # with the same pauses
        self.maint(later=700)
        self.assertEqual((self.runs(), self.restarted), (["new.example"], n + 2))  # one more: the way back of the failure
        self.maint(later=5000)
        self.assertEqual(self.restarted, n + 2)

    def test_a_note_of_another_running_config_is_not_believed(self):
        # an update, back to 0.7.0, which applies a new list and knows nothing of the note, and an update again
        with open(core.subs_applied_path()) as f:
            note = f.read()
        self.web[A] = link("new.example")
        self.age()
        self.maint()
        core.write_atomic(core.subs_applied_path(), note)
        n = self.restarted
        self.assertEqual((self.maint(), self.restarted), ("", n))
        self.web[A] = link("third.example")
        self.age()
        self.maint()
        self.assertEqual(self.runs(), ["third.example"])

    def test_a_deleted_cache_does_not_take_the_servers_away(self):
        for n in os.listdir(core.P.subs):
            os.unlink(os.path.join(core.P.subs, n))
        del self.web[A]
        n = self.restarted
        self.maint()
        self.maint(later=30)
        self.assertEqual((self.runs(), self.restarted), (["old.example"], n))
        self.web[A] = link("old.example")
        os.unlink(core._retry_path())  # the pause of the provider is over
        self.maint()
        self.assertEqual((core._cached_links(K), self.restarted), ([link("old.example").strip()], n))
        self.web[A] = link("new.example")
        self.age()
        self.maint()
        self.assertEqual(self.runs(), ["new.example"])

    def test_the_answer_says_who_takes_the_list(self):
        cfg = core.load_config()
        self.assertTrue(core.timer_takes(cfg, K))
        self.assertFalse(core.timer_takes(core.validate(config(B))[0], K))  # saved, not applied
        self.assertFalse(core.timer_takes(cfg, ":servers/Q"))
        core.write_atomic(core.stopped_path(), "1")
        self.assertFalse(core.timer_takes(cfg, K))


class ChangedAddress(Router):
    def setUp(self):
        super().setUp()
        self.save(config())

    def test_the_owner_does_not_wait_out_the_pause(self):
        with self.assertRaises(core.UnikopError):
            self.save(config(B))
        self.web[B] = link("b.example")
        self.save(config(B))
        self.assertEqual(self.runs(), ["b.example"])

    def test_nor_for_a_new_subscription(self):
        two = [{"type": "subscription", "name": "P", "url": A}, {"type": "subscription", "name": "N", "url": B}]
        sec = [{"name": "V", "action": "connection", "destinations": "example.com",
                "connections": [{"type": "server", "name": "P"}, {"type": "server", "name": "N"}]}]
        self.save(config(sections=sec, servers=two))
        self.web[B] = link("b.example")
        self.save(config(sections=sec, servers=two))
        self.assertEqual(self.runs(), ["b.example", "old.example"])

    def test_the_timer_does(self):
        with self.assertRaises(core.UnikopError):
            self.save(config(B))
        n = len(self.asked)
        with self.assertRaises(core.UnikopError):
            core.apply(cfg=core.validate(config(B))[0], if_revision=core.applied_revision(), log=lambda *_: None)
        self.assertEqual(len(self.asked), n)

    def test_back_to_the_old_address_that_no_longer_answers(self):
        self.web[B] = link("b.example")
        self.save(config(B))
        del self.web[A]
        res = self.save(config())
        self.assertEqual(self.runs(), ["old.example"])
        self.assertIn("прежний список", res["warnings"][0])

    def test_and_after_an_apply_that_failed(self):
        self.web[B] = link("b.example")
        self.failing = 1
        with self.assertRaises(core.UnikopError):
            self.save(config(B))
        del self.web[A]
        n = self.restarted
        self.maint()
        self.assertEqual(self.restarted, n)  # its own list is what runs: nothing to rebuild
        self.save(config())
        self.assertEqual(self.runs(), ["old.example"])

    def test_an_old_list_is_kept_for_a_week_too(self):
        self.age(240)
        self.web[B] = link("b.example")
        del self.web[A]
        self.save(config(B))  # the address was dead for days: why it is changed
        self.save(config())
        self.assertEqual(self.runs(), ["old.example"])
        self.save(config(B))
        core.prune_caches(core.load_config(), now=time.time() + 8 * 86400)
        self.assertEqual([n for n in os.listdir(core.P.subs) if ".was." in n], [])

    def test_only_the_same_address_gets_the_kept_list(self):
        self.web[B] = link("b.example")
        self.save(config(B))
        with self.assertRaises(core.UnikopError):
            self.save(config("https://c.example/s"))
        self.assertEqual(self.runs(), ["b.example"])


class PrunedTogether(Router):
    def files(self):
        return sorted(n.rsplit(".", 1)[1] for n in os.listdir(core.P.subs))

    def test_the_list_does_not_outlive_its_source(self):
        self.save(config())
        old = time.time() - 30 * 86400
        for n in os.listdir(core.P.subs):
            if not n.endswith(".txt"):
                os.utime(os.path.join(core.P.subs, n), (old, old))
        gone = {"version": 3, "servers": [], "sections": [], "settings": {}}
        core.prune_caches(gone)
        self.assertEqual(self.files(), ["src", "txt", "ver"])
        core.prune_caches(gone, now=time.time() + 8 * 86400)
        self.assertEqual(self.files(), [])
        core.write_atomic(os.path.join(core.P.subs, "x.src"), "f")  # no list: by its own age
        core.prune_caches(gone, now=time.time() + 8 * 86400)
        self.assertEqual(self.files(), [])


class ListsThroughASection(Router):
    URL = "https://x.example/ads.json"

    def draft(self, lists=True):
        ads = [{"name": "Ads", "action": "block", "rule_sets": [{"url": self.URL}]}] if lists else []
        return config(sections=ads + config()["sections"], settings={"lists_via_section": "V"})

    def test_named_and_not_put_off(self):
        got = []

        def fetch(req, limit, timeout, deadline, via_proxy=False, **kw):
            got.append(req.full_url)
            with open(core.P.run_config) as f:
                if "lists-in" not in f.read():
                    raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
            return b'{"version": 3, "rules": [{"domain_suffix": ["ads.example"]}]}'
        self.save(config())
        with mock.patch.object(core, "fetch_bytes", fetch):
            for _ in range(2):
                with self.assertRaises(core.UnikopError) as ctx:
                    self.save(self.draft())
                self.assertIn("сначала примените одну эту настройку", str(ctx.exception))
            self.assertEqual(got, [])
            self.save(self.draft(lists=False))
            self.save(self.draft())
        self.assertEqual(got, [self.URL])

    def test_core_down_is_not_put_off_either(self):
        self.state = "inactive"
        self.save(self.draft())
        self.assertFalse([k for k in core.read_json(core._retry_path(), {}) if k.startswith("rs:")])


class RunningCore(Router):
    def test_the_timer_builds_for_the_core_in_use(self):
        self.save(config())
        for stale in ({}, {"core": "sing-box"}):
            cfg = core.read_json(core.applied_path())
            cfg.pop("core", None)
            core.write_atomic(core.applied_path(), json.dumps(dict(cfg, **stale)))
            self.assertEqual(core.applied_config()["core"], "extended")
        os.unlink(core.P.singbox)
        self.assertEqual(core.applied_config()["core"], "sing-box")  # no link: as the file says


class FullDisk(Router):
    def setUp(self):
        super().setUp()
        self.save(config())
        with open(core.P.config, "rb") as f:
            self.bytes = f.read()
        self.rev = core.config_revision()

    @contextlib.contextmanager
    def full(self, name):
        real, copy = core.write_atomic, shutil.copy2

        def write(path, *a, **k):
            if os.path.basename(path) == name:
                raise FULL
            return real(path, *a, **k)

        def copy2(src, dst, **k):
            if os.path.basename(dst) == name:
                raise FULL
            return copy(src, dst, **k)
        with mock.patch.object(core, "write_atomic", write), mock.patch.object(shutil, "copy2", copy2):
            yield

    def test_apply_leaves_nothing_half_done(self):
        two = config()
        two["sections"].append({"name": "X", "action": "bypass", "destinations": "x.example"})
        for name in ("config.json.new", "applied.json.new", "keys.json"):
            if name == "keys.json":
                two["entries"] = [{"id": "main", "name": "M", "port": 51821}, {"id": "two", "name": "T", "port": 51822}]
            n, before = self.restarted, core.applied_revision()
            with self.full(name), self.assertRaises(core.UnikopError) as ctx:
                self.save(two)
            self.assertIn("нет места", str(ctx.exception), name)
            self.assertIn("Ничего не применено", str(ctx.exception))
            self.assertEqual(ctx.exception.stage, "apply")
            with open(core.P.config, "rb") as f:
                self.assertEqual(f.read(), self.bytes, name)
            self.assertEqual((core.config_revision(), core.applied_revision(), self.restarted), (self.rev, before, n), name)
            self.assertFalse(os.path.exists(core.P.config + ".back"))

    def test_the_timer_names_it_too(self):
        self.web[A] = link("new.example")
        self.age()
        with self.full("config.json.new"):
            self.assertIn("ERR на роутере нет места", self.maint())

    def test_change_of_cores_goes_back(self):
        path = core.core_path("sing-box")
        core.write_atomic(path, "#!/bin/sh\n", 0o755)
        units = []
        self.patch((system, "install_core_unit", lambda: units.append(core.current_core())))
        for name in ("config.json.prev", "config.json.new"):
            if name == "config.json.prev":
                real = shutil.copy2

                def copy2(src, dst, **k):  # the one of run/, not config.json's own
                    if dst == core.P.run_config + ".prev":
                        raise FULL
                    return real(src, dst, **k)
                ctx_full = mock.patch.object(shutil, "copy2", copy2)
            else:
                ctx_full = self.full(name)
            with ctx_full, self.assertRaises(core.UnikopError) as ctx:
                core.use_core("sing-box", log=lambda *_: None)
            self.assertIn("нет места", str(ctx.exception))
            self.assertEqual((core.current_core(), units[-1]), ("extended", "extended"))
            with open(core.P.config, "rb") as f:
                self.assertEqual(f.read(), self.bytes)
        n = len(units)
        with mock.patch.object(core, "save_config", mock.Mock(side_effect=FULL)), self.assertRaises(core.UnikopError):
            core.use_core("sing-box", log=lambda *_: None)
        self.assertEqual((core.current_core(), len(units)), ("extended", n))  # nothing was switched yet
        core.use_core("sing-box", log=lambda *_: None)
        self.assertEqual((core.current_core(), core.applied_config()["core"]), ("sing-box", "sing-box"))


GOOD = {"gateway": True, "core": True, "dns": True}


class Checked(Router):
    """An apply whose check begins."""

    def setUp(self):
        super().setUp()
        self.patch((applycheck, "_gateway_ok", lambda url: True), (applycheck, "_core_ok", lambda url: True),
                   (applycheck, "_dns_ok", lambda: True))
        self.save(config())
        res = self.save(config(settings={"log_level": "info"}))
        self.st = applycheck.start(GOOD, res["snapshot"], core.applied_revision(), background=False)

    def check(self, **kw):
        return applycheck.check(self.st, sleep=lambda s: None, **kw)


class CrashLoop(Checked):
    def test_between_two_starts_the_core_is_down(self):
        for self.state in ("activating", "failed"):
            self.assertIs(applycheck.probe()["core"], False)
        self.state = "inactive"
        self.assertIsNone(applycheck.probe()["core"])

    def test_goes_back_in_a_loop(self):
        self.state = "activating"
        st = self.check()
        self.assertEqual((st["state"], st["failed"]), ("failed", ["core"]))
        self.assertEqual(applycheck.tick(st, now=st["deadline"] + 1)["state"], "rolled_back")
        self.assertEqual(core.applied_config()["settings"]["log_level"], "warn")

    def test_our_own_ports_are_no_obstacle_on_the_way_back(self):
        self.state = "activating"
        with mock.patch.object(core, "udp_listening", lambda *a: True):  # up, its ExecStartPost still running
            st = self.check()
            self.assertEqual(applycheck.tick(st, now=st["deadline"] + 1)["state"], "rolled_back")

    def test_a_stop_by_the_owner_is_kept(self):
        self.state = "activating"
        st = self.check()
        core.write_atomic(core.stopped_path(), "1")
        self.assertEqual(applycheck.tick(st, now=st["deadline"] + 1)["state"], "kept")

    def test_caught_while_it_was_up(self):
        self.nrestarts = 1
        st = self.check()
        self.assertEqual((st["state"], st["failed"]), ("failed", ["core"]))
        now = st["crashed_at"]
        self.assertIsNone(applycheck.tick(st, now=now + 5))   # up again, for how long?
        self.nrestarts = 2
        self.assertIsNone(applycheck.tick(st, now=now + 40))  # not for long
        self.assertIsNone(applycheck.tick(applycheck.read_state(), now=now + 60))
        self.assertEqual(applycheck.tick(applycheck.read_state(), now=now + 75)["state"], "ok")  # steady

    def test_no_crash_is_ok_and_an_unknown_count_says_nothing(self):
        self.assertEqual(self.check()["state"], "ok")
        self.nrestarts = None
        self.assertEqual(self.check()["state"], "ok")


class LaterLook(Checked):
    """A loop slower than the check: it passes, and the timer looks again for a few minutes."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.check()["state"], "ok")
        self.at = self.st["at"]

    def look(self, later):
        applycheck.maint(self.at + later)
        return applycheck.read_state()["state"]

    def level(self):
        return core.applied_config()["settings"]["log_level"]

    def test_goes_back(self):
        self.nrestarts = 1
        self.assertEqual(self.look(20), "ok")  # one crash is no loop
        self.nrestarts = 2
        self.assertEqual(self.look(50), "failed")
        self.assertEqual(applycheck.shown(self.at + 50)["failed"], ["core"])
        self.nrestarts = 9
        self.assertEqual((self.look(110), self.level()), ("failed", "info"))  # the owner may keep it meanwhile
        self.nrestarts = 13
        self.assertEqual((self.look(151), self.level()), ("rolled_back", "warn"))

    def test_also_when_systemd_has_given_up(self):
        self.nrestarts, self.state = 2, "failed"
        self.assertEqual((self.look(50), self.look(151)), ("failed", "rolled_back"))

    def test_the_moment_between_a_crash_and_its_restart(self):
        # ExecStopPost runs then: the unit is «deactivating», as in a stop by the owner; what follows tells
        self.patch((applycheck, "watch", lambda cid: None))
        ok = applycheck.read_state()
        for after, core_up, want in (("inactive", None, "kept"), ("activating", False, "rolled_back")):
            self.patch((core.time, "sleep", lambda s, after=after: setattr(self, "state", after)))
            self.state = "deactivating"
            self.assertIs(applycheck.probe()["core"], core_up)
            self.state = "deactivating"
            self.assertEqual(bool(applycheck.begin(GOOD, {"snapshot": ok["snapshot"]})), after == "activating")
            applycheck._write(ok)
            self.state, self.nrestarts = "active", 2
            self.assertEqual(self.look(50), "failed")
            self.state, self.nrestarts = "deactivating", 9
            self.assertEqual(self.look(151), want)

    def test_steady_since_is_kept(self):
        self.nrestarts = 2
        self.assertEqual((self.look(50), self.look(110), self.look(151), self.look(200)), ("failed", "failed", "ok", "ok"))
        self.assertEqual(self.level(), "info")

    def test_a_last_crash_after_the_mark_then_steady(self):
        self.nrestarts = 2
        self.assertEqual(self.look(50), "failed")
        self.nrestarts = 3
        self.assertEqual((self.look(80), self.look(110), self.look(151), self.level()), ("failed", "failed", "ok", "info"))

    def test_a_crash_just_before_the_end_is_no_recovery(self):
        self.nrestarts = 2
        self.look(50)
        self.nrestarts = 3
        self.assertEqual((self.look(135), self.look(151), self.level()), ("failed", "rolled_back", "warn"))

    def test_not_for_the_owners_stop_or_restart_nor_later(self):
        core.write_atomic(core.stopped_path(), "1")
        self.nrestarts = 5
        self.assertEqual(self.look(50), "ok")
        os.unlink(core.stopped_path())
        self.state = "inactive"  # systemctl stop
        self.assertEqual(self.look(60), "ok")
        self.state, self.nrestarts = "active", 0  # a restart by hand: systemd counts from zero
        self.assertEqual(self.look(70), "ok")
        self.nrestarts = 5
        self.assertEqual((self.look(301), self.look(3 * 86400), self.level()), ("ok", "ok", "info"))

    def test_stopped_during_the_wait(self):
        self.nrestarts = 2
        self.look(50)
        core.write_atomic(core.stopped_path(), "1")
        self.nrestarts, self.state = 3, "inactive"
        self.assertEqual((self.look(151), self.level()), ("kept", "info"))

    def test_not_what_crashed_before_or_was_applied_since(self):
        self.nrestarts = 5
        st = applycheck.read_state()
        for change in ({"before": dict(GOOD, core=False)}, {"unchecked": True}, {"revision": "x"}, {"restarts": None}):
            applycheck._write(dict(st, **change))
            self.assertEqual(self.look(50), "ok", change)

    def test_the_next_apply_does_not_take_it_for_good(self):
        self.nrestarts = 2
        self.assertEqual(applycheck.baseline().get("snapshot"), self.st["snapshot"])
        self.nrestarts = 1
        self.assertNotIn("snapshot", applycheck.baseline())


class UnreadableConfig(Checked):
    """config.json with a typo of an edit over SSH, made while the check waits."""

    def test_the_way_back_is_open(self):
        self.state = "activating"
        st = self.check()
        core.write_atomic(core.P.config, '{"sections": [')
        self.assertEqual(applycheck.tick(st, now=st["deadline"] + 1)["state"], "rolled_back")
        self.assertEqual(core.load_config()["settings"]["log_level"], "warn")
        with open(core.P.config + ".broken") as f:
            self.assertEqual(f.read(), '{"sections": [')

    def test_from_the_chat_too(self):
        core.write_atomic(core.P.config, '{"sections": [')
        self.patch((applycheck, "watch", lambda cid: None))
        applycheck.back(self.st["snapshot"], core.applied_revision())
        self.assertEqual(core.applied_config()["settings"]["log_level"], "warn")


class DeadDns(Router):
    DNS = {"dns_mode": "singbox", "dns_devices": ["192.168.1.0/24"], "dns_servers": ["https://9.9.9.9/dns-query"]}

    def setUp(self):
        super().setUp()
        self.patch((applycheck, "_gateway_ok", lambda url: True), (applycheck, "_core_ok", lambda url: True),
                   (applycheck, "_dns_ok", lambda: False))
        self.save(config(settings=self.DNS))
        core.write_atomic(core._dns_health_path(), json.dumps({"down": True, "fails": 3, "oks": 0}))

    def test_not_blamed_on_the_next_apply(self):
        before = applycheck.baseline()
        self.assertEqual(before, {"gateway": True, "core": True, "dns": False})
        self.assertEqual(applycheck.verdict(before, {"gateway": True, "core": True, "dns": False}), [])
        self.assertIsNone(applycheck.probe()["dns"])  # after an apply the devices being off it is the way out, as before

    def test_devices_do_not_go_back_to_the_same_dead_servers(self):
        cfg = config(settings=self.DNS)
        cfg["sections"][0]["destinations"] = "example.com\nexample.org"
        with mock.patch.object(core, "dns_redirect", lambda *a, **k: False):
            res = self.save(cfg)
        self.assertTrue(core.dns_suspended())
        self.assertFalse([w for w in res["warnings"] if "порт DNS" in w])
        self.save(config(settings=dict(self.DNS, dns_servers=["https://8.8.8.8/dns-query"])))
        self.assertFalse(core.dns_suspended())  # other servers: a fresh start


    def apply(self, **settings):
        self.patch((applycheck, "watch", lambda cid: None))
        before = applycheck.baseline()
        applycheck.begin(before, self.save(config(settings=dict(self.DNS, **settings))))
        self.assertFalse(core.dns_suspended())
        return applycheck.check(applycheck.read_state(), sleep=lambda s: None)

    def test_devices_put_back_on_a_dead_dns_get_their_names_back(self):
        # they were off it and had names: this apply took them away
        for change in ({"dns_fallback": "none"}, {"dns_servers": ["https://8.8.8.8/dns-query"]}):
            self.save(config(settings=self.DNS))
            core.write_atomic(core._dns_health_path(), json.dumps({"down": True, "fails": 3, "oks": 0}))
            st = self.apply(**change)
            self.assertEqual((st["state"], st.get("failed")), ("failed", ["dns"]), change)
            self.assertEqual(applycheck.tick(st, now=st["deadline"] + 1)["state"], "rolled_back")

    def test_a_dns_dead_before_and_not_yet_noticed_is_not_blamed(self):
        os.unlink(core._dns_health_path())
        self.assertEqual(self.apply(dns_servers=["https://8.8.8.8/dns-query"])["state"], "ok")


class SecondApply(Router):
    """«Применить» again while the last one is being checked or has broken the internet."""

    def setUp(self):
        super().setUp()
        self.works = True
        self.patch((applycheck, "_gateway_ok", lambda url: True), (applycheck, "_core_ok", lambda url: self.works), (applycheck, "watch", lambda cid: None))
        self.apply("warn")
        self.apply("info")
        self.first, self.works = applycheck.read_state(), False

    def apply(self, level):
        """As api.Handler.h_post_apply does it."""
        sent = []
        h = mock.Mock(spec=["body", "send", "spare_broken"])
        h.body.return_value = {"config": config(settings={"log_level": level})}
        h.send.side_effect = lambda code, res: sent.append(res)
        api.Handler.h_post_apply(h, [])
        return sent[0]

    def check(self):
        return applycheck.check(applycheck.read_state(), sleep=lambda s: None)

    def level(self):
        return core.applied_config()["settings"]["log_level"]

    def test_the_way_back_stays(self):
        self.assertEqual(self.check()["state"], "failed")
        self.apply("error")
        st = self.check()
        self.assertEqual((st["state"], st["snapshot"]), ("failed", self.first["snapshot"]))
        self.assertEqual(applycheck.tick(st, now=st["deadline"] + 1)["state"], "rolled_back")
        self.assertEqual(self.level(), "warn")  # the one that worked, not the first broken one

    def test_also_while_still_checking(self):
        self.apply("error")
        self.assertEqual((self.check()["state"], applycheck.read_state()["snapshot"]), ("failed", self.first["snapshot"]))

    def test_a_fix_that_helps_ends_it(self):
        self.check()
        self.apply("error")
        self.works = True
        self.assertEqual(self.check()["state"], "ok")
        self.apply("debug")
        self.assertEqual(core.snapshot(applycheck.read_state()["snapshot"])["settings"]["log_level"], "error")

    def test_a_good_one_still_being_checked_is_what_to_go_back_to(self):
        self.works = True
        self.apply("error")
        self.assertEqual(core.snapshot(applycheck.read_state()["snapshot"])["settings"]["log_level"], "info")

    def test_kept_by_the_owner_is_the_new_start(self):
        self.check()
        applycheck.keep()
        self.apply("error")
        self.assertEqual(self.check()["state"], "ok")

    def test_back_by_hand_leaves_nothing_to_go_back_to(self):
        self.check()
        self.apply("warn")
        self.assertEqual(applycheck.read_state()["state"], "kept")

    def test_a_crash_while_the_apply_ends_is_checked_too(self):
        real = core.reset_failover

        def crash():
            real()
            self.state, self.nrestarts = "activating", 4  # restart() has seen it steady at 3
        self.nrestarts = 3
        with mock.patch.object(core, "reset_failover", crash):
            sent = self.apply("error")
            self.assertEqual(sent["apply_check"]["state"], "checking")
            self.assertNotIn("restarts", sent)
            self.assertEqual(applycheck.read_state()["restarts"], 3)
            self.assertEqual(self.check()["state"], "failed")
            self.state = "active"
            applycheck.keep()
            os.unlink(applycheck.state_path())
            applycheck.back(self.first["snapshot"], core.applied_revision())
        self.assertEqual(applycheck.read_state()["state"], "checking")
        core.write_atomic(core.stopped_path(), "1")
        self.assertIsNone(applycheck.begin(GOOD, {"snapshot": "1"}))

    def test_from_the_chat(self):
        self.check()
        sid = core.save_snapshot(core.validate(config(settings={"log_level": "error"}))[0])
        applycheck.back(sid, core.applied_revision())
        self.assertEqual((self.check()["state"], applycheck.read_state()["snapshot"]), ("failed", self.first["snapshot"]))


class PickedServer(Router):
    def cfg(self, *names, section="Two", hosts=("de.example", "nl.example", "us.example"), extra=()):
        servers = [{"type": "link", "name": n, "link": link(h).strip()} for n, h in zip(names, hosts)]
        sec = {"name": section, "action": "connection", "destinations": "example.com",
               "connections": [{"type": "server", "name": n} for n in names]}
        return config(servers=servers, sections=[sec] + list(extra))

    def setUp(self):
        super().setUp()
        self.save(self.cfg("DE", "NL"))
        self.proxies = {"s:Two": {"type": "Selector", "now": "Two/NL", "all": ["Two/DE", "Two/NL"]}}

    def lost(self, res):
        return [w for w in res["warnings"] if "вручную" in w]

    def test_new_names_keep_the_choice(self):
        for cfg, want in ((self.cfg("DE", "NL", section="Work"), ("s:Work", "Work/NL")),
                          (self.cfg("DE", "Holland"), ("s:Two", "Two/Holland")),
                          (self.cfg("DE", "Holland", section="Work"), ("s:Work", "Work/Holland")),
                          (self.cfg("NL", "DE"), ("s:Two", "Two/DE"))):  # the names swapped
            self.selected = []
            res = self.save(cfg)
            self.assertEqual((self.selected, self.lost(res)), ([want], []))
            self.save(self.cfg("DE", "NL"))

    def test_nothing_to_do(self):
        for cfg in (self.cfg("DE", "NL", "US"), self.cfg("DE", "NL", hosts=("de.example", "nl2.example"))):
            self.selected = []
            res = self.save(cfg)  # another server added; the picked one edited in place
            self.assertEqual((self.selected, self.lost(res)), ([], []))
            self.save(self.cfg("DE", "NL"))
        self.proxies["s:Two"]["now"] = "Two/DE"  # the first one: nobody has picked it
        self.assertEqual(self.lost(self.save(self.cfg("GER", "NL"))), [])
        self.assertEqual(self.selected, [])

    def test_a_deleted_section_passes_nothing_on(self):
        other = {"name": "New", "action": "connection", "destinations": "b.example",
                 "connections": [{"type": "server", "name": "DE"}, {"type": "server", "name": "US"}]}
        cfg = self.cfg("DE", "NL", "US", extra=[other])
        cfg["sections"] = cfg["sections"][1:]
        cfg["sections"].insert(0, {"name": "Mine", "action": "bypass", "destinations": "c.example"})
        res = self.save(cfg)
        self.assertEqual((self.selected, self.lost(res)), ([], []))

    def test_nor_to_a_new_one_in_its_place(self):
        mine = {"name": "Mine", "action": "bypass", "destinations": "c.example"}
        for names in (("DE", "NL", "US"), ("DE", "US")):
            cfg = self.cfg("DE", "NL", "US", section="Banks")
            cfg["sections"][0].update(destinations="bank.example", connections=[{"type": "server", "name": n} for n in names])
            cfg["sections"].append(mine)
            res = self.save(cfg)
            self.assertEqual((self.selected, self.lost(res)), ([], []), names)
            self.save(self.cfg("DE", "NL"))

    def test_nor_to_a_new_one_elsewhere_with_the_same_servers(self):
        # one subscription for every section: the servers are the same everywhere
        other = {"name": "Other", "action": "bypass", "destinations": "c.example"}
        two = self.cfg("DE", "NL")["sections"][0]
        self.save(self.cfg("DE", "NL", extra=[other]))
        for sections, want in (([other, dict(two, name="Banks", destinations="bank.example")], []),
                               ([other, dict(two, name="Work")], [("s:Work", "Work/NL")]),  # renamed and moved
                               ([dict(two, name="Work", destinations="d.example"), other], [("s:Work", "Work/NL")])):
            self.selected = []
            res = self.save(dict(self.cfg("DE", "NL"), sections=sections))
            self.assertEqual((self.selected, self.lost(res)), (want, []))
            self.save(self.cfg("DE", "NL", extra=[other]))

    def test_renamed_with_another_server_added(self):
        res = self.save(self.cfg("DE", "NL", "US", section="Work"))
        self.assertEqual((self.selected, self.lost(res)), ([("s:Work", "Work/NL")], []))

    def test_a_wireguard_server_two_sections_share(self):
        def cfg(name):
            c = self.cfg("DE", "WG", section="One")
            c["servers"][1] = {"type": "wireguard", "name": "WG", "conf": WG}
            c["sections"].append(dict(c["sections"][0], name=name, destinations="b.example",
                                      connections=[{"type": "server", "name": "DE"}, {"type": "server", "name": "WG"}]))
            return c
        self.save(cfg("Two"))
        with open(core.P.run_config) as f:
            self.assertIn("One/WG", core._groups(json.load(f))["Two"])  # one endpoint, by the first section's name
        self.proxies = {"s:Two": {"type": "Selector", "now": "One/WG"}, "s:One": {"type": "Selector", "now": "One/DE"}}
        res = self.save(cfg("New"))
        self.assertEqual((self.selected, self.lost(res)), ([("s:New", "One/WG")], []))

    def test_stopped_from_the_panel(self):
        core.service_control("stop")
        self.state = "inactive"
        core.service_control("stop")  # twice: what was noted stays
        res = self.save(self.cfg("DE", "Holland"))
        self.assertEqual((self.selected, self.lost(res)), ([("s:Two", "Two/Holland")], []))
        self.assertFalse(os.path.exists(core.stopped_path()))
        self.save(self.cfg("DE", "NL"))
        self.selected = []
        core.write_atomic(core.stopped_path(), "1700000000")  # stopped by 0.7.0
        self.assertEqual(self.lost(self.save(self.cfg("DE", "Holland"))), [])
        self.assertEqual(self.selected, [])

    def test_what_cannot_be_kept_is_said(self):
        res = self.save(self.cfg("DE", "US", hosts=("de.example", "us.example")))  # the picked one is gone
        self.assertEqual(self.selected, [])
        self.assertEqual(len(self.lost(res)), 1)
        self.assertIn("«Two»", self.lost(res)[0])
        self.assertIn("«NL»", self.lost(res)[0])
        self.save(self.cfg("DE", "NL"))
        with mock.patch.object(core, "select", mock.Mock(side_effect=core.UnikopError("x"))):
            self.assertEqual(len(self.lost(self.save(self.cfg("DE", "NL", section="Work")))), 1)
        self.save(self.cfg("DE", "NL"))
        twin = dict(self.cfg("DE", "NL", section="B")["sections"][0], destinations="b.example")
        res = self.save(self.cfg("DE", "NL", section="C", extra=[twin]))  # which of the two was it?
        self.assertEqual((self.selected, len(self.lost(res))), ([], 1))

    def test_a_failed_apply_touches_no_choice(self):
        self.failing = 1
        with self.assertRaises(core.UnikopError):
            self.save(self.cfg("DE", "NL", section="Work"))
        self.assertEqual(self.selected, [])


if __name__ == "__main__":
    unittest.main()
