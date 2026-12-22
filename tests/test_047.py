"""0.4.7: app import links, the subscription's quota, quick fixes, the check after «Применить»."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unikop import core  # noqa: E402
from unikop.links import LinkError, app_link_url, is_app_link  # noqa: E402
from unikop.model import ModelError, normalize  # noqa: E402


def sub_cfg(url):
    return normalize({"version": 3, "servers": [{"type": "subscription", "name": "P", "url": url}], "sections": []})


class AppLinks(unittest.TestCase):
    def test_the_address_inside(self):
        cases = {
            "happ://add/https://sub.example.com/abc?x=1": ("https://sub.example.com/abc?x=1", ""),
            "v2raytun://import/https://sub.example.com/u/123": ("https://sub.example.com/u/123", ""),
            "hiddify://import/https://s.example.com/sub#My%20VPN": ("https://s.example.com/sub", "My VPN"),
            "clash://install-config?url=https%3A%2F%2Fa.example.com%2Fsub": ("https://a.example.com/sub", ""),
            "incy://import/https%3A%2F%2Fa.example.com%2Fs%3Ftoken%3D1": ("https://a.example.com/s?token=1", ""),
            "  HAPP://add/https://x.example/s  ": ("https://x.example/s", ""),
        }
        for link, want in cases.items():
            self.assertTrue(is_app_link(link), link)
            self.assertEqual(app_link_url(link), want, link)

    def test_not_an_app_link(self):
        for t in ("vless://u@h:443", "https://sub.example/x", "", None):
            self.assertFalse(is_app_link(t))
            self.assertEqual(app_link_url(t), (None, ""))

    def test_encrypted_and_empty_say_why(self):
        with self.assertRaises(LinkError) as cm:
            app_link_url("happ://crypt3/AAAABBBB")
        self.assertEqual(cm.exception.kind, "crypt")
        with self.assertRaises(LinkError) as cm:
            app_link_url("v2raytun://import/")
        self.assertEqual(cm.exception.kind, "no-url")

    def test_config_keeps_the_address(self):
        self.assertEqual(sub_cfg("happ://add/https://sub.example.com/abc")["servers"][0]["url"], "https://sub.example.com/abc")
        with self.assertRaises(ModelError) as cm:
            sub_cfg("happ://crypt2/zzz")
        self.assertIn("Happ", str(cm.exception))


GOOD = "trojan://secret@good.example:443?security=tls&sni=good.example#Good"


class Quota(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved_root = core.P.root
        core.set_root(os.path.join(self.tmp.name, "root"))
        os.makedirs(core.P.run)

    def tearDown(self):
        core.set_root(self.saved_root)
        self.tmp.cleanup()

    def test_header(self):
        self.assertEqual(core.parse_userinfo("upload=100; download=900; total=10000; expire=1800000000"),
                         {"used": 1000, "total": 10000, "expire": 1800000000})
        self.assertEqual(core.parse_userinfo("upload=1;download=2;total=0;expire=0"), None)  # no limit, no end
        self.assertEqual(core.parse_userinfo("download=5; expire=1800000000; junk=x; total=abc"),
                         {"used": 5, "total": 0, "expire": 1800000000})
        self.assertIsNone(core.parse_userinfo(None))

    def test_fetch_reads_the_header(self):
        saved = core.fetch_bytes

        def fake(req, *a, headers=None, **k):
            headers["subscription-userinfo"] = "upload=1; download=2; total=30; expire=1800000000"
            return GOOD.encode()
        core.fetch_bytes = fake
        try:
            meta = {}
            core.fetch_subscription({"url": "https://sub.example.com/x"}, meta=meta)
        finally:
            core.fetch_bytes = saved
        self.assertEqual(meta["userinfo"], {"used": 3, "total": 30, "expire": 1800000000})

    def test_kept_with_the_subscription_and_dropped_when_gone(self):
        cfg = normalize({"version": 3, "servers": [{"type": "subscription", "name": "P", "url": "https://p.example/s"}],
                         "sections": []})
        answer = {"u": "upload=0; download=5; total=100; expire=0"}

        def fetch(conn, meta=None):
            meta["userinfo"] = core.parse_userinfo(answer["u"])
            return GOOD
        fetch.takes_meta = True
        key = list(core.subscription_info(cfg))[0]  # in no section: refreshed by name, as «Обновить серверы» does
        core.refresh_subscriptions(cfg, force=True, only=key, fetch=fetch)
        info = core.subscription_info(cfg)[key]
        self.assertEqual(info["userinfo"], {"used": 5, "total": 100, "expire": 0})
        answer["u"] = ""  # the provider stopped saying it
        core.refresh_subscriptions(cfg, force=True, only=key, fetch=fetch)
        self.assertNotIn("userinfo", core.subscription_info(cfg)[key])

    def test_preview_tells_it(self):
        def fetch(conn, meta=None):
            meta["userinfo"] = {"used": 1, "total": 2, "expire": 0}
            return GOOD
        fetch.takes_meta = True
        r = core.preview_subscription({"type": "subscription", "url": "https://p.example/s"}, fetch=fetch)
        self.assertEqual(r["userinfo"], {"used": 1, "total": 2, "expire": 0})


class QuickFixes(unittest.TestCase):
    def setUp(self):
        from unikop import fixes
        self.fixes = fixes
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (core.P.root, core.clash, core.service_state, core.run)
        core.set_root(os.path.join(self.tmp.name, "root"))
        os.makedirs(core.P.run)
        self.calls, self.mode, self.state = [], {"mode": "Rule"}, "active"

        def clash(path, method="GET", body=None, timeout=5):
            self.calls.append((path, method, body))
            if path == "/configs" and method == "PATCH":
                self.mode["mode"] = body["mode"]
            return dict(self.mode) if path == "/configs" else {}
        core.clash = clash
        core.service_state = lambda: self.state

    def tearDown(self):
        core.set_root(self.saved[0])
        core.clash, core.service_state, core.run = self.saved[1:]
        self.tmp.cleanup()

    def test_direct_refused_by_an_old_core_config_is_said(self):
        # review: sing-box ignores a mode its config has no rule for and still answers 204
        clash = core.clash
        core.clash = lambda path, method="GET", body=None, timeout=5: (
            {"mode": "Rule"} if path == "/configs" and method == "GET" else clash(path, method, body, timeout))
        try:
            with self.assertRaises(core.UnikopError):
                self.fixes.run_fix("direct", {"minutes": 30})
        finally:
            core.clash = clash
        self.assertIsNone(self.fixes.direct_until())

    def test_direct_for_a_while_then_back_by_itself(self):
        out = self.fixes.run_fix("direct", {"minutes": 30})
        self.assertEqual(self.mode["mode"], "Direct")
        self.assertAlmostEqual(out["direct_until"], __import__("time").time() + 1800, delta=5)
        self.assertIn(("/connections", "DELETE", None), self.calls)  # open flows move at once
        self.assertIsNone(self.fixes.maint(now=out["direct_until"] - 60))
        self.assertEqual(self.mode["mode"], "Direct")
        self.assertTrue(self.fixes.maint(now=out["direct_until"] + 1))
        self.assertEqual(self.mode["mode"], "Rule")
        self.assertIsNone(self.fixes.direct_until())

    def test_direct_is_capped_and_ends_on_request(self):
        out = self.fixes.set_direct(100000, now=1000)
        self.assertEqual(out["direct_until"], 1000 + max(self.fixes.DIRECT_MINUTES) * 60)
        self.fixes.run_fix("direct", {"minutes": 0})
        self.assertEqual(self.mode["mode"], "Rule")
        self.assertIsNone(self.fixes.direct_until())

    def test_a_core_left_in_direct_without_an_end_goes_back(self):
        self.mode["mode"] = "direct"  # the cache file kept it: a crash, a hand edit
        self.assertTrue(self.fixes.maint())
        self.assertEqual(self.mode["mode"], "Rule")

    def test_direct_needs_a_running_core(self):
        self.state = "inactive"
        with self.assertRaises(core.UnikopError):
            self.fixes.set_direct(15)

    def test_unknown_fix_and_missing_tools(self):
        with self.assertRaises(core.UnikopError):
            self.fixes.run_fix("reboot")
        saved = self.fixes.shutil.which
        self.fixes.shutil.which = lambda name: None
        try:
            with self.assertRaises(core.UnikopError):
                self.fixes.run_fix("conntrack")
        finally:
            self.fixes.shutil.which = saved

    def test_close_connections(self):
        note = self.fixes.run_fix("connections")["note"]
        self.assertIn(("/connections", "DELETE", None), self.calls)
        self.assertTrue(note)

    def test_the_generated_config_knows_the_mode(self):
        # (debug.route skips that rule: tests/test_debug.py still finds every section behind it)
        from unikop.generator import generate_all
        cfg = normalize({"version": 3, "sections": [{"name": "A", "action": "bypass", "destinations": "a.example"}]})
        sb = generate_all(cfg, core.ensure_keys(cfg), {}, "x")[0]
        self.assertEqual(sb["experimental"]["clash_api"]["default_mode"], "Rule")
        self.assertIn({"clash_mode": "Direct", "action": "route", "outbound": "direct"}, sb["route"]["rules"])


if __name__ == "__main__":
    unittest.main()


class ApplyCheck(unittest.TestCase):
    """The check after «Применить»: what broke is what worked before; the WAN is nobody's apply."""

    def setUp(self):
        from unikop import applycheck
        self.ac = applycheck
        self.tmp = tempfile.TemporaryDirectory()
        self.saved = (core.P.root, core.save_and_apply, core.snapshot, core.applied_revision, core.service_state,
                      core.load_config, core.applied_config, core.save_snapshot)
        core.set_root(os.path.join(self.tmp.name, "root"))
        os.makedirs(core.P.run)
        self.rev, self.applied, self.svc, self.cfg_saved, self.snaps = "r-new", [], "active", {"v": "new"}, []
        core.service_state = lambda: self.svc
        core.load_config = lambda: self.cfg_saved
        core.applied_config = lambda: {"v": "new"}

        def save_snapshot(cfg, draft=False):
            self.snaps.append(cfg)
            return "333"
        core.save_snapshot = save_snapshot

        def save_and_apply(cfg, log=None, **kw):
            self.applied.append(cfg)
            self.rev = "r-old"
            return {"snapshot": "222"}
        core.save_and_apply = save_and_apply
        core.snapshot = lambda sid: {"from": sid}
        core.applied_revision = lambda: self.rev

    def tearDown(self):
        core.set_root(self.saved[0])
        (core.save_and_apply, core.snapshot, core.applied_revision, core.service_state,
         core.load_config, core.applied_config, core.save_snapshot) = self.saved[1:]
        self.tmp.cleanup()

    def test_verdict(self):
        ok = {"gateway": True, "core": True, "dns": True}
        v = self.ac.verdict
        self.assertEqual(v(ok, ok), [])
        self.assertEqual(v(ok, dict(ok, core=False)), ["core"])
        self.assertEqual(v(ok, dict(ok, core=False, dns=False)), ["core", "dns"])
        self.assertIsNone(v(ok, dict(ok, gateway=False, core=False)))  # the WAN fell: cannot tell
        self.assertEqual(v(dict(ok, core=False), dict(ok, core=False)), [])  # broken before too
        # Not checked before (the core was stopped, DNS was via UniFi): a router online then is the baseline.
        self.assertEqual(v({"gateway": True, "core": None, "dns": None}, dict(ok, dns=False)), ["dns"])
        self.assertEqual(v({"gateway": False, "core": None, "dns": None}, dict(ok, dns=False)), [])
        self.assertEqual(v(ok, ok), [])
        self.assertEqual(v(ok, dict(ok, dns=None)), [])  # DNS redirect turned off by this apply

    def run_check(self, results):
        it = iter(results)
        st = self.ac.start({"gateway": True, "core": True, "dns": None}, "111", "r-new", background=False)
        return self.ac.check(st, probe_fn=lambda: next(it), sleep=lambda s: None)

    def test_a_slow_start_is_not_a_failure(self):
        bad, good = {"gateway": True, "core": False}, {"gateway": True, "core": True}
        self.assertEqual(self.run_check([bad, good])["state"], "ok")
        self.assertEqual(self.applied, [])

    def test_broken_goes_back_at_the_deadline(self):
        bad = {"gateway": True, "core": False}
        st = self.run_check([bad] * self.ac.TRIES)
        self.assertEqual((st["state"], st["failed"]), ("failed", ["core"]))
        self.assertIsNone(self.ac.tick(st, now=st["deadline"] - 10, probe_fn=lambda: bad))
        st = self.ac.tick(st, now=st["deadline"] + 1)
        self.assertEqual(st["state"], "rolled_back")
        self.assertEqual(self.applied, [{"from": "111"}])
        self.assertEqual(st["bad"], "222")  # the config taken back, to open again
        self.assertEqual(self.ac.shown()["state"], "rolled_back")
        # The timer, later, does not go back a second time.
        self.assertIsNone(self.ac.maint(now=st["deadline"] + 60))
        self.assertEqual(len(self.applied), 1)

    def test_working_again_ends_the_wait(self):
        st = self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        st = self.ac.tick(st, now=st["deadline"] - 10, probe_fn=lambda: {"gateway": True, "core": True})
        self.assertEqual(st["state"], "ok")
        self.assertIsNone(self.ac.tick(st, now=st["deadline"] + 1))
        self.assertEqual(self.applied, [])

    def test_keep_and_rollback_by_the_owner(self):
        st = self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        self.assertEqual(self.ac.keep()["state"], "kept")
        self.assertIsNone(self.ac.tick(self.ac.read_state(), now=st["deadline"] + 1))
        self.assertEqual(self.applied, [])
        with self.assertRaises(core.UnikopError):
            self.ac.rollback_now()  # kept: «Вернуть как было» is the way now
        self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        self.assertEqual(self.ac.rollback_now()["by"], "owner")
        self.assertEqual(self.applied, [{"from": "111"}])

    def test_applied_again_meanwhile_is_kept(self):
        st = self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        self.rev = "r-other"  # the owner applied something else since
        self.assertEqual(self.ac.tick(st, now=st["deadline"] + 1)["state"], "kept")
        self.assertEqual(self.applied, [])

    def test_timer_goes_back_when_the_panel_died(self):
        st = self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        self.assertIsNone(self.ac.maint(now=st["deadline"] + 1))  # the panel's thread has its turn first
        self.assertTrue(self.ac.maint(now=st["deadline"] + 3 * self.ac.TRY_GAP))
        self.assertEqual(self.applied, [{"from": "111"}])

    def test_a_newer_apply_replaces_the_check(self):
        st = self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        self.ac.start({"gateway": True}, "333", "r-new", background=False)
        self.assertIsNone(self.ac.tick(st, now=st["deadline"] + 1, probe_fn=lambda: {}) and None)
        self.assertEqual(self.applied, [])

    def test_a_wan_blip_does_not_end_the_wait(self):
        # review: one slow answer from the router's own way out read as «works again» and cancelled the rollback
        st = self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        self.assertIsNone(self.ac.tick(st, now=st["deadline"] - 10, probe_fn=lambda: {"gateway": False, "core": False}))
        self.assertEqual(self.ac.tick(st, now=st["deadline"] + 1)["state"], "rolled_back")

    def test_wan_down_after_apply_is_not_a_failure(self):
        self.assertEqual(self.run_check([{"gateway": False, "core": False}] * self.ac.TRIES)["state"], "ok")

    def test_stopped_by_the_owner_is_not_restarted(self):
        st = self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        self.svc = "inactive"
        self.assertEqual(self.ac.tick(st, now=st["deadline"] + 1)["state"], "kept")
        self.assertEqual(self.applied, [])

    def test_edits_saved_meanwhile_can_be_opened_again(self):
        st = self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        self.cfg_saved = {"v": "newer, saved not applied"}
        st = self.ac.tick(st, now=st["deadline"] + 1)
        self.assertEqual((st["state"], st["bad"]), ("rolled_back", "333"))
        self.assertEqual(self.snaps, [{"v": "newer, saved not applied"}])

    def test_the_panel_counts_from_the_router_clock(self):
        st = self.run_check([{"gateway": True, "core": False}] * self.ac.TRIES)
        self.assertEqual(self.ac.shown(now=st["deadline"] - 30)["left"], 30)

    def test_odd_quota_numbers(self):
        self.assertEqual(core.parse_userinfo("upload=1; download=inf; total=1e400; expire=5"),
                         {"used": 1, "total": 0, "expire": 5})

    def test_files_follow_the_root(self):
        # 0.4.7 CI: «from .core import P» kept the default root after set_root() and wrote to /data
        from unikop import fixes
        self.assertTrue(self.ac.state_path().startswith(self.tmp.name))
        self.assertTrue(fixes.direct_path().startswith(self.tmp.name))

