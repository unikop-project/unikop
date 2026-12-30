"""What happens when the internet, a proxy, the core or a download fails."""
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, sidecar  # noqa: E402
from unikop.model import normalize  # noqa: E402


class Root(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.run)

    def tearDown(self):
        self.tmp.cleanup()


class RuleSets(Root):
    RU = "https://x.example/ru.srs"
    JS = "https://x.example/list.json"
    CFG = {"version": 2, "settings": {"update_interval": "6h"}, "sections": [
        {"name": "A", "lists": ["youtube"], "rule_sets": [{"url": RU}, {"url": JS, "with_ips": False}]}]}

    @staticmethod
    def body(url):
        if url.endswith(".json"):
            return json.dumps({"version": 3, "rules": [{"domain_suffix": ["a.com"], "ip_cidr": ["1.2.3.0/24"]}]}).encode()
        return b"SRS\x03" + zlib.compress(b"DATA-" + url.encode())  # 0.8.5: a whole file: one that breaks off is refused

    def keys(self):
        from unikop.generator import list_key, rule_set_key
        return sorted([list_key("youtube"), rule_set_key(self.RU), rule_set_key(self.JS)])

    def test_download_keep_and_skip(self):
        from unikop.generator import rule_set_key
        files, warnings, changed = core.refresh_rule_sets(self.CFG, fetch=self.body)
        self.assertTrue(changed)
        self.assertEqual(sorted(files), self.keys())
        js, ru = files[rule_set_key(self.JS)], files[rule_set_key(self.RU)]
        self.assertTrue(js.endswith(".json") and ru.endswith(".srs"))
        with open(js) as f:
            self.assertEqual(json.load(f)["rules"], [{"domain_suffix": ["a.com"]}])  # with_ips off: IPs dropped

        def down(url):
            raise OSError("network is unreachable")
        # fresh files: nothing is fetched at all
        files, warnings, changed = core.refresh_rule_sets(self.CFG, fetch=down)
        self.assertEqual((warnings, changed), ([], False))
        # forced refresh without internet: old files stay in use
        files, warnings, changed = core.refresh_rule_sets(self.CFG, force=True, fetch=down)
        self.assertEqual(sorted(files), self.keys())
        self.assertEqual(len(warnings), 3)
        self.assertIn("используется прежний", warnings[0])
        with open(files[rule_set_key(self.RU)], "rb") as f:
            self.assertEqual(f.read(), self.body(self.RU))

    def test_never_downloaded_is_absent(self):
        def down(url):
            raise OSError("no route")
        files, warnings, _ = core.refresh_rule_sets(self.CFG, fetch=down)
        self.assertEqual(files, {})
        self.assertEqual(len(warnings), 3)

    def test_interval(self):
        files, _, _ = core.refresh_rule_sets(self.CFG, fetch=self.body)
        from unikop.generator import rule_set_key
        old = time.time() - 7 * 3600
        os.utime(files[rule_set_key(self.JS)], (old, old))
        fetched = []
        core.refresh_rule_sets(self.CFG, fetch=lambda u: fetched.append(u) or self.body(u))
        self.assertEqual(fetched, [self.JS])  # only the stale one
        self.assertEqual(core._parse_interval_hours("90m"), 1.5)
        self.assertEqual(core._parse_interval_hours("junk"), 24.0)

    def test_text_lists_become_source_json(self):
        data, ext = core.convert_rule_set(b"# my list\nexample.com\n*.cdn.net\n+.b.org\n1.2.3.0/24 // net\n", True)
        self.assertEqual(ext, "json")
        rule = json.loads(data)["rules"][0]
        self.assertEqual(rule["domain_suffix"], ["example.com", "b.org", ".cdn.net"])
        self.assertEqual(rule["ip_cidr"], ["1.2.3.0/24"])
        data, _ = core.convert_rule_set(b"example.com\n10.0.0.0/8\n", False)
        self.assertNotIn("ip_cidr", json.loads(data)["rules"][0])
        with self.assertRaises(ValueError):
            core.convert_rule_set(b"<html>not a list</html>", True)

    def test_subscriptions_keyed_by_section(self):
        cfg = {"version": 2, "sections": [{"name": "S", "connections": [
            {"type": "subscription", "name": "P", "url": "https://s.example/x", "hwid": "abc"}]}]}
        seen = []

        def fetch(conn):
            seen.append(conn["hwid"])
            return "trojan://pw@a.example:443#A\n"
        subs, warnings, changed = core.refresh_subscriptions(normalize(cfg), fetch=fetch)
        self.assertEqual((subs, warnings, changed, seen), ({":servers/P": ["trojan://pw@a.example:443#A"]}, [], True, ["abc"]))

        def down(conn):
            raise OSError("down")
        subs, warnings, _ = core.refresh_subscriptions(normalize(cfg), force=True, fetch=down)
        self.assertEqual(subs[":servers/P"], ["trojan://pw@a.example:443#A"])
        self.assertIn("используется прежний", warnings[0])

    def test_a_changed_subscription_says_what_changed(self):
        """0.4.6: the hourly rebuild names its reason; names only, never addresses or keys."""
        cfg = normalize({"version": 2, "sections": [{"name": "S", "connections": [
            {"type": "subscription", "name": "P", "url": "https://s.example/x"}]}]})
        bodies = ["trojan://pw@a.example:443#NL 50 GB left\ntrojan://pw@b.example:443#DE\n",
                  "trojan://pw@a.example:443#NL 49 GB left\ntrojan://pw@b.example:443#DE\n",
                  "trojan://pw@b.example:443#DE\ntrojan://pw@c.example:443#FI\n",
                  "trojan://pw@c.example:443#FI\ntrojan://pw@b.example:443#DE\n"]
        said = []
        for body in bodies:
            notes = []
            core.refresh_subscriptions(cfg, force=True, fetch=lambda conn: body, notes=notes)
            said.append(notes)
        self.assertEqual(said, [["«P»: скачана впервые"], ["«P»: новые названия у 1"],
                                ["«P»: серверов +1 −1"], ["«P»: другой порядок серверов"]])
        self.assertFalse(any("pw@" in n or "example" in n for n in sum(said, [])))
        notes = []
        core.refresh_subscriptions(cfg, force=True, fetch=lambda conn: bodies[3], notes=notes)
        self.assertEqual(notes, [])  # the same copy: nothing changed, nothing said

    def test_rotated_reality_sid_is_not_a_change(self):
        """0.4.6: a provider handing out another sid from the server's list on every download made
        every hourly refresh a rebuild and a core restart. The fresh copy is kept for the next apply."""
        cfg = normalize({"version": 2, "sections": [{"name": "S", "connections": [
            {"type": "subscription", "name": "P", "url": "https://s.example/x"}]}]})

        def link(sid, host="a.example"):
            return ("vless://u@%s:443?encryption=none&pbk=K&security=reality&sid=%s&sni=x.example"
                    "&type=tcp#DE" % (host, sid))
        core.refresh_subscriptions(cfg, force=True, fetch=lambda conn: link("1860f059") + "\n")
        notes = []
        _, _, changed = core.refresh_subscriptions(cfg, force=True, fetch=lambda conn: link("0d8d6c6d") + "\n", notes=notes)
        self.assertEqual((changed, notes), (False, []))
        self.assertEqual(core._cached_links(core.section_subscriptions(cfg)[0][0]),
                         [link("0d8d6c6d")])
        # a real change next to a rotated sid is still one, and the sid alone is not counted in it
        notes = []
        body = link("aa11") + "\n" + link("bb22", "b.example") + "\n"
        _, _, changed = core.refresh_subscriptions(cfg, force=True, fetch=lambda conn: body, notes=notes)
        self.assertEqual((changed, notes), (True, ["«P»: серверов +1 −0"]))

    def test_sub_change_vmess_names_and_duplicates(self):
        import base64
        import json as js

        def vm(ps):
            return "vmess://" + base64.b64encode(js.dumps({"add": "a.example", "port": 443, "id": "u", "ps": ps}).encode()).decode()
        self.assertEqual(core.describe_sub_change(vm("NL 50 GB") + "\n", vm("NL 49 GB") + "\n"), "новые названия у 1")
        one = "trojan://pw@a.example:443#A\n"
        self.assertEqual(core.describe_sub_change(one, one + one), "серверов +1 −0")

    def test_never_downloaded_says_so(self):
        cfg = {"version": 2, "sections": [{"name": "S", "connections": [
            {"type": "subscription", "name": "Q", "url": "https://q.example/x"}]}]}

        def down(conn):
            raise OSError("down")
        subs, warnings, _ = core.refresh_subscriptions(normalize(cfg), fetch=down)
        self.assertEqual(subs[":servers/Q"], [])
        self.assertIn("не скачалась", warnings[0])
        self.assertNotIn("не обновлена", warnings[0])


class SubscriptionSource(Root):
    """Review 4: a fresh cache of address A is not the list of address B."""
    def cfg(self, url):
        return normalize({"version": 2, "sections": [{"name": "S", "action": "connection", "connections": [
            {"name": "P", "type": "subscription", "url": url, "update_interval": "12h"}]}]})

    def test_new_address_is_fetched_and_its_failure_stops_an_apply(self):
        asked = []

        def fetch(conn):
            asked.append(conn["url"])
            if "b.example" in conn["url"]:
                raise OSError("down")
            return "trojan://pw@a.example:443#A\n"
        subs, _, _ = core.refresh_subscriptions(self.cfg("https://a.example/s"), fetch=fetch)
        self.assertEqual(subs[":servers/P"], ["trojan://pw@a.example:443#A"])
        subs, _, _ = core.refresh_subscriptions(self.cfg("https://a.example/s"), fetch=fetch)
        self.assertEqual(asked, ["https://a.example/s"])  # fresh: not asked again
        subs, warnings, _ = core.refresh_subscriptions(self.cfg("https://b.example/s"), fetch=fetch)
        self.assertEqual(asked[-1], "https://b.example/s")  # a new address is asked at once
        self.assertEqual(subs[":servers/P"], [])                   # and A's servers are not B's
        self.assertIn("новый адрес", warnings[0])
        with self.assertRaises(core.UnikopError):
            core.refresh_subscriptions(self.cfg("https://b.example/s"), fetch=fetch, strict=True)
        # back to A: its list is still the cached one
        subs, _, _ = core.refresh_subscriptions(self.cfg("https://a.example/s"), fetch=fetch)
        self.assertEqual(subs[":servers/P"], ["trojan://pw@a.example:443#A"])

    def test_new_address_that_works_replaces_the_list(self):
        lists = {"https://a.example/s": "trojan://pw@a.example:443#A\n", "https://b.example/s": "trojan://pw@b.example:443#B\n"}
        core.refresh_subscriptions(self.cfg("https://a.example/s"), fetch=lambda c: lists[c["url"]])
        subs, warnings, changed = core.refresh_subscriptions(self.cfg("https://b.example/s"), fetch=lambda c: lists[c["url"]])
        self.assertEqual((subs[":servers/P"], warnings, changed), (["trojan://pw@b.example:443#B"], [], True))

    def test_cache_from_before_fingerprints_is_kept(self):
        os.makedirs(core.P.subs, exist_ok=True)
        with open(core.sub_path(":servers/P"), "w") as f:
            f.write("trojan://pw@old.example:443#O\n")
        subs, _, _ = core.refresh_subscriptions(self.cfg("https://a.example/s"), fetch=lambda c: 1 / 0)
        self.assertEqual(subs[":servers/P"], ["trojan://pw@old.example:443#O"])


class FirstApplyWarnings(Root):
    """A subscription added in the draft is fetched by the apply: the panel is not told it is «не загружена»."""
    def test_draft_check_on_an_empty_cache_is_not_reported(self):
        cfg = normalize({"version": 2, "sections": [{"name": "S", "action": "connection", "connections": [
            {"name": "P", "type": "subscription", "url": "https://a.example/s"}]}]})
        self.assertTrue(any("не загружена" in w for w in core.validate(cfg)[1]))
        orig = core.apply
        core.apply = lambda **kw: {"applied": True, "warnings": ["из apply"]}
        try:
            res = core.save_and_apply(cfg, base=core.config_revision(), log=lambda *_: None)
        finally:
            core.apply = orig
        self.assertEqual(res["warnings"], ["из apply"])


class FormatChange(Root):
    """Review 5: a list that switches JSON ↔ SRS at the same URL keeps its old file until an apply moves on."""
    URL = "https://x.example/list"
    CFG = {"version": 2, "settings": {"update_interval": "6h"}, "sections": [{"name": "A", "rule_sets": [{"url": URL}]}]}

    def test_both_ways(self):
        from unikop.generator import rule_set_key
        key = rule_set_key(self.URL)
        folder = os.path.join(core.P.root, "rulesets")
        bodies = {"json": json.dumps({"version": 3, "rules": [{"domain_suffix": ["a.com"]}]}).encode(), "srs": b"SRS\x03" + zlib.compress(b"X")}
        for first, then in (("json", "srs"), ("srs", "json")):
            shutil.rmtree(folder, ignore_errors=True)
            files, _, _ = core.refresh_rule_sets(self.CFG, fetch=lambda u: bodies[first])
            old = files[key]
            core.write_atomic(core.P.run_config, json.dumps({"route": {"rule_set": [{"tag": key, "path": old}]}}))
            os.utime(old, (time.time() - 3600, time.time() - 3600))
            files, _, _ = core.refresh_rule_sets(self.CFG, force=True, fetch=lambda u: bodies[then])
            new = files[key]
            self.assertTrue(new.endswith("." + then) and new != old)
            self.assertTrue(os.path.exists(old))  # the running config still points there
            core.prune_caches(normalize(self.CFG))
            self.assertTrue(os.path.exists(old))  # not applied yet: still in use
            core.write_atomic(core.P.run_config, json.dumps({"route": {"rule_set": [{"tag": key, "path": new}]}}))
            core.prune_caches(normalize(self.CFG))
            self.assertFalse(os.path.exists(old))
            self.assertTrue(os.path.exists(new))


class Pending(Root):
    """Review 6: saved changes are seen by content, whatever the file times."""
    A = {"version": 2, "settings": {"language": "ru"}, "sections": [{"name": "A", "action": "bypass", "domains": ["a.com"]}]}

    def test_by_content(self):
        core.write_atomic(core.P.config, json.dumps(self.A))
        core.write_atomic(core.applied_path(), json.dumps(normalize(self.A)))
        core.write_atomic(core.P.run_config, "{}")
        self.assertFalse(core.config_pending())
        b = json.loads(json.dumps(self.A))
        b["sections"][0]["domains"] = ["b.com"]
        core.write_atomic(core.P.config, json.dumps(b))
        later = time.time() + 60
        os.utime(core.P.run_config, (later, later))  # the timer rebuilt the running A with fresh lists
        self.assertTrue(core.config_pending())
        lang = json.loads(json.dumps(self.A))
        lang["settings"]["language"] = "en"
        core.write_atomic(core.P.config, json.dumps(lang))
        self.assertFalse(core.config_pending())  # applied at once, nothing to apply
        os.unlink(core.applied_path())  # an install from before applied.json: file times
        os.utime(core.P.config, (later + 60, later + 60))
        self.assertTrue(core.config_pending())


class Health(Root):
    def setUp(self):
        Root.setUp(self)  # 0.5.0: test_050 borrows this fixture
        self.proxies = {"fo:auto": {"type": "Selector", "now": "auto", "all": ["auto", "direct"]},
                        "auto": {"type": "URLTest", "now": "nl", "all": ["nl"]},
                        "fo:nl": {"type": "Selector", "now": "nl", "all": ["nl", "direct"]},
                        "nl": {"type": "VLESS"}}
        self.alive = {"auto": True, "nl": True}
        self.group_tests = []
        self.saved = (core.clash, core.select)

        def clash(path, method="GET", body=None, timeout=5):
            if path == "/proxies":
                return {"proxies": self.proxies}
            if path.startswith("/group/"):
                self.group_tests.append(path)
                return {}
            raise AssertionError(path)

        def select(group, name):
            self.proxies[group]["now"] = name
        core.clash, core.select = clash, select
        self.probe = lambda tag: self.alive.get(tag, tag == "direct" and self.internet)
        self.internet = True

    def tearDown(self):
        core.clash, core.select = self.saved
        Root.tearDown(self)

    def tick(self, t):
        return core.health_tick(now=t, probe=self.probe, log=lambda *_: None)

    def test_one_url_for_every_check(self):
        """Review 7: the servers, the URLTest retest and the direct check all use latency_test_url."""
        core.write_atomic(core.applied_path(), json.dumps({"version": 2, "settings": {"latency_test_url": "https://own.example/204"}}))
        asked = []
        saved = core._probe
        core._probe = lambda tag, timeout_ms=5000, url=None: asked.append((tag, url)) or False
        try:
            core.health_tick(now=1, log=lambda *_: None)
        finally:
            core._probe = saved
        self.assertIn(("direct", "https://own.example/204"), asked)
        self.assertEqual({u for _, u in asked}, {"https://own.example/204"})
        self.assertTrue(self.group_tests and all("own.example" in p for p in self.group_tests))

    def test_fail_open_then_back(self):
        self.assertEqual(self.tick(1), [])
        self.alive["auto"] = False
        self.assertEqual(self.tick(2), [])           # one miss is not enough
        self.assertEqual(self.proxies["fo:auto"]["now"], "auto")
        events = self.tick(3)
        self.assertEqual(self.proxies["fo:auto"]["now"], "direct")
        self.assertIn("напрямую", events[0])
        self.assertEqual(len(self.group_tests), 2)  # urltest group re-tested before giving up on it
        self.assertEqual(core.failover_state()["auto"]["mode"], "direct")
        self.assertEqual(self.proxies["fo:nl"]["now"], "nl")  # an unrelated target stays put
        self.alive["auto"] = True
        self.assertEqual(self.tick(4), [])
        self.assertEqual(self.tick(5), [])          # back only after three good checks in a row
        self.assertEqual(self.proxies["fo:auto"]["now"], "direct")
        events = self.tick(6)
        self.assertEqual(self.proxies["fo:auto"]["now"], "auto")
        self.assertIn("снова доступен", events[0])
        self.assertEqual(core.failover_state(), {})

    def test_fallback_keeps_first_working_member(self):
        self.proxies = {"fb:S": {"type": "Selector", "now": "S/a", "all": ["S/a", "S/b", "direct"]},
                        "S/a": {"type": "VLESS"}, "S/b": {"type": "Trojan"}}
        self.alive = {"S/a": True, "S/b": True}
        self.assertEqual(self.tick(1), [])
        self.alive["S/a"] = False
        self.tick(2)
        self.assertEqual(self.proxies["fb:S"]["now"], "S/b")
        self.alive["S/b"] = False
        self.tick(3)
        self.assertEqual(self.proxies["fb:S"]["now"], "S/b")  # the Direct step waits for a second failure
        self.tick(3)
        self.assertEqual(self.proxies["fb:S"]["now"], "direct")
        self.alive["S/a"] = True
        self.tick(4)
        self.tick(5)
        self.assertEqual(self.proxies["fb:S"]["now"], "direct")  # not on the first good answer
        events = self.tick(6)
        self.assertEqual(self.proxies["fb:S"]["now"], "S/a")  # back to the preferred one once it is steady
        self.assertIn("S/a", events[0])
        # a dead current member is left at once, for the first working one above it, steady or not
        self.alive["S/a"], self.alive["S/b"] = False, True
        self.tick(7)
        self.assertEqual(self.proxies["fb:S"]["now"], "S/b")
        self.alive["S/a"], self.alive["S/b"] = True, False
        self.tick(8)
        self.assertEqual(self.proxies["fb:S"]["now"], "S/a")

    def test_core_down_is_quiet(self):
        def down(*a, **k):
            raise core.UnikopError("Clash API недоступен")
        core.clash = down
        self.assertEqual(self.tick(1), [])


class ApplyRollback(Root):
    def setUp(self):
        super().setUp()
        core.init(log=lambda *_: None)
        self.saved = (core.guard, core.restart, core.check_ports, core.service_state, core.udp_listening,
                      core.singbox_check, sidecar.apply, sidecar.rollback)
        sidecar.rollback = lambda: None
        core.guard = lambda: None
        core.check_ports = lambda: []
        core.singbox_check = lambda path: None
        sidecar.apply = lambda items, level="warn", log=print: []
        self.state = "active"
        core.service_state = lambda: self.state

    def tearDown(self):
        (core.guard, core.restart, core.check_ports, core.service_state, core.udp_listening,
         core.singbox_check, sidecar.apply, sidecar.rollback) = self.saved
        super().tearDown()

    def test_failed_restart_restores_previous_config(self):
        core.restart = lambda: None
        core.apply(log=lambda *_: None)
        with open(core.P.run_config) as f:
            good = f.read()
        cfg = core.load_config()
        cfg["final"] = "direct"
        cfg["log_level"] = "debug"  # some change
        core.write_atomic(core.P.config, json.dumps(cfg))
        calls = []

        def restart():
            calls.append(1)
            if len(calls) == 1:
                raise core.UnikopError("сервис не запустился")
        core.restart = restart
        with self.assertRaises(core.UnikopError) as ctx:
            core.apply(log=lambda *_: None)
        self.assertIn("Прежний конфиг восстановлен", str(ctx.exception))
        with open(core.P.run_config) as f:
            self.assertEqual(f.read(), good)
        self.assertEqual(len(calls), 2)
        self.assertTrue(os.path.exists(core.P.run_config + ".failed"))

    def test_port_taken_by_someone_else(self):
        core.restart = lambda: None
        self.state = "inactive"
        core.udp_listening = lambda port, *a: port == 51821
        with self.assertRaises(core.UnikopError) as ctx:
            core.apply(log=lambda *_: None)
        self.assertIn("51821", str(ctx.exception))
        self.assertIn("Teleport", str(ctx.exception))
        self.assertFalse(os.path.exists(core.P.run_config))

    def test_sidecar_failure_does_not_block_main_core(self):
        core.restart = lambda: None

        def boom(items, level="warn", log=print):
            raise core.UnikopError("не удалось скачать sing-box-forkop")
        sidecar.apply = boom
        res = core.apply(log=lambda *_: None)
        self.assertTrue(res["applied"])
        self.assertTrue(any("AmneziaWG/xhttp не запущены" in w for w in res["warnings"]))


class Lock(unittest.TestCase):
    """save_and_apply holds the lock around apply(): re-entrant in one thread, exclusive across threads."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_reentrant_in_a_thread_exclusive_across(self):
        import threading
        order = []
        with core.locked():
            with core.locked():
                order.append("inner")
            def other():
                with core.locked():
                    order.append("other")
            t = threading.Thread(target=other)
            t.start()
            t.join(0.3)
            self.assertTrue(t.is_alive())  # still held after the inner block left
            order.append("outer")
        t.join(2)
        self.assertEqual(order, ["inner", "outer", "other"])


if __name__ == "__main__":
    unittest.main()
