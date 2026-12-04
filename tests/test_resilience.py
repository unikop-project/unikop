"""What happens when the internet, a proxy, the core or a download fails."""
import json
import os
import sys
import tempfile
import time
import unittest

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
        return b"SRS\x03DATA-" + url.encode()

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
            self.assertEqual(f.read(), b"SRS\x03DATA-" + self.RU.encode())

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
        self.assertEqual((subs, warnings, changed, seen), ({"S/P": ["trojan://pw@a.example:443#A"]}, [], True, ["abc"]))

        def down(conn):
            raise OSError("down")
        subs, warnings, _ = core.refresh_subscriptions(normalize(cfg), force=True, fetch=down)
        self.assertEqual(subs["S/P"], ["trojan://pw@a.example:443#A"])
        self.assertIn("используется прежний", warnings[0])


class Health(Root):
    def setUp(self):
        super().setUp()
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
        super().tearDown()

    def tick(self, t):
        return core.health_tick(now=t, probe=self.probe, log=lambda *_: None)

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


if __name__ == "__main__":
    unittest.main()
