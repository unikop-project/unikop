"""The built-in lists: three sources, lists of more than one file, «already inside» refusals, the
downloads view and «update now»."""
import json
import os
import sys
import tempfile
import time
import unittest
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unikop import catalog, core  # noqa: E402
from unikop.generator import generate_all, wanted_rule_sets  # noqa: E402
from unikop.model import ModelError, normalize  # noqa: E402

WG = "[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = %s\nEndpoint = 1.2.3.4:51820\nAllowedIPs = 0.0.0.0/0\n" % (
    "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=")


def section(lists, rule_sets=()):
    return {"version": 2, "settings": {"update_interval": "6h"},
            "sections": [{"name": "A", "connections": [{"type": "wireguard", "name": "W", "conf": WG}],
                          "lists": list(lists), "rule_sets": list(rule_sets)}]}


class Catalog(unittest.TestCase):
    def test_every_list_well_formed(self):
        keys = set()
        for lid, item in catalog.LISTS.items():
            self.assertIn(item["source"], catalog.SOURCES, lid)
            self.assertIn(item["group"], catalog.GROUPS, lid)
            self.assertTrue(item["files"], lid)
            for k, url, _ in catalog.files(lid):
                self.assertTrue(url.startswith("https://") and " " not in url, url)
                self.assertNotIn(k, keys)
                keys.add(k)
                self.assertEqual(catalog.of_key(k), lid)
                self.assertRegex(k, r"^[a-z0-9_-]+$")
            self.assertTrue(item["parts"] <= set(catalog.LISTS), lid)
            self.assertEqual(lid.split(":")[0] if ":" in lid else "forkop",
                             {"forkop": "forkop", "itdog": "itdog", "runetfreedom": "rf"}[item["source"]])

    def test_forkop_files_keep_their_names(self):
        # earlier versions downloaded list-<id>.srs: an update must not download them all again
        self.assertEqual(catalog.files("ru_blocked_all"),
                         [("list-ru_blocked_all", catalog.FORKOP + "/ru-blocked-all.srs", True)])

    def test_podkop_lists(self):
        self.assertEqual([u for _, u, _ in catalog.files("itdog:telegram")],
                         [catalog.ITDOG + "/telegram.srs", catalog.ITDOG_SUBNETS + "/telegram.lst"])
        self.assertEqual(len(catalog.files("itdog:russia_inside")), 1)
        self.assertEqual(catalog.title("itdog:russia_inside"), "Russia inside · itdoginfo (podkop)")
        rf = [u for _, u, _ in catalog.files("rf:ru-blocked")]
        self.assertEqual(rf, [catalog.RUNETFREEDOM + "/rule-set-geosite/geosite-ru-blocked.srs",
                              catalog.RUNETFREEDOM + "/rule-set-geoip/geoip-ru-blocked.srs"])
        self.assertIn("%21cn", catalog.files("rf:category-ai")[0][1])


class Model(unittest.TestCase):
    def test_parts_refused_next_to_the_whole(self):
        normalize(section(["itdog:russia_inside", "itdog:meta", "itdog:telegram"]))  # subnets add to it
        with self.assertRaises(ModelError) as cm:
            normalize(section(["itdog:russia_inside", "itdog:youtube"]))
        self.assertIn("YouTube", str(cm.exception))
        self.assertIn("Russia inside", str(cm.exception))
        with self.assertRaises(ModelError):
            normalize(section(["itdog:nope"]))

    def test_sources_mix(self):
        normalize(section(["ru_blocked_all", "itdog:russia_outside", "rf:category-ads-all"]))


class Generate(unittest.TestCase):
    def test_a_list_of_two_files_is_one_condition(self):
        cfg = section(["itdog:telegram", "rf:ru-blocked"])
        w = wanted_rule_sets(normalize(cfg))
        self.assertEqual([k for k, *_ in w], ["list-itdog-telegram", "list-itdog-telegram-ip",
                                               "list-rf-ru-blocked", "list-rf-ru-blocked-ip"])
        cfg = normalize(cfg)
        files = {k: "/d/%s.srs" % k for k, *_ in w}
        from tests.test_model import keys_for
        sb, warnings, _ = generate_all(cfg, keys_for(cfg), {}, "s", rule_set_files=files)
        rules = [r for r in sb["route"]["rules"] if "rule_set" in r]
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["rule_set"], [k for k, *_ in w])
        # the subnet file not downloaded yet: the section works with the rest, the warning names the list
        files.pop("list-itdog-telegram-ip")
        sb, warnings, _ = generate_all(cfg, keys_for(cfg), {}, "s", rule_set_files=files)
        self.assertTrue(any("Telegram · itdoginfo (podkop)" in w for w in warnings), warnings)


class Downloads(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.run)
        self.cfg = normalize(section(["itdog:telegram"], [{"url": "https://x.example/mine.txt"}]))
        core.write_atomic(core.P.config, json.dumps(self.cfg))
        self.saved = (core.fetch_bytes, core.apply, core.service_state)

    def tearDown(self):
        core.fetch_bytes, core.apply, core.service_state = self.saved
        self.tmp.cleanup()

    def test_status_and_update_now(self):
        bad = {"telegram.lst"}

        def fetch(req, limit, timeout, deadline, via_proxy=False):
            name = req.full_url.rsplit("/", 1)[-1]
            if name in bad:
                raise OSError("HTTP Error 404")
            return b"SRS\x03" + zlib.compress(b"x") if name.endswith(".srs") else b"a.example\n"
        core.fetch_bytes = fetch
        st = core.lists_status(self.cfg)
        self.assertEqual([i["file"] for i in st["items"]], [None, None, None])
        self.assertEqual(st["items"][0]["title"], "Telegram · itdoginfo (podkop)")
        self.assertIsNone(st["items"][2]["list"])  # the user's own rule set
        self.assertEqual(st["update_interval"], "6h")
        # never applied: «update now» only downloads
        applied = []
        core.apply = lambda **kw: applied.append(kw) or {"warnings": []}
        core.service_state = lambda: "active"
        res = core.update_lists()
        self.assertFalse(res["rebuilt"])
        items = {i["key"]: i for i in res["status"]["items"]}
        self.assertEqual(items["list-itdog-telegram"]["file"]["format"], "srs")
        self.assertIsNone(items["list-itdog-telegram"]["error"])
        self.assertIsNone(items["list-itdog-telegram-ip"]["file"])
        self.assertIn("404", items["list-itdog-telegram-ip"]["error"])
        self.assertTrue(any("telegram.lst" in w for w in res["warnings"]))
        self.assertGreater(items["list-itdog-telegram-ip"]["next_at"], time.time())  # backs off
        self.assertAlmostEqual(items["list-itdog-telegram"]["next_at"],
                               items["list-itdog-telegram"]["file"]["updated_at"] + 6 * 3600, delta=2)
        # applied, and a file appeared: rebuilt from the running config, guarded by its revision
        core.write_atomic(core.applied_path(), json.dumps(self.cfg))
        core.write_atomic(core.P.run_config, json.dumps({"route": {"rule_set": []}}))
        bad.clear()
        res = core.update_lists()
        self.assertTrue(res["rebuilt"])
        self.assertEqual(applied[-1]["if_revision"], core.applied_revision())
        self.assertEqual(applied[-1]["cfg"], self.cfg)
        self.assertTrue(all(i["file"] and not i["error"] for i in res["status"]["items"]))
        # stopped from the panel: downloads, no restart
        core.write_atomic(core.stopped_path(), "")
        n = len(applied)
        os.unlink(os.path.join(core.P.root, "rulesets", "list-itdog-telegram-ip.json"))
        self.assertFalse(core.update_lists()["rebuilt"])
        self.assertEqual(len(applied), n)


if __name__ == "__main__":
    unittest.main()
