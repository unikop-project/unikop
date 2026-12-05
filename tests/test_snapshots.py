"""Snapshots of the config that ran before an apply («Вернуть как было») and the REALITY key messages."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from unikop import core, links  # noqa: E402
from unikop.model import normalize  # noqa: E402
from test_audit2 import Root  # noqa: E402


def cfg(*names):
    return normalize({"sections": [{"name": n, "action": "direct", "lists": {"domains": ["%s.example" % n.lower()]}}
                                   for n in names]})


class Store(Root):
    def test_save_list_get(self):
        sid = core.save_snapshot(cfg("A", "B"), now=1000)
        self.assertEqual(sid, "1000")
        self.assertEqual(core.snapshots(), [{"id": "1000", "at": 1000, "sections": 2, "enabled": 2}])
        self.assertEqual([s["name"] for s in core.snapshot("1000")["sections"]], ["A", "B"])
        mode = os.stat(os.path.join(core.P.snapshots, "1000.json")).st_mode & 0o777
        self.assertEqual(mode, 0o600)  # it holds the same keys as config.json

    def test_same_second_does_not_overwrite(self):
        self.assertEqual(core.save_snapshot(cfg("A"), now=5), "5")
        self.assertEqual(core.save_snapshot(cfg("B"), now=5), "6")
        self.assertEqual([s["id"] for s in core.snapshots()], ["6", "5"])

    def test_keeps_the_newest_ten(self):
        for t in range(1, 14):
            core.save_snapshot(cfg("A"), now=t * 10)
        ids = [s["id"] for s in core.snapshots()]
        self.assertEqual(len(ids), core.SNAPSHOTS_KEEP)
        self.assertEqual(ids[0], "130")
        self.assertNotIn("30", ids)

    def test_missing_bad_and_damaged(self):
        for sid in ("1", "../config", ""):
            with self.assertRaises(core.UnikopError):
                core.snapshot(sid)
        os.makedirs(core.P.snapshots, exist_ok=True)
        with open(os.path.join(core.P.snapshots, "7.json"), "w") as f:
            f.write("{not json")
        with self.assertRaises(core.UnikopError):
            core.snapshot("7")
        self.assertEqual(core.snapshots(), [])  # an unreadable file is skipped, not an error


class OnApply(Root):
    def setUp(self):
        super().setUp()
        self.real_apply = core.apply

        def fake_apply(force_subs=False, log=print):
            with open(core.P.config) as f:
                core.write_atomic(core.applied_path(), f.read())
            return {"applied": True, "warnings": []}
        core.apply = fake_apply

    def tearDown(self):
        core.apply = self.real_apply
        super().tearDown()

    def test_change_keeps_what_ran_before(self):
        core.save_and_apply(cfg("Old"))  # first apply: nothing ran before it
        self.assertEqual(core.snapshots(), [])
        res = core.save_and_apply(cfg("Old", "New"))
        self.assertIn("snapshot", res)
        self.assertEqual([s["name"] for s in core.snapshot(res["snapshot"])["sections"]], ["Old"])

    def test_same_config_makes_no_snapshot(self):
        core.save_and_apply(cfg("A"))
        res = core.save_and_apply(cfg("A"))
        self.assertNotIn("snapshot", res)
        self.assertEqual(core.snapshots(), [])

    def test_failed_apply_makes_no_snapshot(self):
        core.save_and_apply(cfg("A"))

        def boom(force_subs=False, log=print):
            raise core.UnikopError("sing-box не запустился")
        core.apply = boom
        with self.assertRaises(core.UnikopError):
            core.save_and_apply(cfg("A", "B"))
        self.assertEqual(core.snapshots(), [])


class Api(Root):
    def test_list_and_get(self):
        from unikop import api
        core.save_snapshot(cfg("A"), now=42)
        sent = []
        h = api.Handler.__new__(api.Handler)
        h.send = lambda code, body: sent.append((code, body))
        h.fail = lambda code, msg: sent.append((code, msg))
        h.h_get_snapshots([])
        h.h_get_snapshots(["42"])
        h.h_get_snapshots(["42", "x"])
        self.assertEqual(sent[0], (200, {"snapshots": [{"id": "42", "at": 42, "sections": 1, "enabled": 1}]}))
        self.assertEqual(sent[1][1]["config"]["sections"][0]["name"], "A")
        self.assertEqual(sent[2][0], 404)


class Diff(unittest.TestCase):
    def test_from_the_snapshot_side(self):
        snap = {"version": 3, "sections": [{"name": "A"}, {"name": "B", "enabled": False}, {"name": "Old"}]}
        cur = {"version": 3, "sections": [{"name": "B"}, {"name": "A"}, {"name": "New"}],
               "servers": [{"type": "link", "name": "S", "link": "trojan://pw@s.example:443?security=tls#S"}]}
        d = core.snapshot_diff(snap, cur)
        self.assertEqual(d["back"], ["Old"])
        self.assertEqual(d["gone"], ["New"])
        self.assertEqual(d["changed"], ["B"])
        self.assertTrue(d["order"])
        self.assertEqual(d["other"], ["servers"])

    def test_own_servers_of_an_older_snapshot_are_not_a_change(self):
        nl = {"type": "link", "name": "NL", "link": "trojan://pw@nl.example:443?security=tls#NL"}
        snap = {"version": 3, "sections": [{"name": "A", "destinations": "a.example", "connections": [dict(nl)]}]}
        cur = {"version": 3, "servers": [dict(nl)],
               "sections": [{"name": "A", "destinations": "a.example", "connections": [{"type": "server", "name": "NL"}]}]}
        d = core.snapshot_diff(snap, cur)
        self.assertEqual((d["changed"], d["other"]), ([], []))

    def test_listed_against_the_saved_config(self):
        self.assertEqual(core.snapshot_diff({"sections": []}, {"sections": []}),
                         {"back": [], "gone": [], "changed": [], "how": {}, "order": False, "other": []})

    def test_how_a_section_changes(self):
        a = {"version": 3, "sections": [{"name": "R", "destinations": "a.example", "enabled": False},
                                         {"name": "S", "destinations": "b.example"}]}
        b = {"version": 3, "sections": [{"name": "R", "destinations": "a.example"},
                                         {"name": "S", "destinations": "c.example"}]}
        self.assertEqual(core.snapshot_diff(a, b)["how"], {"R": "off", "S": "edit"})


class RealityKey(unittest.TestCase):
    BASE = "vless://11111111-2222-3333-4444-555555555555@h.example:443?security=reality&sni=www.example.com"

    def message(self, query):
        with self.assertRaises(links.LinkError) as cm:
            links.parse_link(self.BASE + query + "#NL")
        return str(cm.exception)

    def test_short_key_says_the_link_is_cut(self):
        m = self.message("&pbk=AAECAwQFBgcICQoLDA0ODxAR")
        self.assertIn("43", m)
        self.assertIn("скопируйте", m.lower())
        self.assertNotIn("base64", m)

    def test_bad_characters(self):
        m = self.message("&pbk=" + "A" * 42 + "!")
        self.assertIn("символы", m)

    def test_missing_key(self):
        self.assertIn("нет ключа REALITY", self.message(""))


if __name__ == "__main__":
    unittest.main()
