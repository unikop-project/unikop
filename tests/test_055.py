"""0.5.5: a subscription is kept on the router as links, not as the provider's file. A list read by an
older unikop (0.5.3 dropped finalmask, so tuna-transfer's servers came without their mask) stayed as it
was until the next scheduled refresh: after an update the owner had to run `unikop apply --refresh`."""
import hashlib
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unikop import core, update  # noqa: E402
from unikop.model import normalize  # noqa: E402

KEY = ":servers/P"
DE = "trojan://pw@a.example:443#DE\n"


def config(name="P"):
    return normalize({"version": 2, "settings": {"update_interval": "24h"}, "sections": [{"name": "S", "connections": [
        {"type": "subscription", "name": name, "url": "https://s.example/x"}]}]})


class Reread(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.run)
        self.asked = 0
        self.body = DE

    def tearDown(self):
        self.tmp.cleanup()

    def fetch(self, conn):
        self.asked += 1
        return self.body

    def refresh(self, cfg=None, fetch=None):
        notes = []
        subs, warnings, changed = core.refresh_subscriptions(cfg or config(), fetch=fetch or self.fetch, notes=notes)
        return subs, warnings, changed, notes

    def ver(self, key=KEY):
        return core.sub_path(key)[:-4] + ".ver"

    def read_by(self, version):
        """The cache as an older unikop left it: no mark (before 0.5.5) or another version's."""
        if version is None:
            os.unlink(self.ver())
            return
        with open(core.sub_path(KEY), encoding="utf-8") as f:
            text = f.read()
        with open(self.ver(), "w") as f:
            f.write("%s %s\n" % (version, hashlib.sha256(text.encode()).hexdigest()[:16]))

    def test_a_list_read_by_another_version_is_fetched_again(self):
        self.refresh()
        self.assertEqual(self.asked, 1)
        self.assertTrue(core._read_by_this(KEY))
        self.refresh()
        self.assertEqual(self.asked, 1)  # fresh and read by this version: not asked again
        for old in (None, "0.1.0"):
            self.read_by(old)
            # the same server, read another way this time
            self.body = "trojan://pw@a.example:443?sni=%s.example#DE\n" % ("b" if old is None else "c")
            subs, warnings, changed, notes = self.refresh()
            self.assertEqual(warnings, [])
            self.assertTrue(changed)  # the timer rebuilds the config with it
            self.assertEqual(notes, ["«P»: перечитана после обновления unikop"])
            self.assertTrue(core._read_by_this(KEY))
        asked = self.asked
        self.refresh()
        self.assertEqual(self.asked, asked)  # once per update, not on every tick

    def test_the_same_copy_only_gets_the_mark(self):
        self.refresh()
        self.read_by(None)
        subs, warnings, changed, notes = self.refresh()
        self.assertEqual((self.asked, changed, notes), (2, False, []))
        self.assertTrue(core._read_by_this(KEY))

    def test_what_the_provider_changed_meanwhile_is_said_too(self):
        self.refresh()
        self.read_by("0.1.0")
        self.body = DE + "trojan://pw@b.example:443#FI\n"
        self.assertEqual(self.refresh()[3], ["«P»: перечитана после обновления unikop; серверов было 1, стало 2"])

    def test_a_list_rewritten_by_a_version_without_marks(self):
        """Rolled back to 0.5.4, which refreshes the list and leaves 0.5.5's mark; updated again: the mark
        must not vouch for the list 0.5.4 wrote."""
        self.refresh()
        with open(core.sub_path(KEY), "w", encoding="utf-8") as f:
            f.write("trojan://pw@a.example:443?sni=old.example#DE\n")
        self.refresh()
        self.assertEqual(self.asked, 2)
        self.assertEqual(core._cached_links(KEY), [DE.strip()])

    def test_a_dev_build_is_another_reader(self):
        self.refresh()
        with mock.patch.object(update, "build_info", return_value={"channel": "dev", "commit": "a" * 40}):
            self.refresh()
            self.assertEqual(self.asked, 2)
            self.refresh()
            self.assertEqual(self.asked, 2)

    def test_a_provider_down_after_the_update_keeps_the_old_list(self):
        self.refresh()
        self.read_by("0.1.0")

        def down(conn):
            self.asked += 1
            raise OSError("down")
        subs, warnings, changed, _ = self.refresh(fetch=down)
        self.assertEqual(subs[KEY], [DE.strip()])
        self.assertFalse(changed)
        self.assertIn("используется прежний", warnings[0])
        self.assertFalse(core._read_by_this(KEY))  # still to be read again
        asked = self.asked
        self.refresh(fetch=down)
        self.assertEqual(self.asked, asked)  # and the provider is not asked every 30 seconds
        self.assertEqual(core.refresh_subscriptions(config(), force=True, fetch=self.fetch)[0][KEY], [DE.strip()])
        self.assertTrue(core._read_by_this(KEY))

    def test_a_renamed_subscription_keeps_its_mark(self):
        self.refresh()
        self.refresh(config("Q"))
        self.assertEqual(self.asked, 1)
        self.assertTrue(core._read_by_this(":servers/Q"))

    def test_an_adopted_list_without_a_mark_drops_a_stale_one(self):
        self.refresh()
        self.read_by(None)
        with open(self.ver(":servers/Q"), "w") as f:  # left behind by another list under the new key
            f.write("x\n")
        self.refresh(config("Q"))
        self.assertEqual(self.asked, 2)  # read again: a mark vouches only for the list it was written with
        self.assertTrue(core._read_by_this(":servers/Q"))

    def test_the_mark_lives_as_long_as_its_list(self):
        self.refresh()
        core.prune_caches(config(), now=10 ** 12)
        self.assertTrue(core._read_by_this(KEY))
        core.prune_caches(config("Q"), now=10 ** 12)  # P is gone from the config, past the grace week
        self.assertFalse(os.path.exists(self.ver()))
        self.assertFalse(os.path.exists(core.sub_path(KEY)))


if __name__ == "__main__":
    unittest.main()
