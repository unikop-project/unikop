"""0.8.1: an open panel learns that config.json was saved elsewhere (the rest: tests/e2e/v081_draft.js)."""
import os
import unittest
from unittest import mock

from tests.test_071_core import Router as _Router, config
from unikop import api, core


class Revision(_Router):
    def test_the_status_says_which_configuration_is_saved(self):
        """An open page asks for the status only: what another tab, a phone or SSH saved was not seen. applied_at
        does not say it: it moves neither with a save alone nor with a hand edit, and does with a rebuild."""
        core.save_and_apply(config())
        first = core.status()["revision"]
        self.assertEqual(first, core.config_revision())  # the one /api/state gives and «Применить» sends back
        self.assertEqual(core.status()["revision"], first)
        core.apply()  # a rebuild of the same
        self.assertEqual(core.status()["revision"], first)
        core.save_config(config(settings={"disable_quic": True}))  # saved, not applied
        second = core.status()["revision"]
        self.assertNotIn(second, (first, None))
        with open(core.P.config, "a", encoding="utf-8") as f:  # by hand, and not even readable
            f.write("}")
        self.assertNotIn(core.status()["revision"], (first, second, None))
        os.unlink(core.P.config)
        self.assertIsNone(core.status()["revision"])

    def test_saved_while_the_state_was_read(self):
        """The old configuration went out with the revision of the new one: the save made from it passed the check
        and put the other tab's changes back."""
        core.save_config(config())
        load, sent = core.load_config, []

        def saved_meanwhile():
            cfg = load()
            with open(core.P.config, "a", encoding="utf-8") as f:
                f.write("\n")
            return cfg
        page = mock.Mock(spec=["send", "_status"], _status=lambda: {}, send=lambda code, data: sent.append(data))
        with mock.patch.object(core, "load_config", saved_meanwhile):
            api.Handler.h_get_state(page, "")
        self.assertNotEqual(sent[0]["revision"], core.config_revision())
        with self.assertRaises(core.Conflict):
            core._check_base(sent[0]["revision"])


if __name__ == "__main__":
    unittest.main()
