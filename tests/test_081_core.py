"""0.8.1: downloads that break off or never begin, a power cut, a clock that is wrong, the way back after «Применить»."""
import base64
import contextlib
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
import zlib
from unittest import mock

from tests import test_071_platform
from tests.test_071_core import A, Checked, Router, config, link
from unikop import applycheck, catalog, cli, core, diag, i18n, system
from unikop.generator import rule_set_key

SRS = b"SRS\x03" + zlib.compress(os.urandom(50000))
ONE, TWO, ELSE = "https://lists.example/one.srs", "https://lists.example/two.srs", "https://other.example/three.srs"
SILENT = urllib.error.URLError(socket.timeout("timed out"))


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


class DeadDns(Checked):
    def test_the_timers_own_way_out_is_no_recovery(self):
        after = {"gateway": True, "core": True, "dns": False}
        self.patch((core, "run_dns_port", lambda: 5399), (core, "dns_suspended", lambda: self.suspended))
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
