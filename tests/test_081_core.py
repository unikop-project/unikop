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
