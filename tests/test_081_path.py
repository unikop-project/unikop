"""0.8.1: the way from UniFi's VPN Client to the core: the entry's own addresses."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop.generator import generate_all  # noqa: E402

KEY = {"server_private": "x" * 43 + "=", "server_public": "z" * 43 + "=", "client_private": "w" * 43 + "=", "client_public": "y" * 43 + "="}
KEYS = {"main": KEY, "tv": KEY}


def config(core_="extended", **settings):
    return {"version": 3, "core": core_, "entries": [{"id": "main", "name": "Main", "port": 51821}, {"id": "tv", "port": 51822}],
            "settings": settings, "sections": []}


def entries(cfg=None, keys=KEYS, **kw):
    """(the entries of the built config by their tags, the whole config, the warnings)"""
    sb, warnings, _ = generate_all(cfg or config(), keys, {}, "x", **kw)
    return {e["tag"]: e for e in sb["endpoints"]}, sb, warnings


class Addresses(unittest.TestCase):
    """path-1: the core finds the source of a packet in the entry's own list and does not walk over all it has open."""

    def test_the_source_after_nat_is_the_entrys_own(self):
        built, _, _ = entries()
        self.assertEqual(built["in-main"]["address"], ["10.77.1.2/32", "10.77.1.1/32"])  # ours last: the core dials from the last one
        self.assertEqual(built["in-tv"]["address"], ["10.77.2.2/32", "10.77.2.1/32"])


if __name__ == "__main__":
    unittest.main()
