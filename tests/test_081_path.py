"""0.8.1: the way from UniFi's VPN Client to the core: the entry's own addresses."""
import json
import os
import sys
import time
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from test_071_core import Router, config as router_config  # noqa: E402
from unikop import core, srcip  # noqa: E402
from unikop.generator import GATEWAY_ONLY, generate_all  # noqa: E402

KEY = {"server_private": "x" * 43 + "=", "server_public": "z" * 43 + "=", "client_private": "w" * 43 + "=", "client_public": "y" * 43 + "="}
KEYS = {"main": KEY, "tv": KEY}
LISTED = ["192.168.0.20", "192.168.0.42"]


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

    def test_devices_are_listed_before_our_own(self):
        built, _, _ = entries(listed=LISTED)
        self.assertEqual(built["in-main"]["address"], ["192.168.0.20/32", "192.168.0.42/32", "10.77.1.2/32", "10.77.1.1/32"])
        self.assertEqual(built["in-tv"]["address"][-2:], ["10.77.2.2/32", "10.77.2.1/32"])

    def test_a_connection_to_a_listed_device_is_refused_and_its_dns_answered(self):
        def before_sniff(sb):
            rules = sb["route"]["rules"]
            return rules[:[r["action"] for r in rules].index("sniff")]
        for dns in ("unifi", "singbox"):
            plain, listed = (before_sniff(entries(config(dns_mode=dns), **kw)[1]) for kw in ({}, {"listed": LISTED}))
            self.assertEqual(plain[-1], {"ip_cidr": GATEWAY_ONLY, "action": "reject"})
            self.assertIn("127.0.0.0/8", GATEWAY_ONLY)  # what the core makes of a connection to a listed address
            self.assertEqual(listed, plain[:-1] + [{"inbound": ["in-main", "in-tv"], "ip_cidr": ["127.0.0.1/32"], "port": 53,
                                                    "action": "hijack-dns"}] + plain[-1:])


class Gateway(Router):
    """The real build and timer, with what `ip`, the core and the panel's history say."""

    def setUp(self):
        super().setUp()
        self.addr = "1: lo    inet 127.0.0.1/8 scope host lo\n5: br0    inet 192.168.0.1/24 scope global br0\n"
        self.conns = []
        self.patch((core, "run", self.run_), (core, "clash", lambda path, *a, **k: {"proxies": {}, "connections": self.conns}))

    def run_(self, *args, check=True, timeout=None):
        return mock.Mock(returncode=0, stdout=self.addr if args[:2] == ("ip", "-4") else "")

    def history(self, clients=None, days=None, raw=None):
        now = int(time.time())
        data = {"clients": {ip: {"series": [[now - 60 * age, 1, 1, {}]], "hosts": {h: [9, now] for h in hosts}} for ip, (age, hosts) in (clients or {}).items()},
                "days": {d: {"devices": {ip: [up, 0] for ip, up in devices.items()}} for d, devices in (days or {}).items()}}
        with open(os.path.join(core.P.run, "history.json"), "w", encoding="utf-8") as f:
            f.write(json.dumps(data) if raw is None else raw)

    def conn(self, source, destination, down=9, kind="wireguard/in-main"):
        self.conns.append({"upload": 9, "download": down, "metadata": {"type": kind, "sourceIP": source, "destinationIP": destination}})

    def entry(self):
        return next(e for e in core.read_json(core.P.run_config)["endpoints"] if e["tag"] == "in-main")

    # ---- which devices

    def test_devices_seen_in_the_tunnel(self):
        self.history({"192.168.0.42": (1, []), "192.168.0.9": (300, []), "10.77.1.2": (1, []), "100.64.0.7": (1, []), "fd00::5": (1, []),
                      "192.168.0.1": (1, []), "169.254.77.1": (1, []), "8.8.8.8": (1, [])}, {"2026-12-01": {"172.16.5.5": 5}})
        self.conn("10.0.0.3", "203.0.113.1")
        self.conn("192.168.0.77", "203.0.113.1", kind="mixed/speed-in")  # not through an entry
        self.assertEqual(srcip.listed_devices(), ["10.0.0.3", "172.16.5.5", "192.168.0.9", "192.168.0.42"])  # by number: always the same order

    def test_never_a_device_that_was_reached(self):
        self.history({"192.168.0.42": (1, ["192.168.0.30", "site.example"]), "192.168.0.30": (1, []), "192.168.0.31": (1, []), "192.168.0.32": (1, [])})
        self.conn("192.168.0.42", "192.168.0.31")
        self.conn("192.168.0.42", "192.168.0.32", down=0)  # nothing answered there
        self.assertEqual(srcip.listed_devices(), ["192.168.0.32", "192.168.0.42"])
        # the history forgets in 6 hours; listed then, the device would refuse the next connection
        self.conns.clear()
        self.history({"192.168.0.42": (1, []), "192.168.0.30": (1, []), "192.168.0.31": (1, [])})
        self.assertEqual(srcip.listed_devices(), ["192.168.0.42"])

    def test_the_latest_when_there_are_too_many(self):
        self.history({"10.1.%d.%d" % (i // 200, 1 + i % 200): (i, []) for i in range(srcip.LISTED_MAX + 40)}, {"2026-12-01": {"192.168.0.9": 5}})
        self.conn("10.2.0.1", "203.0.113.1")
        got = srcip.listed_devices()
        self.assertEqual((len(got), got[0], got[-1]), (srcip.LISTED_MAX, "10.1.0.1", "10.2.0.1"))
        self.assertNotIn("192.168.0.9", got)

    def test_when_it_cannot_be_told(self):
        for raw in ("{", "[]", "null", '{"clients": {"192.168.0.42": 5}}', '{"clients": {"192.168.0.42": {"series": [], "hosts": {}}}}', '{"days": {"x": {}}}'):
            self.history(raw=raw)
            self.assertEqual(srcip.listed_devices(), [], raw)
        self.history({"192.168.0.42": (1, [])})
        self.assertEqual(srcip.listed_devices(), ["192.168.0.42"])
        self.state = "inactive"  # nobody to ask what is open: the history will do
        self.patch((core, "clash", mock.Mock(side_effect=AssertionError)))
        self.assertEqual(srcip.listed_devices(), ["192.168.0.42"])
        self.addr = ""  # an own address of the gateway might be among them
        self.assertEqual(srcip.listed_devices(), [])

    def test_a_full_disk(self):
        self.history({"192.168.0.42": (1, ["192.168.0.30"]), "192.168.0.30": (1, [])})
        with mock.patch.object(core, "write_atomic", mock.Mock(side_effect=OSError(28, "No space left on device"))):
            self.assertEqual(srcip.listed_devices(), ["192.168.0.42"])

    # ---- the build

    def test_applied(self):
        self.history({"192.168.0.42": (1, [])})
        self.save(router_config(settings={"preserve_source_ip": True}))
        self.assertEqual(self.entry()["address"], ["192.168.0.42/32", "10.77.1.2/32", "10.77.1.1/32"])
        self.save(router_config(settings={"preserve_source_ip": False}))
        self.assertEqual(self.entry()["address"], ["10.77.1.2/32", "10.77.1.1/32"])  # UniFi's NAT: no device is a source

    def test_nothing_is_rebuilt_or_pending_because_of_them(self):
        self.history({"192.168.0.42": (1, [])})
        self.save(router_config(settings={"preserve_source_ip": True}))
        self.maint()
        started, applied, ran, snapshots = self.restarted, core.applied_revision(), core.read_json(core.P.run_config), core.list_snapshot_ids()
        self.history({"192.168.0.42": (1, []), "192.168.0.60": (0, [])})
        for later in (60, 7 * 3600):
            self.maint(later)
        self.assertEqual(self.restarted, started)
        self.assertEqual((core.applied_revision(), core.read_json(core.P.run_config), core.list_snapshot_ids()), (applied, ran, snapshots))
        self.assertFalse(core.config_pending(core.load_config()))
        self.assertTrue(core.runs_cached_lists(core.load_config()))  # it runs these servers: no rebuild after an update of unikop
        # and the next build, whatever it is for, takes them
        core.apply(log=lambda *_: None)
        self.assertEqual(self.entry()["address"][:2], ["192.168.0.42/32", "192.168.0.60/32"])


if __name__ == "__main__":
    unittest.main()
