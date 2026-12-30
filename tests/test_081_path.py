"""0.8.1: the way from UniFi's VPN Client to the core: the entry's own addresses, the client's port, the MTU."""
import json
import os
import re
import subprocess
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from test_071_core import WG, Router, config as router_config  # noqa: E402
from unikop import bypass, cli, core, srcip  # noqa: E402
from unikop.history import History  # noqa: E402
from unikop.generator import GATEWAY_ONLY, ConfigError, client_conf, generate_all, validate_entries  # noqa: E402

KEY = {"server_private": "x" * 43 + "=", "server_public": "z" * 43 + "=", "client_private": "w" * 43 + "=", "client_public": "y" * 43 + "="}
KEYS = {"main": KEY, "tv": KEY}
LISTED = ["192.168.0.20", "192.168.0.42"]


def config(core_="extended", mtu=None, **settings):
    main = {"id": "main", "name": "Main", "port": 51821}
    return {"version": 3, "core": core_, "entries": [dict(main, mtu=mtu) if mtu else main, {"id": "tv", "port": 51822}],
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


class ClientPort(unittest.TestCase):
    """path-2: the core greets UniFi's client first, and nothing changes while its port is not known."""

    def test_where_the_client_is(self):
        for name, address in (("extended", "169.254.77.1"), ("sing-box", "127.0.0.1")):
            built, _, _ = entries(config(name), client_ports={51821: 40404})
            peer = built["in-main"]["peers"][0]
            self.assertEqual((peer.get("address"), peer.get("port"), peer.get("persistent_keepalive_interval")), (address, 40404, 25))
            self.assertEqual(built["in-tv"]["peers"], [{"public_key": KEY["client_public"], "allowed_ips": ["0.0.0.0/0"]}])

    def test_unknown_is_as_before(self):
        for ports in (None, {}, {51999: 40404}):
            self.assertEqual(entries(client_ports=ports)[0]["in-main"]["peers"], [{"public_key": KEY["client_public"], "allowed_ips": ["0.0.0.0/0"]}])

    def ports(self, endpoints, listen, returncode=0):
        def run(*args, check=True, timeout=None):
            if listen is None:
                raise core.UnikopError("wg: not found")
            text = endpoints if args[2:] == ("all", "endpoints") else listen[args[2]] + "\n"
            return mock.Mock(returncode=returncode, stdout=text)
        with mock.patch.object(core, "run", run):
            return srcip.client_ports([51821, 51822])

    def test_the_port_of_the_client(self):
        main, moved = "wgclt1\tkey\t127.0.0.1:51821\n", "wgclt1\tkey\t169.254.77.2:51821\n"
        other = "wgclt2\tkey\t198.51.100.7:51821\nwgsrv1\tkey\t127.0.0.1:51821\n"
        self.assertEqual(self.ports(main + other, {"wgclt1": "40404"}), {51821: 40404})
        self.assertEqual(self.ports(moved, {"wgclt1": "40404"}), {51821: 40404})  # the peer moved by our own packet
        self.assertEqual(self.ports(main + "wgclt3\tkey\t127.0.0.1:51822\n", {"wgclt1": "40404", "wgclt3": "40405"}), {51821: 40404, 51822: 40405})

    def test_a_port_that_is_not_known(self):
        main = "wgclt1\tkey\t127.0.0.1:51821\n"
        self.assertEqual(self.ports(main, None), {})  # no `wg` here
        self.assertEqual(self.ports(main, {"wgclt1": "40404"}, returncode=1), {})
        self.assertEqual(self.ports(main, {"wgclt1": "0"}), {})
        self.assertEqual(self.ports(main, {"wgclt1": ""}), {})
        for n in (2, 3):  # which of them is alive is not known
            many = "".join("wgclt%d\tkey\t127.0.0.1:51821\n" % i for i in range(1, n + 1))
            self.assertEqual(self.ports(many, {"wgclt%d" % i: "4040%d" % i for i in range(1, n + 1)}), {})


class Mtu(unittest.TestCase):
    """path-4, path-5: 1440 with new keys only, never more in the namespace, the same in the core and in the .conf."""

    def of(self, cfg, keys=KEYS):
        built, _, warnings = entries(cfg, keys)
        conf = int(re.search(r"MTU = (\d+)", client_conf(cfg, keys, "main")).group(1))
        self.assertEqual(built["in-main"]["mtu"], conf)
        return conf, [w for w in warnings if "MTU" in w]

    def test_of_an_entry(self):
        new = {"main": dict(KEY, mtu=1440), "tv": KEY}
        for name in ("extended", "sing-box"):
            self.assertEqual(self.of(config(name)), (1340, []))  # imported into UniFi before 0.8.1
            self.assertEqual(self.of(config(name), new), (1440, []))
            self.assertEqual(self.of(config(name, mtu=1380), new), (1380, []))

    def test_too_large_for_the_namespace(self):
        got, warnings = self.of(config("extended", mtu=1500))
        self.assertEqual((got, len(warnings)), (1440, 1), warnings)
        self.assertIn("«Main»: MTU 1500", warnings[0])
        self.assertEqual(self.of(config("sing-box", mtu=1500)), (1500, []))
        validate_entries(config(mtu=1500))  # lowered, not refused: the owner's config must go on applying
        self.assertRaises(ConfigError, validate_entries, config(mtu=1501))


class Gateway(Router):
    """The real build and timer, with what `ip`, `wg`, the core and the panel's history say."""

    def setUp(self):
        super().setUp()
        self.wg, self.addr = {"wgclt1": (51821, "40404")}, "1: lo    inet 127.0.0.1/8 scope host lo\n5: br0    inet 192.168.0.1/24 scope global br0\n"
        self.conns, self.peer_key = [], "key"
        self.patch((core, "run", self.run_), (core, "clash", lambda path, *a, **k: {"proxies": {}, "connections": self.conns}))

    def run_(self, *args, check=True, timeout=None):
        out = ""
        if args[:2] == ("wg", "show"):
            if args[2:] == ("all", "endpoints"):
                out = "".join("%s\t%s\t127.0.0.1:%d\n" % (i, self.peer_key, port) for i, (port, _) in self.wg.items())
            elif args[3] == "listen-port":
                out = self.wg[args[2]][1] + "\n"
        elif args[:2] == ("wg", "set"):
            self.assertEqual((args[3:6], args[6][:10]), (("peer", self.peer_key, "endpoint"), "127.0.0.1:"))
            self.wg[args[2]] = (int(args[6][10:]), self.wg[args[2]][1])
        elif args[:2] == ("ip", "-4"):
            out = self.addr
        return mock.Mock(returncode=0, stdout=out)

    def history(self, clients=None, days=None, raw=None):
        now = int(time.time())
        data = {"clients": {ip: {"series": [[now - 60 * age, 1, 1, {}]], "hosts": {h: [9, now] for h in hosts}} for ip, (age, hosts) in (clients or {}).items()},
                "days": {d: {"devices": {ip: [up, 0] for ip, up in devices.items()}} for d, devices in (days or {}).items()}}
        with open(os.path.join(core.P.run, "history.json"), "w", encoding="utf-8") as f:
            f.write(json.dumps(data) if raw is None else raw)

    def conn(self, source, destination, down=9, kind="wireguard/in-main", host=""):
        self.conns.append({"id": str(len(self.conns)), "upload": 9, "download": down,
                           "metadata": {"type": kind, "sourceIP": source, "destinationIP": destination, "host": host}})

    def reached(self):
        with open(os.path.join(core.P.run, "lan-reached.json"), encoding="utf-8") as f:
            return json.load(f)

    def guard(self):
        """ExecStartPre of the core's unit."""
        cli.cmd_guard(SimpleNamespace(remove=False))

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

    def test_how_many(self):
        # measured, an upload of a device that is not listed: 171 MB/s in 0.8.0, 138 with 64 of them, 113 with 128
        self.history({"10.1.0.%d" % (i + 1): (i, []) for i in range(100)}, {"2026-12-01": {"192.168.0.9": 5}})
        self.conn("10.2.0.1", "203.0.113.1")
        self.assertEqual(srcip.listed_devices(), ["10.1.0.%d" % (i + 1) for i in range(63)] + ["10.2.0.1"])  # open now, then the latest

    # ---- the devices opened through the tunnel, as it happens

    def test_opened_by_name(self):
        self.history({"192.168.0.42": (1, ["nas.example"]), "192.168.0.30": (1, [])})
        panel = History(os.path.join(core.P.run, "history.json"))
        self.conn("192.168.0.42", "192.168.0.30", host="nas.example")
        panel.record_traffic(self.conns)
        self.conns.clear()  # 7 hours later: nothing is open, and the history has only ever had the name
        self.assertEqual(self.reached(), ["192.168.0.30"])
        self.assertEqual(srcip.listed_devices(), ["192.168.0.42"])

    def test_the_timer_writes_it_down_too(self):
        self.save(router_config(settings={"preserve_source_ip": False}))  # also before the setting is on
        self.conn("10.77.1.2", "192.168.0.30", host="nas.example")
        self.maint()
        self.assertEqual(self.reached(), ["192.168.0.30"])

    def test_what_is_not_a_device_that_answered(self):
        self.conn("192.168.0.42", "192.168.0.30", down=0)
        self.conn("192.168.0.42", "192.168.0.31", kind="mixed/speed-in")
        for other in ("203.0.113.1", "10.77.1.1", "172.217.0.1", "fd00::5", "", None):
            self.conn("192.168.0.42", other)
        self.conns += [{"id": "x", "download": 5}, {"id": "y", "download": 5, "metadata": None}]
        self.assertEqual(srcip.note_reached(self.conns), set())
        self.assertEqual(srcip.note_reached(None), set())

    def test_an_update_keeps_what_the_history_still_knows(self):
        self.history({"192.168.0.42": (1, ["192.168.0.30", "nas.example"]), "192.168.0.30": (1, [])})
        self.maint()  # the first tick of the new version; «Применить» comes a day later
        self.history({"192.168.0.42": (1, []), "192.168.0.30": (1, [])})
        self.assertEqual(srcip.listed_devices(), ["192.168.0.42"])

    def test_nothing_is_written_when_nothing_is_new(self):
        for ip in ("192.168.0.30", "192.168.0.31"):
            self.conn("192.168.0.42", ip)
        srcip.note_reached(self.conns)
        with mock.patch.object(core, "write_atomic", mock.Mock(side_effect=AssertionError)), \
                mock.patch.object(core, "read_json", mock.Mock(side_effect=AssertionError)):
            for _ in range(3):
                self.assertEqual(srcip.note_reached(self.conns), {"192.168.0.30", "192.168.0.31"})

    def test_the_file_is_damaged_or_gone(self):
        path = os.path.join(core.P.run, "lan-reached.json")
        self.history({"192.168.0.42": (1, ["192.168.0.30"])})
        self.conn("192.168.0.42", "192.168.0.31")
        for raw in (None, "", "{", "null", "{}", "[1, null]", '["192.168.0.30"'):
            if raw is None:
                srcip.note_reached(self.conns)
                os.unlink(path)
            else:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(raw)
            got = srcip.note_reached(self.conns)
            self.assertIn("192.168.0.31", got, raw)
            self.assertEqual(set(self.reached()), got, raw)
            self.assertEqual("192.168.0.30" in got, raw not in ("{}", "[1, null]"), raw)

    def test_no_more_than_so_many(self):
        srcip._reached("10.%d.%d.1" % (i // 200, i % 200) for i in range(srcip.REACHED_MAX + 50))
        srcip._reached(["192.168.0.30"])
        self.assertEqual((len(self.reached()), self.reached()[-1]), (srcip.REACHED_MAX, "192.168.0.30"))

    def test_two_processes(self):
        code = ("import sys, time; sys.path.insert(0, %r)\nfrom unikop import core, srcip\ncore.set_root(%r)\n"
                "print(flush=True); sys.stdin.readline()\n"
                "for i in range(25): srcip._reached(['192.168.%%s.%%d' %% (sys.argv[1], i)])" % (os.path.dirname(HERE), core.P.root))
        all_ = [subprocess.Popen([sys.executable, "-c", code, str(n)], stdin=subprocess.PIPE, stdout=subprocess.PIPE) for n in range(3)]
        for p in all_:
            p.stdout.readline()
        for p in all_:
            p.stdin.write(b"\n")
            p.stdin.close()
        for p in all_:
            self.assertEqual(p.wait(), 0)
            p.stdout.close()
        self.assertEqual(set(self.reached()), {"192.168.%d.%d" % (n, i) for n in range(3) for i in range(25)})
        self.assertEqual(srcip._reached(), set(self.reached()))

    # ---- the setting has been turned on

    def listed(self):
        return self.entry()["address"][:-2]

    def turn_on(self, seen=()):
        self.save(router_config(settings={"preserve_source_ip": False}))
        self.maint()
        self.conns.clear()
        for ip in seen:
            self.conn(ip, "203.0.113.1")  # opened during «Проверить и включить»
        self.save(router_config(settings={"preserve_source_ip": True}))
        self.assertEqual(self.listed(), [ip + "/32" for ip in seen])
        self.maint(30)  # nobody yet: UniFi's NAT holds the connections that were open
        self.conn("192.168.0.42", "203.0.113.1")
        self.conn("192.168.0.60", "203.0.113.1")

    def test_turned_on(self):
        for seen in ([], ["192.168.0.40"]):  # with nobody, or with the few that a check has just seen
            self.turn_on(seen)
            started = self.restarted
            for later in (60, 90, 600):
                self.assertEqual(self.maint(later), "", later)
            self.assertEqual(self.restarted, started)
            self.assertIn("IP устройств", self.maint(700))
            self.assertEqual((self.restarted, self.listed()[-2:]), (started + 1, ["192.168.0.42/32", "192.168.0.60/32"]))
            self.conn("192.168.0.99", "203.0.113.1")
            for later in (730, 1400, 90000):
                self.assertEqual(self.maint(later), "", later)
            self.assertEqual(self.restarted, started + 1)
            self.assertFalse(core.config_pending(core.load_config()))

    def test_turned_on_and_the_rebuild_fails(self):
        self.turn_on()
        started = self.restarted
        self.maint(60)
        self.failing = 1
        self.assertIn("предупреждение", self.maint(700))
        self.assertEqual((self.failing, self.restarted, self.listed()), (0, started + 1, []))  # the way back restarts too
        for later in (730, 1400, 90000):
            self.assertEqual(self.maint(later), "", later)
        self.assertEqual(self.restarted, started + 1)

    def test_turned_on_with_nobody_to_list(self):
        self.save(router_config(settings={"preserve_source_ip": True}))
        started = self.restarted
        self.conn("10.77.1.2", "203.0.113.1")
        self.conn("192.168.0.30", "203.0.113.1")
        self.conn("192.168.0.42", "192.168.0.30")
        self.conns[-1]["metadata"]["sourceIP"] = "192.168.0.30"  # the only device is one that is opened through the tunnel
        for later in (60, 700, 1400):
            self.assertEqual(self.maint(later), "", later)
        self.assertEqual(self.restarted, started)

    def test_turned_on_and_a_draft(self):
        self.turn_on()
        self.maint(60)
        core.save_config(dict(core.load_config(), sections=[]))  # by SSH, not applied
        self.maint(700)
        self.assertEqual(self.listed(), ["192.168.0.42/32", "192.168.0.60/32"])
        self.assertEqual([s["name"] for s in core.applied_config()["sections"]], ["V"])
        self.assertTrue(core.config_pending(core.load_config()))

    def test_turned_on_and_a_full_disk(self):
        self.turn_on()
        self.maint(60)
        started, write = self.restarted, core.write_atomic

        def full(path, *a, **k):
            if path.endswith("relist.json"):
                raise OSError(28, "No space left on device")
            return write(path, *a, **k)
        with mock.patch.object(core, "write_atomic", full):
            self.maint(700)
        self.assertEqual(self.restarted, started)  # it could not be told from done: every 30 s, for ever

    def test_an_update_does_not_rebuild(self):
        self.save(router_config(settings={"preserve_source_ip": True}))
        started = self.restarted
        self.conn("192.168.0.42", "203.0.113.1")
        with mock.patch.object(core, "rebuild_wanted", lambda: True):  # built by 0.8.0, for which nobody is listed
            for later in (60, 700, 90000):
                self.assertEqual(self.maint(later), "", later)
        self.assertEqual((self.restarted, os.path.exists(os.path.join(core.P.run, "relist.json"))), (started, False))

    # ---- before a start of the core

    def state_of(self):
        st = os.stat(core.P.run_config)
        return st.st_ino, st.st_mtime_ns

    def test_unifi_made_its_client_anew(self):
        self.save(router_config())
        self.maint()
        os.utime(core.P.run_config, (1000000000, 1000000000))
        before, started = core.read_json(core.P.run_config), self.restarted
        self.wg = {"wgclt1": (51821, "50505")}
        self.guard()
        after = core.read_json(core.P.run_config)
        self.assertEqual(self.entry()["peers"][0]["port"], 50505)
        for sb in (before, after):
            sb["endpoints"][0]["peers"][0].pop("port")
        self.assertEqual(after, before)
        # «Применено…», the notes of its subscriptions and of the sections past the VPN: it is the same config
        self.assertEqual(os.stat(core.P.run_config).st_mtime_ns, 1000000000 * 10 ** 9)
        self.assertIsNotNone(core.subs_applied())
        self.assertTrue(bypass.known())
        self.assertFalse(core.config_pending(core.load_config()))
        self.assertEqual((self.maint(60), self.maint(7200), self.restarted), ("", "", started))

    def test_the_client_came_after_the_config(self):
        self.wg = {}
        self.save(router_config())
        self.assertNotIn("port", self.entry()["peers"][0])
        self.wg = {"wgclt1": (51821, "40404")}  # its .conf has just been uploaded
        self.guard()
        got = self.entry()["peers"][0]
        self.save(router_config())
        self.assertEqual((got["port"], got), (40404, self.entry()["peers"][0]))

    def test_a_section_named_like_an_entry(self):
        """Its WireGuard server is «in-home/WG», and has no port: the core's start was not told of the new one."""
        self.save(dict(router_config(), sections=[{"name": "in-home", "action": "connection", "destinations": "example.com",
                                                   "connections": [{"type": "wireguard", "name": "WG", "conf": WG}]}]))
        self.assertIn("in-home/WG", [e["tag"] for e in core.read_json(core.P.run_config)["endpoints"]])
        self.wg = {"wgclt1": (51821, "50505")}
        self.guard()
        self.assertEqual(self.entry()["peers"][0]["port"], 50505)

    def test_nothing_new_or_not_clear(self):
        self.save(router_config())
        was = self.state_of()
        self.guard()
        self.wg = {}  # UniFi has not started its client yet
        self.guard()
        self.wg = {"wgclt1": (51821, "50505"), "wgclt2": (51821, "50506")}
        self.guard()
        self.wg = {"wgclt1": (51999, "50505")}
        self.guard()
        self.assertEqual(self.state_of(), was)
        self.wg = {"wgclt1": (51821, "50505")}
        for change in (lambda sb: sb["endpoints"][0]["peers"].append({}), lambda sb: sb["endpoints"][0].pop("peers"),
                       lambda sb: sb.pop("endpoints"), lambda sb: sb.pop("experimental"), None):
            sb = core.read_json(core.P.run_config, {})
            if change:
                change(sb)
            core.write_atomic(core.P.run_config, json.dumps(sb) if change else "{")
            was = self.state_of()
            self.guard()  # and never an exception: the core must start
            self.assertEqual(self.state_of(), was)
            core.write_atomic(core.P.run_config, "{}")
            core.apply(log=lambda *_: None)
            self.assertEqual(self.entry()["peers"][0]["port"], 50505)
            self.wg = {"wgclt1": (51821, "60606")}
            self.guard()
            self.assertEqual(self.entry()["peers"][0]["port"], 60606)
            self.wg = {"wgclt1": (51821, "50505")}
            core.apply(log=lambda *_: None)
        os.unlink(core.P.run_config)
        self.guard()
        self.assertFalse(os.path.exists(core.P.run_config))

    def test_an_apply_at_the_same_time(self):
        # the core crashed and systemd starts it while an apply puts its config in place: that one must stay
        self.save(router_config())
        new = dict(core.read_json(core.P.run_config), log={"level": "debug"})
        self.wg = {"wgclt1": (51821, "50505")}
        with core.run_lock():
            t = threading.Thread(target=self.guard)
            t.start()
            t.join(.3)
            core.write_atomic(core.P.run_config, json.dumps(new))
        t.join(10)
        got = core.read_json(core.P.run_config)
        self.assertEqual((got["log"], got["endpoints"][0]["peers"][0]["port"]), ({"level": "debug"}, 50505))

    def test_the_client_followed_the_other_core(self):
        # without the conntrack program: sing-box on the gateway greeted from a port the kernel gave, and back in the
        # namespace nobody was there: no internet, whatever was restarted
        self.save(router_config())
        self.peer_key, self.wg = core.read_json(core.P.keys)["main"]["server_public"], {"wgclt1": (36235, "40404")}
        self.ran("sing-box")
        self.guard()
        self.assertEqual(self.wg, {"wgclt1": (51821, "40404")})
        self.assertEqual(self.entry()["peers"][0]["port"], 40404)
        self.ran("sing-box")
        self.peer_key, self.wg = "somebody", {"wgclt1": (36235, "40404")}  # not our client
        self.guard()
        self.assertEqual(self.wg, {"wgclt1": (36235, "40404")})
        self.peer_key = core.read_json(core.P.keys)["main"]["server_public"]
        core.select_core_link("sing-box")
        core.apply(log=lambda *_: None)
        self.guard()  # on the gateway it is there that the core answers
        self.assertEqual(self.wg, {"wgclt1": (36235, "40404")})

    def ran(self, name):
        """The core before the one that starts now."""
        core.write_atomic(core.applied_path(), json.dumps(dict(core.read_json(core.applied_path()), core=name)))

    def test_the_entrys_port_was_changed(self):
        """UniFi's client has the old one in its .conf: it is «Нет VPN Client» at once, and not after its next restart."""
        self.save(router_config())
        self.peer_key, self.wg = core.read_json(core.P.keys)["main"]["server_public"], {"wgclt1": (51821, "40404")}
        cfg = core.load_config()
        cfg["entries"][0]["port"] = 51899
        self.save(cfg)
        self.guard()
        self.assertEqual((self.entry()["listen_port"], self.wg), (51899, {"wgclt1": (51821, "40404")}))

    def test_a_scan_of_another_network(self):
        """One packet to every address, and nobody answered: the hosts of the history said they were opened."""
        h = History(os.path.join(core.P.run, "history.json"))
        for i in range(2, 200):
            self.conn("192.168.0.42", "192.168.78.%d" % i, down=0)
        self.conn("192.168.0.42", "192.168.78.250")
        self.conn("192.168.0.42", "203.0.113.9", down=0)
        for ago, conns in ((200, []), (190, self.conns), (10, [])):  # the minute of it is over
            h.record_traffic(conns, now=time.time() - ago)
        h.save()
        with open(h.path, encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(sorted(set(re.findall(r"192\.168\.78\.\d+|203\.0\.113\.9", text))), ["192.168.78.250", "203.0.113.9"])
        srcip.listed_devices()
        self.assertEqual(self.reached(), ["192.168.78.250"])

    # ---- the build

    def test_applied(self):
        self.history({"192.168.0.42": (1, [])})
        self.save(router_config(settings={"preserve_source_ip": True}))
        self.assertEqual(self.entry()["address"], ["192.168.0.42/32", "10.77.1.2/32", "10.77.1.1/32"])
        self.assertEqual(self.entry()["peers"][0].get("port"), 40404)
        self.save(router_config(settings={"preserve_source_ip": False}))
        self.assertEqual(self.entry()["address"], ["10.77.1.2/32", "10.77.1.1/32"])  # UniFi's NAT: no device is a source

    def test_nothing_is_rebuilt_or_pending_because_of_them(self):
        self.history({"192.168.0.42": (1, [])})
        self.save(router_config(settings={"preserve_source_ip": True}))
        self.maint()
        started, applied, ran, snapshots = self.restarted, core.applied_revision(), core.read_json(core.P.run_config), core.list_snapshot_ids()
        self.history({"192.168.0.42": (1, []), "192.168.0.60": (0, [])})
        self.wg = {"wgclt1": (51821, "50505")}
        for later in (60, 7 * 3600):
            self.maint(later)
        self.assertEqual(self.restarted, started)
        self.assertEqual((core.applied_revision(), core.read_json(core.P.run_config), core.list_snapshot_ids()), (applied, ran, snapshots))
        self.assertFalse(core.config_pending(core.load_config()))
        self.assertTrue(core.runs_cached_lists(core.load_config()))  # it runs these servers: no rebuild after an update of unikop
        # and the next build, whatever it is for, takes them
        core.apply(log=lambda *_: None)
        self.assertEqual((self.entry()["address"][:2], self.entry()["peers"][0]["port"]), (["192.168.0.42/32", "192.168.0.60/32"], 50505))

    def test_an_update_keeps_the_mtu_of_imported_entries(self):
        cfg = router_config()
        cfg["entries"] = [{"id": "main", "name": "Main", "port": 51821}]
        self.save(cfg)
        self.assertEqual(self.entry()["mtu"], 1440)  # made now, imported later
        keys = core.read_json(core.P.keys, {})
        del keys["main"]["mtu"]  # made by 0.8.0, and its .conf with 1340 is in UniFi
        core.write_atomic(core.P.keys, json.dumps(keys))
        cfg["entries"].append({"id": "tv", "name": "TV", "port": 51822})
        self.save(cfg)
        self.assertEqual([e["mtu"] for e in core.read_json(core.P.run_config)["endpoints"]], [1340, 1440])
        self.assertEqual([re.search(r"MTU = (\d+)", client_conf(core.load_config(), core.read_json(core.P.keys, {}), i)).group(1) for i in ("main", "tv")], ["1340", "1440"])


if __name__ == "__main__":
    unittest.main()
