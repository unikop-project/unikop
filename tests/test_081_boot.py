"""0.8.1: UniFi's client that was there before our NAT rules (a gateway boots, UniFi writes its tables anew, the core is
switched). The kernel decides on NAT at a flow's first packet and keeps to it in conntrack, the client goes on from the
same port every 5 s: the tunnel stayed down for good. Reproduced with the real core and iptables in namespaces."""
import os
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from test_tunnels import FakeIptables  # noqa: E402
from unikop import cli, core, sidecar  # noqa: E402

LO, NS, GW = "127.0.0.1", "169.254.77.2", "169.254.77.1"
CLIENT, ENTRY = 40404, 51821


class Kernel(FakeIptables):
    """The gateway: its nat rules (FakeIptables) and conntrack. A flow is (orig, reply), each (src, sport, dst, dport)."""
    OPTIONS = {"--orig-src": (0, 0), "--orig-port-src": (0, 1), "--orig-dst": (0, 2), "--orig-port-dst": (0, 3),
               "--reply-src": (1, 0), "--reply-port-src": (1, 1), "--reply-dst": (1, 2), "--reply-port-dst": (1, 3)}

    def __init__(self):
        super().__init__()
        self.chains[("nat", "OUTPUT")] = ["-j UBIOS_OUTPUT_USER_HOOK"]
        self.flows, self.broken, self.active = [], (), True

    def __call__(self, *args, check=True, timeout=None):
        if args[0] in self.broken:
            raise core.UnikopError("%s: не ответила за %s с" % (args[0], timeout))
        if args[0] == "systemctl":
            self.cmds.append(args)
            return SimpleNamespace(returncode=0, stdout="active\n" if self.active else "inactive\n")
        if args[0] != "conntrack":
            done = super().__call__(*args, check=check, timeout=timeout)
            if args[:5] == ("iptables", "-w", "-t", "nat", "-S") and ("nat", args[5]) not in self.chains:
                done.returncode = 1  # no such chain: main_firewall tells by this whether there is something to undo
            return done
        self.cmds.append(args)
        assert args[1:4] == ("-D", "-p", "udp"), args
        want = [(self.OPTIONS[k], v) for k, v in zip(args[4::2], args[5::2])]
        gone = [f for f in self.flows if all(str(f[way][i]) == v for (way, i), v in want)]
        self.flows = [f for f in self.flows if f not in gone]
        return SimpleNamespace(returncode=0 if gone else 1, stdout="")

    def packet(self, src, sport, dst, dport):
        """Where it arrives: the flow it belongs to says so; the rules only when it is the first of a new one."""
        p = (src, sport, dst, dport)
        for orig, reply in self.flows:
            if p == orig:
                return reply[0]
            if p == reply:
                return orig[0]
        jumps = lambda parent, chain: "-j " + chain in self.chains[("nat", parent)]  # noqa: E731
        dnat = "-d 127.0.0.1/32 -p udp -m udp --dport %d -j DNAT --to-destination %s:%d" % (dport, NS, dport)
        to = NS if jumps("OUTPUT", "UNIKOP_NS_OUT") and dnat in self.chains.get(("nat", "UNIKOP_NS_OUT"), []) else dst
        snat = "-s 127.0.0.0/8 -o unikop-awg0 -j SNAT --to-source " + GW
        back = GW if to == NS and jumps("POSTROUTING", "UNIKOP_AWG_NAT") and snat in self.chains[("nat", "UNIKOP_AWG_NAT")] else src
        self.flows.append((p, (to, dport, back, sport)))
        return to

    def dial(self, port=CLIENT):
        """UniFi's client, a retry of its handshake: does it reach a core in the namespace or on the gateway?"""
        return self.packet(LO, port, LO, ENTRY)

    def dropped(self):
        return [c for c in self.cmds if c[0] == "conntrack"]


class Flows(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        core.set_root(self.tmp.name)
        self.k, self.ns, self.handshake, self.programs = Kernel(), True, None, {"iptables", "conntrack", "wg"}
        tunnels = lambda: {ENTRY: {"iface": "wgclt1", "handshake": self.handshake}}  # noqa: E731
        for patch in (mock.patch.object(core, "run", self.k), mock.patch.object(core, "ns_core", lambda name=None: self.ns),
                      mock.patch.object(core, "entry_ports", lambda: [ENTRY]), mock.patch.object(core, "tunnels", tunnels),
                      mock.patch("shutil.which", lambda name: "/usr/sbin/" + name if name in self.programs else None),
                      mock.patch.object(core, "load_config", lambda: {"settings": {}}),
                      mock.patch.object(sidecar, "write_ns_resolv", lambda main: False),  # a file of the live system
                      mock.patch("time.time", lambda: 1000000.0)):
            patch.start()
            self.addCleanup(patch.stop)

    def test_the_client_was_there_before_the_rules(self):
        self.assertEqual(self.k.dial(), LO)  # the gateway boots: nobody there, and the flow is in conntrack
        sidecar.firewall()
        core.guard()
        self.assertEqual(self.k.dial(), NS)
        self.assertEqual(self.k.flows[0][1], (NS, ENTRY, GW, CLIENT))

    def test_the_rules_are_there_and_the_client_is_stuck(self):
        # left by 0.8.0, or by a moment between two rules: the timer sees a tunnel without a session
        sidecar.firewall()
        core.guard()
        for stamp in (None, 1000000 - 181, 1000000 + 3600):  # never; longer ago than a session lives; the clock was set back
            self.k.flows = [((LO, CLIENT, LO, ENTRY), (LO, ENTRY, LO, CLIENT))]
            self.assertEqual(self.k.dial(), LO)
            self.handshake = stamp
            core.guard()
            self.assertEqual(self.k.dial(), NS, stamp)

    def test_the_client_came_between_dnat_and_snat(self):
        # UniFi wrote both tables anew: the timer's guard puts the DNAT back, sidecar.maint the SNAT a moment later
        core.guard()
        self.assertEqual(self.k.dial(), NS)
        self.assertEqual(self.k.flows[0][1][2], LO)  # the core would answer to its own loopback
        sidecar.maint()
        self.k.dial()
        self.assertEqual(self.k.flows[0][1], (NS, ENTRY, GW, CLIENT))

    def test_a_working_flow_is_never_cut(self):
        sidecar.firewall()
        core.guard()
        self.k.dial()
        self.k.packet(LO, 5000, LO, 53)  # not ours: dnsmasq, another tunnel, a VPN's own server
        self.k.packet("192.168.0.10", 60000, "203.0.113.5", ENTRY)
        self.k.packet(NS, ENTRY, GW, 41000)  # begun by the core in the namespace
        flows = list(self.k.flows)
        self.handshake = 1000000 - 60
        self.k.cmds = []
        core.guard()
        self.assertEqual(self.k.dropped(), [])  # nothing changed and the tunnel is up: the table is not even read
        self.k.chains[("nat", "OUTPUT")] = ["-j UBIOS_OUTPUT_USER_HOOK"]  # UniFi re-provisioned
        core.guard()
        self.k.chains[("nat", "POSTROUTING")] = []
        sidecar.maint()
        self.handshake = None
        core.guard()
        cli.cmd_guard(SimpleNamespace(remove=False))
        self.assertTrue(self.k.dropped())
        self.assertEqual(self.k.flows, flows)

    def test_the_core_moves_to_the_gateway_and_back(self):
        sidecar.ns_up()
        core.guard()
        self.assertEqual(self.k.dial(), NS)
        self.handshake = 1000000 - 5  # it worked a moment ago: nothing but the switch says that the flow is stale
        self.ns = False
        sidecar.ns_down()
        core.guard()
        self.assertEqual(self.k.dial(), LO)
        # the core on the gateway greets the client first: its flow, and the client's packets are answers in it
        self.k.flows = []
        self.k.packet(LO, ENTRY, LO, CLIENT)
        self.ns = True
        sidecar.ns_up()
        core.guard()
        self.k.packet(LO, ENTRY, LO, CLIENT)  # the old core until the restart
        cli.cmd_guard(SimpleNamespace(remove=False))  # ExecStartPre of the new one
        self.assertEqual(self.k.dial(), NS)

    def test_nothing_fails_without_it(self):
        self.k.dial()
        sidecar.firewall()
        self.programs.discard("conntrack")
        core.guard()
        cli.cmd_guard(SimpleNamespace(remove=False))
        self.assertEqual(self.k.dropped(), [])
        self.assertIn("-j UNIKOP_NS_OUT", self.k.chains[("nat", "OUTPUT")])
        self.programs.add("conntrack")
        self.k.broken = ("conntrack",)  # a table too large for its deadline
        core.guard()
        cli.cmd_guard(SimpleNamespace(remove=False))
        self.k.broken = ()
        with mock.patch.object(core, "tunnels", side_effect=core.UnikopError("wg: не ответила за 5 с")):
            core.guard()
        self.assertEqual(self.k.dial(), LO)
        core.guard()
        self.assertEqual(self.k.dial(), NS)


if __name__ == "__main__":
    unittest.main()
