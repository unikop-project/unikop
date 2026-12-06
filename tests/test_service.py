"""Starting and stopping the core from the panel, and telling whether UniFi's VPN Client is connected."""
import json
import os
import tempfile
import unittest

from unikop import cli, core, srcip


class Result:
    def __init__(self, stdout="", returncode=0):
        self.stdout, self.returncode = stdout, returncode


class Service(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        core.init(log=lambda *_: None)
        self.calls = []
        self.state = "active"
        self.saved = {k: getattr(core, k) for k in ("run", "restart", "service_state", "reset_failover", "tunnels",
                                                   "shutil")}

        def run(*args, check=True, timeout=None):
            self.calls.append(args)
            if args[:2] == ("systemctl", "stop"):
                self.state = "inactive"
            return Result() if args[0] == "systemctl" else Result(returncode=1)  # no firewall here
        core.run = run
        core.restart = lambda: self.calls.append(("restart",)) or setattr(self, "state", "active")
        core.service_state = lambda: self.state
        core.reset_failover = lambda: None
        core.tunnels = lambda: {}

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(core, k, v)
        self.tmp.cleanup()

    def test_stop_marks_and_start_clears(self):
        st = core.service_control("stop")
        self.assertIn(("systemctl", "stop", "unikop.service"), self.calls)
        self.assertTrue(st["stopped_by_user"])
        self.assertTrue(os.path.exists(core.stopped_path()))
        with self.assertRaises(core.UnikopError):  # nothing applied yet: there is no config to start
            core.service_control("start")
        core.write_atomic(core.P.run_config, json.dumps({"endpoints": []}))
        st = core.service_control("start")
        self.assertIn(("restart",), self.calls)
        self.assertFalse(st["stopped_by_user"])
        self.assertFalse(os.path.exists(core.stopped_path()))

    def test_unknown_action(self):
        with self.assertRaises(core.UnikopError):
            core.service_control("reboot")

    def test_timer_leaves_a_stopped_core_stopped(self):
        core.service_control("stop")
        saved = core.applied_config
        core.applied_config = lambda: self.fail("the timer must not rebuild a core stopped from the panel")
        try:
            cli.cmd_maint(None)
        finally:
            core.applied_config = saved

    def test_timer_forgets_the_stop_once_the_core_runs_again(self):
        # Stopped from the panel, then a reboot started it: a later crash must be rebuilt, not left alone.
        core.service_control("stop")
        self.state = "active"
        saved = core.applied_config
        core.applied_config = lambda: None
        try:
            cli.cmd_maint(None)
        finally:
            core.applied_config = saved
        self.assertFalse(os.path.exists(core.stopped_path()))
        self.assertFalse(core.status()["stopped_by_user"])


class Tunnels(unittest.TestCase):
    def test_handshake_of_our_vpn_client(self):
        saved = (core.run, core.shutil, srcip.entry_interfaces)

        class Which:
            @staticmethod
            def which(tool):
                return "/usr/bin/" + tool

        def run(*args, check=True, timeout=None):
            if args[:3] == ("wg", "show", "wgclt1"):
                return Result("pubA\t1700000000\npubB\t0\n")
            return Result()
        try:
            core.run, core.shutil, srcip.entry_interfaces = run, Which, lambda: {"wgclt1": 51821, "wgclt2": 51822}
            orig = core.run

            def run2(*args, check=True, timeout=None):
                if args[:3] == ("wg", "show", "wgclt2"):
                    return Result("pubC\t0\n")
                return orig(*args, check=check, timeout=timeout)
            core.run = run2
            self.assertEqual(core.tunnels(), {51821: {"iface": "wgclt1", "handshake": 1700000000},
                                              51822: {"iface": "wgclt2", "handshake": None}})
        finally:
            core.run, core.shutil, srcip.entry_interfaces = saved


if __name__ == "__main__":
    unittest.main()
