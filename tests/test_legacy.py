"""Moving from unifi-forkop (the name up to 0.8): old units, routes, chains and hook removed."""
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, legacy  # noqa: E402


class Cleanup(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.systemd, self.nginx, self.boot = (os.path.join(t, d) for d in ("systemd", "nginx", "on_boot.d"))
        for d in (self.systemd, self.nginx, self.boot):
            os.makedirs(d)
        for u in legacy.OLD_UNITS:
            open(os.path.join(self.systemd, u), "w").close()
        open(os.path.join(self.systemd, "unikop.service"), "w").close()  # ours stays
        for n in legacy.OLD_NGINX:
            open(os.path.join(self.nginx, n), "w").close()
        open(os.path.join(self.nginx, "shared-runnable-network.conf"), "w").close()  # UniFi's stays
        open(os.path.join(self.boot, legacy.OLD_HOOK), "w").close()
        self.cmds = []
        self.chains = {"UFK_GUARD", "UFK_SRC", "UFK_AWG_FWD", "UFK_AWG_NAT"}
        self.jumps = {("INPUT", "UFK_GUARD"): 1, ("POSTROUTING", "UFK_SRC"): 2}
        self.saved = core.run

        def run(*args, check=True, timeout=None):
            a = list(args)
            self.cmds.append(" ".join(a))
            rc, out = 0, ""
            if a[0] in ("iptables", "ip6tables"):
                op, chain = a[4], a[5]
                if op == "-S":
                    rc = 0 if chain in self.chains and a[0] == "iptables" else 1
                elif op == "-D":
                    key = (chain, a[7])
                    if self.jumps.get(key):
                        self.jumps[key] -= 1
                    else:
                        rc = 1
                elif op == "-X":
                    self.chains.discard(chain)
            elif a[:3] == ["ip", "netns", "list"]:
                out = "ufk-awg (id: 0)\nother\n"

            class R:
                pass
            r = R()
            r.returncode, r.stdout = rc, out
            return r
        core.run = run

    def tearDown(self):
        core.run = self.saved
        self.tmp.cleanup()

    def test_everything_old_goes_ours_stays(self):
        done = legacy.cleanup(log=lambda *_: None, systemd_dir=self.systemd, nginx_dir=self.nginx,
                              on_boot_dir=self.boot)
        self.assertEqual(sorted(os.listdir(self.systemd)), ["unikop.service"])
        self.assertEqual(os.listdir(self.nginx), ["shared-runnable-network.conf"])
        self.assertEqual(os.listdir(self.boot), [])
        self.assertEqual(self.chains, set())
        self.assertEqual(self.jumps, {("INPUT", "UFK_GUARD"): 0, ("POSTROUTING", "UFK_SRC"): 0})
        self.assertIn("ip netns del ufk-awg", self.cmds)
        self.assertTrue(any(c.startswith("systemctl disable --now unifi-forkop.service") for c in self.cmds))
        self.assertTrue(done)
        # a second run finds nothing to do
        self.cmds.clear()
        self.assertEqual(legacy.cleanup(log=lambda *_: None, systemd_dir=self.systemd, nginx_dir=self.nginx,
                                        on_boot_dir=self.boot), ["пространство ufk-awg"])


if __name__ == "__main__":
    unittest.main()
