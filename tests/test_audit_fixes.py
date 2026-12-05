"""Regression tests for the issues found in the first code audit."""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, links, model, sidecar, srcip  # noqa: E402
from tests.test_tunnels import FakeIptables  # noqa: E402


class LocalFiles(unittest.TestCase):
    """Audit 1: local subscription / rule-set paths must not read arbitrary files or echo them."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.data = os.path.join(self.tmp.name, "data")
        os.makedirs(self.data)
        self.saved = (model.LOCAL_DIR, os.environ.get("UNIKOP_ROOT"))
        model.LOCAL_DIR = self.data
        os.environ["UNIKOP_ROOT"] = os.path.join(self.data, "unikop")
        core.set_root(os.environ["UNIKOP_ROOT"])
        core.init(log=lambda *_: None)

    def tearDown(self):
        model.LOCAL_DIR = self.saved[0]
        if self.saved[1] is None:
            os.environ.pop("UNIKOP_ROOT", None)
        else:
            os.environ["UNIKOP_ROOT"] = self.saved[1]
        self.tmp.cleanup()

    def test_paths(self):
        ok = os.path.join(self.data, "lists", "my.txt")
        self.assertTrue(model.local_path_ok(ok))
        for bad in ("/etc/shadow", self.data + "/../etc/shadow", self.data + "/./x", self.data + "/x/",
                    os.environ["UNIKOP_ROOT"], os.environ["UNIKOP_ROOT"] + "/keys.json"):
            self.assertFalse(model.local_path_ok(bad), bad)

    def test_normalize_refuses(self):
        for url in ("/etc/shadow", self.data + "/../etc/shadow", os.environ["UNIKOP_ROOT"] + "/keys.json"):
            with self.assertRaises(model.ModelError):
                model.normalize({"version": 2, "sections": [{"name": "R", "action": "bypass",
                                                             "rule_sets": [{"url": url}]}]})
            with self.assertRaises(model.ModelError):
                model.normalize({"version": 2, "sections": [{"name": "S", "connections": [
                    {"type": "subscription", "name": "x", "url": url}]}]})

    def test_symlink_out_of_data_refused(self):
        secret = os.path.join(self.tmp.name, "secret")
        with open(secret, "w") as f:
            f.write("root:$6$salt$hash:19000:0:99999:7:::\n")
        link = os.path.join(self.data, "innocent.txt")
        os.symlink(secret, link)
        with self.assertRaises(ValueError):
            core.read_local(link, 100)
        keys_link = os.path.join(self.data, "keys.txt")
        os.symlink(core.P.keys, keys_link)
        with self.assertRaises(ValueError):
            core.read_local(keys_link, 100)

    def test_fifo_and_swapped_link_refused(self):
        fifo = os.path.join(self.data, "pipe.txt")
        os.mkfifo(fifo)
        with self.assertRaises(ValueError):
            core.read_local(fifo, 100)  # returns at once instead of blocking for a writer
        target = os.path.join(self.data, "ok.txt")
        with open(target, "w") as f:
            f.write("ok\n")
        self.assertEqual(core.read_local(target, 100), b"ok\n")
        saved = os.path.realpath
        os.path.realpath = lambda p: target if p == target else saved(p)
        try:
            os.unlink(target)  # swapped for a link between realpath and open
            os.symlink(os.path.join(self.tmp.name, "elsewhere"), target)
            with self.assertRaises(OSError):
                core.read_local(target, 100)
        finally:
            os.path.realpath = saved

    def test_local_rule_set_errors_do_not_quote_the_file(self):
        path = os.path.join(self.data, "list.txt")
        with open(path, "w") as f:
            f.write("root:$6$salt$hash:19000:0:99999:7:::\n")
        cfg = model.normalize({"version": 2, "sections": [{"name": "R", "action": "bypass",
                                                           "rule_sets": [{"url": path}]}]})
        _, warnings, _ = core.refresh_rule_sets(cfg, force=True)
        self.assertEqual(len(warnings), 1)
        self.assertIn("строка 1", warnings[0])
        self.assertNotIn("$6$", warnings[0])
        # downloads still say what is wrong with the line
        with self.assertRaises(ValueError) as ctx:
            core.convert_rule_set(b"not a domain!\n", True)
        self.assertIn("not a domain", str(ctx.exception))

    def test_local_subscription_errors_do_not_quote_the_file(self):
        path = os.path.join(self.data, "sub.txt")
        with open(path, "w") as f:
            f.write("password=hunter2 note=see https://x\nadmin:secret\n")
        cfg = model.normalize({"version": 2, "sections": [{"name": "S", "connections": [
            {"type": "subscription", "name": "x", "url": path}]}]})
        subs, warnings, _ = core.refresh_subscriptions(cfg, force=True)
        self.assertEqual(subs[":servers/x"], [])
        self.assertNotIn("hunter2", " ".join(warnings))
        self.assertNotIn("secret", " ".join(warnings))


class Links(unittest.TestCase):
    def test_only_scheme_shaped_lines_are_links(self):
        got, errs = links.parse_subscription("vless://u@h:443#a\npassword=x url=https://y\n")
        self.assertEqual(got, ["vless://u@h:443#a"])
        self.assertEqual(len(errs), 1)

    def test_unknown_scheme_not_echoed_unless_scheme_shaped(self):
        with self.assertRaises(links.LinkError) as ctx:
            links.parse_link("socks5://h:1")
        self.assertIn("socks5", str(ctx.exception))
        with self.assertRaises(links.LinkError) as ctx:
            links.parse_link("secret token here://x")
        self.assertNotIn("secret", str(ctx.exception))


class LinkValidation(unittest.TestCase):
    """Nodes sing-box would reject at `check` (and so block every apply) are refused one by one."""
    K32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"  # 32 bytes, padding stripped
    K16 = "AAAAAAAAAAAAAAAAAAAAAA"

    def bad(self, link):
        with self.assertRaises(links.LinkError, msg=link):
            links.parse_link(link)

    def test_ss2022(self):
        import base64
        cred = base64.urlsafe_b64encode(("2022-blake3-aes-256-gcm:" + self.K32).encode()).decode()
        _, ob = links.parse_link("ss://%s@h.example:443#a" % cred)
        self.assertEqual(ob["password"], self.K32 + "=")  # padding restored
        cred = base64.urlsafe_b64encode(b"2022-blake3-aes-256-gcm:AAAA").decode()
        self.bad("ss://%s@h.example:443" % cred)
        cred = base64.urlsafe_b64encode(("2022-blake3-aes-128-gcm:" + self.K16 + ":" + self.K16).encode()).decode()
        self.assertEqual(links.parse_link("ss://%s@h.example:443" % cred)[1]["method"], "2022-blake3-aes-128-gcm")

    def test_refused(self):
        u = "vless://00000000-0000-4000-8000-000000000000@h.example:443?security=tls&"
        for q in ("encryption=mlkem768x25519plus.native.0rtt.x", "pcs=ab12", "vcn=x.example", "ech=AEX",
                  "fp=chrome_120", "sni=a%0D%0Ab", "sni=a&sni=b"):
            self.bad(u + q)
        self.assertEqual(links.parse_link(u + "sni=a&sni=a&fp=Firefox")[1]["tls"]["utls"]["fingerprint"], "firefox")
        self.bad("trojan://pw@h.example:443?flow=xtls-rprx-vision")
        self.bad("hysteria2://pw@h.example:443?mport=6000-5000")
        self.bad("hysteria2://pw@h.example:6000-5000")
        self.bad("hysteria2://pw@h.example:443?obfs=salamander")


class Destinations(unittest.TestCase):
    def test_typos_refused(self):
        for bad in ("*.example.com", "1.2.3.256", "full:*.x.com"):
            with self.assertRaises(model.ModelError, msg=bad):
                model.parse_destinations(bad)
        self.assertEqual(model.parse_destinations("example.com\n1.2.3.4")["ip_cidr"], ["1.2.3.4/32"])


class Redirects(unittest.TestCase):
    def test_https_to_http_refused(self):
        import urllib.request
        h = core._HttpsOnlyRedirects()
        req = urllib.request.Request("https://a.example/sub")
        with self.assertRaises(urllib.error.HTTPError):
            h.redirect_request(req, None, 302, "Found", {}, "http://a.example/sub")
        self.assertIsNotNone(h.redirect_request(req, None, 302, "Found", {}, "https://b.example/sub"))


class Restart(unittest.TestCase):
    """Audit 3: the first "active" after a restart is not proof the core runs."""

    def setUp(self):
        self.saved = (core.run, core.unit_state)
        core.run = lambda *a, **k: None
        self.t = [0.0]

    def tearDown(self):
        core.run, core.unit_state = self.saved

    def clock(self):
        return self.t[0]

    def sleep(self, s):
        self.t[0] += s

    def test_stable_core_passes(self):
        core.unit_state = lambda: ("active", "100")
        core.restart(sleep=self.sleep, clock=self.clock)
        self.assertLess(self.t[0], 4)

    def test_crash_loop_fails(self):
        # dies at once, systemd brings it back every ~3.5 s with a new PID
        def state():
            cycle = self.t[0] % 3.5
            return ("active", str(int(self.t[0] // 3.5) + 100)) if cycle < 1.0 else ("activating", "0")
        core.unit_state = state
        with self.assertRaises(core.UnikopError):
            core.restart(sleep=self.sleep, clock=self.clock)

    def test_slow_start_passes(self):
        core.unit_state = lambda: ("activating", "0") if self.t[0] < 3 else ("active", "7")
        core.restart(sleep=self.sleep, clock=self.clock)


class HealthSurvivesClashErrors(unittest.TestCase):
    """Audit 5: a failed select must not abort the tick or lose the failure count."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        os.makedirs(core.P.run)
        self.saved = (core.clash, core.select)
        proxies = {"fo:nl": {"type": "Selector", "now": "nl", "all": ["nl", "direct"]}, "nl": {"type": "VLESS"}}
        core.clash = lambda path, *a, **k: {"proxies": proxies}

        def select(group, name):
            raise core.UnikopError("Clash API недоступен")
        core.select = select

    def tearDown(self):
        core.clash, core.select = self.saved
        self.tmp.cleanup()

    def test_tick_completes(self):
        down = lambda tag: tag == "direct"  # noqa: E731  (the internet works, the server does not)
        core.health_tick(now=1, probe=down, log=lambda *_: None)
        events = core.health_tick(now=2, probe=down, log=lambda *_: None)
        self.assertTrue(any("не удалось переключить" in e for e in events))
        with open(core.health_path()) as f:
            self.assertEqual(json.load(f)["fo:nl"]["fails"], 2)


class SidecarFirewall(unittest.TestCase):
    """Audit 4, 9, 10."""

    def setUp(self):
        self.fake = FakeIptables()
        self.saved = (sidecar.run, core.write_atomic)
        sidecar.run = self.fake
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        saved_write = core.write_atomic
        core.write_atomic = lambda path, text, mode=0o600: None if path.startswith("/etc/netns") else saved_write(path, text, mode)

    def tearDown(self):
        sidecar.run, core.write_atomic = self.saved
        self.tmp.cleanup()

    def test_new_connections_from_lan_dropped(self):
        sidecar.firewall()
        fwd = self.fake.chains[("filter", "UNIKOP_AWG_FWD")]
        self.assertEqual(fwd[-1], "-o unikop-awg0 -j DROP")
        self.assertLess(fwd.index("-o unikop-awg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"),
                        fwd.index("-o unikop-awg0 -j DROP"))

    def test_srcip_and_sidecar_do_not_fight_for_first_place(self):
        sidecar.firewall()
        self.fake.chains[("nat", "POSTROUTING")].append("-j UBIOS_POSTROUTING")
        sidecar._ensure_first_jump("nat", "POSTROUTING", srcip.CHAIN)
        first = list(self.fake.chains[("nat", "POSTROUTING")])
        n = len(self.fake.cmds)
        sidecar._ensure_first_jump("nat", "POSTROUTING", sidecar.NAT_CHAIN)
        sidecar._ensure_first_jump("nat", "POSTROUTING", srcip.CHAIN)
        self.assertEqual(self.fake.chains[("nat", "POSTROUTING")], first)
        self.assertFalse(any("-I" in c or "-D" in c for c in self.fake.cmds[n:]))
        self.assertEqual(first[-1], "-j UBIOS_POSTROUTING")
        # but UniFi's rule in front still gets us moved up
        self.fake.chains[("nat", "POSTROUTING")].insert(0, "-j UBIOS_FIRST")
        sidecar._ensure_first_jump("nat", "POSTROUTING", sidecar.NAT_CHAIN)
        self.assertEqual(self.fake.chains[("nat", "POSTROUTING")][0], "-j UNIKOP_AWG_NAT")


class GuardNeverOpensPorts(unittest.TestCase):
    """The 30 s guard re-run must not flush the chain (ports open for a moment) when nothing changed."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        core.init(log=lambda *_: None)
        self.chains = {"INPUT": ["-j UBIOS_INPUT"]}
        self.cmds = []
        self.saved = (core.run, core.shutil.which)
        core.shutil.which = lambda tool: "/sbin/" + tool if tool == "iptables" else None

        def run(*args, check=True, timeout=None):
            a = list(args)[2:]  # drop tool, -w
            if a[0] == "-t":
                a = a[2:]  # one table is enough here
            self.cmds.append(" ".join(a))
            out, rc = "", 0
            op, chain = a[0], a[1]
            rules = self.chains.get(chain)
            if op == "-S":
                if rules is None:
                    rc = 1
                else:
                    out = "\n".join(["-N %s" % chain] + ["-A %s %s" % (chain, r) for r in rules])
            elif op == "-N":
                self.chains[chain] = []
            elif op == "-I":
                pos = int(a[2]) if len(a) > 2 and a[2].isdigit() else 1
                body = a[3:] if len(a) > 2 and a[2].isdigit() else a[2:]
                rules.insert(pos - 1, " ".join(body))
            elif op == "-D":
                if a[2].isdigit():
                    del rules[int(a[2]) - 1]
                elif " ".join(a[2:]) in rules:
                    rules.remove(" ".join(a[2:]))
                else:
                    rc = 1

            class R:
                pass
            r = R()
            r.returncode, r.stdout = rc, out
            return r
        core.run = run

    def tearDown(self):
        core.run, core.shutil.which = self.saved
        self.tmp.cleanup()

    def test_idempotent_and_ordered(self):
        core.guard()
        self.assertEqual(self.chains["INPUT"], ["-j UNIKOP_GUARD", "-j UBIOS_INPUT"])
        self.assertIn("! -i lo -p udp -m udp --dport 51821 -j DROP", self.chains["UNIKOP_GUARD"])
        n = len(self.cmds)
        core.guard()
        self.assertFalse(any(c.startswith(("-F", "-D", "-I")) for c in self.cmds[n:]))  # nothing touched
        # UniFi put its rule in front and left a stale jump below: ours goes first, stale one removed
        self.chains["INPUT"] = ["-j UBIOS_FIRST", "-j UNIKOP_GUARD", "-j UBIOS_INPUT"]
        core.guard()
        self.assertEqual(self.chains["INPUT"], ["-j UNIKOP_GUARD", "-j UBIOS_FIRST", "-j UBIOS_INPUT"])
        self.assertFalse(any(c.startswith("-F") for c in self.cmds))


class SidecarApplyRollback(unittest.TestCase):
    """Audit 6 and 9: the sidecar follows a main-core rollback; no leftovers without tunnels."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        core.set_root(self.tmp.name)
        self.cmds = []
        self.saved = (sidecar.run, sidecar.install_unit, sidecar.ns_up, sidecar.ns_down, sidecar._exists_ns,
                      sidecar.firewall_present)

        def run(*args, check=True):
            self.cmds.append(" ".join(args))

            class R:
                returncode, stdout = 0, "active" if args[:2] == ("systemctl", "is-active") else ""
            return R()
        sidecar.run = run
        sidecar.install_unit = lambda: None
        sidecar.ns_up = lambda: self.cmds.append("ns_up")
        sidecar.ns_down = lambda: self.cmds.append("ns_down")
        self.ns = True
        sidecar._exists_ns = lambda: self.ns
        sidecar.firewall_present = lambda: False
        os.makedirs(core.P.bin)
        exe = core.core_path("forkop")
        with open(exe, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(exe, 0o755)
        self.unit_dir = os.path.join(self.tmp.name, "systemd")
        os.makedirs(self.unit_dir)
        from unikop import system
        self.saved_dir = system.SYSTEMD_DIR
        system.SYSTEMD_DIR = self.unit_dir

    def tearDown(self):
        (sidecar.run, sidecar.install_unit, sidecar.ns_up, sidecar.ns_down, sidecar._exists_ns,
         sidecar.firewall_present) = self.saved
        from unikop import system
        system.SYSTEMD_DIR = self.saved_dir
        self.tmp.cleanup()

    def item(self, n):
        return ("S/n%d" % n, "link", "vless://u@h%d:443?type=xhttp#n%d" % (n, n))

    def test_rollback_restores_previous_layout(self):
        sidecar.apply([self.item(1)])
        with open(sidecar.config_path()) as f:
            first = f.read()
        sidecar.apply([self.item(2), self.item(1)])
        self.assertTrue(os.path.exists(sidecar.prev_path()))
        sidecar.rollback()
        with open(sidecar.config_path()) as f:
            self.assertEqual(f.read(), first)
        self.assertIn("systemctl restart %s" % sidecar.SERVICE, self.cmds)

    def test_rollback_of_first_apply_stops_it(self):
        sidecar.apply([self.item(1)])
        self.cmds.clear()
        sidecar.rollback()
        self.assertIn("systemctl disable --now %s" % sidecar.SERVICE, self.cmds)

    def test_no_tunnels_takes_namespace_down_and_can_roll_back(self):
        sidecar.apply([self.item(1)])
        open(os.path.join(self.unit_dir, sidecar.SERVICE + ".service"), "w").close()
        sidecar.apply([])
        self.assertIn("ns_down", self.cmds)
        self.cmds.clear()
        sidecar.rollback()
        self.assertIn("systemctl restart %s" % sidecar.SERVICE, self.cmds)

    def test_main_rollback_calls_sidecar_rollback(self):
        saved = (core.guard, core.restart, core.check_ports, core.service_state, core.singbox_check,
                 sidecar.apply, sidecar.rollback, sidecar.touched)
        try:
            core.init(log=lambda *_: None)
            core.guard = lambda: None
            core.check_ports = lambda: []
            core.singbox_check = lambda path: None
            core.service_state = lambda: "active"
            sidecar.apply = lambda items, level="warn", log=print: []
            sidecar.touched = lambda: True
            core.restart = lambda: None
            core.apply(log=lambda *_: None)
            calls = []
            sidecar.rollback = lambda: calls.append("rollback")

            def restart():
                calls.append("restart")
                if calls.count("restart") == 1:
                    raise core.UnikopError("сервис не запустился")
            core.restart = restart
            with self.assertRaises(core.UnikopError):
                core.apply(log=lambda *_: None)
            self.assertEqual(calls, ["restart", "rollback", "restart"])
        finally:
            (core.guard, core.restart, core.check_ports, core.service_state, core.singbox_check,
             sidecar.apply, sidecar.rollback, sidecar.touched) = saved


class UiChunksFromManifest(unittest.TestCase):
    """Chunks left over from an older Network build must not block embedding."""

    def test_manifest_picks_live_chunks(self):
        from unikop import uipatch
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        js = os.path.join(tmp.name, "app-unifi", "react", "js")
        os.makedirs(js)
        for n in ("settings.old111.js", "settings.new222.js", "settings-vpn-layout.aaa.js", "settings-vpn-client.x.js"):
            open(os.path.join(js, n), "w").close()
        with self.assertRaises(uipatch.UiPatchError):
            uipatch.find_chunks(js)  # two settings chunks, no manifest
        with open(os.path.join(tmp.name, "app-unifi", "manifest.json"), "w") as f:
            json.dump({"uiIndex": "react/js/swai.1.js",
                       "prefetch": ["react/js/settings.new222.js", "react/js/settings-vpn-layout.aaa.js"]}, f)
        found = uipatch.find_chunks(js)
        self.assertEqual(os.path.basename(found["settings"]), "settings.new222.js")
        self.assertEqual(os.path.basename(found["layout"]), "settings-vpn-layout.aaa.js")


class UiPatchRetry(unittest.TestCase):
    """Audit 8: a patch that fails on given chunks is reported once, not every 30 s."""

    def test_reported_once_per_chunk_set(self):
        from unikop import uipatch
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        core.set_root(os.path.join(tmp.name, "root"))
        os.makedirs(core.P.root)
        js = os.path.join(tmp.name, "js")
        os.makedirs(js)
        for name in ("settings.0123456789abcdef.js", "settings-vpn-layout.0123456789abcdef.js"):
            with open(os.path.join(js, name), "w") as f:
                f.write("var x=1;")  # no anchors: patching fails
        with open(os.path.join(core.P.root, "ui.enabled"), "w") as f:
            f.write("1\n")
        saved = (uipatch.NGINX_UI_CONF, uipatch.run)
        uipatch.NGINX_UI_CONF = os.path.join(tmp.name, "ui.conf")
        uipatch.run = lambda *a, **k: None
        try:
            self.assertIn("встраивание выключено", uipatch.maint(js))
            self.assertIsNone(uipatch.maint(js))
            os.rename(os.path.join(js, "settings.0123456789abcdef.js"), os.path.join(js, "settings.fedcba9876543210.js"))
            self.assertIn("встраивание выключено", uipatch.maint(js))  # new Network build: tried again
        finally:
            uipatch.NGINX_UI_CONF, uipatch.run = saved


if __name__ == "__main__":
    unittest.main()
