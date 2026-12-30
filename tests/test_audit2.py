"""Second code audit: one test per fixed finding, named after it (В1, С4, ...)."""
import base64
import contextlib
import http.server
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, generator, links, model  # noqa: E402


class Root(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.saved_root = core.P.root
        core.set_root(os.path.join(self.tmp.name, "root"))
        os.makedirs(core.P.run)

    def tearDown(self):
        core.set_root(self.saved_root)
        self.tmp.cleanup()


def vmess(obj):
    return "vmess://" + base64.b64encode(json.dumps(obj).encode()).decode()


GOOD = "trojan://secret@good.example:443?security=tls&sni=good.example#Good"
BAD = ["vless://11111111-2222-3333-4444-555555555555@h.example:443?sni=a&sni=b#dup",
       "trojan://pw@[::1:443#broken-ipv6",
       vmess({"add": "h.example", "port": 443, "id": "11111111-2222-3333-4444-555555555555", "aid": "x"}),
       "vmess://" + base64.b64encode(b"[1, 2]").decode()]


class B1BadSubscriptionLines(unittest.TestCase):
    def test_bad_lines_are_skipped_with_a_warning(self):
        warnings = []
        nodes = generator.subscription_nodes({"name": "P"}, BAD + [GOOD], warnings)
        self.assertEqual([n[0] for n in nodes], ["Good"])
        self.assertEqual(len(warnings), len(BAD))

    def test_parsers_only_raise_link_error(self):
        for link in BAD:
            for fn in (links.parse_link, links.needs_forkop, links.link_summary):
                try:
                    fn(link)
                except links.LinkError:
                    pass


class C4CoreDownload(Root):
    def test_network_error_is_a_unikop_error_and_leaves_nothing(self):
        def down(url):
            raise urllib.error.URLError("network is unreachable")
        with self.assertRaises(core.UnikopError):
            core.install_core("forkop", fetch=down, log=lambda *_: None)
        self.assertFalse(os.path.exists(core.core_path("forkop") + ".new"))


class C10Ipv6Dns(unittest.TestCase):
    def test_bare_and_bracketed_ipv6(self):
        self.assertEqual(generator.dns_server("2001:4860:4860::8888", "b", "local")["server"], "2001:4860:4860::8888")
        s = generator.dns_server("[2001:db8::1]:5353", "b", "local")
        self.assertEqual((s["server"], s["server_port"]), ("2001:db8::1", 5353))
        cfg = model.normalize({"version": 2, "sections": [], "settings": {
            "bootstrap_dns": ["2001:4860:4860::8888"], "dns_servers": ["tls://dns.google"]}})
        self.assertEqual(cfg["settings"]["bootstrap_dns"], ["2001:4860:4860::8888"])

    def test_junk_is_a_model_error(self):
        for st in ({"bootstrap_dns": ["dns.google"]}, {"dns_servers": ["udp://[::1:53"]},
                   {"dns_servers": ["udp://h:99999"]}):
            with self.assertRaises(model.ModelError):
                model.normalize({"version": 2, "sections": [], "settings": st})


class C12Rename(unittest.TestCase):
    def apply(self, line, name):
        rx, repl = model.parse_rename(line)[0]
        return rx.sub(repl, name)

    def test_go_style_expansion(self):
        self.assertEqual(self.apply(r"^(\w+) (\w+) => $2-$1", "DE Frankfurt"), "Frankfurt-DE")
        self.assertEqual(self.apply(r"DE => \d", "DE 1"), r"\d 1")
        self.assertEqual(self.apply("x => $$1", "axb"), "a$1b")

    def test_missing_group_is_refused(self):
        with self.assertRaises(model.ModelError):
            model.parse_rename(r"^(\w+) => $2")


class Trickle(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "1000")
        self.end_headers()
        try:
            for _ in range(1000):
                self.wfile.write(b"x")
                self.wfile.flush()
                time.sleep(0.2)
        except (BrokenPipeError, ConnectionResetError, socket.error):
            pass


class C1Downloads(Root):
    def test_trickling_server_hits_the_deadline(self):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Trickle)
        srv.daemon_threads, srv.block_on_close = True, False
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            req = urllib.request.Request("http://127.0.0.1:%d/" % srv.server_address[1])
            start = time.monotonic()
            with self.assertRaises(ValueError):
                core.fetch_bytes(req, 10000, timeout=1, deadline=1)
            self.assertLess(time.monotonic() - start, 3)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_failed_download_waits_before_the_next_try(self):
        cfg = {"version": 2, "settings": {}, "sections": [
            {"name": "A", "rule_sets": [{"url": "https://x.example/a.srs"}]}]}
        calls = []

        def down(url):
            calls.append(url)
            raise OSError("no route")
        core.refresh_rule_sets(cfg, fetch=down)
        core.refresh_rule_sets(cfg, fetch=down)  # the next tick: too early
        self.assertEqual(len(calls), 1)
        core.refresh_rule_sets(cfg, force=True, fetch=down)  # "Обновить" in the panel still tries
        self.assertEqual(len(calls), 2)
        key = "rs:" + generator.rule_set_key("https://x.example/a.srs")
        self.assertGreater(core._retry_wait(key), 0)
        self.assertEqual(core._retry_wait(key, now=time.time() + 3600), 0)

        def up(url):
            calls.append(url)
            return b"SRS\x03" + zlib.compress(b"DATA")  # 0.8.5: a whole file: one that breaks off is refused
        files, _, _ = core.refresh_rule_sets(cfg, force=True, fetch=up)
        self.assertEqual(core._retry_wait(key), 0)

    def test_subscription_backoff(self):
        cfg = {"version": 2, "settings": {}, "sections": [{"name": "A", "action": "connection", "connections": [
            {"type": "subscription", "name": "P", "url": "https://p.example/s"}]}]}
        calls = []

        def down(conn):
            calls.append(1)
            raise OSError("no route")
        core.refresh_subscriptions(model.normalize(cfg), fetch=down)
        core.refresh_subscriptions(model.normalize(cfg), fetch=down)
        self.assertEqual(len(calls), 1)


class C6FullDisk(Root):
    def test_write_atomic_bytes_leaves_no_temp_file(self):
        path = os.path.join(core.P.root, "rulesets", "x.srs")
        core.write_atomic(path, b"old", 0o644)
        real = os.fdopen

        def failing(fd, *a, **kw):
            f = real(fd, *a, **kw)

            def write(_):
                raise OSError(28, "No space left on device")
            f.write = write
            return f
        os.fdopen = failing
        try:
            with self.assertRaises(OSError):
                core.write_atomic(path, b"new", 0o644)
        finally:
            os.fdopen = real
        self.assertEqual(os.listdir(os.path.dirname(path)), ["x.srs"])
        with open(path, "rb") as f:
            self.assertEqual(f.read(), b"old")



class SupersededApply(Root):
    """core.apply(if_revision=…) refuses, under the lock, a config that was overtaken."""

    def test_newer_apply_or_stop(self):
        core.write_atomic(core.applied_path(), json.dumps({"version": 2, "sections": []}))
        rev = core.applied_revision()
        core.write_atomic(core.applied_path(), json.dumps({"version": 2, "sections": [], "x": 1}))
        with self.assertRaises(core.Superseded):
            core.apply(cfg={"version": 2}, if_revision=rev)
        rev = core.applied_revision()
        core.write_atomic(core.stopped_path(), "1")
        with self.assertRaises(core.Superseded):
            core.apply(cfg={"version": 2}, if_revision=rev)


class B2MaintRebuild(Root):
    """The timer rebuilds from the last applied config and does not retry a rebuild that failed."""
    APPLIED = {"version": 2, "settings": {}, "sections": [
        {"name": "A", "action": "bypass", "rule_sets": [{"url": "https://x.example/a.srs"}]}]}
    PENDING = {"version": 2, "settings": {}, "sections": [
        {"name": "B", "action": "block", "rule_sets": [{"url": "https://x.example/b.srs"}]}]}

    def setUp(self):
        super().setUp()
        from unikop import cli, sidecar, srcip, system, uipatch
        self.cli = cli
        self.patches = [(core, "guard", lambda: None), (core, "service_state", lambda: "inactive"),
                        (system, "maint_web", lambda: None), (uipatch, "maint", lambda: None),
                        (sidecar, "maint", lambda: None), (srcip, "maint", lambda: None),
                        (core, "apply", self.fake_apply),
                        (core, "refresh_subscriptions", lambda cfg, force=False, notes=None: ({}, [], False)),
                        (core, "refresh_rule_sets", self.fake_rule_sets)]
        self.saved = [(m, n, getattr(m, n)) for m, n, _ in self.patches]
        for m, n, v in self.patches:
            setattr(m, n, v)
        self.applied, self.fail = [], False
        core.write_atomic(core.P.config, json.dumps(self.PENDING))
        core.write_atomic(core.P.run_config, json.dumps({"route": {"rule_set": []}}))

    def tearDown(self):
        for m, n, v in self.saved:
            setattr(m, n, v)
        super().tearDown()

    def fake_apply(self, force_subs=False, dry_run=False, log=print, cfg=None, if_revision=False):
        if if_revision is not False and core.applied_revision() != if_revision:
            raise core.Superseded("newer")
        self.applied.append(cfg)
        if self.fail:
            raise core.UnikopError("port never opened")
        return {"warnings": []}

    @staticmethod
    def fake_rule_sets(cfg, force=False):
        from unikop.generator import wanted_rule_sets
        return {k: "/x/%s.srs" % k for k, _, _, _ in wanted_rule_sets(cfg)}, [], False

    def maint(self):
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                self.cli.cmd_maint(None)
            except core.UnikopError:
                pass

    def test_rebuilds_from_the_applied_config(self):
        core.write_atomic(core.applied_path(), json.dumps(self.APPLIED))
        self.maint()
        self.assertEqual([c["sections"][0]["name"] for c in self.applied], ["A"])

    def test_pending_config_is_not_applied_by_the_timer(self):
        old = time.time() - 60
        os.utime(core.P.run_config, (old, old))  # config.json saved after the last apply
        self.maint()
        self.assertEqual(self.applied, [])

    def test_newer_apply_during_the_downloads_wins(self):
        core.write_atomic(core.applied_path(), json.dumps(self.APPLIED))
        plain = self.fake_rule_sets

        def slow_download(cfg, force=False):  # the admin applies B while the timer downloads A's lists
            core.write_atomic(core.applied_path(), json.dumps(self.PENDING))
            return plain(cfg, force)
        core.refresh_rule_sets = slow_download
        self.maint()
        self.assertEqual(self.applied, [])
        self.assertFalse(os.path.exists(os.path.join(core.P.run, "maint-failed")))  # not a failure to remember

    def test_rule_set_path_change_rebuilds(self):
        from unikop.generator import wanted_rule_sets
        core.write_atomic(core.applied_path(), json.dumps(self.APPLIED))
        key = wanted_rule_sets(self.APPLIED)[0][0]
        core.write_atomic(core.P.run_config, json.dumps({"route": {"rule_set": [{"tag": key, "path": "/x/%s.json" % key}]}}))
        self.maint()  # the list now comes as .srs: same tag, another file
        self.assertEqual(len(self.applied), 1)

    def test_failed_rebuild_is_not_retried_every_tick(self):
        core.write_atomic(core.applied_path(), json.dumps(self.APPLIED))
        self.fail = True
        self.maint()
        self.maint()
        self.maint()
        self.assertEqual(len(self.applied), 1)


class FakeTable:
    """iptables for one table: -S, -I n, -D by text or number."""
    def __init__(self, rules):
        self.rules, self.cmds = list(rules), []

    def __call__(self, *args, check=True, timeout=None):
        a = list(args)[4:]  # tool -w -t table
        self.cmds.append(" ".join(a))
        rc, out = 0, ""
        op, parent = a[0], a[1]
        if op == "-S":
            out = "\n".join(["-P %s ACCEPT" % parent] + ["-A %s %s" % (parent, r) for r in self.rules])
        elif op == "-I":
            self.rules.insert(int(a[2]) - 1, " ".join(a[3:]))
        elif op == "-D":
            spec = " ".join(a[2:])
            if spec in self.rules:
                self.rules.remove(spec)
            else:
                rc = 1

        class R:
            pass
        r = R()
        r.returncode, r.stdout = rc, out
        return r


class C2FirstJump(Root):
    def test_moves_without_rule_numbers_or_gaps(self):
        t = FakeTable(["-j UBIOS_INPUT", "-j UNIKOP_GUARD", "-j OTHER", "-j UNIKOP_GUARD"])
        self.assertTrue(core.ensure_first_jump("iptables", "filter", "INPUT", "UNIKOP_GUARD", runner=t))
        self.assertEqual(t.rules, ["-j UNIKOP_GUARD", "-j UBIOS_INPUT", "-j OTHER"])
        self.assertFalse(any(c.split()[0] == "-D" and c.split()[2].isdigit() for c in t.cmds))
        # the marked copy went in before the first plain jump was deleted: no moment without the jump
        first_delete = next(i for i, c in enumerate(t.cmds) if c.startswith("-D"))
        self.assertTrue(t.cmds[first_delete - 1].startswith("-I INPUT 1 -m comment"))
        # in place: nothing to do
        t.cmds.clear()
        self.assertFalse(core.ensure_first_jump("iptables", "filter", "INPUT", "UNIKOP_GUARD", runner=t))
        self.assertEqual(t.cmds, ["-S INPUT"])

    def test_our_chains_may_stay_ahead(self):
        t = FakeTable(["-j UNIKOP_SRC", "-j UNIKOP_AWG_NAT", "-j UBIOS"])
        self.assertFalse(core.ensure_first_jump("iptables", "nat", "POSTROUTING", "UNIKOP_AWG_NAT",
                                                ours=("UNIKOP_SRC",), runner=t))

    def test_lock_is_reentrant(self):
        with core.iptables_lock():
            with core.iptables_lock():
                pass


class C3EntryPorts(Root):
    def write_run(self, ports):
        core.write_atomic(core.P.run_config, json.dumps({"endpoints": [
            {"type": "wireguard", "tag": "in-e%d" % p, "listen_port": p} for p in ports] + [
            {"type": "wireguard", "tag": "S/wg", "listen_port": 1}]}))

    def test_ports_come_from_what_runs(self):
        core.write_atomic(core.P.config, json.dumps({"version": 2, "entries": [
            {"id": "main", "name": "M", "port": 51820}], "sections": []}))
        self.write_run([51821])
        self.assertEqual(core.entry_ports(), [51821])
        os.unlink(core.P.run_config)
        self.assertEqual(core.entry_ports(), [51820])

    def test_config_without_entries_still_guards_the_default(self):
        core.write_atomic(core.P.config, json.dumps({"version": 2, "sections": []}))
        self.assertEqual(core.entry_ports(), [51821])

    def test_unifi_ports_and_bad_mtu_refused(self):
        for e in ({"id": "a", "port": 4500}, {"id": "a", "port": 51830, "mtu": "x"}, {"id": "a", "port": 51830, "mtu": 9000}):
            with self.assertRaises(generator.ConfigError):
                generator.validate_entries({"entries": [e]})


class C5SidecarHalfStarted(Root):
    def test_failed_restart_stops_it_and_marks_touched(self):
        from unikop import sidecar
        saved = (sidecar.run, sidecar.install_unit, sidecar.ns_up)
        cmds = []

        def run(*args, check=True):
            cmds.append(" ".join(args))
            if args[:2] == ("systemctl", "restart"):
                raise core.UnikopError("restart failed")

            class R:
                returncode, stdout = 0, ""
            return R()
        try:
            sidecar.run, sidecar.install_unit, sidecar.ns_up = run, (lambda: None), (lambda: None)
            os.makedirs(core.P.bin)
            with open(core.core_path("forkop"), "w") as f:
                f.write("#!/bin/sh\n")
            os.chmod(core.core_path("forkop"), 0o755)
            with self.assertRaises(core.UnikopError):
                sidecar.apply([("S/n1", "link", "vless://u@h:443?type=xhttp#n1")])
            self.assertTrue(sidecar.touched())
            self.assertIn("systemctl stop %s" % sidecar.SERVICE, cmds)
        finally:
            sidecar.run, sidecar.install_unit, sidecar.ns_up = saved


class C3ApplyPorts(Root):
    def setUp(self):
        super().setUp()
        from unikop import sidecar
        self.sidecar = sidecar
        self.names = [(core, "guard"), (core, "restart"), (core, "check_ports"), (core, "service_state"),
                      (core, "singbox_check"), (core, "udp_listening"), (sidecar, "apply"), (sidecar, "touched"),
                      (sidecar, "rollback")]
        self.saved = [(m, n, getattr(m, n)) for m, n in self.names]
        core.init(log=lambda *_: None)
        self.calls = []
        core.guard = lambda: self.calls.append("guard")
        core.check_ports = lambda: []
        core.singbox_check = lambda path: None
        core.service_state = lambda: "active"
        sidecar.apply = lambda items, level="warn", log=print: self.calls.append("sidecar") or []
        sidecar.touched = lambda: False
        sidecar.rollback = lambda: self.calls.append("sidecar-rollback")
        core.restart = lambda: self.calls.append("restart")
        core.udp_listening = lambda port, *_: False
        core.apply(log=lambda *_: None)  # running on 51821
        self.calls.clear()

    def tearDown(self):
        for m, n, v in self.saved:
            setattr(m, n, v)
        super().tearDown()

    def set_port(self, port):
        cfg = core.read_json(core.P.config)
        cfg["entries"] = [{"id": "main", "name": "M", "port": port}]
        core.save_config(cfg)

    def test_busy_port_refused_while_running(self):
        self.set_port(51820)
        core.udp_listening = lambda port, *_: port in (51820, 51821)  # UniFi's VPN Server, and us
        with self.assertRaises(core.UnikopError):
            core.apply(log=lambda *_: None)
        self.assertEqual(self.calls, [])  # nothing touched: no guard, no sidecar, no restart

    def test_own_port_is_not_busy(self):
        core.udp_listening = lambda port, *_: port == 51821
        core.apply(log=lambda *_: None)
        self.assertIn("restart", self.calls)

    def test_rollback_survives_a_full_disk(self):
        """Review 1: the copy of the failed config cannot be written; the old one still goes back and starts."""
        import shutil
        with open(core.P.run_config) as f:
            before = f.read()
        self.set_port(51830)

        def restart():
            self.calls.append("restart")
            if self.calls.count("restart") == 1:
                raise core.UnikopError("no start")
        core.restart = restart
        real = shutil.copy2

        def copy2(src, dst, **kw):
            if dst.endswith(".failed"):
                with open(dst, "w") as f:
                    f.write("half")
                raise OSError(28, "No space left on device")
            return real(src, dst, **kw)
        shutil.copy2 = copy2
        try:
            with self.assertRaises(core.UnikopError) as cm:
                core.apply(log=lambda *_: None)
        finally:
            shutil.copy2 = real
        with open(core.P.run_config) as f:
            self.assertEqual(f.read(), before)
        self.assertEqual(self.calls.count("restart"), 2)  # the old config was started again
        self.assertFalse(os.path.exists(core.P.run_config + ".failed"))
        self.assertIn("восстановлен", str(cm.exception))

    def test_rollback_tells_when_the_old_config_does_not_start_either(self):
        self.set_port(51830)

        def restart():
            self.calls.append("restart")
            raise core.UnikopError("still no start")
        core.restart = restart
        with self.assertRaises(core.UnikopError) as cm:
            core.apply(log=lambda *_: None)
        self.assertIn("still no start", str(cm.exception).split("восстановлен", 1)[1])

    def test_rollback_guards_the_restored_ports_and_leaves_sidecar_alone(self):
        self.set_port(51830)

        def restart():
            self.calls.append("restart")
            if self.calls.count("restart") == 1:
                raise core.UnikopError("no start")
        core.restart = restart
        with self.assertRaises(core.UnikopError):
            core.apply(log=lambda *_: None)
        self.assertEqual(self.calls, ["sidecar", "guard", "restart", "guard", "restart"])
        self.assertEqual(core.entry_ports(), [51821])


PBK = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"


class C8RealityAndFlow(unittest.TestCase):
    def vless(self, query):
        return "vless://11111111-2222-3333-4444-555555555555@h.example:443?" + query + "#n"

    def test_vision_udp443_maps_to_vision(self):
        _, ob = links.parse_link(self.vless("security=reality&sni=www.example.com&pbk=%s&sid=ab&flow=xtls-rprx-vision-udp443" % PBK))
        self.assertEqual(ob["flow"], "xtls-rprx-vision")

    def test_bad_values_are_link_errors(self):
        for q in ("security=reality&pbk=short", "security=reality&pbk=%s&sid=abc" % PBK,
                  "security=reality&pbk=%s&sid=zz" % PBK, "security=reality&pbk=%s&sid=%s" % (PBK, "a" * 18),
                  "security=tls&flow=xtls-rprx-direct"):
            with self.assertRaises(links.LinkError, msg=q):
                links.parse_link(self.vless(q))


class C9DnsThroughSectionWithoutConditions(unittest.TestCase):
    def test_detour_selector_exists(self):
        from tests.test_model import keys_for
        cfg = model.normalize({"version": 2, "settings": {"dns_servers": ["tls://dns.google"],
                                                          "dns_detour_section": "VPN"}, "sections": [
            {"name": "VPN", "action": "connection", "connections": [
                {"type": "link", "name": "n", "link": "trojan://pw@t.example:443?security=tls#n"}]}]})
        sb, _, _ = generator.generate_all(cfg, keys_for(cfg), {}, "secret", "/tmp/cache.db", None, {})
        detour = next(s for s in sb["dns"]["servers"] if s["tag"] == "dns-main")["detour"]
        self.assertIn(detour, {o["tag"] for o in sb["outbounds"]})


class C11WireGuardAddresses(unittest.TestCase):
    CONF = ("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.2, fd00::2\n[Peer]\nPublicKey = %s\n"
            "Endpoint = 1.2.3.4:51820\nAllowedIPs = 10.0.0.1, 10.1.0.7/16\n")

    def conf(self, extra=""):
        from unikop import wgkeys
        priv, pub = wgkeys.keypair()
        return self.CONF % (priv, pub) + extra

    def test_prefixes_added(self):
        from unikop.wgconf import parse_conf
        _, ep, _ = parse_conf(self.conf())
        self.assertEqual(ep["address"], ["10.8.0.2/32", "fd00::2/128"])
        self.assertEqual(ep["peers"][0]["allowed_ips"], ["10.0.0.1/32", "10.1.0.0/16"])

    def test_bad_allowed_ips_and_lone_jmin(self):
        from unikop.wgconf import WgConfError, parse_conf
        with self.assertRaises(WgConfError):
            parse_conf(self.conf().replace("AllowedIPs = 10.0.0.1", "AllowedIPs = banana"))
        with self.assertRaises(WgConfError):
            parse_conf(self.conf().replace("[Peer]", "Jc = 3\nJmin = 40\n[Peer]"))


class C13RuleSetIps(unittest.TestCase):
    def test_rules_left_without_destination_go(self):
        doc = {"version": 3, "rules": [{"domain_suffix": ["x.com"]}, {"ip_cidr": ["1.2.3.0/24"]},
                                       {"ip_cidr": ["1.1.1.0/24"], "port": [443]},
                                       {"domain": ["a.example"], "ip_cidr": ["2.2.2.2/32"]}]}
        out = json.loads(core.convert_rule_set(json.dumps(doc).encode(), False)[0])
        self.assertEqual(out["rules"], [{"domain_suffix": ["x.com"]}, {"domain": ["a.example"]}])

    def test_with_and_without_ips_are_different_files(self):
        url = "https://x.example/list.json"
        self.assertNotEqual(generator.rule_set_key(url), generator.rule_set_key(url, True))
        cfg = {"sections": [{"name": "A", "rule_sets": [{"url": url}]},
                            {"name": "B", "rule_sets": [{"url": url, "with_ips": True}]}]}
        self.assertEqual(len(generator.wanted_rule_sets(cfg)), 2)


class C14MigrateV1(unittest.TestCase):
    def test_final_block_and_name_clash(self):
        out = model.migrate_v1({"sections": [{"name": "A/B", "outbound": "direct", "domain_suffix": ["a.com"]},
                                             {"name": "A:B", "outbound": "direct", "domain_suffix": ["b.com"]}],
                                "final": "block"})
        self.assertEqual([s["name"] for s in out["sections"]], ["A-B", "A-B 2", "Остальное"])
        self.assertEqual((out["sections"][-1]["action"], out["sections"][-1]["all_traffic"]), ("block", True))
        model.normalize(out)


class C15JsonOutbounds(unittest.TestCase):
    def cfg(self, conn):
        return {"version": 2, "sections": [{"name": "VPN", "action": "connection", "connections": [conn]}]}

    def test_allowed_json_outbound(self):
        model.normalize(self.cfg({"type": "json", "name": "j", "outbound": {
            "type": "trojan", "server": "t.example", "server_port": 443, "password": "pw",
            "tls": {"enabled": True, "server_name": "t.example"}}}))

    def test_tor_and_file_fields_refused(self):
        for ob in ({"type": "tor", "executable_path": "/bin/sh"},
                   {"type": "trojan", "server": "t", "server_port": 1, "tls": {"certificate_path": "/etc/shadow"}},
                   {"type": "ssh", "server": "s", "private_key_path": "/root/.ssh/id_rsa"},
                   {"type": "vless", "tls": {"ech": {"config_path": "/x"}}}):
            with self.assertRaises(model.ModelError):
                model.normalize(self.cfg({"type": "json", "name": "j", "outbound": ob}))
        with self.assertRaises(generator.ConfigError):
            generator.check_outbound({"type": "tor"}, "j")

    def test_subscription_patch(self):
        base = {"type": "subscription", "name": "s", "url": "https://s.example/sub"}
        model.normalize(self.cfg(dict(base, patch={"tls": {"utls": {"enabled": True}}})))
        for patch in ({"type": "tor"}, {"tls": {"certificate_path": "/etc/shadow"}}, ["x"]):
            with self.assertRaises(model.ModelError):
                model.normalize(self.cfg(dict(base, patch=patch)))

    def test_patched_node_checked_again(self):
        warnings = []
        conn = {"name": "s", "patch": {"tls": {"key_path": "/x"}}}
        out = generator.subscription_nodes(conn, [GOOD], warnings)
        self.assertEqual(out, [])
        self.assertTrue(warnings)

    def test_core_unit_sandboxed(self):
        from unikop import system
        self.assertIn("ExecStartPre=+", system.UNIT)
        self.assertIn("ProtectSystem=strict", system.UNIT)
        self.assertIn("ReadWritePaths={run}", system.UNIT)
        self.assertIn("NoNewPrivileges=yes", system.API_UNIT)


class Low3HistoryThread(unittest.TestCase):
    def test_loop_survives_errors_and_reasons_follow_language(self):
        from unikop import history, i18n
        h = history.History()
        calls = []

        def boom():
            calls.append(1)
            if len(calls) == 1:
                raise ValueError("not JSON")
            raise SystemExit  # stop the loop on the second tick

        h.tick = boom
        saved = history.time.sleep
        history.time.sleep = lambda _s: None
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                t = h.start()
                t.join(2)
        finally:
            history.time.sleep = saved
        self.assertEqual(len(calls), 2)
        h.record({"g": {"type": "Selector", "now": "a"}, "a": {}, "b": {"history": [{"delay": 5}]}}, now=1)
        h.record({"g": {"type": "Selector", "now": "b"}, "a": {}, "b": {"history": [{"delay": 5}]}}, now=2)
        i18n.set_language("en")
        try:
            self.assertEqual(h.snapshot()["events"][0]["reason"], i18n.tr(history.REASON_DOWN))
            self.assertNotEqual(h.snapshot()["events"][0]["reason"], history.REASON_DOWN)
        finally:
            i18n.set_language("ru")


class Low6ParallelProbes(Root):
    def test_dead_sections_checked_together(self):
        proxies = {"fo:%s" % t: {"type": "Selector", "now": t} for t in "abcd"}
        proxies.update({t: {"type": "Trojan"} for t in "abcd"})
        saved = core.clash
        core.clash = lambda path, *a, **k: {"proxies": proxies}
        try:
            def slow(_tag):
                time.sleep(0.3)
                return True
            start = time.monotonic()
            core.health_tick(now=1, probe=slow, log=lambda *_: None)
            self.assertLess(time.monotonic() - start, 0.9)
        finally:
            core.clash = saved


class Low7PruneCaches(Root):
    def test_old_unused_files_removed(self):
        url = "https://x.example/list.json"
        cfg = model.normalize({"version": 2, "sections": [{"name": "A", "action": "bypass",
                                                           "rule_sets": [{"url": url}], "connections": []}]})
        rs = os.path.join(core.P.root, "rulesets")
        os.makedirs(rs)
        os.makedirs(core.P.subs, exist_ok=True)
        keep = os.path.join(rs, generator.rule_set_key(url) + ".srs")
        old = os.path.join(rs, "gone.srs")
        fresh = os.path.join(rs, "recent.json")
        sub = os.path.join(core.P.subs, "VPN_s-12345678.txt")
        for p in (keep, old, fresh, sub):
            with open(p, "w") as f:
                f.write("x")
        week = time.time() - 8 * 86400
        for p in (keep, old, sub):
            os.utime(p, (week, week))
        self.assertEqual(sorted(core.prune_caches(cfg)), ["VPN_s-12345678.txt", "gone.srs"])
        self.assertTrue(os.path.exists(keep) and os.path.exists(fresh))


class Low8to11Links(unittest.TestCase):
    def test_trojan_password_with_colon_and_empty_security(self):
        _, ob = links.parse_link("trojan://pa:ss@t.example:443?security=#n")
        self.assertEqual(ob["password"], "pa:ss")
        self.assertTrue(ob["tls"]["enabled"])

    def test_decoded_once(self):
        _, ob = links.parse_link("vless://11111111-2222-3333-4444-555555555555@v.example:443"
                                 "?security=tls&type=ws&path=%2Fa%2520b#n")
        self.assertEqual(ob["transport"]["path"], "/a%20b")

    def test_ss_encoded_colon(self):
        _, ob = links.parse_link("ss://aes-128-gcm%3Apass@s.example:8388#n")
        self.assertEqual((ob["method"], ob["password"]), ("aes-128-gcm", "pass"))

    def test_tcp_http_header_over_tls_refused(self):
        with self.assertRaises(links.LinkError):
            links.parse_link("vless://11111111-2222-3333-4444-555555555555@v.example:443"
                             "?security=tls&type=tcp&headerType=http#n")
        _, ob = links.parse_link("vless://11111111-2222-3333-4444-555555555555@v.example:80"
                                 "?type=tcp&headerType=http&host=a.example#n", True)
        self.assertEqual(ob["transport"]["type"], "http")


class Low12Validation(unittest.TestCase):
    def sec(self, **kw):
        s = {"name": "A", "action": "bypass", "connections": []}
        s.update(kw)
        return {"version": 2, "sections": [s]}

    def test_bad_values_refused(self):
        for cfg in (self.sec(urltest={"enabled": True, "interval": "soon"}),
                    self.sec(urltest={"enabled": True, "tolerance": "fast"}),
                    self.sec(destinations="regex:^(?!ads).*$"),
                    self.sec(destinations="regex:(a)\\1"),
                    {"version": 2, "sections": [], "settings": {"log_level": "loud"}},
                    {"version": 2, "sections": [], "settings": {"update_interval": "weekly"}}):
            with self.assertRaises(model.ModelError, msg=cfg):
                model.normalize(cfg)

    def test_good_values_pass(self):
        out = model.normalize(self.sec(urltest={"enabled": True, "interval": "1m30s", "tolerance": 80.0},
                                       destinations="regex:^ads\\.[a-z]+$"))
        self.assertEqual(out["sections"][0]["urltest"]["tolerance"], 80)


if __name__ == "__main__":
    unittest.main()
