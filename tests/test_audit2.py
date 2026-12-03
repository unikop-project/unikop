"""Second audit (0.9): one test per fixed finding, named after it (В1, С4, ...)."""
import base64
import http.server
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
            return b"SRS\x03DATA"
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


if __name__ == "__main__":
    unittest.main()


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
                        (core, "refresh_subscriptions", lambda cfg, force=False: ({}, [], False)),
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

    def fake_apply(self, force_subs=False, dry_run=False, log=print, cfg=None):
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

    def test_failed_rebuild_is_not_retried_every_tick(self):
        core.write_atomic(core.applied_path(), json.dumps(self.APPLIED))
        self.fail = True
        self.maint()
        self.maint()
        self.maint()
        self.assertEqual(len(self.applied), 1)
