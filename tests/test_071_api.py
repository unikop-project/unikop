"""0.7.1: what the diagnostic archive lets out, a config.json that cannot be read, «Куда пойдёт сайт?» by the
DNS the devices use, a trace whose target is silent, errors read in the other language."""
import io
import json
import os
import re
import socket
import subprocess
import tarfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
from unittest import mock

from tests import test_api, test_i18n
from tests.test_audit2 import Root, vmess
from unikop import api, applycheck, core, debug, diag, i18n
from unikop.generator import DNS_PORT, generate_all
from unikop.i18n_en import EN
from unikop.model import normalize
from unikop.wgkeys import keypair

UUID = "11111111-2222-3333-4444-555555555555"


class Patched(Root):
    def setUp(self):
        super().setUp()
        self.patches = []

    def tearDown(self):
        for p in reversed(self.patches):  # before the fixture puts the real root back
            p.stop()
        super().tearDown()

    def patch(self, target, name, value):
        p = mock.patch.object(target, name, value)
        p.start()
        self.patches.append(p)


class Archive(Patched):
    CFG = {"version": 3, "servers": [
        {"type": "link", "name": "Свой", "link": "trojan://pw@203.0.113.9:443?security=tls&sni=tr-secret.example.org#x"},
        {"type": "link", "name": "WS", "link": "vless://%s@203.0.113.10:443?security=tls&type=ws&host=ws-secret.example.net&sni=ws-secret.example.net#x" % UUID},
        {"type": "link", "name": "R", "link": "vless://%s@203.0.113.11:443?security=reality&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8&sni=www.microsoft.com&type=tcp#x" % UUID},
        {"type": "subscription", "name": "Провайдер", "url": "https://sub.example/token"}],
        "sections": [{"name": "VPN", "action": "connection", "destinations": "youtube.com", "mode": "urltest",
                      "connections": [{"type": "server", "name": n} for n in ("Свой", "WS", "R", "Провайдер")]}],
        "settings": {"dns_servers": ["tls://abc123.dns.nextdns.io"], "bootstrap_dns": ["1.1.1.1"]}}
    SECRETS = ("tr-secret", "ws-secret", "node-secret", "203.0.113.", "abc123", "192.168.1.23", "clinic")

    def setUp(self):
        super().setUp()
        cfg = normalize(self.CFG)
        core.write_atomic(core.P.config, json.dumps(cfg))
        os.makedirs(core.P.subs, exist_ok=True)
        # the provider's servers without a name: each is called by its address
        core.write_atomic(core.sub_path(core.section_subscriptions(cfg)[0][0]), "trojan://pw@203.0.113.7:443\ntrojan://pw@node-secret.example.com:443\n")
        subs = {k: core._cached_links(k) for k, _ in core.section_subscriptions(cfg)}
        sp, spub = keypair()
        keys = {"main": {"server_private": sp, "server_public": spub, "client_private": sp, "client_public": spub}}
        sb = generate_all(cfg, keys, subs, "x")[0]
        core.write_atomic(core.P.run_config, json.dumps(sb))
        self.tags = [o["tag"] for o in sb["outbounds"] if o.get("server")]
        self.patch(core, "status", lambda: {"service": "active", "entries": [], "subscriptions": {}})
        self.patch(core, "run", mock.Mock(side_effect=FileNotFoundError("no such tool")))
        self.patch(core, "runtime", lambda: {
            "groups": [{"tag": "ut:VPN", "members": [{"tag": t} for t in self.tags]}],
            "delays": {t: i for i, t in enumerate(self.tags)}, "total": {"count": 1},
            "connections": [{"host": "clinic.example", "source": "192.168.1.23", "rule": "domain_suffix=clinic.example"}]})
        from unikop import logs
        self.patch(logs, "read", lambda *a: {"entries": [{"ts": 0, "source": "core", "level": "error", "text": t} for t in (
            "outbound/trojan[VPN/node-secret.example.com]: dial tcp: lookup node-secret.example.com.localdomain: i/o timeout",
            "dial tcp 203.0.113.7:443: i/o timeout", "192.168.1.23 opened clinic.example")]})

    def files(self, **kw):
        with tarfile.open(fileobj=io.BytesIO(diag.build(**kw)[1])) as tar:
            return {os.path.basename(m.name): tar.extractfile(m).read().decode() for m in tar.getmembers()}

    def test_without_logs_no_site_a_device_opens(self):
        files = self.files(include_logs=False)
        self.assertNotIn("logs.txt", files)
        for name, body in files.items():
            self.assertNotIn("clinic", body, name)
            self.assertNotIn("192.168.1.23", body, name)
        self.assertEqual(json.loads(files["runtime.json"])["total"], {"count": 1})  # how many: still there
        self.assertIn("clinic.example", self.files()["runtime.json"])  # with the logs: as the log itself
        self.assertIn("logs.txt и runtime.json", files["README.txt"])

    def test_server_addresses_are_nowhere(self):
        self.assertTrue(any("203.0.113.7" in t for t in self.tags), self.tags)
        for name, body in self.files().items():
            for s in self.SECRETS[:5]:
                self.assertNotIn(s, body, name)
            self.assertNotIn(diag.OPEN, body)
        self.assertNotIn("abc123", json.dumps(diag.config(json.loads(json.dumps(diag.known(self.CFG, diag.servers(self.CFG)))))))

    def test_the_same_server_reads_the_same_in_every_file(self):
        files = self.files()
        delays = json.loads(files["runtime.json"])["delays"]
        self.assertEqual(len(delays), len(self.tags))  # none hides another's numbers
        host = next(re.search(r"<host-\d+>\.com", k).group(0) for k in delays if ".com" in k)
        ip = next(re.search(r"<IPv4-\d+>", k).group(0) for k in delays if "<IPv4" in k)
        for part in (host, ip):
            self.assertIn(part, files["sing-box.json"])
            self.assertIn(part, files["logs.txt"])
        node = next(o for o in json.loads(files["sing-box.json"])["outbounds"] if o.get("tag") == "VPN/" + host)
        self.assertEqual(node["server"], host)

    def test_what_says_nothing_about_the_owner_stays(self):
        files = self.files()
        for kept in ("www.microsoft.com", "1.1.1.1", ".dns.nextdns.io"):
            self.assertIn(kept, files["sing-box.json"])
        self.assertIn("youtube.com", files["config.json"])
        self.assertIn("Провайдер", files["config.json"])

    def test_dns_profile_in_a_path(self):
        cfg = dict(self.CFG, settings={"dns_servers": ["h3://dns.nextdns.io/abc123", "https://1.1.1.1/dns-query"]})
        out = json.dumps(diag.config(cfg), ensure_ascii=False)
        self.assertNotIn("abc123", out)
        self.assertIn("h3://dns.nextdns.io/…", out)
        sb = diag.singbox({"dns": {"servers": [{"type": "https", "server": "dns.nextdns.io", "path": "/abc123"}]}})
        self.assertNotIn("abc123", json.dumps(sb))

    def test_a_link_with_a_known_server_still_goes_whole(self):
        link = "trojan://PASSWORD@tr-secret.example.org:443?sni=tr-secret.example.org#n"
        masks = diag.servers(self.CFG)
        self.assertEqual(diag.text(diag.known("bad link " + link, masks)), "bad link <trojan link>")


class EveryKind(Patched):
    """One server of every kind: none of its names, addresses, keys may leave in the archive."""
    files = Archive.files
    X = "vless://%s@%s:443?type=xhttp&path=%%2Fpath-secret&"
    PBK = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    KEYS = [k for _ in range(2) for k in keypair()]
    WG = "[Interface]\nPrivateKey = %s\nAddress = 10.8.0.2/32\n%s[Peer]\nPublicKey = %s\nEndpoint = %s:51820\nAllowedIPs = 0.0.0.0/0\n"
    EXTRA = {"downloadSettings": {"address": "xdown.secret.example.com", "port": 443, "security": "tls",
                                  "tlsSettings": {"serverName": "xdownsni.secret.example.com", "fingerprint": "chrome"},
                                  "xhttpSettings": {"path": "/d", "host": "xdownhost.secret.example.com"}}}
    REFUSED = "vless://%s@tail.secret.example.com:443?type=xhttp&security=tls&sni=tailsni.secret.example.com#x" % UUID
    HOSTS = ["%s.secret.example.com" % n for n in (
        "xh", "xhhost", "xhsni", "xreal", "xdown", "xdownsni", "xdownhost", "wsd", "wshost", "wssni", "hy", "hysni", "enc", "encsni",
        "vm", "vmhost", "vmsni", "wg", "awg", "raw", "rawsni", "subx", "subxhost", "subxsni")] + ["203.0.113.40", "2001:db8:9::5"]
    SECRETS = HOSTS + [UUID, "pw-secret", "obfs-secret", PBK, "path-secret", "token-secret"] + KEYS
    FORMATS = {"xh": "VLESS · TLS · xhttp", "v6": "VLESS · REALITY · TCP", "v6hy": "Hysteria2", "hy": "Hysteria2"}

    def cfg(self):
        q, extra = urllib.parse.quote, urllib.parse.quote(json.dumps(self.EXTRA))
        links = {
            "xh": self.X % (UUID, "xh.secret.example.com") + "security=tls&host=xhhost.secret.example.com&sni=xhsni.secret.example.com",
            "xr": self.X % (UUID, "xreal.secret.example.com") + "security=reality&pbk=%s&sni=www.microsoft.com" % self.PBK,
            "xe": self.X % (UUID, "203.0.113.40") + "security=tls&sni=xhsni.secret.example.com&extra=" + extra,
            "ws": "trojan://pw-secret@wsd.secret.example.com:443?type=ws&host=wshost.secret.example.com&sni=wssni.secret.example.com",
            "hy": "hysteria2://pw-secret@hy.secret.example.com:443?sni=hysni.secret.example.com&obfs=salamander&obfs-password=obfs-secret",
            "enc": "vless://%s@enc.secret.example.com:443?security=tls&sni=encsni.secret.example.com&encryption=mlkem768x25519plus.native.0rtt.%s"
                   % (UUID, q("A" * 43)),
            "vm": vmess({"v": "2", "add": "vm.secret.example.com", "port": 443, "id": UUID, "aid": 0, "net": "ws", "tls": "tls",
                         "host": "vmhost.secret.example.com", "sni": "vmsni.secret.example.com"}),
            "v6": "vless://%s@[2001:db8:9::5]:443?security=reality&pbk=%s&sni=www.microsoft.com&type=tcp" % (UUID, self.PBK),
            "v6hy": "hysteria2://pw-secret@[2001:db8:9::5]:443?sni=hysni.secret.example.com"}
        conns = [{"type": "link", "name": n, "link": u if n == "vm" else u + "#" + n} for n, u in links.items()] + [
            {"type": "wireguard", "name": "wg", "conf": self.WG % (self.KEYS[0], "", self.KEYS[1], "wg.secret.example.com")},
            {"type": "wireguard", "name": "awg", "conf": self.WG % (
                self.KEYS[2], "Jc = 4\nJmin = 40\nJmax = 70\nI1 = <b 0x%s>\n" % ("ab" * 1200), self.KEYS[3], "awg.secret.example.com")},
            {"type": "json", "name": "raw", "outbound": {"type": "trojan", "server": "raw.secret.example.com", "server_port": 443, "password": "pw-secret",
                                                             "tls": {"enabled": True, "server_name": "rawsni.secret.example.com"}}},
            {"type": "subscription", "name": "Провайдер", "url": "https://sub.example/token-secret"}]
        return normalize({"version": 3, "core": "extended", "servers": conns, "sections": [
            {"name": "VPN", "action": "connection", "destinations": "youtube.com", "mode": "urltest",
             "connections": [{"type": "server", "name": c["name"]} for c in conns]}]})

    def setUp(self):
        super().setUp()
        cfg = self.cfg()
        os.makedirs(core.P.subs, exist_ok=True)
        core.write_atomic(core.sub_path(core.section_subscriptions(cfg)[0][0]), self.X % (UUID, "subx.secret.example.com") +
                          "security=tls&host=subxhost.secret.example.com&sni=subxsni.secret.example.com\n")
        sp, spub = keypair()
        keys = {"main": {"server_private": sp, "server_public": spub, "client_private": sp, "client_public": spub}}
        sb, self.warnings = generate_all(cfg, keys, {k: core._cached_links(k) for k, _ in core.section_subscriptions(cfg)}, "clash-secret")[:2]
        for path in (core.P.config, core.applied_path()):
            core.write_atomic(path, json.dumps(cfg))
        core.write_atomic(core.P.run_config, json.dumps(sb))
        self.sb = sb
        self.patch(core, "current_core", lambda: "extended")
        self.patch(core, "status", lambda: {"service": "active", "entries": [], "subscriptions": {}})
        self.patch(core, "run", mock.Mock(side_effect=FileNotFoundError("no such tool")))
        self.patch(core, "runtime", lambda: {"groups": [], "connections": [{"host": "clinic.example", "rule": "final"}]})
        from unikop import logs
        said = ["lookup %s: no such host" % h for h in self.HOSTS] + [
            'using outbound/vless[VPN/xh]: Get "https://xhhost.secret.example.com/path-secret/%s": tls: failed to verify certificate: '
            "x509: certificate is valid for other.example, not xhsni.secret.example.com" % UUID, "dial tcp [2001:db8:9::5]:443: i/o timeout",
            "opened clinic.example"]
        self.patch(logs, "read", lambda *a: {"entries": [{"ts": 0, "source": "core", "level": "error", "text": t} for t in said]})

    def clean(self, files, *more):
        for name, body in files.items():
            for s in self.SECRETS + ["clash-secret"] + list(more):
                self.assertNotIn(s, body, name)

    def test_nothing_of_a_server_is_in_the_archive(self):
        self.assertEqual([w for w in self.warnings if "FakeIP" not in w], [])  # every one of them runs
        self.assertIn("parser", [o["type"] for o in self.sb["outbounds"]])
        self.clean(self.files())
        self.clean(self.files(include_logs=False), "clinic")

    def test_the_running_config_alone_is_enough(self):
        """Saved without these servers and not applied: the core still runs them and names them in the log."""
        core.write_atomic(core.P.config, json.dumps(normalize({"version": 3})))
        self.clean(self.files())

    def test_a_config_that_cannot_be_read(self):
        with open(core.P.config, encoding="utf-8") as f:
            text = f.read()
        added = text.replace('"servers": [', '"servers": [{"type": "link", "name": "new", "link": %s}, ' % json.dumps(self.REFUSED), 1)
        self.assertNotEqual(added, text)
        core.write_atomic(core.P.config, added + ",,,")
        from unikop import logs
        entries = logs.read()["entries"] + [{"ts": 0, "source": "core", "level": "error", "text": "not tailsni.secret.example.com"}]
        self.patch(logs, "read", lambda *a: {"entries": entries})
        files = self.files()
        self.clean(files, "tailsni.secret")
        self.assertRegex(files["summary.txt"], r"config\.json: not readable.*line \d+")
        self.assertIn("sections: 1, servers: 13", files["summary.txt"])
        self.assertEqual(len(json.loads(files["config.json"])["servers"]), 13)
        os.unlink(core.applied_path())  # never applied: the defaults, and the reason all the same
        files = self.files()
        self.clean(files, "tailsni.secret")
        self.assertIn("not readable", files["summary.txt"])
        os.unlink(core.P.config)
        self.assertNotIn("not readable", self.files()["summary.txt"])  # no file is not a broken one

    def test_formats_stay(self):
        got = {c["name"]: c.get("link") for c in json.loads(self.files()["config.json"])["servers"]}
        for name, fmt in self.FORMATS.items():
            self.assertEqual(got[name], "<%s>" % fmt)

    def test_someone_elses_site_stays(self):
        self.assertNotIn("www.microsoft.com", diag.servers(core.load_config()))

    def test_long_hex_takes_no_time(self):
        packet = "<b 0x%s>" % ("ab" * 20000)
        t0 = time.process_time()
        self.assertEqual(diag.known("I1 = " + packet + " NL-vpn.example.org", {"vpn.example.org": "X"}), "I1 = " + packet + " NL-X")
        self.assertLess(time.process_time() - t0, 1)  # it was half a minute


class BrokenConfig(Patched):
    req = test_api.Api.req

    def setUp(self):
        super().setUp()
        core.init(log=lambda *_: None)
        for name in ("guard", "restart"):
            self.patch(core, name, lambda *a, **kw: None)
        self.patch(core, "check_ports", lambda *a: [])
        self.patch(applycheck, "probe", lambda: {})
        self.sock = os.path.join(self.tmp.name, "api.sock")
        self.server = api.make_server(self.sock)
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    @staticmethod
    def cfg(*names):
        return normalize({"version": 3, "sections": [{"name": n, "action": "bypass", "destinations": "a%d.example" % i}
                                                     for i, n in enumerate(names)]})

    def break_it(self, applied=True):
        if applied:
            code, body, _ = self.req("POST", "/api/apply", {"config": self.cfg("A", "B")})
            self.assertEqual(code, 200, body)
        with open(core.P.config, encoding="utf-8") as f:
            text = f.read()
        self.broken = text.rstrip()[:-1] + ',\n "mine": 1,\n}\n'
        core.write_atomic(core.P.config, self.broken)

    def on_disk(self, suffix=""):
        with open(core.P.config + suffix, encoding="utf-8") as f:
            return f.read()

    def names(self, st):
        return [s["name"] for s in st["config"]["sections"]]

    def test_the_panel_gets_what_runs_and_the_reason(self):
        self.break_it()
        st = self.req("GET", "/api/state")[1]
        self.assertEqual(self.names(st), ["A", "B"])
        self.assertRegex(st["config_error"], r"line \d+")
        self.assertFalse(st["status"]["config_changed"])  # nothing here for «Применить» to run
        self.assertEqual(st["revision"], core.config_revision())  # of the broken file: mended over SSH, it is a 409
        core.write_atomic(core.P.config, json.dumps(self.cfg("C")))
        st = self.req("GET", "/api/state")[1]
        self.assertEqual((self.names(st), st["config_error"]), (["C"], None))

    def test_nothing_is_saved_over_it_by_accident(self):
        self.break_it()
        st = self.req("GET", "/api/state")[1]
        new = {"config": self.cfg("New"), "base": st["revision"]}
        for method, path, body in (("PUT", "/api/config", new), ("POST", "/api/apply", new), ("PUT", "/api/config", new["config"]),
                                   ("POST", "/api/apply", {"config": new["config"]}), ("POST", "/api/apply", {})):
            code, answer, _ = self.req(method, path, body)
            self.assertEqual(code, 400, answer)
            self.assertEqual(self.on_disk(), self.broken)
        self.assertEqual(self.req("POST", "/api/apply", dict(new, base="0" * 16))[0], 409)  # changed since: as before

    def test_replaced_on_purpose_the_old_file_stays(self):
        self.break_it()
        st = self.req("GET", "/api/state")[1]
        core.write_atomic(core.P.config + ".prev", "the last good one")
        code, body, _ = self.req("PUT", "/api/config", {"config": st["config"], "base": st["revision"], "replace_broken": True})
        self.assertEqual(code, 200, body)
        self.assertEqual(self.on_disk(".broken"), self.broken)
        self.assertEqual(self.on_disk(".prev"), "the last good one")
        self.assertEqual([s["name"] for s in core.load_config()["sections"]], ["A", "B"])

    def test_the_core_functions_keep_a_copy_too(self):
        """Whoever writes past the API's question: the copy is made all the same."""
        self.break_it()
        core.save_and_apply(self.cfg("New"), log=lambda *_: None)
        self.assertEqual(self.on_disk(".broken"), self.broken)

    def test_no_copy_no_save(self):
        self.break_it()
        with mock.patch.object(core.shutil, "copy2", side_effect=OSError(28, "No space left on device")):
            with self.assertRaises(core.UnikopError):
                core.save_config(self.cfg("New"))
        self.assertEqual(self.on_disk(), self.broken)

    def test_never_applied_shows_the_defaults(self):
        self.break_it(applied=False)
        st = self.req("GET", "/api/state")[1]
        self.assertEqual(self.names(st), [])
        self.assertTrue(st["config_error"])
        os.unlink(core.P.config)
        self.assertIsNone(self.req("GET", "/api/state")[1]["config_error"])  # no file is not a broken one

    def test_one_core_download_at_a_time(self):
        go, started = threading.Event(), threading.Event()

        def use_core(name, log=print):
            started.set()
            go.wait(5)
            raise core.UnikopError("не удалось скачать")
        self.patch(core, "use_core", use_core)
        first = []
        t = threading.Thread(target=lambda: first.append(self.req("POST", "/api/core", {"name": "extended"})))
        t.start()
        try:
            self.assertTrue(started.wait(5))
            self.assertTrue(self.req("GET", "/api/state")[1]["core"]["busy"])
            with mock.patch.object(core, "use_core", lambda *a, **kw: {"warnings": []}):
                code, body, _ = self.req("POST", "/api/core", {"name": "extended"})
            self.assertEqual(code, 400, body)
            self.assertIn("уже скачивается", body["error"])
        finally:
            go.set()
            t.join(5)
        self.assertEqual(first[0][0], 400)
        c = self.req("GET", "/api/state")[1]["core"]
        self.assertEqual((c["busy"], c["failed"]), (False, "не удалось скачать"))
        with mock.patch.object(core, "use_core", lambda *a, **kw: {"warnings": []}):
            self.assertEqual(self.req("POST", "/api/core", {"name": "extended"})[0], 200)
        self.assertIsNone(self.req("GET", "/api/state")[1]["core"]["failed"])


class SiteRoute(Patched):
    def setUp(self):
        super().setUp()
        self.patch(debug, "resolve", lambda host, timeout=5, family=0: ["10.10.34.36"])  # the provider's stub
        self.patch(debug, "_now_server", lambda tag: None)
        self.asked = []

    def apply(self, dns_mode="singbox", **section):
        cfg = normalize({"version": 3, "settings": {"dns_mode": dns_mode}, "sections": [
            dict({"name": "Blocked", "action": "block", "destinations": "blocked.example"}, **section),
            {"name": "RU", "action": "block", "destinations": "example.ru"}]})
        core.write_atomic(core.P.config, json.dumps(cfg))
        core.write_atomic(core.applied_path(), json.dumps(cfg))

    def dns(self, *answer):
        def query(server, name, qtype=1, port=53, timeout=3):
            self.asked.append((server, name, qtype, port))
            if not answer:
                raise socket.timeout()
            return list(answer)
        self.patch(debug, "dns_query", query)

    def test_the_address_is_the_one_devices_get(self):
        self.apply()
        self.dns("203.0.113.80")
        r = debug.route("blocked.example")
        self.assertEqual((r["verdict"]["section"], r["ips"], r["ips_via"]), ("Blocked", ["203.0.113.80"], "singbox"))
        self.assertEqual(self.asked, [(core.core_host(), "blocked.example", 1, DNS_PORT)])

    def test_the_router_resolver_when_devices_ask_it_or_the_core_is_silent(self):
        self.dns()
        self.apply()
        r = debug.route("blocked.example")
        self.assertEqual((r["verdict"]["kind"], r["ips_via"]), ("private", "system"))
        self.asked.clear()
        with mock.patch.object(core, "dns_suspended", return_value=True):
            self.assertEqual(debug.route("blocked.example")["ips_via"], "system")
        self.apply("unifi")
        self.assertEqual(debug.route("blocked.example")["verdict"]["kind"], "private")
        self.assertEqual(self.asked, [])

    def test_a_fake_address_meets_no_rule_by_ip(self):
        self.apply()
        self.dns("198.18.0.5")
        self.assertNotIn("198.18.0.5", debug.route("blocked.example")["ips"])

    def test_a_section_off_by_its_schedule_says_so(self):
        other = (time.localtime().tm_wday + 3) % 7
        self.dns("203.0.113.80")
        self.apply(schedule={"days": [other], "from": "10:00", "to": "11:00"})
        for host, kind in (("blocked.example", "final"), ("example.ru", "dest")):
            r = debug.route(host)
            self.assertEqual(r["verdict"]["kind"], kind)
            self.assertEqual(r["trail"][0], {"section": "Blocked", "state": "paused"})


class Trace(Patched):
    HEAD = "traceroute to x.example (198.51.100.9), 20 hops max, 60 byte packets\n"
    STARS = "".join(" %d  *\n" % n for n in range(3, 21))

    def trace(self, out, host="x.example", tool="traceroute", code=0):
        with mock.patch.object(debug.shutil, "which", lambda t: "/usr/bin/" + t if t == tool else None), \
                mock.patch.object(core, "run", lambda *a, **kw: subprocess.CompletedProcess(a, code, out)):
            r = debug.traceroute(host)
        return r["ok"], r["hops"]

    def test_stars_to_the_end_are_not_an_answer(self):
        self.assertEqual(self.trace(self.HEAD + " 1  192.168.1.1  0.5 ms\n 2  10.0.0.1  3 ms\n" + self.STARS), (False, 2))
        self.assertEqual(self.trace(self.HEAD + " 1  *\n 2  *\n" + self.STARS), (False, 0))

    def test_the_target_answered(self):
        self.assertEqual(self.trace(self.HEAD + " 1  192.168.1.1  0.5 ms\n 2  *\n 3  198.51.100.9  12.9 ms\n"), (True, 3))
        self.assertEqual(self.trace(" 1  192.168.1.1  0.5 ms\n 2  198.51.100.9  9 ms\n", host="198.51.100.9"), (True, 2))
        # a router on the way that says «no way there» is not the target
        self.assertEqual(self.trace(self.HEAD + " 1  192.168.1.1  0.5 ms\n 2  10.0.0.1  3 ms !H\n"), (False, 2))

    def test_tracepath(self):
        head = " 1?: [LOCALHOST]                      pmtu 1500\n 1:  192.168.1.1   0.5ms\n"
        self.assertEqual(self.trace(head + " 2:  198.51.100.9  12.9ms reached\n     Resume: pmtu 1500 hops 2 back 2\n", tool="tracepath"), (True, 2))
        self.assertEqual(self.trace(head + " 2:  no reply\n     Too many hops: pmtu 1500\n", tool="tracepath"), (False, 1))


class Languages(Patched):
    CODES = (401, 403, 404, 410, 429, 500, 502)

    def tearDown(self):
        i18n.set_language("ru")
        super().tearDown()

    def reason(self, lang, code):
        i18n.set_language(lang)
        return core.fetch_reason(urllib.error.HTTPError("https://x/", code, "x", {}, None))

    def test_a_stored_error_is_in_the_language_of_the_reader(self):
        os.makedirs(core.P.subs, exist_ok=True)
        for code in self.CODES:
            want = {lang: self.reason(lang, code) for lang in ("ru", "en")}
            for wrote in ("ru", "en"):
                i18n.set_language(wrote)
                core._note_sub_error("P", want[wrote])
                for reads in ("ru", "en"):
                    i18n.set_language(reads)
                    self.assertEqual(core._sub_error("P")["error"], want[reads], (code, wrote, reads))

    def test_a_reason_inside_a_line(self):
        ru = "подписка Провайдер не скачалась: " + self.reason("ru", 403)
        en = EN["подписка %s не скачалась: %s"] % ("Провайдер", self.reason("en", 403))
        self.assertEqual(i18n.translate_line(ru), en)
        self.assertEqual(i18n.to_russian(en), ru)

    def test_a_name_that_reads_as_a_message_stays(self):
        i18n.set_language("en")
        self.assertIn("Реклама", EN)
        self.assertTrue(i18n.translate_line("Не скачалась: Реклама").endswith(": Реклама"))

    def test_the_catalogue_there_and_back(self):
        def fill(t):
            n = iter(range(1, 99))
            return i18n._PH.sub(lambda m: "7" if m.group(0)[-1] in "di" else ("'Имя%d'" if m.group(0)[-1] == "r" else "Имя%d") % next(n),
                                t.replace("%%", "\0")).replace("\0", "%")
        i18n.set_language("en")
        twice = {en for en in EN.values() if list(EN.values()).count(en) > 1}  # one English text for two Russian ones
        for ru, en in EN.items():
            self.assertEqual(i18n.translate_line(fill(ru)), fill(en))
            if en not in twice:
                self.assertEqual(i18n.to_russian(fill(en)), fill(ru))

    def test_english_messages_name_things_as_the_panel_does(self):
        with open(os.path.join(test_i18n.REPO, "panel", "en.json"), encoding="utf-8") as f:
            panel = {ru.lower(): en.lower() for ru, en in json.load(f).items()}
        for ru, en in EN.items():
            for name in re.findall("«([^»]+)»", ru):
                if name.lower() in panel:
                    self.assertIn(panel[name.lower()], en.lower(), ru)


if __name__ == "__main__":
    unittest.main()
