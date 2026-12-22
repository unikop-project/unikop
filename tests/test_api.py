import http.client
import http.server
import json
import os
import socket
import sys
import tempfile
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

from tests.test_uipatch import embedded  # noqa: E402
from unikop import api, core, system  # noqa: E402


class UnixConn(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=10)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(10)
        self.sock.connect(self.path)


class FakeClash(http.server.BaseHTTPRequestHandler):
    calls = []

    def log_message(self, *a):
        pass

    def reply(self, obj, code=200):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        FakeClash.calls.append(("GET", self.path, self.headers.get("Authorization")))
        if self.path == "/proxies":
            return self.reply({"proxies": {
                "auto": {"type": "URLTest", "now": "nl", "all": ["nl", "de"]},
                "manual": {"type": "Selector", "now": "auto", "all": ["auto", "nl"]},
                "nl": {"type": "VLESS", "history": [{"delay": 87}]},
                "de": {"type": "Hysteria2", "history": []},
            }})
        if self.path == "/connections":
            return self.reply({"uploadTotal": 10, "downloadTotal": 2048, "connections": [
                {"metadata": {"host": "www.youtube.com", "destinationPort": "443", "network": "tcp", "type": "wireguard/in-main"},
                 "rule": "rule_set=ru-blocked => route(auto)", "chains": ["nl", "auto"], "upload": 5, "download": 900}]})
        if self.path.startswith("/proxies/nl/delay"):
            return self.reply({"delay": 91})
        if self.path.startswith("/proxies/de/delay"):
            return self.reply({"message": "timeout"}, 504)
        if self.path.startswith("/group/auto/delay"):
            return self.reply({"nl": 80, "de": 120})
        self.reply({}, 404)

    def do_DELETE(self):
        FakeClash.calls.append(("DELETE", self.path, self.headers.get("Authorization")))
        self.send_response(204)
        self.end_headers()

    def do_PUT(self):
        length = int(self.headers.get("Content-Length") or 0)
        FakeClash.calls.append(("PUT", self.path, json.loads(self.rfile.read(length) or b"{}")))
        self.send_response(204)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        core.set_root(os.path.join(cls.tmp.name, "root"))
        core.init(log=lambda *_: None)
        cls.clash = http.server.HTTPServer(("127.0.0.1", 0), FakeClash)
        threading.Thread(target=cls.clash.serve_forever, daemon=True).start()
        core.CLASH = "http://127.0.0.1:%d" % cls.clash.server_address[1]
        cls.sock = os.path.join(cls.tmp.name, "api.sock")
        cls.server = api.make_server(cls.sock)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.clash.shutdown()
        cls.clash.server_close()
        cls.tmp.cleanup()

    def req(self, method, path, body=None, headers=None, csrf=True, admin=True):
        conn = UnixConn(self.sock)
        h = {"Host": "192.168.1.1"}
        if admin:  # what UniFi's auth.conf adds for an administrator's session
            h.update({"X-UserId": "u1", "X-UserRole": "admin", "X-Expected-Csrf-Token": "tok",
                      "X-Provided-Csrf-Token": "tok"})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        if csrf and method != "GET":
            h["X-UNIKOP-Request"] = "1"
            h.setdefault("Content-Type", "application/json")
        h.update(headers or {})
        conn.request(method, path, body=data, headers=h)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        ctype = resp.getheader("Content-Type", "")
        return resp.status, (json.loads(raw) if "json" in ctype else raw.decode()), resp

    def test_diag_download_and_no_build_on_head(self):
        from unittest import mock
        from unikop import diag
        with mock.patch.object(diag, "build", return_value=("unikop-diag-x.tar.gz", b"tar-data")) as build:
            code, _, resp = self.req("GET", "/api/diag?logs=0")
            self.assertEqual((code, resp.getheader("Content-Type")), (200, "application/gzip"))
            self.assertIn('filename="unikop-diag-x.tar.gz"', resp.getheader("Content-Disposition"))
            build.assert_called_once_with(include_logs=False)
            conn = UnixConn(self.sock)
            conn.request("HEAD", "/api/diag", headers={"Host": "192.168.1.1", "X-UserId": "u1", "X-UserRole": "admin"})
            r = conn.getresponse(); r.read(); conn.close()
            self.assertEqual(r.status, 405)
            self.assertEqual(build.call_count, 1)

    def test_big_json_goes_gzipped(self):
        """The traffic history is tens of KB every few seconds: compressed when the browser takes gzip."""
        import gzip
        import io

        class Stub:
            command = "GET"

            def __init__(self, accept):
                self.headers, self.sent, self.wfile = {"Accept-Encoding": accept} if accept else {}, {}, io.BytesIO()

            def send_response(self, code):
                self.code = code

            def send_header(self, k, v):
                self.sent[k] = v

            def end_headers(self):
                pass
        big = {"points": [[i, i * 2, "client-%d" % i] for i in range(2000)]}
        st = Stub("gzip, deflate")
        api.Handler.send(st, 200, big)
        self.assertEqual((st.sent.get("Content-Encoding"), st.sent.get("Vary")), ("gzip", "Accept-Encoding"))
        self.assertEqual(json.loads(gzip.decompress(st.wfile.getvalue())), big)
        self.assertEqual(int(st.sent["Content-Length"]), len(st.wfile.getvalue()))
        for accept in (None, "gzip;q=0"):
            st = Stub(accept)
            api.Handler.send(st, 200, big)
            self.assertNotIn("Content-Encoding", st.sent)
        st = Stub("gzip")
        api.Handler.send(st, 200, {"ok": True})  # small answers stay as they are
        self.assertNotIn("Content-Encoding", st.sent)

    def test_panel_page_gzip_and_revalidation(self):
        """The 535 KB page goes gzipped to a browser that takes it, and a reload of the same version is a 304."""
        import gzip

        def get(headers):
            conn = UnixConn(self.sock)
            conn.request("GET", "/", headers=dict({"Host": "192.168.1.1", "X-UserId": "u1", "X-UserRole": "admin",
                                                   "X-Expected-Csrf-Token": "tok", "X-Provided-Csrf-Token": "tok"}, **headers))
            resp = conn.getresponse()
            out = (resp.status, resp.read(), resp)
            conn.close()
            return out
        with open(api.PANEL, "rb") as f:
            full = f.read()
        page = api.panel_page("ru")[0]  # the config is Russian: the page goes without the English dictionary
        self.assertIn(b'id="en-strings">{}</script>', page)
        self.assertLess(len(page), len(full) - 50000)
        self.assertEqual(api.panel_page("en")[0], full)
        code, body, resp = get({"Accept-Encoding": "gzip, deflate, br"})
        self.assertEqual((code, resp.getheader("Content-Encoding"), resp.getheader("Cache-Control")), (200, "gzip", "no-cache"))
        self.assertEqual(gzip.decompress(body), page)
        self.assertLess(len(body), len(page) // 2)
        self.assertIn("frame-ancestors 'self'", resp.getheader("Content-Security-Policy"))
        etag = resp.getheader("ETag")
        code, body, resp = get({})  # no gzip: the page as it is, same version
        self.assertEqual((code, body, resp.getheader("Content-Encoding"), resp.getheader("ETag")), (200, page, None, etag))
        self.assertEqual(get({"Accept-Encoding": "gzip;q=0"})[1], page)
        code, body, resp = get({"If-None-Match": etag, "Accept-Encoding": "gzip"})
        self.assertEqual((code, body, resp.getheader("ETag")), (304, b"", etag))
        self.assertEqual(get({"If-None-Match": '"other"'})[0], 200)
        self.assertEqual(get({"X-UserRole": "viewer"})[0], 403)  # still for administrators only
        # the dictionary a Russian page fetches when English is chosen: the one the full page carries
        code, words, _ = self.req("GET", "/api/strings")
        self.assertEqual(code, 200)
        self.assertGreater(len(words), 100)
        self.assertEqual(words.get("Настройки"), "Settings")
        # English in the config: the full page, under another ETag, so a cached Russian one is not reused
        self.req("PUT", "/api/language", {"language": "en"})
        try:
            code, body, resp = get({"If-None-Match": etag})
            self.assertEqual((code, body), (200, full))
            self.assertNotEqual(resp.getheader("ETag"), etag)
        finally:
            self.req("PUT", "/api/language", {"language": "ru"})

    def test_panel_cache_filled_at_once(self):
        """Threaded server: a request during the first build must not find half a cache (a 500)."""
        import threading
        api._panel_cache = {}
        errors = []

        def get():
            try:
                api.panel_page("ru"), api.panel_strings()
            except Exception as exc:  # noqa: BLE001 — any failure is the bug
                errors.append(repr(exc))
        threads = [threading.Thread(target=get) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errors, [])

    def test_cached_preview_over_the_api(self):
        os.makedirs(core.P.subs, exist_ok=True)
        with open(core.sub_path("S/P"), "w") as f:
            f.write("trojan://pw@a.example:443#A\ntrojan://pw@b.example:443#B\ntrojan://pw@c.example:443#C\n")
        code, body, _ = self.req("POST", "/api/subscriptions/preview",
                                 {"connection": {"url": "https://x.example"}, "cached_key": "S/P"})
        self.assertEqual((code, body["nodes"], body["cached"]), (200, 3, True))
        code, body, _ = self.req("POST", "/api/subscriptions/preview", {"connection": {"url": "ftp://x"}})
        self.assertEqual(code, 400)
        self.assertIn("https", body["error"])

    def test_update_upload_takes_a_raw_body(self):
        from unikop import update
        from tests.test_update import project, tar_gz
        data = tar_gz(project("9.9.9"))

        def send(ctype, body=data, length=None):
            conn = UnixConn(self.sock)
            conn.request("POST", "/api/update/upload", body=body, headers={
                "Host": "192.168.1.1", "X-UserId": "u1", "X-UserRole": "admin", "X-Expected-Csrf-Token": "tok",
                "X-Provided-Csrf-Token": "tok", "X-UNIKOP-Request": "1", "Content-Type": ctype,
                "X-Unikop-Filename": "unikop%20dev.zip", "Content-Length": str(length or len(body))})
            resp = conn.getresponse()
            out = (resp.status, json.loads(resp.read()))
            conn.close()
            return out
        self.assertEqual(send("application/json")[0], 403)  # only an archive goes this way
        code, body = send("application/octet-stream")
        self.assertEqual((code, body["staged"]["version"], body["staged"]["name"]), (200, "9.9.9", "unikop dev.zip"))
        self.assertNotIn("github_pat", json.dumps(body))
        self.assertEqual(self.req("POST", "/api/update/discard", {})[0], 200)
        self.assertIsNone(update.staged())
        self.assertEqual(self.req("POST", "/api/update/nope", {})[0], 404)

    def test_logs_over_the_api(self):
        from unikop import logs
        saved = core.run
        seen = []

        class R:
            returncode = 0
            stdout = json.dumps({"__REALTIME_TIMESTAMP": "1700000000000000", "PRIORITY": "6",
                                 "_SYSTEMD_UNIT": "unikop.service", "MESSAGE": "ERROR boom"}) + "\n"

        def run(*args, check=True, timeout=None):
            seen.append(args)
            return R()
        core.run = run
        try:
            code, body, _ = self.req("GET", "/api/logs?source=core&level=error&lines=10")
            self.assertEqual(code, 200)
            self.assertEqual(body["entries"], [{"ts": 1700000000.0, "source": "core", "level": "error", "text": "boom"}])
            self.assertIn("unikop.service", seen[-1])
            self.assertNotIn("unikop-api.service", seen[-1])
            self.assertEqual(self.req("GET", "/api/logs?level=loud")[0], 400)
            self.assertEqual(self.req("GET", "/api/logs?lines=x")[0], 400)
            self.assertEqual(self.req("POST", "/api/logs/clear", {}, csrf=False)[0], 403)  # a change: needs the header
            code, body, _ = self.req("POST", "/api/logs/clear", {})
            self.assertEqual(code, 200)
            self.assertEqual(logs.cleared_at(), body["cleared_at"])
            self.req("GET", "/api/logs")
            self.assertIn("--since", seen[-1])  # what was there before the clear is left out
        finally:
            core.run = saved
            if os.path.exists(logs.cleared_path()):
                os.unlink(logs.cleared_path())

    def test_clear_connlog_over_the_api(self):
        from unikop.history import History
        hist = History()
        hist.closed, hist.errors = [{"id": "a"}], [{"text": "x"}]
        self.server.history = hist
        try:
            FakeClash.calls.clear()
            code, body, _ = self.req("POST", "/api/connlog/clear", {})
            self.assertEqual((code, hist.closed, hist.errors), (200, [], []))
            self.assertFalse([c for c in FakeClash.calls if c[0] == "DELETE"])  # open connections untouched
            code, body, _ = self.req("POST", "/api/connlog/clear", {"close_open": True})
            self.assertEqual(code, 200)
            self.assertIn(("DELETE", "/connections"), [c[:2] for c in FakeClash.calls])
            self.assertEqual(self.req("GET", "/api/connlog")[1]["cleared_at"], hist.cleared_at)
            self.assertEqual(self.req("POST", "/api/connlog/other", {})[0], 404)
        finally:
            self.server.history = None

    def test_preview_is_a_mutation(self):
        code, _, _ = self.req("POST", "/api/subscriptions/preview", {"connection": {}}, csrf=False)
        self.assertEqual(code, 403)

    def test_errors_follow_panel_language(self):
        code, body, _ = self.req("GET", "/api/state", admin=False, headers={"X-Unikop-Lang": "en"})
        self.assertEqual((code, body["error"]), (403, "UniFi administrator rights required"))
        code, body, _ = self.req("GET", "/api/state", admin=False)
        self.assertEqual(body["error"], "нужны права администратора UniFi")

    def test_language_saved_without_apply(self):
        mtime = os.path.getmtime(core.P.config)
        code, body, _ = self.req("PUT", "/api/language", {"language": "en"})
        self.assertEqual((code, body), (200, {"language": "en"}))
        self.assertEqual(os.path.getmtime(core.P.config), mtime)
        code, body, _ = self.req("GET", "/api/state")
        self.assertEqual(body["config"]["settings"]["language"], "en")
        with embedded():
            code, body, _ = self.req("GET", "/refresh")  # opened by address: the config's language
        self.assertIn("Updating the UniFi interface", body)
        code, body, _ = self.req("PUT", "/api/language", {"language": "de"})
        self.assertEqual(code, 400)
        self.req("PUT", "/api/language", {"language": "ru"})

    def test_panel_served(self):
        code, body, resp = self.req("GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("<title>unikop", body)
        self.assertIn("frame-ancestors 'self'", resp.getheader("Content-Security-Policy"))

    def test_refresh_clears_browser_cache(self):
        with embedded():
            code, body, resp = self.req("GET", "/refresh")
        self.assertEqual(code, 200)
        self.assertEqual(resp.getheader("Clear-Site-Data"), '"cache"')
        self.assertIn("/network/default/settings/vpn/sections", body)

    def test_state(self):
        code, body, _ = self.req("GET", "/api/state")
        self.assertEqual(code, 200)
        self.assertEqual(body["config"]["entries"][0]["id"], "main")
        self.assertEqual(body["status"]["entries"][0]["port"], 51821)

    def test_malformed_input_is_400_not_500(self):
        cfg = self.req("GET", "/api/state")[1]["config"]
        for bad in (dict(cfg, version="2"), dict(cfg, sections="x"),
                    dict(cfg, sections=[{"name": "A", "connections": ["x"]}]),
                    dict(cfg, sections=[{"name": "A", "fallback": {"groups": ["x"]}}])):
            code, body, _ = self.req("POST", "/api/validate", bad)
            self.assertEqual(code, 400, bad)
            self.assertTrue(body.get("error"))
        self.assertEqual(self.req("GET", "/api/history?hours=abc")[0], 400)
        self.assertEqual(self.req("GET", "/api/history?hours=nan")[0], 200)
        self.assertEqual(self.req("GET", "/api/clients?hours=abc")[0], 400)
        code, body, _ = self.req("GET", "/api/clients?hours=1")
        self.assertEqual((code, body["clients"]), (200, {}))

    def test_forget_devices_and_idle_time(self):
        from unikop.history import History
        self.server.history = History()
        try:
            self.assertEqual(self.req("POST", "/api/clients/forget", {})[0], 400)
            self.assertEqual(self.req("POST", "/api/clients/forget", {"ip": 5})[0], 400)
            self.assertEqual(self.req("POST", "/api/clients/forget", {"inactive": True})[0], 400)
            self.assertEqual(self.req("POST", "/api/clients/forget", {"ips": "10.0.0.1"})[0], 400)
            code, body, _ = self.req("POST", "/api/clients/forget", {"ips": ["10.0.0.1"]})
            self.assertEqual((code, body), (200, {"forgotten": []}))
            self.assertEqual(self.req("POST", "/api/clients/idle", {"minutes": 7})[0], 400)
            self.assertEqual(self.req("POST", "/api/clients/idle", {"minutes": True})[0], 400)
            self.assertEqual(self.req("POST", "/api/clients/idle", {"minutes": 60})[:2], (200, {"idle_minutes": 60}))
            self.assertEqual(self.server.history.idle_minutes, 60)
            self.assertEqual(self.req("POST", "/api/clients/nope", {})[0], 404)
        finally:
            self.server.history = None

    def test_local_paths_outside_data_refused(self):
        cfg = self.req("GET", "/api/state")[1]["config"]
        for url in ("/etc/shadow", "/data/../etc/shadow", "/data/unikop/keys.json"):
            bad = dict(cfg, sections=[{"name": "R", "action": "bypass", "rule_sets": [{"url": url}]}])
            self.assertEqual(self.req("POST", "/api/validate", bad)[0], 400, url)
            bad = dict(cfg, sections=[{"name": "S", "connections": [{"type": "subscription", "name": "x", "url": url}]}])
            self.assertEqual(self.req("POST", "/api/validate", bad)[0], 400, url)

    def test_csrf_guards(self):
        cfg = self.req("GET", "/api/state")[1]["config"]
        self.assertEqual(self.req("PUT", "/api/config", cfg, csrf=False)[0], 403)
        code, _, _ = self.req("PUT", "/api/config", cfg, headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(code, 403)
        code, _, _ = self.req("PUT", "/api/config", cfg, headers={"Sec-Fetch-Site": "same-site"})
        self.assertEqual(code, 403)
        code, _, _ = self.req("PUT", "/api/config", cfg, headers={"Sec-Fetch-Site": "same-origin",
                                                                  "Origin": "https://192.168.1.1", "Host": "localhost"})
        self.assertEqual(code, 200)
        code, _, _ = self.req("PUT", "/api/config", cfg, headers={"X-Expected-Csrf-Token": "a", "X-Provided-Csrf-Token": "b"})
        self.assertEqual(code, 403)
        code, _, _ = self.req("PUT", "/api/config", cfg, headers={"X-Expected-Csrf-Token": "a", "X-Provided-Csrf-Token": "a"})
        self.assertEqual(code, 200)
        code, _, _ = self.req("PUT", "/api/config", cfg, headers={"X-Expected-Csrf-Token": "", "X-Provided-Csrf-Token": ""})
        self.assertEqual(code, 403)  # no session token at all: refused, not waved through
        code, _, _ = self.req("PUT", "/api/config", cfg, headers={"X-Expected-Csrf-Token": "a", "X-Provided-Csrf-Token": ""})
        self.assertEqual(code, 403)
        conn = UnixConn(self.sock)  # preflight never succeeds: no CORS grant
        conn.request("OPTIONS", "/api/config", headers={"Origin": "https://evil.example",
                                                        "Access-Control-Request-Headers": "x-unikop-request"})
        resp = conn.getresponse()
        resp.read()
        self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))
        self.assertNotEqual(resp.status, 200)
        conn.close()
        conn = UnixConn(self.sock)  # form-encoded post with the header still refused
        conn.request("POST", "/api/apply", body="x=1", headers={"X-UNIKOP-Request": "1", "Content-Type": "text/plain"})
        self.assertEqual(conn.getresponse().status, 403)
        conn.close()

    def test_admin_role_required(self):
        self.assertEqual(self.req("GET", "/api/state", admin=False)[0], 403)
        for role in ("viewer", "readonly", ""):
            code, _, _ = self.req("GET", "/api/entries/main/conf", headers={"X-UserRole": role})
            self.assertEqual(code, 403, role)
        self.assertEqual(self.req("GET", "/api/state", headers={"X-UserId": ""})[0], 403)
        for role in ("owner", "SUPER_ADMIN", "admin"):
            self.assertEqual(self.req("GET", "/api/state", headers={"X-UserRole": role})[0], 200, role)
        self.assertEqual(self.req("GET", "/", admin=False)[0], 403)  # the page too
        self.assertEqual(self.req("GET", "/")[0], 200)
        self.assertEqual(self.req("GET", "/refresh", headers={"Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.req("GET", "/refresh", headers={"Sec-Fetch-Site": "same-origin"})[0], 200)
        self.assertEqual(self.req("GET", "/api/ping")[0], 200)

    def test_save_validates_and_creates_keys(self):
        cfg = self.req("GET", "/api/state")[1]["config"]
        bad = json.loads(json.dumps(cfg))
        bad["sections"] = [{"name": "x", "action": "teleport", "destinations": "a.com"}]
        code, body, _ = self.req("PUT", "/api/config", bad)
        self.assertEqual(code, 400)
        self.assertIn("действие", body["error"])
        good = json.loads(json.dumps(cfg))
        good["entries"].append({"id": "tv", "name": "TV", "port": 51822})
        good["sections"] = [{"name": "TV", "entries": ["tv"], "all_traffic": True,
                             "connections": [{"type": "link", "name": "nl", "link": "trojan://pw@nl.example:443#NL"}]}]
        code, body, _ = self.req("PUT", "/api/config", good)
        self.assertEqual(code, 200, body)
        keys = core.read_json(core.P.keys)
        self.assertIn("tv", keys)
        code, text, resp = self.req("GET", "/api/entries/tv/conf")
        self.assertEqual(code, 200)
        self.assertIn("Endpoint = 127.0.0.1:51822", text)
        self.assertIn("unikop-tv.conf", resp.getheader("Content-Disposition"))
        self.assertTrue(os.path.exists(core.P.config + ".prev"))

    def test_subscription_refresh_by_key_in_body(self):
        code, body, _ = self.req("POST", "/api/subscriptions/refresh", {"key": "Нет/такой"})
        self.assertEqual(code, 400)
        self.assertIn("нет подписки", body["error"])
        code, _, _ = self.req("POST", "/api/subscriptions/a%2Fb/refresh", {})
        self.assertEqual(code, 404)

    def test_state_lists(self):
        st = self.req("GET", "/api/state")[1]
        all_ = next(l for l in st["lists"] if l["id"] == "ru_blocked_all")
        self.assertIn("youtube", all_["parts"])
        self.assertEqual(st["config"]["version"], 3)

    def test_parse_link(self):
        code, body, _ = self.req("POST", "/api/parse-link", {"link": "hy2://pw@hy.example:8443#Хельсинки"})
        self.assertEqual((code, body["type"], body["server_port"], body["name"]), (200, "hysteria2", 8443, "Хельсинки"))
        code, body, _ = self.req("POST", "/api/parse-link", {"link": "vless://u@h.example:443?type=xhttp&security=reality&sni=www.example.com&pbk=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8#X"})
        self.assertEqual((code, body["type"], body["sidecar"]), (200, "vless/xhttp", True))
        code, body, _ = self.req("POST", "/api/parse-link", {"link": "vless://u@h.example:443?type=kcp"})
        self.assertEqual(code, 400)

    def test_runtime_and_groups(self):
        code, rt, _ = self.req("GET", "/api/runtime")
        self.assertEqual(code, 200)
        auto = next(g for g in rt["groups"] if g["tag"] == "auto")
        self.assertEqual({k: auto["members"][0][k] for k in ("tag", "delay")}, {"tag": "nl", "delay": 87})
        self.assertIn("type", auto["members"][0])  # the protocol, for the servers grid
        self.assertEqual(rt["connections"][0]["chain"], ["auto", "nl"])
        self.assertEqual(rt["total"]["down"], 2048)
        self.assertTrue(any(c[2] == "Bearer " + core.clash_secret() for c in FakeClash.calls if c[0] == "GET"))
        code, _, _ = self.req("POST", "/api/groups/manual/select", {"name": "nl"})
        self.assertEqual(code, 200)
        self.assertIn(("PUT", "/proxies/manual", {"name": "nl"}), FakeClash.calls)
        code, body, _ = self.req("POST", "/api/groups/auto/test", {})
        self.assertEqual(body, {"nl": 80, "de": 120})
        self.assertEqual(rt["delays"], {"nl": 87})
        self.assertEqual(self.req("POST", "/api/proxies/test", {"tag": "nl"})[1], {"delay": 91})
        self.assertEqual(self.req("POST", "/api/proxies/test", {"tag": "de"})[1], {"delay": None})

    def test_apply_writes_runtime_config(self):
        orig = (core.guard, core.restart, core.check_ports)
        core.guard = lambda: None
        core.restart = lambda: None
        core.check_ports = lambda: []
        try:
            code, body, _ = self.req("POST", "/api/apply", {})
            self.assertEqual(code, 200, body)
            self.assertTrue(body["applied"])
            with open(core.P.run_config) as f:
                sb = json.load(f)
            self.assertEqual(sb["endpoints"][0]["tag"], "in-main")
            # running but the entry port never opened: a failed start, the previous config comes back
            core.check_ports = lambda: [51821]
            code, body, _ = self.req("POST", "/api/apply", {})
            self.assertEqual(code, 400)
            self.assertIn("51821", body["error"])
            self.assertIn("Прежний конфиг восстановлен", body["error"])
        finally:
            core.guard, core.restart, core.check_ports = orig

    def test_apply_checks_the_base_revision(self):
        """Review 3: a draft made from an older config.json is refused, nothing is written."""
        orig = (core.guard, core.restart, core.check_ports)
        core.guard = lambda: None
        core.restart = lambda: None
        core.check_ports = lambda: []
        try:
            code, state, _ = self.req("GET", "/api/state")
            rev, cfg = state["revision"], state["config"]
            with open(core.P.config, "rb") as f:
                saved = f.read()
            draft = json.loads(json.dumps(cfg))
            draft.setdefault("settings", {})["log_level"] = "debug"
            code, body, _ = self.req("POST", "/api/apply", {"config": draft, "base": "0" * 16})
            self.assertEqual(code, 409, body)
            with open(core.P.config, "rb") as f:
                self.assertEqual(f.read(), saved)
            code, body, _ = self.req("PUT", "/api/config", {"config": draft, "base": "0" * 16})
            self.assertEqual(code, 409, body)
            # the right base: saved and applied in one step, the new revision comes back
            code, body, _ = self.req("POST", "/api/apply", {"config": draft, "base": rev})
            self.assertEqual(code, 200, body)
            self.assertNotEqual(body["revision"], rev)
            self.assertEqual(body["revision"], self.req("GET", "/api/state")[1]["revision"])
            # the old base is now stale: another tab holding it cannot overwrite
            self.assertEqual(self.req("POST", "/api/apply", {"config": cfg, "base": rev})[0], 409)
            # PUT with the current base answers the new revision
            cur = body["revision"]
            code, body, _ = self.req("PUT", "/api/config", {"config": draft, "base": cur})
            self.assertEqual(code, 200, body)
            self.assertIn("revision", body)
        finally:
            core.guard, core.restart, core.check_ports = orig

    def test_failed_apply_keeps_the_saved_config(self):
        """Review 3/8: a draft that does not start leaves config.json as it was, and the answer says the
        failure was at the apply stage (the panel keeps the edits as a draft)."""
        orig = (core.guard, core.restart, core.check_ports)
        core.guard = lambda: None
        core.restart = lambda: None
        core.check_ports = lambda: []
        try:
            state = self.req("GET", "/api/state")[1]
            with open(core.P.config, "rb") as f:
                saved = f.read()
            draft = json.loads(json.dumps(state["config"]))
            draft.setdefault("settings", {})["log_level"] = "warn"
            core.check_ports = lambda: [51821]
            code, body, _ = self.req("POST", "/api/apply", {"config": draft, "base": state["revision"]})
            self.assertEqual(code, 400, body)
            self.assertEqual(body.get("stage"), "apply")
            with open(core.P.config, "rb") as f:
                self.assertEqual(f.read(), saved)
            self.assertEqual(self.req("GET", "/api/state")[1]["revision"], state["revision"])
            # a draft that fails validation is not at the apply stage
            bad = dict(draft, entries="nope")
            code, body, _ = self.req("POST", "/api/apply", {"config": bad, "base": state["revision"]})
            self.assertEqual(code, 400, body)
            self.assertNotEqual(body.get("stage"), "apply")
        finally:
            core.guard, core.restart, core.check_ports = orig

    def test_rejected_body_does_not_leak_into_next_request(self):
        conn = UnixConn(self.sock)
        payload = json.dumps({"x": "GET /api/state HTTP/1.1"}).encode()
        conn.request("PUT", "/api/config", body=payload, headers={"Content-Type": "application/json"})
        first = conn.getresponse()
        first.read()
        self.assertEqual(first.status, 403)
        conn.request("GET", "/api/state", headers={"X-UserId": "u1", "X-UserRole": "admin"})  # same kept-alive connection
        second = conn.getresponse()
        self.assertEqual(second.status, 200)
        json.loads(second.read())
        conn.close()

    def test_oversized_body_refused(self):
        conn = UnixConn(self.sock)
        conn.putrequest("PUT", "/api/config")
        conn.putheader("Content-Length", str(api.MAX_BODY + 1))
        conn.putheader("X-UNIKOP-Request", "1")
        conn.putheader("Content-Type", "application/json")
        conn.endheaders()
        resp = conn.getresponse()
        self.assertEqual(resp.status, 413)
        conn.close()

    def test_unknown_routes(self):
        self.assertEqual(self.req("GET", "/api/nope")[0], 404)
        self.assertEqual(self.req("GET", "/etc/passwd")[0], 404)
        self.assertEqual(self.req("GET", "/api/entries/main/../../x")[0], 404)


class Nginx(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        inc = os.path.join(self.tmp.name, "http-inc")
        os.makedirs(inc)
        for n in ("security.conf", "auth.conf", "proxy.conf"):
            open(os.path.join(inc, n), "w").close()
        self.dir = os.path.join(self.tmp.name, "http")
        os.makedirs(self.dir)
        self.network = os.path.join(self.dir, "shared-runnable-network.conf")
        self.network_text = "location /proxy/network/ {\n    proxy_pass http://network_api_backend/;\n}\n"
        with open(self.network, "w") as f:
            f.write(self.network_text)
        self.conf = os.path.join(self.dir, "shared-runnable-unikop.conf")
        core.set_root(os.path.join(self.tmp.name, "root"))
        os.makedirs(core.P.root)
        self.saved = (system.NGINX_CONF, system.NGINX_INCLUDES, system.run)
        system.NGINX_CONF, system.NGINX_INCLUDES = self.conf, inc
        self.calls = []
        self.nginx_ok = True

        class R:
            def __init__(s, rc):
                s.returncode, s.stdout = rc, ""

        def fake_run(*args, check=True):
            self.calls.append(args)
            return R(0 if (args[:2] != ("nginx", "-t") or self.nginx_ok) else 1)
        system.run = fake_run

    def tearDown(self):
        system.NGINX_CONF, system.NGINX_INCLUDES, system.run = self.saved
        self.tmp.cleanup()

    def read(self, path):
        with open(path) as f:
            return f.read()

    def test_own_file_unifi_file_untouched(self):
        self.assertTrue(system.nginx_enable())
        t = self.read(self.conf)
        self.assertIn("location /proxy/network/unikop/", t)
        self.assertIn("auth.conf;", t)
        self.assertNotIn("cors.conf", t)
        self.assertIn("proxy_pass http://unix:/run/unikop/api.sock:/;", t)
        self.assertEqual(self.read(self.network), self.network_text)
        self.assertIn(("nginx", "-s", "reload"), self.calls)
        self.calls.clear()
        self.assertFalse(system.nginx_enable())  # idempotent: no reload when nothing changed
        self.assertNotIn(("nginx", "-s", "reload"), self.calls)

    def test_missing_auth_refuses(self):
        os.unlink(os.path.join(system.NGINX_INCLUDES, "auth.conf"))
        with self.assertRaises(core.UnikopError):
            system.nginx_enable()
        self.assertFalse(os.path.exists(self.conf))

    def test_failed_nginx_test_removes_new_file(self):
        self.nginx_ok = False
        with self.assertRaises(core.UnikopError):
            system.nginx_enable()
        self.assertFalse(os.path.exists(self.conf))
        self.assertNotIn(("nginx", "-s", "reload"), self.calls)

    def test_failed_nginx_test_restores_previous(self):
        with open(self.conf, "w") as f:
            f.write("# old\n")
        self.nginx_ok = False
        with self.assertRaises(core.UnikopError):
            system.nginx_enable()
        self.assertEqual(self.read(self.conf), "# old\n")

    def test_unifi_file_untouched(self):
        before = self.read(self.network)
        system.nginx_enable()
        system.nginx_disable()
        self.assertEqual(self.read(self.network), before)

    def test_disable_and_maint_restore(self):
        system.nginx_enable()
        os.unlink(self.conf)  # something removed our file; the marker stays
        self.assertTrue(system.maint_web())
        self.assertTrue(os.path.exists(self.conf))
        system.nginx_disable()
        self.assertFalse(os.path.exists(self.conf))
        self.assertFalse(system.maint_web())


if __name__ == "__main__":
    unittest.main()
