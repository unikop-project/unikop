"""Local preview of the panel: demo config, fake Clash API, served over TCP.

    python3 tests/dev_server.py 8800   →  http://127.0.0.1:8800/
"""
import http.server
import json
import os
import shutil
import socketserver
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from unikop import api, core  # noqa: E402
from test_api import FakeClash  # noqa: E402


class DemoClash(FakeClash):
    def do_GET(self):
        B = "Заблокированное/"
        if self.path == "/proxies":
            return self.reply({"proxies": {
                "ut:Заблокированное": {"type": "URLTest", "now": B + "NL", "all": [B + "NL", B + "DE", B + "P 🇩🇪 Германия"]},
                "fo:ut:Заблокированное": {"type": "Selector", "now": "ut:Заблокированное", "all": ["ut:Заблокированное", "direct"]},
                B + "NL": {"type": "VLESS", "history": [{"delay": 87}]},
                B + "DE": {"type": "Hysteria2", "history": [{"delay": 131}]},
                B + "P 🇩🇪 Германия": {"type": "Trojan", "history": []},
            }})
        if self.path == "/connections":
            return self.reply({"uploadTotal": 10, "downloadTotal": 2048, "connections": [
                {"metadata": {"host": "www.youtube.com", "destinationPort": "443", "network": "tcp",
                              "type": "wireguard/in-main", "sourceIP": "192.168.0.31"},
                 "rule": "rule_set=list-ru_blocked_all => route(fo:ut:Заблокированное)",
                 "chains": [B + "NL", "ut:Заблокированное", "fo:ut:Заблокированное"], "upload": 5, "download": 900}]})
        return FakeClash.do_GET(self)


def main(port):
    root = tempfile.mkdtemp(prefix="unikop-dev-")
    core.set_root(root)
    core.init(log=lambda *_: None)
    shutil.copy(os.path.join(HERE, "..", "examples", "config.example.json"), core.P.config)
    core.ensure_keys(core.load_config())
    os.makedirs(core.P.subs, exist_ok=True)
    with open(core.sub_path("Заблокированное/Провайдер"), "w") as f:
        f.write("trojan://pw@p1.example:443#🇩🇪 Германия\ntrojan://pw@p2.example:443#🇳🇱 Амстердам\n")
    os.makedirs(core.P.run, exist_ok=True)
    with open(core.P.run_config, "w") as f:
        json.dump({}, f)
    core.service_state = lambda: "active"
    core.guard = lambda: None
    core.restart = lambda: None
    core.check_ports = lambda: []
    from unikop.history import History
    hist = History()
    import random
    import time as _t
    now = int(_t.time())
    for i in range(360, 0, -1):
        d1 = None if 200 < i < 206 else random.randint(70, 110)
        cur = "de" if i < 120 else "nl"
        hist.record({"ut:Заблокированное": {"type": "URLTest", "now": cur, "all": ["nl", "de"]},
                     "nl": {"history": [{"delay": d1 or 0}]}, "de": {"history": [{"delay": random.randint(100, 140)}]}},
                    now=now - i * 60)
    clash = http.server.HTTPServer(("127.0.0.1", 0), DemoClash)
    threading.Thread(target=clash.serve_forever, daemon=True).start()
    core.CLASH = "http://127.0.0.1:%d" % clash.server_address[1]

    class TCP(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
    print("http://127.0.0.1:%d/  (root %s)" % (port, root), flush=True)
    class AsAdmin(api.Handler):
        """Stands in for UniFi's auth.conf: an admin session with a fixed CSRF token."""
        def parse_request(self):
            ok = super().parse_request()
            if ok:
                for k, v in (("X-UserId", "dev"), ("X-UserRole", "admin"), ("X-Expected-Csrf-Token", "dev")):
                    self.headers[k] = v
                self.headers["X-Provided-Csrf-Token"] = self.headers.get("X-Csrf-Token", "")
            return ok

        def end_headers(self):
            self.send_header("X-Csrf-Token", "dev")
            super().end_headers()

    srv = TCP(("127.0.0.1", port), AsAdmin)
    srv.history = hist
    srv.serve_forever()


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 8800)
