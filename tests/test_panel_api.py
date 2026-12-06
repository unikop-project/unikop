"""API behind the panel's critique fixes: checking a subscription before it is saved, and the reason
the core service is down."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from unikop import core  # noqa: E402
from test_audit2 import Root  # noqa: E402

LINKS = ("trojan://pw@a.example:443#🇩🇪 Germany\n"
         "trojan://pw@b.example:443#🇳🇱 Amsterdam\n"
         "trojan://pw@c.example:443#🇷🇺 Russia\n")


class PreviewSubscription(Root):
    def test_names_after_rename_prefix_and_filter(self):
        conn = {"url": "https://sub.example/x", "prefix": "P ", "rename": "🇩🇪 => DE",
                "filter": {"mode": "except", "exclude_regex": "(?i)russia"}}
        seen = []
        r = core.preview_subscription(conn, fetch=lambda c: seen.append(c["url"]) or LINKS)
        self.assertEqual(seen, ["https://sub.example/x"])
        self.assertEqual((r["links"], r["nodes"], r["cached"]), (3, 2, False))
        self.assertEqual(r["names"], ["P DE Germany", "P 🇳🇱 Amsterdam"])
        self.assertEqual(r["formats"], {"Trojan · TLS · TCP": 2})  # the servers that stay, not every link

    def test_formats_count_only_servers_that_parse(self):
        body = LINKS + "vless://u@k.example:443?type=kcp#kcp\nvless://u@x.example:443?security=tls&sni=x.example&type=xhttp#x\n"
        r = core.preview_subscription({"url": "https://x.example"}, fetch=lambda c: body)
        self.assertEqual(r["formats"], {"Trojan · TLS · TCP": 3, "VLESS · TLS · xhttp": 1})

    def test_refuses_what_the_model_refuses(self):
        for conn in ({"url": "http://plain.example"}, {"url": "https://x.example", "patch": {"type": "vless"}},
                     {"url": "https://x.example", "patch": {"tls": {"certificate_path": "/etc/shadow"}}}):
            with self.assertRaises(core.UnikopError):
                core.preview_subscription(conn, fetch=lambda c: self.fail("fetched %r" % c))

    def test_download_failure_is_said_plainly(self):
        def boom(conn):
            raise OSError("connection refused")
        with self.assertRaisesRegex(core.UnikopError, "connection refused"):
            core.preview_subscription({"url": "https://x.example"}, fetch=boom)
        with self.assertRaises(core.UnikopError):
            core.preview_subscription({"url": "https://x.example"}, fetch=lambda c: "no links here")

    def test_cached_copy_needs_no_network(self):
        os.makedirs(core.P.subs, exist_ok=True)
        with open(core.sub_path("S/P"), "w") as f:
            f.write(LINKS)
        r = core.preview_subscription({"url": "https://x.example", "filter": {"mode": "only", "include": ["🇷🇺 Russia"]}},
                                      cached_key="S/P", fetch=lambda c: self.fail("fetched"))
        self.assertEqual((r["cached"], r["names"]), (True, ["🇷🇺 Russia"]))


class ServiceDetail(unittest.TestCase):
    def setUp(self):
        self.saved = core.run

    def tearDown(self):
        core.run = self.saved

    def test_reads_systemd_result(self):
        class P:
            stdout = "SubState=failed\nResult=exit-code\nNRestarts=5\nExecMainStatus=1\n"
        core.run = lambda *a, **k: P()
        self.assertEqual(core.service_detail(), {"sub": "failed", "result": "exit-code", "exit": "1", "restarts": 5})

    def test_no_systemctl(self):
        def missing(*a, **k):
            raise core.UnikopError("no systemctl")
        core.run = missing
        self.assertEqual(core.service_detail(), {})


if __name__ == "__main__":
    unittest.main()
