import json
import unittest
import urllib.error

from unikop import cheburcheck
from unikop.debug import DebugError


def answer(**over):
    base = {"id": "ctx", "target": "example.org", "target_type": "domain", "blocked": False, "ips": ["93.184.216.34"],
            "blocked_subnets": [], "cdn_providers": {}, "geo": {"organisation": "Example"}, "reverse_lookup": [], "complaints": []}
    base.update(over)
    return json.dumps(base).encode()


class Check(unittest.TestCase):
    def setUp(self):
        cheburcheck._cache.clear()
        cheburcheck._state.update(last=0.0, pause=0.0)
        self.urls = []

    def fetcher(self, body=None, exc=None):
        def fetch(url):
            self.urls.append(url)
            if exc:
                raise exc
            return body
        return fetch

    def test_clean_site(self):
        r = cheburcheck.check("https://Example.org/path", fetch=self.fetcher(answer()), now=1000)
        self.assertEqual(self.urls, ["https://cheburcheck.ru/api/v1/check?target=example.org"])
        self.assertFalse(r["blocked"])
        self.assertEqual(r["org"], "Example")
        self.assertFalse(r["cached"])

    def test_registry_and_cdn(self):
        body = answer(blocked=True, rkn_domain="example.org", blocked_subnets=["1.2.3.0/24"],
                      cdn_providers={"Cloudflare": [], "Akamai (EU)": []}, whitelist={"domain": "example.org"})
        r = cheburcheck.check("example.org", fetch=self.fetcher(body), now=1000)
        self.assertTrue(r["blocked"])
        self.assertEqual(r["rkn_domain"], "example.org")
        self.assertEqual(r["blocked_subnets"], ["1.2.3.0/24"])
        self.assertEqual(r["cdn"], ["Akamai (EU)", "Cloudflare"])
        self.assertTrue(r["whitelist"])

    def test_idn_is_sent_as_punycode(self):
        cheburcheck.check("пример.рф", fetch=self.fetcher(answer()), now=1000)
        self.assertTrue(self.urls[0].endswith("target=xn--e1afmkfd.xn--p1ai"))

    def test_bad_host_never_leaves_the_router(self):
        with self.assertRaises(DebugError):
            cheburcheck.check("-x y", fetch=self.fetcher(answer()), now=1000)
        self.assertEqual(self.urls, [])

    def test_cached_for_an_hour(self):
        f = self.fetcher(answer())
        cheburcheck.check("example.org", fetch=f, now=1000)
        self.assertTrue(cheburcheck.check("example.org", fetch=f, now=1000 + 3599)["cached"])
        self.assertEqual(len(self.urls), 1)
        cheburcheck.check("example.org", fetch=f, now=1000 + 3601)
        self.assertEqual(len(self.urls), 2)

    def test_rate_limited_locally(self):
        f = self.fetcher(answer())
        cheburcheck.check("a.example", fetch=f, now=1000)
        with self.assertRaises(DebugError) as ctx:
            cheburcheck.check("b.example", fetch=f, now=1005)
        self.assertIn("10", str(ctx.exception))
        self.assertEqual(len(self.urls), 1)
        cheburcheck.check("b.example", fetch=f, now=1000 + cheburcheck.MIN_INTERVAL)

    def test_429_pauses_for_a_minute(self):
        err = urllib.error.HTTPError("u", 429, "Too Many", {}, None)
        with self.assertRaises(DebugError):
            cheburcheck.check("a.example", fetch=self.fetcher(exc=err), now=1000)
        with self.assertRaises(DebugError):
            cheburcheck.check("b.example", fetch=self.fetcher(answer()), now=1030)
        self.assertEqual(len(self.urls), 1)
        cheburcheck.check("b.example", fetch=self.fetcher(answer()), now=1061)

    def test_404_and_network_errors_in_words(self):
        with self.assertRaises(DebugError) as ctx:
            cheburcheck.check("nope.example", fetch=self.fetcher(exc=urllib.error.HTTPError("u", 404, "NF", {}, None)), now=1000)
        self.assertIn("проверьте написание", str(ctx.exception))
        with self.assertRaises(DebugError) as ctx:
            cheburcheck.check("x.example", fetch=self.fetcher(exc=urllib.error.URLError(TimeoutError())), now=2000)
        self.assertIn("не ответил", str(ctx.exception))

    def test_unexpected_answers(self):
        for i, body in enumerate((b"<html>", b"[]", json.dumps({"blocked": "yes"}).encode())):
            with self.assertRaises(DebugError):
                cheburcheck.check("x%d.example" % i, fetch=self.fetcher(body), now=1000 + 100 * i)

    def test_odd_fields_are_dropped(self):
        body = answer(blocked=True, rkn_domain=5, ips="1.1.1.1", blocked_subnets=[1, 2], cdn_providers=["x"], geo="ru")
        r = cheburcheck.check("example.org", fetch=self.fetcher(body), now=1000)
        self.assertIsNone(r["rkn_domain"])
        self.assertEqual(r["ips"], [])
        self.assertEqual(r["blocked_subnets"], ["1", "2"])
        self.assertEqual(r["cdn"], [])
        self.assertIsNone(r["org"])


    def test_internal_addresses_stay_home(self):
        for host in ("192.168.1.1", "10.0.0.5", "::1", "localhost", "router.local", "nas", "fd00::1", "100.64.0.1"):
            with self.assertRaises(DebugError, msg=host):
                cheburcheck.check(host, fetch=self.fetcher(answer()), now=1000)
        self.assertEqual(self.urls, [])
        cheburcheck.check("8.8.8.8", fetch=self.fetcher(answer()), now=1000)

    def test_refusals_say_what_happened(self):
        with self.assertRaises(DebugError) as ctx:
            cheburcheck.check("a.example", fetch=self.fetcher(exc=urllib.error.HTTPError("u", 403, "F", {}, None)), now=1000)
        self.assertIn("отказал", str(ctx.exception))
        self.assertNotIn("ссылка", str(ctx.exception))
        with self.assertRaises(DebugError) as ctx:
            cheburcheck.check("b.example", fetch=self.fetcher(exc=urllib.error.HTTPError("u", 502, "B", {}, None)), now=2000)
        self.assertIn("не работает", str(ctx.exception))

    def test_pace_ignores_wall_clock_steps(self):
        import time
        real = time.monotonic
        f = self.fetcher(answer())
        try:
            time.monotonic = lambda: 5000.0
            cheburcheck.check("a.example", fetch=f)
            time.monotonic = lambda: 5000.0 + cheburcheck.MIN_INTERVAL
            cheburcheck.check("b.example", fetch=f)   # time.time() may jump; the pace does not care
        finally:
            time.monotonic = real
        self.assertEqual(len(self.urls), 2)

if __name__ == "__main__":
    unittest.main()
