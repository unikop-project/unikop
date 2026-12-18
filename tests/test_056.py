"""0.5.6: what the audit of 0.5.4–0.5.5 found in the TCP masks and their relay."""
import json
import os
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unikop import finalmask, links, maskrelay, system  # noqa: E402
from unikop.generator import generate_all, subscription_key  # noqa: E402
from tests.test_054 import U, ZERO, nodes, reality, socks, xray_config  # noqa: E402
from tests.test_tunnels import keys_for  # noqa: E402

HC = ZERO["tcp"][0]


class ClientOnlyMasks(unittest.TestCase):
    """fragment and filter change nothing the server reads: 0.5.3 built such servers and they worked;
    0.5.4 skipped them, and 0.5.5's re-read after the update would empty a section at once."""

    def test_passed_over(self):
        for kind in ("fragment", "filter", "Fragment"):
            self.assertIsNone(finalmask.from_xray({"tcp": [{"type": kind, "settings": {"packets": "tlshello"}}]}), kind)
            got, warnings = nodes([xray_config("de", reality(finalmask={"tcp": [{"type": kind}]}))])
            self.assertEqual((len(got), warnings), (1, []), kind)
            self.assertNotIn("detour", got[0][2])

    def test_with_header_custom_the_exchange_stays(self):
        spec = finalmask.decode(finalmask.from_xray({"tcp": [HC, {"type": "fragment"}]}))
        self.assertEqual(spec["s"][0][0]["p"], b"\x00")

    def test_type_in_any_case(self):
        """Xray looks the mask up by its type in lower case."""
        fm = {"tcp": [dict(HC, type="Header-Custom")]}
        self.assertEqual(finalmask.decode(finalmask.from_xray(fm))["s"][0][0]["p"], b"\x00")

    def test_a_typed_packet_needs_its_bytes(self):
        """Xray refuses hex/str/base64 with no packet; unikop took it for an empty item."""
        for typ in ("hex", "str", "base64"):
            fm = {"tcp": [{"type": "header-custom", "settings": {"servers": [[{"type": typ}]]}}]}
            with self.assertRaises(finalmask.MaskError, msg=typ):
                finalmask.from_xray(fm)
            # an empty string is an empty packet in Xray, not a refusal; the item still needs company
            fm = {"tcp": [{"type": "header-custom", "settings": {"servers": [[{"type": typ, "packet": ""}, {"packet": [0]}]]}}]}
            self.assertTrue(finalmask.from_xray(fm), typ)

    def test_a_spec_with_infinity(self):
        """Python's json reads Infinity; int() of it raised OverflowError past the relay's handler."""
        import base64
        raw = b'{"c":[[{"r":Infinity}]]}'
        with self.assertRaises(finalmask.MaskError):
            finalmask.decode(base64.urlsafe_b64encode(raw).decode().rstrip("="))


class DialerProxy(unittest.TestCase):
    def test_through_freedom_is_built(self):
        """dialerProxy to the config's own freedom outbound (fragment against DPI): the server is reached
        directly, as before 0.5.4."""
        cfg = xray_config("de", reality(sockopt={"dialerProxy": "frag"}))
        cfg["outbounds"].append({"tag": "frag", "protocol": "freedom", "settings": {"fragment": {"packets": "tlshello"}}})
        got, warnings = nodes([cfg])
        self.assertEqual((len(got), warnings), (1, []))

    def test_a_freedom_that_goes_on_is_a_hop(self):
        """Its own dialerProxy, proxySettings or redirect: dropping it dialled the server directly, silently."""
        for extra in ({"streamSettings": {"sockopt": {"dialerProxy": "hop"}}}, {"proxySettings": {"tag": "hop"}},
                      {"settings": {"redirect": "10.9.9.9:8443"}}):
            cfg = xray_config("de", reality(sockopt={"dialerProxy": "frag"}))
            cfg["outbounds"] += [dict({"tag": "frag", "protocol": "freedom"}, **extra), {"tag": "hop", "protocol": "vless", "settings": {}}]
            got, warnings = nodes([cfg])
            self.assertEqual(got, [], extra)
            self.assertTrue(any("dialerProxy" in w for w in warnings), warnings)

    def test_through_another_server_is_refused(self):
        cfg = xray_config("de", reality(sockopt={"dialerProxy": "hop"}))
        cfg["outbounds"].append({"tag": "hop", "protocol": "vless", "settings": {}})
        got, warnings = nodes([cfg])
        self.assertEqual(got, [])
        self.assertTrue(any("dialerProxy" in w for w in warnings), warnings)


class Xhttp(unittest.TestCase):
    def test_only_a_mask_that_changes_the_stream_is_refused(self):
        base = "vless://%s@h.example:443?type=xhttp&security=tls&sni=e.com&fm=%s#x"
        for fm in ({"tcp": []}, {"udp": [{"type": "salamander"}]}, {"tcp": [{"type": "fragment"}]}):
            links.check_forkop_link(base % (U, json.dumps(fm).replace(" ", "")))  # no LinkError
        with self.assertRaises(links.LinkError):
            links.check_forkop_link(base % (U, json.dumps(ZERO).replace(" ", "")))
        # over HTTP/3 the stream is QUIC: a UDP mask changes it
        with self.assertRaises(links.LinkError):
            links.check_forkop_link((base % (U, json.dumps({"udp": [{"type": "salamander"}]}).replace(" ", ""))).replace("#x", "&alpn=h3#x"))


class Resolver(unittest.TestCase):
    def test_a_masked_server_is_resolved_by_the_settings_dns(self):
        """sing-box hands a name to a detour unresolved: the relay asked the gateway's resolver instead of
        the DNS of the settings (DoH) that resolves the other servers."""
        cfg = {"version": 2, "core": "extended", "entries": [{"id": "main", "port": 51821}],
               "settings": {"dns_mode": "singbox", "dns_servers": ["https://dns.example/dns-query"]},
               "sections": [{"name": "x", "destinations": "a.com",
                             "connections": [{"type": "subscription", "name": "tuna", "url": "https://sub.example/x"}]}]}
        named = xray_config("de", reality(finalmask=ZERO))
        named["outbounds"][0]["settings"]["vnext"][0]["address"] = "de.example.com"
        lk, _ = links.parse_subscription(json.dumps([named, xray_config("ip", reality(finalmask=ZERO))]))
        sb, _, _ = generate_all(cfg, keys_for(cfg), {subscription_key("x", "tuna", True): lk})
        obs = {o["tag"]: o for o in sb["outbounds"]}
        self.assertEqual(obs["x/de"]["domain_resolver"], sb["route"]["default_domain_resolver"])
        self.assertEqual(obs["x/de"]["domain_resolver"], "dns-main")
        self.assertNotIn("domain_resolver", obs["x/ip"])  # an address needs no resolving

    def test_not_through_itself(self):
        """«DNS через секцию» x: dns-main goes through x's servers; one of them asking dns-main for its own
        name waits on itself."""
        cfg = {"version": 2, "core": "extended", "entries": [{"id": "main", "port": 51821}],
               "settings": {"dns_mode": "singbox", "dns_servers": ["https://dns.example/dns-query"], "dns_detour_section": "x"},
               "sections": [{"name": "x", "destinations": "a.com",
                             "connections": [{"type": "subscription", "name": "tuna", "url": "https://sub.example/x"}]}]}
        named = xray_config("de", reality(finalmask=ZERO))
        named["outbounds"][0]["settings"]["vnext"][0]["address"] = "de.example.com"
        lk, _ = links.parse_subscription(json.dumps([named]))
        sb, _, _ = generate_all(cfg, keys_for(cfg), {subscription_key("x", "tuna", True): lk})
        main = next(x for x in sb["dns"]["servers"] if x["tag"] == "dns-main")
        self.assertTrue(main.get("detour"))
        obs = {o["tag"]: o for o in sb["outbounds"]}
        self.assertEqual(obs["x/de"]["domain_resolver"], "local")


class PanelOff(unittest.TestCase):
    def test_the_relays_outlive_the_panel(self):
        """`unikop web disable` stopped the API's service, and with it the masks' and the DNS relays."""
        ran = []
        with mock.patch.object(system, "run", lambda *a, **k: ran.append(a)), \
                mock.patch.object(system, "nginx_disable", lambda: None):
            system.web_disable()
        self.assertFalse(any("-api.service" in " ".join(a) for a in ran), ran)

    def test_units_bring_the_service_up(self):
        """An install with UNIKOP_WEB=0 never enabled the API: no DNS or mask relay for the core."""
        calls = []
        with mock.patch.object(system, "run", lambda *a, **k: calls.append(a)), \
                mock.patch.object(system, "write_atomic", lambda *a, **k: None), \
                mock.patch.object(system, "ensure_persist", lambda log=print: None), \
                mock.patch.object(system, "BIN_LINK", "/nonexistent/unikop-test/unikop"), \
                mock.patch.object(system.os, "symlink", lambda *a: None), \
                mock.patch.object(system.os, "makedirs", lambda *a, **k: None), \
                mock.patch.object(system.os.path, "isdir", lambda p: False):
            system.install_units()
        self.assertIn(("systemctl", "enable", "--now", "unikop-api.service"), calls)


class RelayTimers(unittest.TestCase):
    def setUp(self):
        self.relay = maskrelay.Relay(port=0, sleep=lambda s: None, check_target=lambda ip: True)
        self.relay.bind()
        threading.Thread(target=self.relay.serve, daemon=True).start()
        self.text = finalmask.from_xray(ZERO)
        self.spec = finalmask.decode(self.text)

    def tearDown(self):
        self.relay.stop()

    def test_the_server_closes_first_the_core_never_does(self):
        """Only the core's side was watched: a server that closed first left the relay's thread and both
        sockets waiting on the core for good."""
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)
        seen = []

        def server():
            c, _ = lsock.accept()
            finalmask.server_exchange(c, self.spec)
            c.shutdown(socket.SHUT_WR)  # done; still reads what the core may send
            seen.append(c.recv(10))  # b"" once the relay gives up on the core
            c.close()
        threading.Thread(target=server, daemon=True).start()
        self.relay.half_close_wait = 0.3
        s, reply = socks(self.relay, lsock.getsockname()[1], self.text.encode())
        self.assertEqual(reply[1], 0)
        self.assertEqual(s.recv(10), b"")  # the server's end reached the core
        for _ in range(40):  # the core holds its side open and sends nothing
            if seen:
                break
            time.sleep(0.1)
        self.assertEqual(seen, [b""])
        s.close()
        lsock.close()

    def test_a_slow_handshake_is_cut(self):
        """The timeout was per recv: a byte every few seconds held a slot for as long as the client liked."""
        with mock.patch.object(maskrelay, "HANDSHAKE_TIMEOUT", 0.6):
            s = socket.create_connection(self.relay.addr, timeout=5)
            t0 = time.monotonic()
            # a valid greeting announcing 255 methods, sent a byte at a time: never wrong, never done
            try:
                for b in b"\x05\xff" + b"\x00" * 40:
                    s.sendall(bytes([b]))
                    time.sleep(0.25)
                closed = s.recv(10) == b""
            except OSError:
                closed = True
            self.assertTrue(closed)
            self.assertLess(time.monotonic() - t0, 4)
            s.close()


if __name__ == "__main__":
    unittest.main()
