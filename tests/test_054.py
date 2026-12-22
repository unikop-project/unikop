"""0.5.4: Xray's TCP mask header-custom (streamSettings.finalmask) — servers of Xray JSON subscriptions that
answer a lone 00 byte before REALITY. unikop dials them through its mask relay; what it cannot do is
refused with a reason instead of dropped."""
import json
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from unikop import finalmask, links, maskrelay  # noqa: E402
from unikop.generator import generate_all, subscription_key, subscription_nodes  # noqa: E402
from tests.test_tunnels import keys_for  # noqa: E402

U = "11111111-2222-4333-8444-555555555555"
K = "VBLTFurPATdgnowsUgJCSRUPVRoNABSz8_is59-Usjs"
ZERO = {"tcp": [{"type": "header-custom", "settings": {"clients": [[]], "servers": [[{"type": "hex", "packet": "00"}]]}}]}


def xray_config(name, stream, proto="vless", extra_settings=None):
    """One config of an Xray JSON subscription, as Remnawave sends Happ (tuna-transfer's shape)."""
    if proto == "vless":
        settings = {"vnext": [{"address": "203.0.113.5", "port": 443,
                               "users": [{"id": U, "encryption": "none", "flow": "xtls-rprx-vision"}]}]}
    elif proto == "vmess":
        settings = {"vnext": [{"address": "203.0.113.5", "port": 443, "users": [{"id": U}]}]}
    elif proto == "trojan":
        settings = {"servers": [{"address": "203.0.113.5", "port": 443, "password": "pw"}]}
    else:
        settings = {"servers": [{"address": "203.0.113.5", "port": 443, "method": "aes-256-gcm", "password": "pw"}]}
    settings.update(extra_settings or {})
    return {"remarks": name, "outbounds": [{"tag": "proxy", "protocol": proto, "settings": settings,
                                            "streamSettings": stream}, {"protocol": "freedom", "tag": "direct"}]}


def reality(**extra):
    st = {"network": "tcp", "tcpSettings": {}, "security": "reality",
          "realitySettings": {"serverName": "example.com", "publicKey": K, "fingerprint": "firefox"}}
    st.update(extra)
    return st


def nodes(configs, core="sing-box"):
    """What «Применить» says: the conversion's own errors are not shown once a subscription has links
    (core.refresh_subscriptions), so a reason must travel in the link to reach the warnings."""
    lk, errs = links.parse_subscription(json.dumps(configs))
    assert errs == [], errs
    warnings = []
    return subscription_nodes({"name": "tuna"}, lk, warnings, core), warnings


class Spec(unittest.TestCase):
    def test_the_lone_zero_byte(self):
        spec = finalmask.decode(finalmask.from_xray(ZERO))
        self.assertEqual(spec["c"], [[]])
        self.assertEqual([[i["p"] for i in seq] for seq in spec["s"]], [[b"\x00"]])

    def test_packet_types(self):
        for raw, typ, want in (([1, 2, 255], "", b"\x01\x02\xff"), ([7], "array", b"\x07"), ("AQI=", "", b"\x01\x02"),
                               ("GET", "str", b"GET"), ("0d0a", "hex", b"\r\n"), ("AAE=", "base64", b"\x00\x01")):
            fm = {"tcp": [{"type": "header-custom", "settings": {"clients": [[{"type": typ, "packet": raw}]]}}]}
            spec = finalmask.decode(finalmask.from_xray(json.dumps(fm)))
            self.assertEqual(spec["c"][0][0]["p"], want, (raw, typ))

    def test_rand_and_delay(self):
        fm = {"tcp": [{"type": "header-custom", "settings": {
            "clients": [[{"rand": 4, "randRange": "65-70", "delay": "5-10"}, {"rand": 2}]]}}]}
        items = finalmask.decode(finalmask.from_xray(fm))["c"][0]
        self.assertEqual((items[0]["r"], items[0]["a"], items[0]["b"], items[0]["d"]), (4, 65, 70, [5, 10]))
        self.assertEqual((items[1]["a"], items[1]["b"]), (0, 255))  # Xray's default range

    def test_nothing_to_mask(self):
        # udp and quicParams: for UDP transports, which a TCP stream never uses (Xray reads them in DialUDP)
        for fm in (None, {}, {"tcp": []}, {"quicParams": {"congestion": "bbr"}}, {"udp": [{"type": "salamander"}]},
                   {"tcp": [{"type": "header-custom", "settings": {"clients": [[]], "servers": [[]]}}]}):
            self.assertIsNone(finalmask.from_xray(fm), fm)

    def test_refused(self):
        cases = [
            ({"tcp": [{"type": "sudoku", "settings": {}}]}, "sudoku"),
            ({"tcp": [ZERO["tcp"][0], ZERO["tcp"][0]]}, "несколько"),
            ({"tcp": [{"type": "header-custom", "settings": {"servers": [[{"reuse": "a"}]]}}]}, "reuse"),
            ({"tcp": [{"type": "header-custom", "settings": {"servers": [[{"transform": {}}]]}}]}, "transform"),
            ({"tcp": [{"type": "header-custom", "settings": {"servers": [[{"rand": 1, "packet": [1]}]]}}]}, "rand"),
            ({"tcp": [{"type": "header-custom", "settings": {"servers": [[{"rand": 1, "randRange": "0-300"}]]}}]}, "randRange"),
            ({"tcp": [{"type": "header-custom", "settings": {"servers": [[{"type": "hex", "packet": "zz"}]]}}]}, "packet"),
            ({"tcp": [{"type": "header-custom", "settings": {"servers": [[{"type": "hex", "packet": "00" * 200}]]}}]}, "длинная"),
        ]
        for fm, word in cases:
            with self.assertRaises(finalmask.MaskError, msg=word) as ctx:
                finalmask.from_xray(fm)
            self.assertIn(word, str(ctx.exception))

    def test_read_as_xray_reads_it(self):
        """Go matches JSON field names in any case, takes "+5" for 5, a negative rand for none, and passes
        over fields it does not know: unikop must not drop or refuse what Xray accepts."""
        fm = {"TCP": [{"Type": "header-custom", "Settings": {"Clients": [[{"Rand": 2, "RandRange": "+5", "note": 1}]],
                                                            "Servers": [[{"Type": "hex", "Packet": "00"}, {"rand": -3}]]}}]}
        spec = finalmask.decode(finalmask.from_xray(fm))
        self.assertEqual((spec["c"][0][0]["r"], spec["c"][0][0]["a"], spec["c"][0][0]["b"]), (2, 5, 5))
        self.assertEqual([i["p"] for i in spec["s"][0]], [b"\x00", b""])
        got, warnings = nodes([xray_config("de", reality(finalMask=ZERO))])
        self.assertTrue(got[0][2]["detour"].startswith(links.MASK_DETOUR))

    def test_delays_are_bounded(self):
        """The client's delays together: the relay holds the core's dial for them."""
        long = {"tcp": [{"type": "header-custom", "settings": {"clients": [[{"delay": 6000}], [{"delay": 6000}]]}}]}
        with self.assertRaises(finalmask.MaskError):
            finalmask.from_xray(long)
        server_side = {"tcp": [{"type": "header-custom", "settings": {"clients": [[]],
                                                                     "servers": [[{"delay": 60000, "packet": [0]}]]}}]}
        self.assertEqual(finalmask.decode(finalmask.from_xray(server_side))["s"][0][0]["d"], [0, 0])  # nothing to wait

    def test_decode_checks_what_it_is_given(self):
        for bad in ("", "!!", finalmask.encode({"c": [[{"p": "00", "r": 1}]]}), finalmask.encode({"x": []}),
                    finalmask.encode({"s": [[{"r": -1}]]}), finalmask.encode({"s": [[{"d": [0, 99999]}]]})):
            with self.assertRaises(finalmask.MaskError):
                finalmask.decode(bad)


class XrayJson(unittest.TestCase):
    def test_mask_reaches_the_outbound(self):
        """Before 0.5.4 the finalmask was dropped: the node dialled the server plainly and read 00."""
        got, warnings = nodes([xray_config("Германия", reality(finalmask=ZERO))])
        self.assertEqual(warnings, [])
        name, kind, ob = got[0]
        self.assertEqual((name, kind), ("Германия", "outbound"))
        self.assertTrue(ob["detour"].startswith(links.MASK_DETOUR))
        spec = finalmask.decode(ob["detour"][len(links.MASK_DETOUR):])
        self.assertEqual(spec["s"][0][0]["p"], b"\x00")
        self.assertEqual(ob["flow"], "xtls-rprx-vision")

    def test_trojan_and_vmess_keep_it_too(self):
        for proto in ("trojan", "vmess"):
            st = {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "example.com"}, "finalmask": ZERO}
            got, warnings = nodes([xray_config(proto, st, proto)])
            self.assertEqual(warnings, [], proto)
            self.assertTrue(got[0][2]["detour"].startswith(links.MASK_DETOUR), proto)

    def test_what_cannot_be_done_is_named(self):
        cases = [
            (xray_config("sudoku", reality(finalmask={"tcp": [{"type": "sudoku"}]})), "sudoku"),
            (xray_config("via", reality(sockopt={"dialerProxy": "other"})), "dialerProxy"),
            (xray_config("pq", reality(realitySettings={"serverName": "e.com", "publicKey": K, "mldsa65Verify": "abc"})), "pqv"),
            (xray_config("pin", {"security": "tls", "tlsSettings": {"serverName": "e.com", "pinnedPeerCertSha256": "ab"}}), "pcs"),
            (xray_config("vcn", {"security": "tls", "tlsSettings": {"serverName": "e.com", "verifyPeerCertByName": "a"}}), "vcn"),
            (xray_config("ech", {"security": "tls", "tlsSettings": {"serverName": "e.com", "echConfigList": "AAA"}}), "ECH"),
            (xray_config("vm", {"security": "tls", "tlsSettings": {"serverName": "e.com", "pinnedPeerCertSha256": "ab"}}, "vmess"), "pcs"),
            (xray_config("ss", {"finalmask": ZERO}, "shadowsocks"), "ss: маскировка"),
            (xray_config("ss-via", {"sockopt": {"dialerProxy": "x"}}, "shadowsocks"), "ss: сервер идёт"),
        ]
        for cfg, word in cases:
            got, warnings = nodes([cfg])
            self.assertEqual(got, [], word)
            self.assertTrue(any(word in w for w in warnings), (word, warnings))

    def test_one_line_for_many_servers(self):
        for stream in (reality(finalmask={"tcp": [{"type": "sudoku"}]}), reality(sockopt={"dialerProxy": "x"})):
            cfgs = [xray_config("s%d" % i, stream) for i in range(5)]
            _, warnings = nodes(cfgs)
            self.assertEqual(len(warnings), 1, warnings)
            self.assertIn("5", warnings[0])

    def test_udp_mask_on_tcp_is_no_reason_to_skip(self):
        got, warnings = nodes([xray_config("de", reality(finalmask={"udp": [{"type": "noise"}]}))])
        self.assertEqual(warnings, [])
        self.assertNotIn("detour", got[0][2])

    def test_links_with_the_mask_elsewhere(self):
        fm = "fm=" + json.dumps(ZERO).replace(" ", "")
        with self.assertRaises(links.LinkError):  # xhttp goes to the core's own parser, which would drop it
            links.check_forkop_link("vless://%s@h.example:443?type=xhttp&security=tls&sni=e.com&%s#x" % (U, fm))
        with self.assertRaises(links.LinkError):  # a UDP protocol
            links.parse_link("hysteria2://pw@h.example:443?sni=e.com&%s#x" % fm)
        _, ob = links.parse_link("vless://%s@h.example:443?type=tcp&security=reality&pbk=%s&sni=e.com&%s#x" % (U, K, fm))
        self.assertTrue(ob["detour"].startswith(links.MASK_DETOUR))


def mask_subs(core):
    cfg = {"version": 2, "core": core, "entries": [{"id": "main", "port": 51821}], "settings": {},
           "sections": [{"name": "x", "destinations": "a.com",
                         "connections": [{"type": "subscription", "name": "tuna", "url": "https://sub.example/x"}]}]}
    lk, _ = links.parse_subscription(json.dumps([xray_config("de", reality(finalmask=ZERO)),
                                                 xray_config("fi", reality(finalmask=ZERO)),
                                                 xray_config("plain", reality())]))
    sb, warnings, _ = generate_all(cfg, keys_for(cfg), {subscription_key("x", "tuna", True): lk})
    return {o["tag"]: o for o in sb["outbounds"]}, warnings


class Generated(unittest.TestCase):
    def test_one_relay_outbound_per_mask(self):
        for core, server in (("sing-box", "127.0.0.1"), ("forkop", "127.0.0.1"), ("extended", "169.254.77.1")):
            obs, _ = mask_subs(core)
            masks = [o for t, o in obs.items() if t.startswith("mask:")]
            self.assertEqual(len(masks), 1, core)  # de and fi share it
            m = masks[0]
            self.assertEqual((m["type"], m["server"], m["server_port"], m["username"]),
                             ("socks", server, maskrelay.RELAY_PORT, "unikop"), core)
            self.assertEqual(obs["x/de"]["detour"], m["tag"])
            self.assertEqual(obs["x/fi"]["detour"], m["tag"])
            self.assertNotIn("detour", obs["x/plain"])
            self.assertFalse(any(str(o.get("detour", "")).startswith(links.MASK_DETOUR) for o in obs.values()))
            self.assertEqual(finalmask.decode(m["password"])["s"][0][0]["p"], b"\x00")
            self.assertNotIn(m["tag"], obs["speedtest"]["outbounds"], core)  # a way to servers, not one


# ---------------------------------------------------------------------------- the relay itself

class FakeServer(object):
    """A server with the mask: its exchange first (as Xray's server does), then an echo."""
    def __init__(self, spec, answer=None):
        self.spec, self.answer = spec, answer
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.got = []
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.one, args=(c,), daemon=True).start()

    def one(self, c):
        try:
            if self.answer is not None:
                c.sendall(self.answer)
            else:
                finalmask.server_exchange(c, self.spec, sleep=lambda s: None)
            while True:
                d = c.recv(65536)
                if not d:
                    break
                self.got.append(d)
                c.sendall(d)
        except (OSError, finalmask.MaskError):
            pass
        finally:
            c.close()


def socks(relay, port, password, user=b"unikop", host=None):
    s = socket.create_connection(relay.addr, timeout=5)
    s.sendall(b"\x05\x01\x02")
    assert s.recv(2) == b"\x05\x02"
    s.sendall(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
    auth = s.recv(2)
    if auth != b"\x01\x00":
        return s, auth
    if host:
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + port.to_bytes(2, "big"))
    else:
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + port.to_bytes(2, "big"))
    return s, finalmask._recv_exact(s, 10)


class Relay(unittest.TestCase):
    def setUp(self):
        # the fake servers are on loopback, which the relay never dials for real (test_gateway_is_refused)
        self.relay = maskrelay.Relay(port=0, sleep=lambda s: None, check_target=lambda ip: True)
        self.relay.bind()
        threading.Thread(target=self.relay.serve, daemon=True).start()

    def tearDown(self):
        self.relay.stop()

    def test_exchange_then_the_bytes_as_they_are(self):
        text = finalmask.from_xray(ZERO)
        srv = FakeServer(finalmask.decode(text))
        s, reply = socks(self.relay, srv.port, text.encode())
        self.assertEqual(reply[1], 0)
        s.sendall(b"\x16\x03\x01hello")  # what the core sends first: the TLS ClientHello
        self.assertEqual(finalmask._recv_exact(s, 8), b"\x16\x03\x01hello")  # no 00 in front of it
        s.close()

    def test_client_sequences_and_a_domain(self):
        fm = {"tcp": [{"type": "header-custom", "settings": {
            "clients": [[{"type": "str", "packet": "HI"}, {"rand": 3, "delay": 5}], [{"type": "hex", "packet": "ff"}]],
            "servers": [[{"rand": 2}], [{"type": "str", "packet": "OK"}], [{"type": "hex", "packet": "01"}]]}}]}
        text = finalmask.from_xray(fm)
        srv = FakeServer(finalmask.decode(text))
        s, reply = socks(self.relay, srv.port, text.encode(), host=b"localhost")
        self.assertEqual(reply[1], 0)
        s.sendall(b"data")
        self.assertEqual(finalmask._recv_exact(s, 4), b"data")
        s.close()

    def test_a_peer_that_never_closes_its_way(self):
        """The core closed; a server that keeps its side open must not hold the relay's thread for good."""
        text = finalmask.from_xray(ZERO)
        spec = finalmask.decode(text)
        held = []
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)

        def server():
            c, _ = lsock.accept()
            finalmask.server_exchange(c, spec)
            held.append(c)  # reads nothing, closes nothing
        threading.Thread(target=server, daemon=True).start()
        self.relay.half_close_wait = 0.3
        before = threading.active_count()
        s, reply = socks(self.relay, lsock.getsockname()[1], text.encode())
        self.assertEqual(reply[1], 0)
        s.close()
        for _ in range(50):
            if threading.active_count() <= before:
                break
            threading.Event().wait(0.1)
        self.assertLessEqual(threading.active_count(), before)
        for c in held:
            c.close()
        lsock.close()

    def test_a_half_closed_way_with_data_still_coming(self):
        """The core said all it had to (half-close); the server's answer keeps coming longer than the wait:
        it is not cut while bytes still flow."""
        text = finalmask.from_xray(ZERO)
        spec = finalmask.decode(text)
        lsock = socket.socket()
        lsock.bind(("127.0.0.1", 0))
        lsock.listen(1)

        def server():
            c, _ = lsock.accept()
            finalmask.server_exchange(c, spec)
            c.recv(10)
            for _ in range(12):
                c.sendall(b"x" * 100)
                threading.Event().wait(0.1)
            c.close()
        threading.Thread(target=server, daemon=True).start()
        self.relay.half_close_wait = 0.4
        s, reply = socks(self.relay, lsock.getsockname()[1], text.encode())
        self.assertEqual(reply[1], 0)
        s.sendall(b"req")
        s.shutdown(socket.SHUT_WR)
        got = b""
        while True:
            d = s.recv(4096)
            if not d:
                break
            got += d
        s.close()
        lsock.close()
        self.assertEqual(len(got), 1200)

    def test_a_server_without_the_mask_fails_the_dial(self):
        text = finalmask.from_xray(ZERO)
        srv = FakeServer(None, answer=b"\x15\x03\x03")  # a TLS alert where 00 should be
        s, reply = socks(self.relay, srv.port, text.encode())
        self.assertEqual(reply[1], 1)
        s.close()

    def test_refused_and_unreachable(self):
        text = finalmask.from_xray(ZERO).encode()
        s, auth = socks(self.relay, 1, b"not a spec")
        self.assertEqual(auth, b"\x01\x01")
        s.close()
        s, auth = socks(self.relay, 1, text, user=b"other")
        self.assertEqual(auth, b"\x01\x01")
        s.close()
        free = socket.socket()
        free.bind(("127.0.0.1", 0))
        port = free.getsockname()[1]
        free.close()
        s, reply = socks(self.relay, port, text)
        self.assertEqual(reply[1], 5)
        s.close()

    def test_only_the_cores_sources(self):
        relay = maskrelay.Relay(port=0, allowed=("169.254.77.2",))
        relay.bind()
        threading.Thread(target=relay.serve, daemon=True).start()
        try:
            s = socket.create_connection(relay.addr, timeout=5)
            try:
                s.sendall(b"\x05\x01\x02")
                self.assertEqual(s.recv(2), b"")  # closed without a word
            except ConnectionResetError:
                pass
            finally:
                s.close()
        finally:
            relay.stop()

    def test_gateway_is_refused(self):
        """A subscription chooses the address and the bytes: never the gateway's own services."""
        relay = maskrelay.Relay(port=0)
        relay.bind()
        threading.Thread(target=relay.serve, daemon=True).start()
        text = finalmask.from_xray(ZERO).encode()
        srv = FakeServer(finalmask.decode(text.decode()))
        try:
            for host in (None, b"localhost"):
                s, reply = socks(relay, srv.port, text, host=host)
                self.assertEqual(reply[1], 2, host)
                s.close()
        finally:
            relay.stop()

    def test_public_target(self):
        saved = dict(maskrelay._local)
        maskrelay._local.update(at=float("inf"), addrs=frozenset({"192.168.1.1", "198.51.100.7"}))
        try:
            for ip in ("127.0.0.1", "127.8.0.1", "::1", "::ffff:127.0.0.1", "0.0.0.0", "169.254.77.1", "10.77.1.2",
                       "fe80::1", "224.0.0.1", "192.168.1.1", "198.51.100.7", "not an ip"):
                self.assertFalse(maskrelay.public_target(ip), ip)
            for ip in ("203.0.113.5", "192.168.1.50", "2001:db8::1"):
                self.assertTrue(maskrelay.public_target(ip), ip)
        finally:
            maskrelay._local.clear()
            maskrelay._local.update(saved)

    def test_local_addresses_read(self):
        import tempfile
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "fib"), "w") as f:
            f.write("Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 192.168.1.0\n        /24 link UNICAST\n"
                    "     |-- 192.168.1.1\n        /32 host LOCAL\n     |-- 192.168.1.255\n        /32 link BROADCAST\n")
        with open(os.path.join(d, "v6"), "w") as f:
            f.write("20010db8000000000000000000000001 02 40 00 80     br0\n")
        self.assertEqual(maskrelay.read_local_addresses(os.path.join(d, "fib"), os.path.join(d, "v6")),
                         frozenset({"192.168.1.1", "2001:db8::1"}))
        self.assertIn("127.0.0.1", maskrelay.read_local_addresses())  # this machine's own

    def test_room_for_connections(self):
        """Two sockets each, under the process's open-file limit, with room left for the API itself."""
        import resource
        n = maskrelay._raise_file_limit()
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        self.assertLessEqual(2 * n + 256, max(soft, 2 * 16 + 256))
        self.assertGreaterEqual(n, 16)

    def test_tools_get_their_own_relay(self):
        _, ob = links.parse_link("vless://%s@h.example:443?type=tcp&security=reality&pbk=%s&sni=e.com&fm=%s#x"
                                 % (U, K, json.dumps(ZERO).replace(" ", "")))
        obs = [dict(ob, tag="n-0"), dict(ob, tag="n-1")]
        added = maskrelay.local_detours(obs)
        self.assertEqual(len(added), 1)
        self.assertEqual([o["detour"] for o in obs], [added[0]["tag"]] * 2)
        self.assertNotEqual(added[0]["server_port"], maskrelay.RELAY_PORT)

    def test_core_outbound(self):
        self.assertEqual(maskrelay.socks_outbound("mask:a", "x", ns=True)["server"], "169.254.77.1")
        self.assertEqual(maskrelay.socks_outbound("mask:a", "x", ns=False)["server"], "127.0.0.1")


class Api(unittest.TestCase):
    def test_the_panel_service_runs_the_relay(self):
        """The relay lives in the API process (as the DNS relay): without it every masked server is down."""
        from unikop import api, dnsrelay
        started = []

        class Fake(object):
            def __init__(self, *a):
                pass

            def start(self):
                pass

            start_logs = save = server_close = start

            def serve_forever(self):
                started.append("served")

        import signal
        handler = signal.getsignal(signal.SIGTERM)
        self.addCleanup(signal.signal, signal.SIGTERM, handler)
        saved = api.make_server, api.History, dnsrelay.start, maskrelay.start
        api.make_server, api.History = (lambda path: Fake()), Fake
        dnsrelay.start, maskrelay.start = (lambda: started.append("dns")), (lambda: started.append("mask"))
        from unikop import bot
        saved_bot, bot.start = bot.start, lambda history: started.append("bot")  # 0.6.0: a real one would outlive the test
        try:
            api.serve("/nonexistent/unikop-test.sock")
        finally:
            api.make_server, api.History, dnsrelay.start, maskrelay.start = saved
            bot.start = saved_bot
        self.assertEqual(started, ["bot", "dns", "mask", "served"])


if __name__ == "__main__":
    unittest.main()
