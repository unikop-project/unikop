"""0.7.1: links, .conf files and Xray configs the core would refuse cost one server, not the whole config."""
import base64
import json
import socket
import struct
import threading
import unittest
from unittest import mock
from urllib.parse import parse_qs, quote, urlsplit

from unikop import diag, dnsrelay, links, wgconf
from unikop.generator import ConfigError, check_outbound, generate_all, subscription_nodes
from unikop.links import LinkError, check_forkop_link, parse_link, parse_subscription
from unikop.model import normalize

UUID = "11111111-2222-3333-4444-555555555555"
GOOD = "trojan://secret@good%d.example:443?security=tls&sni=good.example#Good%d"
KEY32 = base64.urlsafe_b64encode(bytes(range(32))).decode().rstrip("=")
ENC = "mlkem768x25519plus.native.0rtt." + KEY32


def ss(plugin="", query=""):
    return "ss://%s@s.example:8388?%s%s#S" % (base64.b64encode(b"aes-256-gcm:pw").decode(),
                                               "plugin=" + quote(plugin, safe="") if plugin else "", query)


def vmess(**kw):
    v = dict(v="2", ps="V", add="v.example", port="443", id=UUID, aid="0", net="ws", type="none", host="a.example",
             path="/", tls="tls")
    v.update(kw)
    return "vmess://" + base64.b64encode(json.dumps(v).encode()).decode()


def vless(net="ws", path="/", query=""):
    return "vless://%s@s.example:443?type=%s&security=tls&sni=a.example&path=%s%s#L" % (UUID, net, quote(path, safe=""), query)


def xhttp(extra, query=""):
    return vless("xhttp", "/p", "&extra=" + quote(json.dumps(extra), safe="") + query)


class OneServer(unittest.TestCase):
    """What the real core refuses (each checked with `sing-box check`) is refused here, for that server only."""
    def lost_alone(self, link, core="extended"):
        warnings = []
        nodes = subscription_nodes({"name": "P"}, [GOOD % (1, 1), link, GOOD % (2, 2)], warnings, core)
        self.assertEqual([n for n, _, _ in nodes], ["Good1", "Good2"], link)
        self.assertEqual(len(warnings), 1, link)
        json.dumps([warnings, nodes], ensure_ascii=False).encode("utf-8")
        return warnings[0]

    def kept(self, link, core="extended"):
        warnings = []
        nodes = subscription_nodes({"name": "P"}, [link], warnings, core)
        self.assertEqual((len(nodes), warnings), (1, []), link)
        return nodes[0][2]

    def test_plugin_reads_no_files(self):
        for opts in ("tls;host=a;cert=/etc/passwd", "cert=/dev/zero;tls", "tls;c\\ert=/etc/passwd", "tls;cert"):
            self.assertIn("cert", self.lost_alone(ss("v2ray-plugin;" + opts)))
            for name in ("plugin_opts", "Plugin_Opts", "plugin_opt\u017f"):  # Go takes all three for the same field
                with self.assertRaises(ConfigError, msg=name):
                    check_outbound({"type": "shadowsocks", "plugin": "v2ray-plugin", name: opts}, "J")
        for patch in ({"plugin_opts": "tls;cert=/etc/passwd"}, {"plugin_opts": "tls;c\\ert=/etc/passwd"}):
            warnings = []
            self.assertEqual(subscription_nodes({"name": "P", "patch": patch}, [ss("v2ray-plugin;tls")], warnings), [])
            self.assertIn("cert", warnings[0])

    def test_plugin_options(self):
        for opts in ("mode=bad", "mode=", "mode=quic", "mux=x", "mux=", "mux=1_0", "path=/a%", ";tls", "tls;;host=a", "a\\",
                     "=x", "mode=bad;mode=websocket", "tls;certRaw=abc"):
            self.lost_alone(ss("v2ray-plugin;" + opts))
        for opts in ("tls;host=a.com;path=/;mux=8", "mux", "mux=0", "mode=quic;tls;mux=x", "path=/a%25", "tls;", "TLS;Mode=bad",
                     "fast-open;loglevel=none", "mode=websocket;mode=bad", "path=/a\\;b;host=x\\=y"):
            self.assertEqual(self.kept(ss("v2ray-plugin;" + opts))["plugin_opts"], opts)
        for opts in ("obfs=bad", "obfs=", "obfs", "obfs=TLS"):
            self.lost_alone(ss("simple-obfs;" + opts))
        for opts in ("obfs=http;obfs-host=", "obfs-host=x", "obfs=tls;obfs-uri=/;fast-open"):
            self.kept(ss("obfs-local;" + opts))

    def test_a_saved_config_with_such_a_plugin_opens(self):
        ob = {"type": "shadowsocks", "server": "s.example", "server_port": 1, "method": "aes-256-gcm", "password": "p",
              "plugin": "v2ray-plugin", "plugin_opts": "tls;cert=/etc/passwd"}
        cfg = normalize({"version": 3, "servers": [{"type": "json", "name": "J", "outbound": ob}],
                         "sections": [{"name": "S", "type": "connection", "lists": ["youtube"], "connections": [
                             {"type": "server", "name": "J"}]}]})  # the panel can take the option out
        with self.assertRaises(ConfigError) as cm:
            generate_all(cfg, {"main": {"server_private": "x", "client_public": "y"}})
        self.assertIn("cert", str(cm.exception))

    def test_lone_percent_in_a_path(self):
        for net in ("ws", "httpupgrade", "h2", "xhttp"):
            for path in ("/100%", "/%zz", "/a?x=%2"):
                self.lost_alone(vless(net, path))
                self.lost_alone(vless(net, path), "sing-box")
            self.kept(vless(net, "/a%25b?x=%20 \u0444"))
        self.lost_alone(vmess(path="/%"))
        self.kept(vmess(net="grpc", path="a%"))
        self.kept(vless("tcp", "/%"))  # the path means nothing there
        self.lost_alone(xhttp({"path": "/%"}).replace("path=%2Fp&", ""))
        self.kept(xhttp({"path": "/%"}))  # the link's own path wins

    def test_tuic_uuid(self):
        link = "tuic://%s:pw@t.example:443?sni=t.example#T"
        for bad in ("x", UUID[:-1], "uuid-3"):
            self.assertNotIn(bad, self.lost_alone(link % bad).replace("UUID", ""))
        for form in (UUID, UUID.replace("-", ""), "%7B" + UUID + "%7D"):
            self.assertEqual(self.kept(link % form)["uuid"], UUID)

    def test_hysteria2_numbers(self):
        link = "hysteria2://p@h.example:443,1000-2000?sni=h.example&%s#H"
        for up in ("1e30", "inf", "1e400", "nan", "-5", str(2 ** 31)):
            self.assertNotIn("up_mbps", self.kept(link % ("up=" + up)))
        self.assertEqual(self.kept(link % "up=100")["up_mbps"], 100)
        for hop in ("99999999999999", "9223372037", "2562048h", "\u0663"):
            self.assertNotIn("hop_interval", self.kept(link % ("hop-interval=" + quote(hop))))
        self.assertEqual(self.kept(link % "hop-interval=10-30")["hop_interval"], "10s")

    def test_vmess_fields(self):
        for kw in ({"scy": "aes-128-ctr"}, {"aid": 2 ** 63}, {"port": float("inf")}, {"id": None}):
            self.lost_alone(vmess(**kw))
        cut = subscription_nodes({"name": "P"}, [vmess(ps="DE \ud83c", sni="a\ud83c.example")], [], "extended")
        self.assertEqual(cut[0][0], "DE ?")
        json.dumps(cut, ensure_ascii=False).encode("utf-8")
        names = ("sni", "host", "alpn", "path", "fp", "scy", "allowInsecure")
        self.assertEqual(parse_link(vmess(**{k: None for k in names})), parse_link(vmess(host="", path="")))

    def test_vmess_tls(self):
        for tls in ("tls", "TLS", True, "true", "1", 1):
            self.assertTrue(self.kept(vmess(tls=tls))["tls"]["enabled"])
        for tls in ("", "none", False, "false", None, "no", "off"):
            self.assertNotIn("tls", self.kept(vmess(tls=tls)))
        for tls in ("reality", "junk"):
            self.assertIn(tls, self.lost_alone(vmess(tls=tls)))

    def test_shadowsocks_has_no_transport(self):
        for query in ("type=ws&security=tls&path=%2Fp", "type=grpc", "security=tls", "type=tcp&headerType=http"):
            self.lost_alone(ss(query=query))
        for query in ("type=http", "type=h2", "type=httpupgrade", "type=xhttp", "type=splithttp", "type=kcp", "type=quic", "net=WS",
                      "security=reality", "security=xtls", "headerType=http"):
            self.lost_alone(ss(query=query))
        # words that are no transport: an ordinary server, as in 0.7.0
        for query in ("type=tcp,udp", "type=udp", "type=none", "type=auto", "security=auto", "security=null", "type=&security="):
            self.assertEqual(self.kept(ss(query=query)), self.kept(ss()), query)
        for query in ("", "type=tcp&security=none", "type=raw&headerType=none"):
            self.assertEqual(self.kept(ss(query=query))["type"], "shadowsocks")
        self.kept(ss("v2ray-plugin;tls;host=a", "&type=ws&security=tls"))  # said twice; the plugin does it

    def test_a_dead_server_is_refused_where_it_is_added(self):
        for link, kind in ((ss(query="type=ws&security=tls"), "shadowsocks"), (vmess(tls="reality"), "vmess"), (vmess(tls="junk"), "vmess")):
            with self.assertRaises(links.DeadServer) as cm:  # what /api/parse-link says, and a subscription skips
                parse_link(link)
            self.assertIsInstance(cm.exception, LinkError)
            name, ob = cm.exception.built
            self.assertEqual((name, ob["type"], "tls" in ob, "transport" in ob), ("S" if kind == "shadowsocks" else "V", kind, False, kind == "vmess"))
        # 0.7.0 saw no TLS in these either, and built them; with TLS they are refused for another reason
        for kw in ({"net": "tcp", "type": "http"}, {"fp": "weird"}):
            for tls in (True, "xtls", "1"):
                with self.assertRaises(links.DeadServer) as cm:
                    parse_link(vmess(tls=tls, **kw))
                self.assertNotIn("tls", cm.exception.built[1])
            with self.assertRaises(LinkError) as cm:
                parse_link(vmess(**kw))
            self.assertNotIsInstance(cm.exception, links.DeadServer)
        # what makes the core read a file, or refuse the config, is not built from a saved link either
        for link in (ss("v2ray-plugin;tls;cert=/etc/passwd"), vmess(scy="aes-128-ctr"), vmess(tls="reality", path="/%")):
            with self.assertRaises(LinkError) as cm:
                parse_link(link)
            self.assertNotIsInstance(cm.exception, links.DeadServer)

    def test_xhttp_values(self):
        leg = {"address": "d.example", "port": 443, "security": "tls"}
        bad = [{"sessionPlacement": "body"}, {"session_placement": "bad"}, {"seqPlacement": "queryInHeader"},
               {"xPaddingPlacement": "path"}, {"xPaddingMethod": "bad"}, {"uplinkDataPlacement": "query"},
               {"uplinkDataPlacement": "cookie"}, {"uplinkHTTPMethod": "get"}, {"xPaddingBytes": "0-5"}, {"scMaxEachPostBytes": -1},
               {"xmux": {"maxConnections": "1", "maxConcurrency": "16-32"}}, {"xmux": {"max_connections": 1, "maxConcurrency": {"from": 1, "to": 2}}}]
        for fields in bad:
            self.lost_alone(xhttp(fields))
            self.lost_alone(xhttp({"downloadSettings": dict(leg, xhttpSettings=fields)}))
        for fields in ({"xhttpSettings": {"path": "/%"}}, {"xhttpSettings": {"headers": {"Host": "a"}}}, {"tlsSettings": {"fingerprint": "unsafe"}}):
            self.lost_alone(xhttp({"downloadSettings": dict(leg, **fields)}))
        good = [{"sessionPlacement": "cookie", "seqPlacement": "query"}, {"sessionPlacement": ""}, {"sessionPlacement": None}, {"sessionPlacement": 5},
                {"xPaddingPlacement": "queryInHeader", "xPaddingMethod": "tokenish"}, {"uplinkDataPlacement": "cookie", "mode": "packet-up"},
                {"uplinkHTTPMethod": "GET", "mode": "packet-up"}, {"uplinkHTTPMethod": "PUT"}, {"xPaddingBytes": "100-1000"}, {"xPaddingBytes": 0},
                {"scMaxEachPostBytes": "0"}, {"scMaxEachPostBytes": "0-5", "mode": "stream-up"}, {"xmux": {"maxConnections": 0, "maxConcurrency": "16-32"}},
                {"xmux": {"maxConnections": "0-0", "maxConcurrency": 1}}, {"xmux": "x"}, {"noSSEHeader": True, "scMaxBufferedPosts": 30, "foo": 1},
                {"downloadSettings": dict(leg, xhttpSettings={"path": "/a", "xmux": {"maxConcurrency": 1}}, tlsSettings={"fingerprint": "ios"})}]
        for fields in good:
            self.kept(xhttp(fields))


class Encryption(unittest.TestCase):
    def test_vless_encryption_over_xhttp(self):
        link = vless("xhttp", "/p", "&encryption=" + ENC)
        q = parse_qs(urlsplit(check_forkop_link(link, core="extended")).query)
        self.assertEqual((q["encryption"], q["security"]), ([ENC], ["tls"]))
        plain = link.replace("security=tls&sni=a.example&", "")
        self.assertEqual(parse_qs(urlsplit(check_forkop_link(plain, core="extended")).query)["encryption"], [ENC])
        for core in (None, "sing-box", "forkop"):
            with self.assertRaises(LinkError):
                check_forkop_link(link, core=core)
        with self.assertRaises(LinkError):  # not a key: the core would refuse the config
            check_forkop_link(vless("xhttp", "/p", "&encryption=mlkem768x25519plus.native.0rtt.abc"), core="extended")
        with self.assertRaises(LinkError):
            check_forkop_link(plain.replace("&encryption=" + ENC, ""), core="extended")
        self.assertNotIn("encryption", check_forkop_link(vless("xhttp", "/p", "&encryption=none"), core="extended"))


def xray(remarks="A", stream=None, protocol="vless", **ob):
    user = {"id": UUID, "encryption": "none"}
    ob = dict({"tag": "proxy", "protocol": protocol, "settings": {"vnext": [{"address": "x.example", "port": 443, "users": [user]}]},
               "streamSettings": stream or {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "x.example"}}}, **ob)
    return {"remarks": remarks, "outbounds": [ob]}


def tls(**kw):
    return {"network": "tcp", "security": "tls", "tlsSettings": dict({"serverName": "x.example"}, **kw)}


class XrayJson(unittest.TestCase):
    def test_one_broken_config(self):
        broken = [xray("B", {"network": "tcp", "tcpSettings": {"header": "none"}}), xray("B", settings={"vnext": ["x"]}),
                  xray("B", {"security": "tls", "tlsSettings": "x"}), xray("B", tls(alpn=[1])),
                  xray("B", {"network": "h2", "httpSettings": {"host": [None]}}), {"remarks": "B", "outbounds": 5}]
        for bad in broken:
            got, errors = parse_subscription(json.dumps([xray("A"), bad, xray("C")]))
            self.assertEqual([links.link_summary(x)[0] for x in got], ["A", "C"], bad)
            self.assertEqual(len(errors), 1, bad)

    def test_cut_emoji_in_a_name(self):
        got, errors = parse_subscription(json.dumps([xray("A"), xray("DE \ud83c"), xray("C")]))
        self.assertEqual(([links.link_summary(x)[0] for x in got], errors), (["A", "DE ?", "C"], []))
        got, errors = parse_subscription(json.dumps([xray("A"), xray("DE \ud83c", protocol="trojan")]))
        self.assertEqual(len(errors), 1)
        errors[0].encode("utf-8")

    def test_endless_brackets(self):
        self.assertEqual(parse_subscription("[" * 200000)[0], [])

    def test_alpn_as_a_string(self):
        for alpn in ("h2,http/1.1", ["h2", "http/1.1"]):
            got, _ = parse_subscription(json.dumps([xray(stream=tls(alpn=alpn))]))
            self.assertEqual(parse_link(got[0])[1]["tls"]["alpn"], ["h2", "http/1.1"])

    def test_nothing_lost_on_the_way(self):
        servers = {"servers": [{"address": "x.example", "port": 443, "method": "aes-256-gcm", "password": "p"}]}
        ws = {"network": "ws", "security": "tls", "tlsSettings": {}, "wsSettings": {"path": "/p"}}
        for cfg in (xray("S", ws, "shadowsocks", settings=servers), xray("V", {"security": "reality", "realitySettings": {
                "publicKey": KEY32, "serverName": "a"}}, "vmess")):
            got, errors = parse_subscription(json.dumps([cfg]))
            self.assertEqual(errors, [])
            with self.assertRaises(LinkError):
                parse_link(got[0])
        for stream in (None, {"network": "raw"}, {"network": "tcp", "security": "none"}):
            cfg = xray("S", {"network": "tcp"}, "shadowsocks", settings=servers)
            cfg["outbounds"][0]["streamSettings"] = stream
            got, _ = parse_subscription(json.dumps([cfg]))
            self.assertNotIn("?", got[0])  # the link of 0.7.0, not a list that looks changed
            parse_link(got[0])

    def test_xhttp_settings_outside_extra(self):
        def extra(**x):
            got, _ = parse_subscription(json.dumps([xray(stream={"network": "xhttp", "security": "tls", "xhttpSettings": dict(path="/p", mode="auto", **x)})]))
            check_forkop_link(got[0], core="extended")
            q = parse_qs(urlsplit(got[0]).query)
            return json.loads(q["extra"][0]) if "extra" in q else None
        self.assertEqual(extra(xPaddingBytes="1-10", xmux={"maxConcurrency": 8}, downloadSettings=None, headers={}, noGRPCHeader=False),
                         {"xPaddingBytes": "1-10", "xmux": {"maxConcurrency": 8}, "noGRPCHeader": False})
        self.assertEqual(extra(xPaddingBytes="1-10", extra={"xPaddingBytes": "5"}), {"xPaddingBytes": "5"})
        self.assertIsNone(extra(xPaddingBytes="1-10", extra={}))  # Xray: an extra replaces them all
        self.assertIsNone(extra())


class Signature(unittest.TestCase):
    CONF = ("[Interface]\nPrivateKey = %(k)s\nAddress = 10.8.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nI1 = %%s\n"
            "[Peer]\nPublicKey = %(k)s\nEndpoint = 1.2.3.4:51820\n" % {"k": base64.b64encode(bytes(range(32))).decode()})

    def test_what_the_core_dies_on(self):
        for sig in ("<b 0xabc>", "<b 0xzz>", "<b>", "<b 0x>", "<b 0XAA>", "<b0xaa>", "<b <r 5>>", "<r>", "<r x>", "<r5>", "<r 1.5>", "<r 5x>",
                    "<rc>", "<rd x>", "<dz>", "<b 0xaa><r>", "<r \u0663>", "<>"):
            with self.assertRaises(wgconf.WgConfError, msg=sig) as cm:
                wgconf.parse_conf(self.CONF % sig)
            self.assertIn("I1", str(cm.exception))

    def test_what_the_core_takes(self):
        for sig in ("<b 0xdeadbeef><r 10><t><c>", "<b deadbeef>", "<b  0xAAbb>", "< b 0xaa >", "<b 0xaa bb>", "<r 0>", "<r -1>", "<r +3>", "<r 5 x>",
                    "<rc 5><rd 5><dz 2>", "<d><ds><c x><t 5>", "text<b 0x00> <r 3>tail"):
            self.assertEqual(wgconf.parse_conf(self.CONF % sig)[1]["amnezia"]["i1"], sig)


class Diag(unittest.TestCase):
    def test_keys_in_hex(self):
        key, sha = "0a1b2c3d" * 8, "f0e1d2c3" * 8
        got = diag.text("setup wireguard:\nprivate_key=%s\njc=4\npreshared_key=%s public_key=%s\nsha256 %s" % (key, key.upper(), key, sha))
        self.assertNotIn(key, got.lower())
        self.assertIn("private_key=<key>", got)
        self.assertIn(sha, got)  # a file's checksum is no secret, and needed


    def test_the_address_of_a_refused_server(self):
        seen = []
        diag._link_dials(vmess(add="secret.example", tls="reality"), seen.append)
        self.assertIn("secret.example", seen)


class AppLink(unittest.TestCase):
    def test_a_converter_after_the_verb(self):
        conv = "https://conv.example/sub?target=v2ray&url=https%3A%2F%2Fprov.example%2Fs%2Ftok"
        self.assertEqual(links.app_link_url("happ://add/" + conv), (conv, ""))
        self.assertEqual(links.app_link_url("happ://add/" + quote(conv, safe="") + "#My"), (conv, "My"))
        self.assertEqual(links.app_link_url("clash://install-config?url=" + quote(conv, safe="")), (conv, ""))


class RelayThreads(unittest.TestCase):
    """One failed Thread.start() loses one query, not the relay."""
    def setUp(self):
        self.up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.tcp_up = socket.socket()
        for s in (self.up, self.tcp_up):
            s.bind(("127.0.0.1", 0))
            s.settimeout(3)
        self.tcp_up.listen(4)
        self.target = self.up.getsockname()
        self.relay = dnsrelay.Relay(port=0, allowed=("127.0.0.1",), resolver=lambda: self.target)
        self.relay.bind()
        self.addr, self.tcp_addr = self.relay.sock.getsockname(), self.relay.tcp.getsockname()
        threading.Thread(target=self.relay.serve, daemon=True).start()
        self.failed = threading.Event()

    def tearDown(self):
        self.relay.stop()
        for s in (self.up, self.tcp_up):
            s.close()

    def once(self):
        """The first thread for a client is refused; serve() may still be starting its own for TCP."""
        case, real = self, threading.Thread

        class Thread(real):
            def start(self):
                if self._target in (case.relay._answer, case.relay._tcp_client) and not case.failed.is_set():
                    case.failed.set()
                    raise RuntimeError("can't start new thread")
                super().start()
        return mock.patch.object(dnsrelay.threading, "Thread", Thread)

    def slots(self):
        return self.relay._slots._value

    def test_udp(self):
        free = self.slots()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as c, self.once():
            c.settimeout(3)
            c.sendto(b"\x01" * 12, self.addr)
            self.assertTrue(self.failed.wait(3))
            c.sendto(b"\x02" * 12, self.addr)
            data, peer = self.up.recvfrom(100)
            self.assertEqual(data, b"\x02" * 12)
            self.assertEqual(self.slots(), free - 1)  # the failed one gave its slot back
            self.up.sendto(data + b"OK", peer)
            self.assertEqual(c.recv(100), data + b"OK")

    def test_tcp(self):
        self.target = self.tcp_up.getsockname()
        free = self.slots()
        with self.once():
            with socket.create_connection(self.tcp_addr, timeout=3) as c:
                self.assertEqual(c.recv(1), b"")  # closed, not left hanging
            with socket.create_connection(self.tcp_addr, timeout=3) as c:
                c.sendall(struct.pack(">H", 12) + b"\x03" * 12)
                up, _ = self.tcp_up.accept()
                with up:
                    self.assertEqual(up.recv(100)[2:], b"\x03" * 12)
                    self.assertEqual(self.slots(), free - 1)
                    up.sendall(struct.pack(">H", 2) + b"OK")
                    self.assertEqual(c.recv(100)[-2:], b"OK")


if __name__ == "__main__":
    unittest.main()
