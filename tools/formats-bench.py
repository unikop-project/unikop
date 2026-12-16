#!/usr/bin/env python3
"""Which connection formats work: sing-box-extended runs as the server for each format, and as the client
with exactly the outbound unikop builds from a share link (links.parse_link, xhttp through the core's
`parser`, WireGuard/AmneziaWG through wgconf.parse_conf). An HTTP request goes through each pair.

Run it on a Linux computer, not on the gateway (it opens test ports for a few seconds each):

    python3 tools/formats-bench.py /path/to/sing-box-extended [name filter ...]

Keys, UUIDs and the certificate are generated for the run in a temporary folder. Exit code 1 if a
format that unikop accepts does not work, or one it should refuse is accepted. README «Форматы
подключений» lists the result."""
import base64
import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from unikop import maskrelay, wgconf  # noqa: E402
from unikop.formats import link_format, outbound_format  # noqa: E402
from unikop.links import LinkError, check_forkop_link, needs_forkop, parse_link  # noqa: E402

if len(sys.argv) < 2 or not os.access(sys.argv[1], os.X_OK):
    sys.exit(__doc__)
EXT = os.path.abspath(sys.argv[1])
D = tempfile.mkdtemp(prefix="unikop-formats-")
# Refused by unikop on purpose (the core's link parser reads xhttp for VLESS only).
REFUSED = ("VMess TLS xhttp", "Trojan TLS xhttp")
NOPROXY = {k: v for k, v in os.environ.items() if "proxy" not in k.lower()}


def gen(*args):
    return subprocess.run([EXT, "generate"] + list(args), check=True, capture_output=True, text=True).stdout


def pair(out):
    kv = dict(line.split(": ", 1) for line in out.strip().splitlines())
    return kv["PrivateKey"], kv["PublicKey"]


def origin_ip():
    """WireGuard drops packets to loopback inside its netstack: the origin is reached on this host's own address."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        return s.getsockname()[0]
    finally:
        s.close()


pem = gen("tls-keypair", "test.local")
key_pem = pem[:pem.index("-----END PRIVATE KEY-----") + 25] + "\n"
open(D + "/key.pem", "w").write(key_pem)
open(D + "/cert.pem", "w").write(pem[len(key_pem):].lstrip())
R_PRIV, R_PUB = pair(gen("reality-keypair"))
WS_PRIV, WS_PUB = pair(gen("wg-keypair"))
WC_PRIV, WC_PUB = pair(gen("wg-keypair"))
UUID = str(uuid.uuid4())
PW = base64.urlsafe_b64encode(os.urandom(12)).decode()
SS22 = base64.b64encode(os.urandom(16)).decode()
ORIGIN = origin_ip()
TLS = {"enabled": True, "server_name": "test.local", "certificate_path": D + "/cert.pem", "key_path": D + "/key.pem"}
REAL = {"enabled": True, "server_name": "test.local",
        "reality": {"enabled": True, "handshake": {"server": "127.0.0.1", "server_port": 18443},
                    "private_key": R_PRIV, "short_id": ["abcd"]}}
T = "sni=test.local&allowInsecure=1"
RQ = "security=reality&sni=test.local&pbk=%s&sid=abcd&fp=chrome" % R_PUB


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"OK-ORIGIN")


def serve():
    s = http.server.ThreadingHTTPServer(("0.0.0.0", 18080), Quiet)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    t = http.server.ThreadingHTTPServer(("127.0.0.1", 18443), Quiet)  # REALITY handshake target (TLS 1.3)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(D + "/cert.pem", D + "/key.pem")
    t.socket = ctx.wrap_socket(t.socket, server_side=True)
    threading.Thread(target=t.serve_forever, daemon=True).start()


def vless(tr, sec, extra=None):
    ib = {"type": "vless", "users": [{"uuid": UUID, "flow": (extra or {}).get("flow", "")}]}
    if tr:
        ib["transport"] = tr
    ib["tls"] = sec
    return ib


def b64(s):
    return base64.b64encode(s.encode()).decode()


def vmess_link(port, net, tls, **kw):
    v = {"v": "2", "ps": "t", "add": "127.0.0.1", "port": str(port), "id": UUID, "aid": "0", "scy": "auto",
         "net": net, "type": "none", "host": kw.get("host", "test.local"), "path": kw.get("path", ""),
         "tls": tls, "sni": "test.local", "allowInsecure": "1"}
    return "vmess://" + b64(json.dumps(v))


AWG = "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 50\nS2 = 60\nS3 = 10\nS4 = 5\nH1 = 100-200\nH2 = 300-400\nH3 = 500-600\nH4 = 700-800\n"


def cases():
    p = 20000
    out = []
    def add(name, inbound, client):
        nonlocal p
        p += 2
        inbound = dict(inbound); inbound.setdefault("listen", "127.0.0.1"); inbound["listen_port"] = p
        out.append((name, inbound, client(p), p + 1))
    add("VLESS REALITY TCP Vision", vless(None, REAL, {"flow": "xtls-rprx-vision"}),
        lambda p: "vless://%s@127.0.0.1:%d?%s&type=tcp&flow=xtls-rprx-vision#a" % (UUID, p, RQ))
    add("VLESS REALITY gRPC", vless({"type": "grpc", "service_name": "g"}, REAL),
        lambda p: "vless://%s@127.0.0.1:%d?%s&type=grpc&serviceName=g#a" % (UUID, p, RQ))
    add("VLESS REALITY xhttp", vless({"type": "xhttp", "path": "/x", "x_padding_bytes": "100-1000"}, REAL),
        lambda p: "vless://%s@127.0.0.1:%d?%s&type=xhttp&path=%%2Fx&mode=auto#a" % (UUID, p, RQ))
    add("VLESS TLS TCP Vision", vless(None, TLS, {"flow": "xtls-rprx-vision"}),
        lambda p: "vless://%s@127.0.0.1:%d?security=tls&%s&type=tcp&flow=xtls-rprx-vision#a" % (UUID, p, T))
    add("VLESS TLS WS", vless({"type": "ws", "path": "/w"}, TLS),
        lambda p: "vless://%s@127.0.0.1:%d?security=tls&%s&type=ws&path=%%2Fw&host=test.local#a" % (UUID, p, T))
    add("VLESS TLS gRPC", vless({"type": "grpc", "service_name": "g"}, TLS),
        lambda p: "vless://%s@127.0.0.1:%d?security=tls&%s&type=grpc&serviceName=g#a" % (UUID, p, T))
    add("VLESS TLS H2", vless({"type": "http", "path": "/h"}, TLS),
        lambda p: "vless://%s@127.0.0.1:%d?security=tls&%s&type=http&path=%%2Fh#a" % (UUID, p, T))
    add("VLESS TLS HTTPUpgrade", vless({"type": "httpupgrade", "path": "/u"}, TLS),
        lambda p: "vless://%s@127.0.0.1:%d?security=tls&%s&type=httpupgrade&path=%%2Fu&host=test.local#a" % (UUID, p, T))
    add("VLESS TLS xhttp", vless({"type": "xhttp", "path": "/x", "x_padding_bytes": "100-1000"}, TLS),
        lambda p: "vless://%s@127.0.0.1:%d?security=tls&%s&type=xhttp&path=%%2Fx&mode=auto#a" % (UUID, p, T))
    add("VMess TLS WS", {"type": "vmess", "users": [{"uuid": UUID}], "transport": {"type": "ws", "path": "/w"}, "tls": TLS},
        lambda p: vmess_link(p, "ws", "tls", path="/w"))
    add("VMess TLS gRPC", {"type": "vmess", "users": [{"uuid": UUID}], "transport": {"type": "grpc", "service_name": "g"}, "tls": TLS},
        lambda p: vmess_link(p, "grpc", "tls", path="g"))
    add("VMess TLS TCP", {"type": "vmess", "users": [{"uuid": UUID}], "tls": TLS},
        lambda p: vmess_link(p, "tcp", "tls"))
    add("Trojan TLS TCP", {"type": "trojan", "users": [{"password": PW}], "tls": TLS},
        lambda p: "trojan://%s@127.0.0.1:%d?security=tls&%s#a" % (PW, p, T))
    add("Trojan TLS WS", {"type": "trojan", "users": [{"password": PW}], "transport": {"type": "ws", "path": "/w"}, "tls": TLS},
        lambda p: "trojan://%s@127.0.0.1:%d?security=tls&%s&type=ws&path=%%2Fw#a" % (PW, p, T))
    add("Trojan TLS gRPC", {"type": "trojan", "users": [{"password": PW}], "transport": {"type": "grpc", "service_name": "g"}, "tls": TLS},
        lambda p: "trojan://%s@127.0.0.1:%d?security=tls&%s&type=grpc&serviceName=g#a" % (PW, p, T))
    for tn, tr_, q, vq in (("H2", {"type": "http", "path": "/h"}, "type=http&path=%2Fh", ("http", "/h")),
                          ("HTTPUpgrade", {"type": "httpupgrade", "path": "/u"}, "type=httpupgrade&path=%2Fu&host=test.local", ("httpupgrade", "/u")),
                          ("xhttp", {"type": "xhttp", "path": "/x", "x_padding_bytes": "100-1000"}, "type=xhttp&path=%2Fx&mode=auto", ("xhttp", "/x"))):
        add("VMess TLS " + tn, {"type": "vmess", "users": [{"uuid": UUID}], "transport": tr_, "tls": TLS},
            lambda p, vq=vq: vmess_link(p, vq[0], "tls", path=vq[1]))
        add("Trojan TLS " + tn, {"type": "trojan", "users": [{"password": PW}], "transport": tr_, "tls": TLS},
            lambda p, q=q: "trojan://%s@127.0.0.1:%d?security=tls&%s&%s#a" % (PW, p, T, q))
    add("VMess none TCP", {"type": "vmess", "users": [{"uuid": UUID}]}, lambda p: vmess_link(p, "tcp", ""))
    add("VLESS REALITY H2", vless({"type": "http", "path": "/h"}, REAL),
        lambda p: "vless://%s@127.0.0.1:%d?%s&type=http&path=%%2Fh#a" % (UUID, p, RQ))
    add("Shadowsocks AEAD", {"type": "shadowsocks", "method": "chacha20-ietf-poly1305", "password": PW},
        lambda p: "ss://%s@127.0.0.1:%d#a" % (b64("chacha20-ietf-poly1305:" + PW), p))
    add("SS2022", {"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": SS22},
        lambda p: "ss://%s@127.0.0.1:%d#a" % (b64("2022-blake3-aes-128-gcm:" + SS22), p))
    add("Hysteria2", {"type": "hysteria2", "users": [{"password": PW}], "tls": TLS},
        lambda p: "hysteria2://%s@127.0.0.1:%d?%s#a" % (PW, p, T))
    add("TUIC", {"type": "tuic", "users": [{"uuid": UUID, "password": PW}], "tls": dict(TLS, alpn=["h3"])},
        lambda p: "tuic://%s:%s@127.0.0.1:%d?%s&alpn=h3&congestion_control=bbr#a" % (UUID, PW, p, T))
    for nm, extra in (("WireGuard", ""), ("AmneziaWG 1.0", AWG.split("S3")[0] + "H1 = 101\nH2 = 202\nH3 = 303\nH4 = 404\n"),
                      ("AmneziaWG 2.0", AWG)):
        add(nm, {"wg": True, "extra": extra},
            lambda p, extra=extra: "[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n%s\n[Peer]\nPublicKey = %s\n"
                                   "Endpoint = 127.0.0.1:%d\nAllowedIPs = 0.0.0.0/0\n" % (WC_PRIV, extra, WS_PUB, p))
    return out


def client_ob(link):
    if link.startswith("[Interface]"):
        kind, ep, _ = wgconf.parse_conf(link)
        ep = dict(ep, type="wireguard", tag="out")
        return ep, outbound_format(dict(ep, type=kind)), "endpoint"
    if needs_forkop(link):
        return {"type": "parser", "tag": "out", "link": check_forkop_link(link, True)}, link_format(link), "outbound"
    _, ob = parse_link(link, True, "extended")
    return dict(ob, tag="out"), link_format(link), "outbound"


def wait_port(port, udp=False, t=5):
    end = time.time() + t
    while time.time() < end:
        if udp:
            return True
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close(); return True
        except OSError:
            time.sleep(0.1)
    return False


def run_case(name, inbound, link, cport):
    wd = os.path.join(D, "c%d" % cport); os.makedirs(wd, exist_ok=True)
    try:
        ob, fmt, where = client_ob(link)
    except LinkError as e:
        return name, "-", "refused: %s" % e
    if inbound.get("wg"):
        kind, cep, _ = wgconf.parse_conf(link)
        srv = {"endpoints": [dict({"type": "wireguard", "tag": "wg-in", "address": ["10.9.0.1/32"], "private_key": WS_PRIV,
                                   "listen_port": inbound["listen_port"],
                                   "peers": [{"public_key": WC_PUB, "allowed_ips": ["10.9.0.2/32"]}]},
                                  **({"amnezia": cep["amnezia"]} if cep.get("amnezia") else {}))],
               "outbounds": [{"type": "direct", "tag": "direct"}]}
    else:
        srv = {"inbounds": [inbound], "outbounds": [{"type": "direct", "tag": "direct"}]}
    srv["log"] = {"level": "warn"}
    masks = maskrelay.local_detours([ob]) if where == "outbound" else []  # 0.5.4: fm= links
    cli = {"log": {"level": "warn"}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": cport}],
           ("endpoints" if where == "endpoint" else "outbounds"): [ob] + masks, "route": {"final": "out"}}
    if where == "endpoint":
        cli["outbounds"] = [{"type": "direct", "tag": "direct"}]
    for n, c in (("srv", srv), ("cli", cli)):
        json.dump(c, open(os.path.join(wd, n + ".json"), "w"), indent=1)
        chk = subprocess.run([EXT, "check", "-c", os.path.join(wd, n + ".json")], capture_output=True, text=True)
        if chk.returncode:
            return name, fmt, "%s check: %s" % (n, chk.stderr.strip().splitlines()[-1][-200:])
    procs = [subprocess.Popen([EXT, "run", "-c", os.path.join(wd, n + ".json")], stdout=subprocess.DEVNULL, env=NOPROXY,
                              stderr=open(os.path.join(wd, n + ".log"), "w")) for n in ("srv", "cli")]
    try:
        wait_port(cport)
        time.sleep(0.7)
        r = subprocess.run(["curl", "-s", "--max-time", "8", "--noproxy", "", "-x", "socks5h://127.0.0.1:%d" % cport,
                            "http://%s:18080/" % (ORIGIN if inbound.get("wg") else "127.0.0.1")], capture_output=True, text=True, env={"PATH": os.environ["PATH"]})
        ok = r.stdout == "OK-ORIGIN"
        msg = "OK" if ok else "FAIL curl rc=%d %s" % (r.returncode, r.stdout[:60])
    finally:
        for pr in procs:
            pr.terminate()
        for pr in procs:
            pr.wait(5)
    if not ok:
        logs = " / ".join(open(os.path.join(wd, n + ".log")).read().strip().splitlines()[-1:][0][-160:]
                          for n in ("srv", "cli") if open(os.path.join(wd, n + ".log")).read().strip())
        msg += " | " + logs
    return name, fmt, msg


serve()
only = sys.argv[2:]
bad = 0
try:
    for c in cases():
        if only and not any(o.lower() in c[0].lower() for o in only):
            continue
        name, fmt, msg = run_case(*c)
        good = msg.startswith("refused") if name in REFUSED else msg == "OK"
        bad += not good
        print("%-26s | %-32s | %s%s" % (name, fmt, msg, "" if good else "   <-- unexpected"), flush=True)
finally:
    shutil.rmtree(D, ignore_errors=True)
sys.exit(1 if bad else 0)
