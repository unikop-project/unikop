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
import urllib.error
import time as _time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from unikop import api, core  # noqa: E402
from test_api import FakeClash  # noqa: E402
from unikop.history import History  # noqa: E402


class DemoClash(FakeClash):
    def do_DELETE(self):
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        import time as _time
        B = "Заблокированное/"
        st = lambda ago: _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(_time.time() - ago))
        if self.path == "/proxies":
            return self.reply({"proxies": {
                "ut:Заблокированное": {"type": "URLTest", "now": B + "NL", "all": [B + "NL", B + "DE", B + "🇩🇪 Германия"]},
                "fo:ut:Заблокированное": {"type": "Selector", "now": "ut:Заблокированное", "all": ["ut:Заблокированное", "direct"]},
                B + "NL": {"type": "VLESS", "history": [{"delay": 87, "time": st(140)}]},
                B + "DE": {"type": "Hysteria2", "history": [{"delay": 131, "time": st(140)}]},
                B + "🇩🇪 Германия": {"type": "Trojan", "history": []},
            }})
        if self.path == "/connections":
            return self.reply({"uploadTotal": 10, "downloadTotal": 2048, "connections": [
                {"id": "live1", "metadata": {"host": "www.youtube.com", "destinationPort": "443", "network": "tcp",
                              "type": "wireguard/in-main", "sourceIP": "192.168.0.31"},
                 "rule": "rule_set=list-ru_blocked_all => route(fo:ut:Заблокированное)",
                 "chains": [B + "NL", "ut:Заблокированное", "fo:ut:Заблокированное"], "upload": 5, "download": 900, "start": st(754)},
                {"id": "live2", "metadata": {"host": "github.com", "destinationIP": "140.82.121.4", "destinationPort": "443", "network": "tcp",
                              "type": "wireguard/in-main", "sourceIP": "192.168.0.20"},
                 "rule": "final", "chains": ["direct"], "upload": 700, "download": 1200, "start": st(12)},
                {"id": "live3", "metadata": {"host": "ya.ru", "destinationIP": "77.88.55.242", "destinationPort": "443", "network": "tcp",
                              "type": "wireguard/in-main", "sourceIP": "192.168.0.20"},
                 "rule": "rule_set=list-ru_only => route(direct)", "chains": ["direct"], "upload": 300, "download": 5600, "start": st(95)}]})
        if self.path.startswith("/group/") and "/delay" in self.path:
            # A group probe: the silent server is left out of the answer, as sing-box does.
            return self.reply({B + "DE": 131, B + "🇩🇪 Германия": 204})
        if self.path.startswith("/proxies/") and "/delay" in self.path:
            # The demo story: NL stopped answering, the others are fine.
            if "NL" in self.path:
                return self.reply({"message": "timeout"}, 504)
            return self.reply({"delay": 118})
        return FakeClash.do_GET(self)


DEMO_UNIFI_CLIENTS = [
    {"ip": "192.168.0.31", "name": "Apple TV в гостиной", "mac": "f0:b3:ec:00:00:31", "oui": "Apple", "use_fixedip": True},
    {"ip": "192.168.0.20", "hostname": "MacBook-Pro", "mac": "3c:22:fb:00:00:20", "oui": "Apple"},
    {"ip": "192.168.0.45", "name": "iPhone Ани", "mac": "a4:83:e7:00:00:45", "oui": "Apple"},
    {"ip": "192.168.0.60", "name": "Телевизор LG", "mac": "64:95:6c:00:00:60", "oui": "LG Electronics"},
]


def demo_clients(hist, now):
    """Six hours of made-up traffic for a few devices, so the «Устройства» view has something to draw."""
    import math
    import random
    rnd = random.Random(7)
    ru, blocked = "direct|rule_set=list-ru_only => route(direct)", "fo:ut:Заблокированное"
    devices = {  # ip: (peak bytes per minute down, hours before now of the peak, targets with weights, hosts)
        "192.168.0.31": (900e6, 0.7, {blocked: 7, "ut:ТВ": 3}, ["rr4.googlevideo.com", "www.youtube.com", "i.ytimg.com"]),
        "192.168.0.20": (120e6, 2.5, {blocked: 4, ru: 5, "block|rule_set=list-ads => reject": 0.1, "direct|": 1},
                         ["github.com", "ya.ru", "objects.githubusercontent.com", "mail.ru", "api.telegram.org", "doubleclick.net"]),
        "192.168.0.45": (30e6, 5.5, {ru: 6, blocked: 3, "direct|": 1}, ["vk.com", "instagram.com", "gosuslugi.ru"]),
        "192.168.0.60": (60e6, 4, {"ut:ТВ": 8, ru: 2}, ["kinopoisk.ru", "tv.example"]),
    }
    end = now - now % 60
    for ip, (peak, hour, targets, hosts) in devices.items():
        cl = hist.clients.setdefault(ip, {"series": [], "hosts": {}})
        wsum = sum(targets.values())
        for i in range(359, 0, -1):
            t = end - i * 60
            ago = (end - t) / 3600.0
            shape = max(0.0, math.cos((ago - hour) / 12 * 2 * math.pi)) ** 3
            down = int(peak * shape * rnd.uniform(0.3, 1.0)) if rnd.random() > 0.15 or i < 3 else 0
            if not down:
                continue
            up = int(down * rnd.uniform(0.03, 0.12))
            cl["series"].append([t, up, down, {k: int((up + down) * w / wsum) for k, w in targets.items()}])
            hw = [1 / (j + 1.5) for j in range(len(hosts))]
            for j, host in enumerate(hosts):  # the hosts share the minute's bytes (with a little to others)
                hb = cl["hosts"].setdefault(host, [0, t])
                hb[0] += int((up + down) * 0.9 * hw[j] / sum(hw))
                hb[1] = t
    # «Now» agrees with the chart: the last minute's average, on the devices that have open connections.
    def last(ip):
        p = hist.clients[ip]["series"][-1] if hist.clients[ip]["series"] else [0, 0, 0]
        return {"up": p[1] // 60, "down": p[2] // 60}
    hist.live = {"192.168.0.31": dict(last("192.168.0.31"), count=1), "192.168.0.20": dict(last("192.168.0.20"), count=2)}
    hist.last_read = now
    blk = ["fo:ut:Заблокированное", "ut:Заблокированное", "Заблокированное/NL"]
    blk_rule = "rule_set=list-ru_blocked_all => route(fo:ut:Заблокированное)"
    sites = [("192.168.0.31", "rr4.googlevideo.com", "173.194.57.9", blk, "rule_set=list-ru_blocked_all => route(fo:ut:Заблокированное)"),
             ("192.168.0.20", "github.com", "140.82.121.4", ["direct"], "final"),
             ("192.168.0.20", "ya.ru", "77.88.55.242", ["direct"], "rule_set=list-ru_only => route(direct)"),
             ("192.168.0.45", "instagram.com", "157.240.205.174", blk, "rule_set=list-ru_blocked_all => route(fo:ut:Заблокированное)"),
             ("192.168.0.20", "doubleclick.net", "", ["block"], "rule_set=list-ads => reject"),
             ("192.168.0.60", "kinopoisk.ru", "213.180.204.21", ["direct"], "rule_set=list-ru_only => route(direct)")]
    for i in range(60):
        ip, host, dip, chain, rule = sites[i % len(sites)]
        start = now - 3600 + i * 55 + rnd.randint(0, 40)
        blocked = chain == ["block"]
        hist.closed.append({"id": "demo%d" % i, "host": host, "ip": dip, "source": ip, "port": "443", "network": "udp" if i % 7 == 0 else "tcp",
                            "inbound": "wireguard/in-main", "rule": rule, "chain": chain, "up": 0 if blocked else rnd.randint(500, 90000),
                            "down": 0 if blocked else rnd.randint(1000, 40000000), "start": start,
                            "end": min(now - 10, start + (0 if blocked else rnd.randint(1, 900)))})
    hist.errors = [
        {"ts": now - 1500, "first": now - 1500, "level": "error", "rule": blk_rule, "chain": blk, "text": "inbound/tun[in-main]: process connection from 192.168.0.45:51234: open outbound connection: dial tcp 157.240.205.174:443: i/o timeout",
         "source": "192.168.0.45", "host": "157.240.205.174", "port": "443", "outbound": ""},
        {"ts": now - 600, "first": now - 840, "level": "warning", "text": "outbound/vless[Заблокированное/NL]: connection to rr4.googlevideo.com:443 refused",
         "source": "192.168.0.31", "guess": True, "host": "rr4.googlevideo.com", "port": "443", "outbound": "Заблокированное/NL", "repeat": 4,
         "rule": blk_rule, "chain": blk},
        {"ts": now - 300, "first": now - 300, "level": "error", "text": "outbound/vless[Заблокированное/NL]: dial tcp 203.0.113.7:443: i/o timeout",
         "source": "", "maybe": ["192.168.0.20", "192.168.0.45"], "host": "203.0.113.7", "port": "443", "outbound": "Заблокированное/NL", "rule": blk_rule, "chain": blk},
        {"ts": now - 120, "first": now - 120, "level": "error", "text": "inbound/tun[in-main]: process connection from 192.168.0.31:50012: dns: lookup googlevideo.com: no such host",
         "source": "192.168.0.31", "host": "googlevideo.com", "port": "", "outbound": ""}]
    demo_torrent(hist, now)
    hist.record_traffic = lambda conns, now=None: None  # keep the demo numbers


def demo_torrent(hist, now):
    """0.8.5: a torrent on the MacBook, four minutes of it, through the same door as the core's own lines: the router
    counts its attempts together, and the demo's errors stay in the journal."""
    import random
    rnd = random.Random(81)
    for i in range(1500):
        ts = now - 240 + i * 0.15
        ip, port = "%d.%d.%d.%d" % (rnd.choice((46, 77, 91, 178, 188)), rnd.randint(1, 250), rnd.randint(1, 250), rnd.randint(1, 250)), rnd.randint(10000, 65000)
        c = {"id": "peer", "metadata": {"destinationIP": ip, "destinationPort": str(port), "network": "tcp", "sourceIP": "192.168.0.20"}, "chains": ["direct"]}
        hist.open, hist.by_addr = {"peer": core.conn_item(dict(c, start=_time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(ts - 5))))}, None
        for why in ("i/o timeout", "connect: connection refused")[:rnd.randint(1, 2)]:
            hist.record_log({"type": "error", "payload": "connection: open connection to %s:%d using outbound/direct[direct]: dial tcp %s:%d: %s"
                             % (ip, port, ip, port, why)}, now=ts)
    hist.open, hist.by_addr = {}, None


class DemoHistory(History):
    """История демо не стареет: данные созданы один раз при запуске, а на каждом чтении все их отметки
    времени сдвигаются вперёд на время, прошедшее с запуска (целыми минутами — точки графика остаются
    на границах минут). Иначе через 15 минут ошибки уходят из окна «за 15 минут», и на «Мониторе»
    не остаётся ни сайтов, ни адресов, а график устройств и «замер» отстают от часов."""

    def __init__(self):
        super().__init__()
        self.made = None  # время, к которому привязаны демо-данные; None — пока их нет

    def catch_up(self, now=None):
        if self.made is None:
            return
        shift = int((now if now is not None else _time.time()) - self.made) // 60 * 60
        if shift <= 0:
            return
        with self.lock:
            self.made += shift
            for pts in self.series.values():
                for p in pts:
                    p[0] += shift
            for e in self.events:
                e["ts"] += shift
            for cl in self.clients.values():
                for p in cl["series"]:
                    p[0] += shift
                for h in cl["hosts"].values():
                    h[1] += shift
            for c in self.closed:
                c["start"] += shift
                c["end"] += shift
            for e in self.errors:
                e["ts"] += shift
                e["first"] += shift
            for f in self.peers.values():
                f["minutes"] = {m + shift: n for m, n in f["minutes"].items()}
                for a in f["addr"].values():
                    a["at"] += shift
            if self.last_read is not None:
                self.last_read += shift

    def snapshot(self, since=None):
        self.catch_up()
        return super().snapshot(since)

    def clients_snapshot(self, since=None, now=None):
        self.catch_up(now)
        return super().clients_snapshot(since, now)

    def forget_clients(self, ip=None, ips=None, now=None):
        self.catch_up(now)
        return super().forget_clients(ip, ips, now)

    def live_total(self):
        self.catch_up()
        return super().live_total()

    def connlog(self):
        self.catch_up()
        return super().connlog()


def demo_journal(run):
    """journalctl answers with a few lines of each service, as `-o json` would."""
    import time as _t

    class R:
        returncode = 0

    lines = [
        ("unikop.service", 6, "+0300 2026-12-04 10:00:00 INFO sing-box started (1.14.10-extended-2.7.6)"),
        ("unikop-maint.service", 6, "подписка «Заблокированное/Провайдер»: 2 сервера"),
        ("unikop.service", 6, "+0300 2026-12-04 10:00:00 WARN [1234 0ms] outbound/vless[Заблокированное/NL]: "
                              "connection upload closed: broken pipe"),
        ("unikop.service", 6, "+0300 2026-12-04 10:00:00 ERROR [5678 10.0s] inbound/wireguard[in-main]: process connection "
                              "from 192.168.0.31:51234: open outbound connection: dial tcp 203.0.113.9:443: i/o timeout"),
        ("unikop-api.service", 6, "Traceback (most recent call last):"),
        ("unikop-api.service", 6, "ValueError: demo"),
        ("unikop-awg.service", 6, "+0300 2026-12-04 10:00:00 INFO started"),
        ("unikop-maint.service", 6, "Starting unikop-maint.service - unikop maintenance..."),  # systemd's, every 30 s
        ("unikop-maint.service", 6, "unikop-maint.service: Deactivated successfully."),
    ]

    def wrapped(*args, check=True, timeout=None):
        if not args or args[0] != "journalctl":
            return run(*args, check=check, timeout=timeout)
        units = {args[i + 1] for i, a in enumerate(args) if a == "-u"}
        now = _t.time()
        out = []
        for i in range(60):
            unit, prio, msg = lines[i % len(lines)]
            if unit in units:
                out.append(json.dumps({"__REALTIME_TIMESTAMP": str(int((now - (60 - i) * 37) * 1e6)), "PRIORITY": str(prio),
                                       ("UNIT" if "maintenance" in msg or "Deactivated" in msg else "_SYSTEMD_UNIT"): unit,
                                       "MESSAGE": msg}, ensure_ascii=False))
        r = R()
        r.stdout = "\n".join(out) + "\n"
        return r
    return wrapped


def demo_updates(run):
    """GitHub has a newer release; «installing» it writes a log and finishes after a few seconds."""
    import hashlib
    import time as _t
    from unikop import update
    from test_update import project, release, tar_gz
    nv = "0.1.0-beta.9"
    data = tar_gz(project(nv))
    rel = release(nv, pre=True)
    rel["body"] = "### Добавлено\n- Обновление из панели\n\n### Исправлено\n- Меню в стиле UniFi"
    real_fetch = core.fetch_bytes

    def fetch(req, limit, timeout, deadline, via_proxy=False, **kw):
        url = req.full_url
        if "api.github.com" not in url:
            return real_fetch(req, limit, timeout, deadline, via_proxy, **kw)
        if "releases?" in url:
            return json.dumps([rel]).encode()
        head = "3f9c2e1" + "0" * 33
        if "/commits/dev" in url:
            return json.dumps({"sha": head, "html_url": "https://github.com/unikop-project/unikop/commit/" + head,
                               "commit": {"message": "Panel: update channel, releases or dev",
                                          "committer": {"date": "2026-12-04T12:40:00Z"}}}).encode()
        if "/contents/unikop/__init__.py" in url:
            return ('__version__ = "%s"\n' % nv).encode()
        if url.endswith("/2"):
            return ("%s  unikop-%s.tar.gz\n" % (hashlib.sha256(data).hexdigest(), nv)).encode()
        return data
    core.fetch_bytes = fetch
    update.set_token("github_pat_" + "demo" * 10)

    class R:
        returncode, stdout = 0, ""

    def wrapped(*args, check=True, timeout=None):
        if args and args[0] == "systemd-run":
            def work():
                for line in ("== установка unikop " + nv, "код: из локальной копии", "sing-box 1.14.10 · extended 2.7.6: уже установлено"):
                    _t.sleep(1.5)
                    with open(update._p("log"), "a") as f:
                        f.write(line + "\n")
                with open(update._p("rc"), "w") as f:
                    f.write("0\n")
            threading.Thread(target=work, daemon=True).start()
            return R()
        if args[:2] == ("systemctl", "is-active"):
            r = R()
            r.stdout = "inactive\n" if os.path.exists(update._p("rc")) else "active\n"
            return r
        return run(*args, check=check, timeout=timeout)
    return wrapped


def demo_debug():
    """The «Отладка» page: a downloaded list to match against, and command outputs as on a gateway."""
    from unikop import debug
    folder = os.path.join(core.P.root, "rulesets")
    os.makedirs(folder, exist_ok=True)
    for key, suffixes in (("list-ru_blocked_all", ["youtube.com", "instagram.com", "x.com"]),
                          ("list-ads", ["doubleclick.net", "adfox.ru"]), ("list-ru_only", ["vk.com", "gosuslugi.ru"])):
        with open(os.path.join(folder, key + ".json"), "w") as f:
            json.dump({"version": 2, "rules": [{"domain_suffix": suffixes}]}, f)
    with open(core.applied_path(), "w") as f:
        json.dump(core.load_config(), f, ensure_ascii=False)
    fake_ips = {"youtube.com": "142.250.74.46", "www.youtube.com": "142.250.74.46", "github.com": "140.82.121.4"}
    debug.resolve = lambda host, timeout=5, family=0: [host] if host[:1].isdigit() else [fake_ips.get(host, "93.184.216.34")]
    debug.tools = lambda: {"ping": True, "traceroute": True}
    real = core.run

    def run(*args, check=True, timeout=None):
        class R:
            returncode, stdout = 0, ""
        if args and args[0] == "ping":
            host = args[-1]
            ip = debug.resolve(host)[0]
            _time_sleep(2)
            R.stdout = "PING %s (%s) 56(84) bytes of data.\n" % (host, ip) + "".join(
                "64 bytes from %s: icmp_seq=%d ttl=57 time=%.1f ms\n" % (ip, i + 1, 18 + i * 1.7) for i in range(4)) + \
                "\n--- %s ping statistics ---\n4 packets transmitted, 4 received, 0%% packet loss, time 3004ms\n" \
                "rtt min/avg/max/mdev = 18.0/20.6/23.1/1.9 ms\n" % host
            return R()
        if args and args[0] in ("traceroute", "tracepath", "busybox"):
            host = args[-1]
            _time_sleep(3)
            hops = ["192.168.1.1", "10.20.0.1", "*", "188.254.2.153", "72.14.209.81", debug.resolve(host)[0]]
            R.stdout = "traceroute to %s (%s), 20 hops max, 60 byte packets\n" % (host, hops[-1]) + "".join(
                (" %d  *\n" % (i + 1)) if h == "*" else (" %d  %s  %.3f ms\n" % (i + 1, h, 1.2 + i * 4.1))
                for i, h in enumerate(hops))
            return R()
        return real(*args, check=check, timeout=timeout)
    core.run = run

    def dns_query(server, name, qtype=1, port=53, timeout=3):
        if server == "1.1.1.1" and qtype == 1 and name.endswith("youtube.com"):
            raise socket.timeout()
        return ["198.18.0.%d" % (len(name) % 250)] if port != 53 and qtype == 1 else (
            [fake_ips.get(name, "93.184.216.34")] if qtype == 1 else [])
    import socket
    debug.dns_query = dns_query
    real_conn = socket.create_connection

    def create_connection(addr, timeout=None, *a, **kw):
        if addr[0] in ("127.0.0.1", "localhost"):
            return real_conn(addr, timeout, *a, **kw)
        _time_sleep(0.3)
        if addr[1] == 25:
            raise socket.timeout()

        class C:
            def __enter__(self):
                return self

            def __exit__(self, *e):
                return False
        return C()
    debug.socket.create_connection = create_connection


def demo_cheburcheck():
    """cheburcheck.ru answers from memory: a registry entry, a CDN under restriction, a clean site."""
    from unikop import cheburcheck
    cheburcheck.MIN_INTERVAL = 3

    def fetch(url):
        host = url.rsplit("=", 1)[1]
        if host.startswith("missing"):
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        base = {"id": None, "target": host, "target_type": "domain", "ips": ["93.184.216.34"], "blocked_subnets": [],
                "cdn_providers": {}, "geo": {"organisation": "Example Hosting"}, "reverse_lookup": [], "complaints": []}
        if host in ("rutracker.org", "instagram.com", "x.com", "linkedin.com"):
            base.update(blocked=True, rkn_domain=host, blocked_subnets=["93.184.216.0/24"])
        elif host.endswith("cloudflare-site.example") or host == "discord.com":
            base.update(blocked=True, cdn_providers={"Cloudflare": [], "Cloudflare (EU)": []})
        else:
            base.update(blocked=False)
        return json.dumps(base).encode()
    cheburcheck._fetch = fetch


def _time_sleep(n):
    import time
    time.sleep(n)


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
    try:  # the servers' formats, as an apply writes them
        from unikop.generator import generate_all
        cfg, meta = core.load_config(), {}
        subs = {k: core._cached_links(k) for k, _ in core.section_subscriptions(cfg)}
        generate_all(cfg, core.ensure_keys(cfg), subs, "x", meta=meta)
        with open(core.formats_path(), "w") as f:
            json.dump(meta["formats"], f, ensure_ascii=False)
    except Exception as exc:  # the demo still runs, without the labels
        print("formats:", exc, file=sys.stderr)
    try:  # yesterday's config, for «Прежние конфигурации»: without «Реклама»
        old = core.load_config()
        old["sections"] = [s for s in old["sections"] if s.get("name") != "Реклама"]
        core.save_snapshot(old, now=_time.time() - 26 * 3600)
    except Exception as exc:
        print("snapshot:", exc, file=sys.stderr)
    # The chosen core "installed" as a stub that accepts any config; UNIKOP_DEV_NO_CORE=1 shows the panel
    # without it (the warnings and «Установить ядро»).
    name = core.load_config().get("core") or "extended"
    os.makedirs(core.P.bin, exist_ok=True)
    if not os.environ.get("UNIKOP_DEV_NO_CORE"):
        with open(core.core_path(name), "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(core.core_path(name), 0o755)
    core.select_core_link(name)  # without the file: a link to nothing, as after a failed download
    core.service_state = lambda: "active"
    core.guard = lambda: None
    core.restart = lambda: None
    core.check_ports = lambda: []
    from unikop import srcip
    srcip.check = lambda wait=20: (_time_sleep(3), {"verdict": "preserved", "sources": [["192.168.1.23", 14], ["192.168.1.40", 6]]})[1]
    core.run = demo_updates(demo_journal(core.run))
    demo_debug()
    demo_cheburcheck()
    hist = DemoHistory()
    import random
    import time as _t
    now = int(_t.time())
    for i in range(360, 0, -1):
        d1 = None if 200 < i < 206 else random.randint(70, 110)
        # Tags as the generator names them: "<section>/<server>".
        nl, de = "Заблокированное/NL", "Заблокированное/DE"
        cur = de if i < 120 else nl
        hist.record({"ut:Заблокированное": {"type": "URLTest", "now": cur, "all": [nl, de]},
                     nl: {"history": [{"delay": d1 or 0}]}, de: {"history": [{"delay": random.randint(100, 140)}]}},
                    now=now - i * 60)
    demo_clients(hist, now)
    hist.made = now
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

        def do_GET(self):
            # UniFi's client list, which the panel reads from the same origin: names for the demo's devices
            # (UNIKOP_DEV_NO_CLIENTS=1 shows the panel as outside UniFi, with addresses only)
            if self.path.startswith("/proxy/network/api/s/default/stat/sta") and not os.environ.get("UNIKOP_DEV_NO_CLIENTS"):
                body = json.dumps({"data": DEMO_UNIFI_CLIENTS}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            super().do_GET()

    srv = TCP(("127.0.0.1", port), AsAdmin)
    srv.history = hist
    srv.serve_forever()


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 8800)
