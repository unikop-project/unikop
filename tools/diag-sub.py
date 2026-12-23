#!/usr/bin/env python3
"""Check proxy links or a subscription on the gateway: parse, measure every node, show the exit IP.

    python3 unikop/tools/diag-sub.py            # asks for links or a subscription URL (input hidden)
    python3 unikop/tools/diag-sub.py --ua v2rayN/7.0

Paste a vless:// (trojan://, ss://, hysteria2://, tuic://, vmess://) link, then more links one by one,
an empty line to finish. A https:// address is read as a subscription instead.

Nodes run exactly as they will after installation: ordinary ones on sing-box 1.13 (127.0.0.1),
xhttp ones on sing-box-forkop inside the unikop-awg network namespace. Everything is temporary:
the namespace, its veth pair and iptables chains, one INPUT rule and the work folder are removed
at the end, also on errors or Ctrl+C. The URL and node credentials are never printed.
The core of a running unikop uses the same namespace: xhttp nodes are skipped then (0.7.1).
"""
import argparse
import collections
import getpass
import json
import os
import random
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, maskrelay, sidecar  # noqa: E402
from unikop.links import LinkError, link_summary, needs_forkop, parse_link, parse_subscription, _query  # noqa: E402
from unikop.i18n import set_language, tr  # noqa: E402

set_language(os.environ.get("UNIKOP_LANG") or core.configured_language())

MAX_NODES = 80
TEST_URL = "https://www.gstatic.com/generate_204"
INPUT_RULE = ("-i", sidecar.VETH_ROOT, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")


def describe(ob):
    kind = ob["type"]
    tls = ob.get("tls") or {}
    if tls.get("reality"):
        kind += "+reality"
    elif tls.get("enabled"):
        kind += "+tls"
    transport = (ob.get("transport") or {}).get("type")
    if transport:
        kind += "/" + transport
    if ob.get("flow"):
        kind += " (vision)"
    return kind


def describe_link(link):
    q = _query(urllib.parse.urlsplit(link))
    sec = q.get("security", "")
    kind = link.split("://", 1)[0].lower()
    return kind + ("+" + sec if sec and sec != "none" else "") + "/xhttp" + (
        " (%s)" % q["mode"] if q.get("mode") else "")


def free_port(host="127.0.0.1"):
    s = socket.socket()
    s.bind((host, 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Engine:
    """One running core with a Clash API and one mixed inbound in front of a `pick` selector."""

    def __init__(self, name, host, clash_port, mixed_port, secret):
        self.name, self.host, self.clash_port, self.mixed_port, self.secret = name, host, clash_port, mixed_port, secret
        self.proc = None

    @property
    def api(self):
        return "http://%s:%d" % (self.host, self.clash_port)

    def call(self, path, method="GET", body=None, timeout=10):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.api + path, data=data, method=method,
                                     headers={"Authorization": "Bearer " + self.secret,
                                              "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode()
        return json.loads(raw) if raw.strip() else {}

    def delay(self, tag):
        q = urllib.parse.urlencode({"url": TEST_URL, "timeout": 6000})
        try:
            return self.call("/proxies/%s/delay?%s" % (urllib.parse.quote(tag, safe=""), q)).get("delay"), ""
        except urllib.error.HTTPError as exc:
            try:
                msg = json.loads(exc.read().decode()).get("message", "")
            except ValueError:
                msg = ""
            return None, msg or ("HTTP %d" % exc.code)
        except Exception as exc:
            return None, str(exc)

    def start(self, argv):
        self.proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        for _ in range(40):
            time.sleep(0.25)
            if self.proc.poll() is not None:
                return False
            try:
                self.call("/version", timeout=2)
                return True
            except Exception:
                continue
        return False

    def stop(self):
        if self.proc is None:
            return ""
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            out = self.proc.communicate(timeout=5)[0]
        except subprocess.TimeoutExpired:
            self.proc.kill()
            out = self.proc.communicate()[0]
        self.proc = None
        return out or ""


def base_config(outbounds, engine, extra=None):
    cfg = {
        "log": {"level": "warn"},
        "dns": {"servers": [{"type": "udp", "tag": "dns", "server": "1.1.1.1"}], "final": "dns"},
        "inbounds": [{"type": "mixed", "tag": "in", "listen": engine.host, "listen_port": engine.mixed_port}],
        "outbounds": [{"type": "direct", "tag": "direct"}] + outbounds +
                     [{"type": "selector", "tag": "pick", "outbounds": [o["tag"] for o in outbounds]}],
        "route": {"final": "pick", "default_domain_resolver": "dns"},
        "experimental": {"clash_api": {"external_controller": "%s:%d" % (engine.host, engine.clash_port),
                                       "secret": engine.secret}},
    }
    cfg.update(extra or {})
    return cfg


def exit_ip(host, port):
    try:
        s = socket.create_connection((host, port), timeout=15)
    except OSError as exc:
        return tr("ошибка: %s") % exc
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return tr("SOCKS: отказ")
        name = b"ifconfig.me"
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", 80))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return tr("не удалось соединиться")
        s.sendall(b"GET / HTTP/1.1\r\nHost: ifconfig.me\r\nUser-Agent: curl/8\r\nConnection: close\r\n\r\n")
        data = b""
        while True:
            try:
                chunk = s.recv(4096)
            except socket.timeout:
                break
            if not chunk:
                break
            data += chunk
        body = data.split(b"\r\n\r\n", 1)[-1].decode("utf-8", "replace").strip()
        return body if 0 < len(body) < 64 else tr("непонятный ответ")
    except OSError as exc:
        return tr("ошибка: %s") % exc
    finally:
        s.close()


def read_links(args):
    first = args.url or getpass.getpass(tr("Ссылка vless://… или адрес подписки https://… (ввод скрыт): ")).strip()
    if first.startswith("https://"):
        print(tr("Скачиваю подписку (User-Agent: %s)…") % args.ua, flush=True)
        try:
            body = core.fetch_subscription({"url": first, "user_agent": args.ua})
        except Exception as exc:
            sys.exit(tr("не удалось скачать: %s") % exc)
        links, errors = parse_subscription(body)
        print(tr("  строк со ссылками: %d%s") % (len(links), (tr(", пропущено строк: %d") % len(errors)) if errors else ""))
        if not links:
            sys.exit(tr("в подписке нет ссылок. Возможно, провайдер отдаёт другой формат для этого User-Agent — "
                     "попробуйте --ua v2rayN/7.0 или --ua clash-verge"))
        return links, False
    if "://" in first:
        links = [first]
        while not args.url:
            more = getpass.getpass(tr("Ещё ссылка (Enter — начать проверку): ")).strip()
            if not more:
                break
            links.append(more)
        print(tr("Ссылок: %d") % len(links))
        return links, True
    sys.exit(tr("ожидается ссылка вида vless://… или https-адрес подписки"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ua", default="Happ/2.0", help=tr("User-Agent для провайдера (по умолчанию Happ/2.0)"))
    ap.add_argument("--url", help=tr("ссылка или адрес подписки (лучше не указывать: спросит скрыто)"))
    args = ap.parse_args()
    links, single = read_links(args)

    plain, forkop, kinds, bad, names = [], [], collections.Counter(), collections.Counter(), set()
    for link in links:
        try:
            if needs_forkop(link):
                name, _, server, port = link_summary(link)
                if not server or not port:
                    raise LinkError(tr("не указан адрес или порт сервера"))
                desc, payload = describe_link(link), link
            else:
                name, payload = parse_link(link)
                desc = describe(payload)
        except LinkError as exc:
            bad[str(exc)[:90]] += 1
            continue
        tag, n = (name or tr("узел"))[:40], 2
        while tag in names:
            tag = "%s #%d" % ((name or tr("узел"))[:40], n)
            n += 1
        names.add(tag)
        kinds[desc] += 1
        (forkop if needs_forkop(link) else plain).append((tag, payload, desc))
    print(tr("\n== Узлы по типам"))
    for k, v in kinds.most_common():
        print("  %-34s %d%s" % (k, v, tr("   ← ядро sing-box-forkop") if "xhttp" in k else ""))
    if bad:
        print(tr("\n== Не поддерживаются"))
        for k, v in bad.most_common():
            print("  %-70s %d" % (k, v))
    busy = sidecar.busy_note() if forkop else None
    if busy:
        if not plain:
            sys.exit(busy)
        print(tr("\nУзлы xhttp не проверяю: %s") % busy)
        forkop = []
    total = len(plain) + len(forkop)
    if not total:
        sys.exit(tr("\nнет ни одного поддерживаемого узла"))
    if total > MAX_NODES:
        print(tr("\n(проверю первые %d из %d)") % (MAX_NODES, total))
        plain, forkop = plain[:MAX_NODES], forkop[:max(0, MAX_NODES - len(plain))]

    work = tempfile.mkdtemp(prefix="unikop-subdiag-")
    core.set_root(work)
    engines, ns_used = [], False
    results = {}
    try:
        if plain:
            print(tr("\nСкачиваю sing-box 1.13…"), flush=True)
            print("  ", core.install_core("sing-box", log=lambda *_: None))
            e = Engine("sing-box 1.13", "127.0.0.1", free_port(), free_port(), core.clash_secret())
            outs = []
            for i, (tag, ob, _) in enumerate(plain):
                o = dict(ob)
                o["tag"] = "n-%d" % i
                outs.append(o)
            outs += maskrelay.local_detours(outs)  # 0.5.4: servers with Xray's TCP mask
            path = os.path.join(work, "plain.json")
            with open(path, "w") as f:
                json.dump(base_config(outs, e), f)
            chk = core.run(core.core_path("sing-box"), "check", "-c", path, "-D", work, check=False)
            if chk.returncode != 0:
                sys.exit(tr("sing-box отклонил конфиг: %s") % chk.stdout.strip()[-500:])
            if not e.start([core.core_path("sing-box"), "run", "-c", path, "-D", work]):
                print(tr("sing-box не запустился:\n") + e.stop()[-1500:])
            else:
                e.tags = {"n-%d" % i: plain[i] for i in range(len(plain))}
                engines.append(e)
        if forkop:
            print(tr("\nСкачиваю sing-box-forkop (для xhttp)…"), flush=True)
            print("  ", core.install_core("forkop", log=lambda *_: None))
            print(tr("Поднимаю сетевое пространство %s…") % sidecar.NS, flush=True)
            ns_used = True
            sidecar.ns_up()
            core.run("iptables", "-w", "-I", "INPUT", "1", *INPUT_RULE)
            e = Engine("sing-box-forkop", sidecar.NS_IP, 9090, sidecar.BASE_PORT, core.clash_secret())
            outs = [{"type": "parser", "tag": "x-%d" % i, "link": link} for i, (_, link, _) in enumerate(forkop)]
            path = os.path.join(work, "forkop.json")
            with open(path, "w") as f:
                json.dump(base_config(outs, e), f)
            chk = core.run(core.core_path("forkop"), "check", "-c", path, "-D", work, check=False)
            if chk.returncode != 0:
                print(tr("sing-box-forkop отклонил конфиг: %s") % chk.stdout.strip()[-800:])
            elif not e.start(["ip", "netns", "exec", sidecar.NS, core.core_path("forkop"), "run", "-c", path, "-D", work]):
                print(tr("sing-box-forkop не запустился:\n") + e.stop()[-1500:])
            else:
                e.tags = {"x-%d" % i: forkop[i] for i in range(len(forkop))}
                engines.append(e)

        tries = 3 if single else 1
        print(tr("\n== Проверка (HTTPS через каждый узел%s, таймаут 6 с)") % (tr(", 3 раза") if single else ""), flush=True)
        for e in engines:
            queue = list(e.tags)
            random.shuffle(queue)
            lock = threading.Lock()

            def worker(e=e, queue=queue, lock=lock):
                while True:
                    with lock:
                        if not queue:
                            return
                        tag = queue.pop()
                    attempts = [e.delay(tag) for _ in range(tries)]
                    with lock:
                        results[(e, tag)] = attempts

            threads = [threading.Thread(target=worker) for _ in range(min(8, len(queue)))]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

        best = None
        for e in engines:
            for tag, (name, payload, desc) in e.tags.items():
                attempts = results.get((e, tag), [])
                good = [d for d, _ in attempts if d]
                errs = sorted({m for d, m in attempts if not d and m})
                shown = ", ".join(tr("%d мс") % d if d else "—" for d, _ in attempts) or "—"
                if single:
                    print("\n  %s" % name)
                    print(tr("    тип:      %s") % desc)
                    if isinstance(payload, dict):
                        print(tr("    сервер:   %s:%s") % (payload.get("server"), payload.get("server_port")))
                    else:
                        print(tr("    сервер:   %s:%s") % link_summary(payload)[2:])
                    print(tr("    ядро:     %s") % e.name)
                    print(tr("    задержка: %s") % shown)
                    for m in errs:
                        print(tr("    ошибка:   %s") % m[:300])
                else:
                    print("  %-40s %-30s %s" % (name[:40], desc[:30], (tr("%d мс") % min(good)) if good else tr("не отвечает")))
                if good and (best is None or min(good) < best[0]):
                    best = (min(good), e, tag, name)
        ok = sum(1 for (e, t), a in results.items() if any(d for d, _ in a))
        print(tr("\n== Итог: работают %d из %d") % (ok, sum(len(e.tags) for e in engines)))
        if best:
            _, e, tag, name = best
            e.call("/proxies/pick", "PUT", {"name": tag})
            print(tr("== Самый быстрый: %s (%d мс, %s)") % (name, best[0], e.name))
            print(tr("== Внешний IP через него: %s") % exit_ip(e.host, e.mixed_port))
            direct = core.run("curl", "-s", "-m", "8", "http://ifconfig.me", check=False).stdout.strip()
            print(tr("== Внешний IP напрямую:   %s") % (direct if 0 < len(direct) < 64 else tr("не удалось узнать")))
        for e in engines:
            if e.proc is not None and e.proc.poll() is not None:
                print(tr("\n%s завершился сам:\n%s") % (e.name, e.stop()[-1500:]))
    finally:
        for e in engines:
            e.stop()
        if ns_used:
            while core.run("iptables", "-w", "-D", "INPUT", *INPUT_RULE, check=False).returncode == 0:
                pass
            sidecar.ns_down()
            try:
                os.unlink("/etc/netns/%s/resolv.conf" % sidecar.NS)
                os.rmdir("/etc/netns/%s" % sidecar.NS)
            except OSError:
                pass
        shutil.rmtree(work, ignore_errors=True)
    print(tr("\nГотово, временные файлы%s удалены.") % (tr(", сетевое пространство и правила") if ns_used else ""))


if __name__ == "__main__":
    main()
