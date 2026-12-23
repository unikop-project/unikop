#!/usr/bin/env python3
"""Test the AmneziaWG sidecar on the gateway, end to end, then remove every trace.

    python3 unikop/tools/diag-awg-netns.py                 # fake peer: do packets leave?
    python3 unikop/tools/diag-awg-netns.py /tmp/my-awg.conf # real peer: what IP do we exit with?

What it touches for ~20 seconds and removes in the end (also on error or Ctrl+C):
network namespace unikop-awg, veth pair unikop-awg0/unikop-awg1 (169.254.77.1-2), iptables chains
UNIKOP_AWG_FWD (FORWARD) and UNIKOP_AWG_NAT (nat POSTROUTING), one INPUT rule accepting replies from
unikop-awg0, a temporary folder. The core of a running unikop uses the same namespace: the check
refuses to start then (0.7.1).
"""
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from unikop import core, sidecar, wgkeys  # noqa: E402
from unikop.wgconf import parse_conf  # noqa: E402
from unikop.i18n import set_language, tr  # noqa: E402

set_language(os.environ.get("UNIKOP_LANG") or core.configured_language())


INPUT_RULE = ("-i", sidecar.VETH_ROOT, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT")


def fwd_packets():
    p = core.run("iptables", "-w", "-L", sidecar.FWD_CHAIN, "-v", "-x", "-n", check=False)
    total = 0
    for line in (p.stdout or "").splitlines():
        parts = line.split()
        if parts and parts[0].isdigit():
            total += int(parts[0])
    return total


def socks_http(host, port=80, path="/", timeout=10):
    s = socket.create_connection((sidecar.NS_IP, sidecar.BASE_PORT), timeout=timeout)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return None, tr("SOCKS: отказ в приветствии")
        name = host.encode()
        s.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + struct.pack(">H", port))
        rep = s.recv(10)
        if len(rep) < 2 or rep[1] != 0:
            return None, tr("SOCKS: соединение не установлено (код %s)") % (rep[1] if len(rep) > 1 else "?")
        s.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8\r\nConnection: close\r\n\r\n"
                   % (path, host)).encode())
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
        return body, None
    except OSError as exc:
        return None, "SOCKS: %s" % exc
    finally:
        s.close()


def main():
    real = sys.argv[1] if len(sys.argv) > 1 else None
    if real:
        with open(real, encoding="utf-8") as f:
            kind, ep, summary = parse_conf(f.read())
        print(tr("Конфиг: %s") % summary)
    else:
        peer = wgkeys.keypair()[1]
        ep = {"type": "amneziawg", "system": False, "mtu": 1280, "address": ["10.9.0.2/32"],
              "private_key": wgkeys.generate_private(),
              "peers": [{"address": "203.0.113.10", "port": 51820, "public_key": peer,
                         "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 25}],
              "amnezia": {"jc": 4, "jmin": 10, "jmax": 50, "s1": 20, "s2": 30,
                          "h1": "1000-2000", "h2": 3000, "h3": 4000, "h4": 5000}}
        print(tr("Конфиг: тестовый пир 203.0.113.10 (никто не ответит — смотрим, уходят ли пакеты)"))

    busy = sidecar.busy_note()
    if busy:
        sys.exit(busy)
    work = tempfile.mkdtemp(prefix="unikop-awgdiag-")
    core.set_root(work)
    proc = None
    try:
        print(tr("Скачиваю sing-box-forkop…"), flush=True)
        print("  ", core.install_core("forkop", log=lambda *_: None))
        print(tr("Поднимаю пространство %s…") % sidecar.NS, flush=True)
        sidecar.ns_up()
        # what `unikop guard` adds in real use: replies from the namespace to the main core
        core.run("iptables", "-w", "-I", "INPUT", "1", *INPUT_RULE)
        route = core.run("ip", "netns", "exec", sidecar.NS, "ip", "route", "show", check=False).stdout.strip()
        print(tr("  маршруты в пространстве: %s") % route.replace("\n", " | "))
        ping = core.run("ip", "netns", "exec", sidecar.NS, "ping", "-c", "2", "-W", "2", "1.1.1.1", check=False)
        print(tr("  ping 1.1.1.1 из пространства: %s") % ("OK" if ping.returncode == 0 else tr("нет ответа")))

        cfg = sidecar.sidecar_config([("test", ep)], log_level="debug")
        os.makedirs(sidecar.run_dir(), exist_ok=True)
        with open(sidecar.config_path(), "w") as f:
            json.dump(cfg, f)
        chk = core.run(core.core_path("forkop"), "check", "-c", sidecar.config_path(), "-D", sidecar.run_dir(), check=False)
        print("  sing-box check: %s" % ("OK" if chk.returncode == 0 else chk.stdout.strip()[-400:]))
        before = fwd_packets()
        proc = subprocess.Popen(["ip", "netns", "exec", sidecar.NS, core.core_path("forkop"), "run",
                                 "-c", sidecar.config_path(), "-D", sidecar.run_dir()],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
        time.sleep(2)
        if real:
            body, err = socks_http("ifconfig.me", timeout=15)
            print(tr("\n== Внешний IP через туннель: %s") % (body if body and len(body) < 64 else (err or body)))
        else:
            body, err = socks_http("1.1.1.1", timeout=5)
            print(tr("\n== SOCKS-запрос: %s") % (err or tr("ответ получен (неожиданно для тестового пира)")))
        time.sleep(1)
        after = fwd_packets()
        alive = proc.poll() is None
        proc.terminate()
        try:
            out = proc.communicate(timeout=5)[0]
        except subprocess.TimeoutExpired:
            proc.kill()
            out = proc.communicate()[0]
        proc = None
        paused = "missing default interface" in out
        handshake = bool(re.search(r"sending handshake initiation", out, re.I))
        received = bool(re.search(r"received handshake response|keypair created", out, re.I))
        print(tr("== Процесс жил всё время: %s") % alive)
        print("== «missing default interface»: %s" % (tr("ДА — пространство не помогло") if paused else tr("нет")))
        print(tr("== рукопожатие отправлено: %s") % handshake)
        print(tr("== ответ сервера получен: %s") % received)
        print(tr("== пакетов через FORWARD (пространство → WAN): %d") % (after - before))
        print(tr("\nЛог (последние строки):"))
        for line in [l for l in out.splitlines() if l.strip()][-25:]:
            print("    " + re.sub(r"\x1b\[[0-9;]*m", "", line)[:200])
    finally:
        if proc is not None:
            proc.kill()
        print(tr("\nУбираю пространство, veth и правила iptables…"), flush=True)
        while core.run("iptables", "-w", "-D", "INPUT", *INPUT_RULE, check=False).returncode == 0:
            pass
        sidecar.ns_down()
        shutil.rmtree(work, ignore_errors=True)
        try:
            os.unlink("/etc/netns/%s/resolv.conf" % sidecar.NS)
            os.rmdir("/etc/netns/%s" % sidecar.NS)
        except OSError:
            pass
        left = core.run("ip", "netns", "list", check=False).stdout or ""
        print(tr("Готово%s.") % ("" if sidecar.NS not in left else tr(" (внимание: пространство осталось)")))


if __name__ == "__main__":
    main()
