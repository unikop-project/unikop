#!/usr/bin/env python3
"""Targeted diagnostic of sing-box-forkop on this gateway. Installs nothing.

    python3 unikop/tools/diag-forkop.py

A. WireGuard *inbound* (listen_port): which UDP sockets does the process really open, and
   what does its debug log say? (preflight saw the port stay closed)
B. AmneziaWG *outbound* behind a local SOCKS inbound: does the endpoint start and send
   handshake packets when traffic goes through it? This is the sidecar plan: upstream
   sing-box keeps the UniFi side, forkop only carries AmneziaWG.

The AWG peer is 203.0.113.10 (TEST-NET, nobody answers): we only check that packets leave.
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

from unikop import core, wgkeys  # noqa: E402
from unikop.i18n import set_language, tr  # noqa: E402

set_language(os.environ.get("UNIKOP_LANG") or core.configured_language())

IN_PORT = 51998
SOCKS_PORT = 52080


def proc_udp_sockets(pid):
    """UDP ports bound by pid, from /proc/<pid>/fd -> socket inodes -> /proc/net/udp*."""
    inodes = set()
    try:
        for fd in os.listdir("/proc/%d/fd" % pid):
            try:
                link = os.readlink("/proc/%d/fd/%s" % (pid, fd))
            except OSError:
                continue
            m = re.match(r"socket:\[(\d+)\]", link)
            if m:
                inodes.add(m.group(1))
    except OSError:
        return []
    found = []
    for path in ("/proc/net/udp", "/proc/net/udp6"):
        try:
            with open(path) as f:
                next(f)
                for line in f:
                    parts = line.split()
                    if len(parts) > 9 and parts[9] in inodes:
                        addr, port = parts[1].rsplit(":", 1)
                        found.append("%s %s:%d" % (os.path.basename(path), addr, int(port, 16)))
        except OSError:
            pass
    return found


def run_for(binary, cfg, workdir, seconds, during=None):
    path = os.path.join(workdir, "c.json")
    with open(path, "w") as f:
        json.dump(cfg, f)
    check = subprocess.run([binary, "check", "-c", path, "-D", workdir],
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    if check.returncode != 0:
        return None, "check: " + check.stdout.strip()[-800:], []
    proc = subprocess.Popen([binary, "run", "-c", path, "-D", workdir],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    time.sleep(1.5)
    extra = during() if during and proc.poll() is None else None
    time.sleep(max(0.0, seconds - 1.5))
    sockets = proc_udp_sockets(proc.pid) if proc.poll() is None else []
    alive = proc.poll() is None
    proc.terminate()
    try:
        out = proc.communicate(timeout=5)[0]
    except subprocess.TimeoutExpired:
        proc.kill()
        out = proc.communicate()[0]
    return {"alive": alive, "sockets": sockets, "extra": extra}, out, sockets


def socks_probe():
    """SOCKS5 CONNECT to 1.1.1.1:80 through the forkop sidecar and send a tiny HTTP request."""
    s = socket.create_connection(("127.0.0.1", SOCKS_PORT), timeout=4)
    try:
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            return tr("SOCKS: отказ в приветствии")
        s.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("1.1.1.1") + struct.pack(">H", 80))
        rep = s.recv(10)
        s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        try:
            s.recv(64)
        except socket.timeout:
            pass
        return tr("SOCKS ответ: %s") % (rep[:2].hex() if rep else tr("пусто"))
    except OSError as exc:
        return "SOCKS: %s" % exc
    finally:
        s.close()


def tail(text, n=40):
    lines = [l for l in text.splitlines() if l.strip()]
    return "\n".join("    " + l[:220] for l in lines[-n:])


def main():
    work = tempfile.mkdtemp(prefix="unikop-diag-")
    core.set_root(work)
    try:
        print(tr("Скачиваю sing-box-forkop…"), flush=True)
        print("  ", core.install_core("forkop", log=lambda *_: None))
        binary = core.core_path("forkop")
        print(tr("ядро Linux:"), os.uname().release)

        # A. inbound
        sp, spub = wgkeys.keypair()
        cpub = wgkeys.keypair()[1]
        inbound = {
            "log": {"level": "debug", "timestamp": False},
            "endpoints": [{"type": "wireguard", "tag": "in", "system": False, "mtu": 1340,
                           "address": ["10.77.9.1/32"], "private_key": sp, "listen_port": IN_PORT,
                           "peers": [{"public_key": cpub, "allowed_ips": ["0.0.0.0/0"]}]}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"},
        }
        print(tr("\n== A. WireGuard-вход на порту %d (6 с, debug)") % IN_PORT, flush=True)
        res, out, sockets = run_for(binary, inbound, work, 6)
        if res is None:
            print(tr("  конфиг отклонён:"), out)
        else:
            print(tr("  процесс жив: %s") % res["alive"])
            print(tr("  UDP-сокеты процесса: %s") % (", ".join(sockets) or tr("нет")))
            print(tr("  порт %d открыт: %s") % (IN_PORT, core.udp_listening(IN_PORT) or any(":%d" % IN_PORT in s for s in sockets)))
            print(tr("  лог:\n") + tail(out))

        # B. AWG outbound behind SOCKS
        cpriv = wgkeys.generate_private()
        speer = wgkeys.keypair()[1]
        sidecar = {
            "log": {"level": "debug", "timestamp": False},
            "inbounds": [{"type": "mixed", "tag": "socks", "listen": "127.0.0.1", "listen_port": SOCKS_PORT}],
            "endpoints": [{"type": "amneziawg", "tag": "awg", "system": False, "mtu": 1280,
                           "address": ["10.9.0.2/32"], "private_key": cpriv,
                           "peers": [{"address": "203.0.113.10", "port": 51820, "public_key": speer,
                                      "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": 25}],
                           "amnezia": {"jc": 4, "jmin": 10, "jmax": 50, "s1": 20, "s2": 30,
                                       "h1": "1000-2000", "h2": 3000, "h3": 4000, "h4": 5000}}],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "awg"},
        }
        print(tr("\n== B. AmneziaWG-выход за SOCKS 127.0.0.1:%d (8 с, debug)") % SOCKS_PORT, flush=True)
        res, out, sockets = run_for(binary, sidecar, work, 8, during=socks_probe)
        if res is None:
            print(tr("  конфиг отклонён:"), out)
        else:
            print(tr("  процесс жив: %s") % res["alive"])
            print("  %s" % res["extra"])
            print(tr("  UDP-сокеты процесса: %s") % (", ".join(sockets) or tr("нет")))
            handshake = bool(re.search(r"handshake initiation|sending handshake", out, re.I))
            print(tr("  отправлял рукопожатие AWG: %s") % handshake)
            print(tr("  лог:\n") + tail(out))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    print(tr("\nГотово. Пришлите весь вывод."))


if __name__ == "__main__":
    main()
