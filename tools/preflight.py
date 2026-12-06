#!/usr/bin/env python3
"""Pre-install check on the gateway. Installs nothing and changes no system files.

    cd /tmp && tar -xzf unikop-*.tar.gz && python3 unikop/tools/preflight.py

Everything happens in a temporary folder that is removed at the end:
  1. unit tests on this Python;
  2. the core (sing-box-extended) downloaded, SHA-256 checked, `version` run;
  3. a generated config validated by it (`sing-box check`), AmneziaWG and xhttp included;
  4. (with --all-cores, the alternatives too: upstream sing-box 1.13 started for a few seconds with a
     WireGuard entry on port 51999 — does the UDP port open? — and sing-box-forkop);
  5. UniFi nginx files the panel needs: present? IPv6 on the LAN? (read only)
  6. an existing /data/unikop/config.json (and the last applied one) built by this version and
     checked by sing-box: do the stricter link rules refuse anything you use? (read only)
"""
import io
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)

from unikop import core, wgkeys  # noqa: E402
from unikop.generator import generate  # noqa: E402
from unikop.i18n import set_language, tr  # noqa: E402

set_language(os.environ.get("UNIKOP_LANG") or core.configured_language())

TEST_PORT = 51999
results = []


def report(name, ok, detail=""):
    mark = {True: "OK  ", False: "FAIL", None: "WARN"}[ok]
    results.append((mark, name, detail))
    print("[%s] %s%s" % (mark, name, (" — " + detail) if detail else ""), flush=True)


def section(title):
    print("\n== %s" % title, flush=True)


def run_unit_tests():
    section(tr("1. Тесты"))
    os.environ["UNIKOP_API_LOG"] = ""
    suite = unittest.defaultTestLoader.discover(os.path.join(REPO, "tests"), pattern="test_*.py", top_level_dir=REPO)
    stream = io.StringIO()
    try:
        res = unittest.TextTestRunner(stream=stream, verbosity=1).run(suite)
    finally:
        import tests  # the tests ran sandboxed (no iptables, systemctl, Clash API); the checks below must not
        tests.restore()
    failed = len(res.failures) + len(res.errors)
    report(tr("unit-тесты: %d") % res.testsRun, failed == 0, "" if not failed else tr("%d с ошибками") % failed)
    if failed:
        print(stream.getvalue()[-4000:])


def sample_config(core_name):
    wg_priv = wgkeys.generate_private()
    peer = wgkeys.keypair()[1]
    wg = ("[Interface]\nPrivateKey = %s\nAddress = 10.8.0.2/32\n\n[Peer]\nPublicKey = %s\n"
          "Endpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n") % (wg_priv, peer)
    link = lambda name, l: {"type": "link", "name": name, "link": l}  # noqa: E731
    cfg = {
        "version": 2,
        "core": core_name,
        "entries": [{"id": "main", "port": TEST_PORT}],
        "settings": {"dns_servers": ["https://1.1.1.1/dns-query"], "bootstrap_dns": ["77.88.8.8"],
                     "static_hosts": "192.168.1.20 nas.home", "excluded_devices": ["192.168.1.250"],
                     "disable_quic": True, "bittorrent_direct": True, "dns_detour_section": "a",
                     "lists_via_section": "a", "dns_mode": "singbox"},
        "sections": [
            {"name": "c", "action": "block", "destinations": "keyword:ads", "lists": ["ads"]},
            {"name": "a", "lists": ["ru_blocked_all"], "destinations": "youtube.com\n.io\nfull:api.x.com\n91.108.4.0/22",
             "devices": ["192.168.1.0/24"], "urltest": {"enabled": True},
             "fallback": {"enabled": True, "groups": [{"name": "1", "mode": "only", "include": ["R"]},
                                                      {"name": "2", "mode": "rest", "urltest": True},
                                                      {"name": "3", "mode": "direct"}]},
             "connections": [
                 link("T", "trojan://pw@203.0.113.1:443?sni=example.com#T"),
                 link("R", "vless://00000000-0000-4000-8000-000000000000@203.0.113.2:443?security=reality"
                           "&sni=www.microsoft.com&pbk=" + wgkeys.keypair()[1].rstrip("=").replace("+", "-").replace("/", "_") +
                           "&sid=ab12&fp=chrome&flow=xtls-rprx-vision&type=tcp#R"),
                 link("H", "hysteria2://pw@203.0.113.3:443,20000-30000/?sni=example.com&obfs=salamander&obfs-password=x#H"),
                 link("S", "ss://2022-blake3-aes-128-gcm:QUJDREVGR0hJSktMTU5PUA%3D%3D@203.0.113.4:443#S"),
                 link("U", "tuic://00000000-0000-4000-8000-000000000000:pw@203.0.113.5:443?sni=example.com#U"),
                 link("V", "vless://00000000-0000-4000-8000-000000000000@203.0.113.6:443?security=tls&sni=example.com"
                           "&type=ws&host=example.com&path=%2Fws%3Fed%3D2048#V"),
                 link("G", "trojan://pw@203.0.113.7:443?sni=example.com&type=grpc&serviceName=svc#G"),
                 {"type": "wireguard", "name": "W", "conf": wg}]},
            {"name": "b", "action": "bypass", "ports": "443, 8000-9000", "lists": ["ru_only"]},
            {"name": "d", "all_traffic_devices": ["192.168.1.60"], "connections": [link("T", "trojan://pw@203.0.113.1:443#T")]},
        ],
    }
    if core_name in ("forkop", "extended"):
        awg = wg.replace(wg_priv, wgkeys.generate_private()).replace("Address = 10.8.0.2/32", "Address = 10.8.0.2/32\nJc = 4\nJmin = 10\nJmax = 50\n"
                         "S1 = 20\nS2 = 30\nH1 = 1000-2000\nH2 = 3000\nH3 = 4000\nH4 = 5000")
        cfg["sections"][1]["connections"].append({"type": "wireguard", "name": "A", "conf": awg})
    return cfg


def rule_set_files(rundir):
    """A tiny local source rule-set for every list the sample needs, so `check` sees real files."""
    from unikop.generator import wanted_rule_sets
    from unikop.model import normalize
    files = {}
    for key, _, _, _ in wanted_rule_sets(normalize(sample_config("sing-box"))):
        path = os.path.join(rundir, key + ".json")
        with open(path, "w") as f:
            json.dump({"version": 3, "rules": [{"domain_suffix": ["example.org"]}]}, f)
        files[key] = path
    return files


def keys():
    sp, spub = wgkeys.keypair()
    cp, cpub = wgkeys.keypair()
    return {"main": {"server_private": sp, "server_public": spub, "client_private": cp, "client_public": cpub}}


def check_core(name, work):
    section(tr("2–4. Ядро %s") % core.CORES[name]["title"])
    try:
        version = core.install_core(name, log=lambda *_: None)
        report(tr("скачано, SHA-256 совпал, запускается"), True, version)
    except core.UnikopError as exc:
        report(tr("скачивание/запуск ядра"), False, str(exc))
        return
    binary = core.core_path(name)
    rundir = os.path.join(work, "run-" + name)
    os.makedirs(rundir)

    sb, warnings = generate(sample_config(name), keys(), {}, "secret", os.path.join(rundir, "cache.db"),
                            rule_set_files=rule_set_files(rundir))
    path = os.path.join(rundir, "config.json")
    with open(path, "w") as f:
        json.dump(sb, f)
    p = subprocess.run([binary, "check", "-c", path, "-D", rundir],
                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    report(tr("sing-box check полного конфига (VLESS/REALITY, VLESS/ws, Trojan/grpc, HY2, SS2022, TUIC, WG%s, URLTest, Fallback, списки, DNS через sing-box)")
           % (", AmneziaWG" if name in ("forkop", "extended") else ""), p.returncode == 0, p.stdout.strip()[-600:])
    if name == "extended":
        # 1.14 runs in its own network namespace (made by the service): started here on the gateway itself
        # it would not open the port, which says nothing about how it runs.
        report(tr("WireGuard-вход открывает порт"), None,
               tr("не проверяется здесь: sing-box-extended работает в своём сетевом пространстве, которое создаёт служба"))
        return

    # Live: only the WireGuard entry and direct, no rule-set downloads, a few seconds.
    live = {}
    live["endpoints"] = [e for e in sb["endpoints"] if e["tag"] == "in-main"]
    live["outbounds"] = [{"type": "direct", "tag": "direct"}]
    live["route"] = {"final": "direct"}
    live["log"] = {"level": "error"}
    lpath = os.path.join(rundir, "live.json")
    with open(lpath, "w") as f:
        json.dump(live, f)
    if core.udp_listening(TEST_PORT):
        report(tr("тест порта"), None, tr("порт %d уже занят — пропускаю") % TEST_PORT)
        return
    proc = subprocess.Popen([binary, "run", "-c", lpath, "-D", rundir],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    opened = False
    deadline = time.time() + 6
    while time.time() < deadline and proc.poll() is None:
        if core.udp_listening(TEST_PORT):
            opened = True
            break
        time.sleep(0.3)
    alive = proc.poll() is None
    proc.terminate()
    try:
        out = proc.communicate(timeout=5)[0]
    except subprocess.TimeoutExpired:
        proc.kill()
        out = proc.communicate()[0]
    detail = tr("UDP %d открылся") % TEST_PORT if opened else (
        tr("процесс завершился: ") + out.strip()[-400:] if not alive else tr("процесс работает, но порт не открылся"))
    if name == "forkop" and not opened:
        # Known: 1.14 looks for the default route in table main only, UniFi keeps it in the WAN tables.
        # That is why forkop runs only in its own namespace (AmneziaWG, xhttp), never as the main core.
        report(tr("WireGuard-вход открывает порт"), None,
               detail + tr(" — ожидаемо для 1.14 на ядре UniFi: forkop работает только в своём сетевом "
                           "пространстве для AmneziaWG и xhttp (проверка: tools/diag-awg-netns.py)"))
        return
    report(tr("WireGuard-вход открывает порт"), opened, detail)


def check_existing(work, live=None):
    """The config already on this gateway, built by this version: new link rules must not refuse it.
    Read only: keys and cached subscriptions are read, nothing is written under /data/unikop."""
    live = live or installed_root()
    if not live or not os.path.exists(os.path.join(live, "config.json")):
        return
    section(tr("6. Ваш конфиг на этой версии (только чтение)"))
    print(live)
    binary = next((core.core_path(n) for n in core.CORES if os.access(core.core_path(n), os.X_OK)), core.core_path(core.DEFAULT_CORE))
    rundir = os.path.join(work, "run-existing")
    os.makedirs(rundir, exist_ok=True)
    from unikop.generator import ConfigError, validate_entries
    from unikop.model import ModelError, normalize
    core.set_root(live)
    try:
        for label, path in (("config.json", core.P.config), (tr("последний применённый конфиг"), core.applied_path())):
            if not os.path.exists(path):
                continue
            try:
                cfg = normalize(core.read_json(path, None))
                stored = core.read_json(core.P.keys, {})
                probe = {e["id"]: stored.get(e["id"]) or keys()["main"] for e in validate_entries(cfg)}
                subs = {key: core._cached_links(key) for key, _ in core.section_subscriptions(cfg)}
                sb, warnings = generate(cfg, probe, subs, "x", os.path.join(rundir, "cache.db"))
            except (core.UnikopError, ModelError, ConfigError, OSError, ValueError) as exc:
                report(tr("%s собирается") % label, False, str(exc)[:600])
                continue
            report(tr("%s собирается") % label, None if warnings else True, "; ".join(warnings)[:800])
            if not os.access(binary, os.X_OK):
                continue
            out = os.path.join(rundir, "config.json")
            with open(out, "w") as f:
                json.dump(sb, f)
            p = subprocess.run([binary, "check", "-c", out, "-D", rundir],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
            report(tr("%s: sing-box check") % label, p.returncode == 0, p.stdout.strip()[-600:])
    finally:
        core.set_root(work)


def check_system():
    section(tr("5. Система (только чтение)"))
    report(tr("архитектура arm64"), platform.machine() in ("aarch64", "arm64"), platform.machine())
    report("Python >= 3.7", sys.version_info >= (3, 7), platform.python_version())
    for tool in ("iptables", "systemctl", "nginx", "curl"):
        report(tr("есть %s") % tool, shutil.which(tool) is not None)
    from unikop import system
    inc = system.NGINX_INCLUDES
    report("nginx UniFi: auth.conf", os.path.exists(os.path.join(inc, "auth.conf")), inc)
    defaults = os.path.join(inc, "shared-server-defaults.conf")
    try:
        with open(defaults) as f:
            globbed = "shared-runnable-*.conf" in f.read()
    except OSError:
        globbed = False
    report(tr("nginx UniFi подключает shared-runnable-*.conf"), globbed, defaults)
    report(tr("папка для файла панели"), os.path.isdir(os.path.dirname(system.NGINX_CONF)), os.path.dirname(system.NGINX_CONF))
    try:
        import grp
        grp.getgrnam("nginx")
        report(tr("группа nginx"), True)
    except KeyError:
        report(tr("группа nginx"), None, tr("нет — сокет API будет только для root; если панель даст 502, это оно"))
    st = os.statvfs("/data") if os.path.isdir("/data") else None
    free = st.f_bavail * st.f_frsize // (1024 * 1024) if st else 0
    report(tr("свободно в /data"), free >= 150, tr("%d МБ (нужно ~100)") % free)
    report("/data/on_boot.d", True if os.path.isdir("/data/on_boot.d") else None,
           tr("есть") if os.path.isdir("/data/on_boot.d") else tr("нет — после обновления прошивки нужно `unikop boot`"))
    wg = subprocess.run(["wg", "show", "all", "listen-port"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        universal_newlines=True) if shutil.which("wg") else None
    if wg is not None and wg.returncode == 0 and wg.stdout.strip():
        ports = ", ".join("%s:%s" % tuple(l.split()[:2]) for l in wg.stdout.strip().splitlines() if len(l.split()) >= 2)
        report(tr("WireGuard-интерфейсы UniFi (VPN-сервер, Teleport и др.)"), True, ports)
    from unikop.generator import DNS_PORT
    for port, udp in ((51821, True), (9090, False), (DNS_PORT, True)):
        busy = core.udp_listening(port) if udp else _tcp_busy(port)
        owner = port_owner(port, udp) if busy else None
        if not busy:
            report(tr("порт %d") % port, True, tr("свободен"))
        elif owner in OUR_CORES and installed_root():
            report(tr("порт %d") % port, True,
                   tr("занят ядром текущей установки (%s, %s) — установщик заменит её") % (owner, installed_root()))
        else:
            report(tr("порт %d") % port, False, tr("занят другой программой: %s") % (owner or "?"))
    try:
        v6 = core.ipv6_lan() if shutil.which("ip") else []
    except Exception:
        v6 = []
    report(tr("IPv6 в сетях UniFi"), None if v6 else True,
           tr("включён в %s: туннель только IPv4, IPv6-трафик устройств пойдёт мимо секций и блокировок. "
              "Выключите IPv6 для сетей, направленных в unikop") % ", ".join(v6) if v6 else tr("выключен"))


OUR_CORES = ("sing-box", "core", "sing-box-forkop", "sing-box-extended")
LIVE_ROOTS = ("/data/unikop",)


def installed_root():
    return next((r for r in LIVE_ROOTS if os.path.exists(os.path.join(r, "config.json"))), None)


def port_owner(port, udp):
    """The process name holding a port, from `ss -p`; None when unknown (no ss, a kernel socket)."""
    import re
    if not shutil.which("ss"):
        return None
    p = subprocess.run(["ss", "-H", "-lnp", "-u" if udp else "-t"], stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, universal_newlines=True)
    for line in p.stdout.splitlines():
        fields = line.split()
        if len(fields) > 4 and fields[3].rsplit(":", 1)[-1] == str(port):
            m = re.search(r'users:\(\("([^"]+)"', line)
            return m.group(1) if m else None
    return None


def _tcp_busy(port):
    import socket
    s = socket.socket()
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


def main():
    if os.path.isdir("/data/unikop"):
        print(tr("Внимание: /data/unikop уже есть. Проверка его не трогает."))
    work = tempfile.mkdtemp(prefix="unikop-preflight-")
    core.set_root(work)
    try:
        run_unit_tests()
        core.set_root(work)  # tests switch roots; take ours back
        if "--no-cores" not in sys.argv:
            for name in (("extended", "sing-box", "forkop") if "--all-cores" in sys.argv else ("extended",)):
                check_core(name, work)
        check_system()
        check_existing(work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    fails = [r for r in results if r[0] == "FAIL"]
    warns = [r for r in results if r[0] == "WARN"]
    print(tr("\n== Итог: %d OK, %d предупреждений, %d ошибок") % (len(results) - len(fails) - len(warns), len(warns), len(fails)))
    for mark, name, detail in fails + warns:
        print("  [%s] %s%s" % (mark, name, (" — " + detail) if detail else ""))
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
