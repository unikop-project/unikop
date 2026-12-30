#!/usr/bin/env python3
"""Run `sing-box check` of the pinned cores on configs the generator builds (0.5.0).

    python3 tools/singbox-check.py [--core extended|sing-box|all] [--root DIR]

The unit tests check the generator's output against what we know of sing-box; this asks sing-box
itself. The cores are the gateway's (linux-arm64): downloaded with their SHA-256 checked, exactly as
on the gateway, and run through qemu-aarch64-static on another machine (CI). Each scenario turns on
one feature (TLS fragmentation of «Напрямую», «Блокировать», DNS through sing-box, FakeIP, URLTest,
Fallback, excluded devices, a schedule, ...): a field sing-box does not know fails here, not on a
gateway. 0.8.5: with the official core also the second process, sing-box-forkop: a static binary, qemu runs it.
"""
import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from unikop import core, sidecar  # noqa: E402
from unikop.generator import generate_all, subscription_key  # noqa: E402
from unikop.wgkeys import keypair  # noqa: E402

SS = "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@de.example.com:8388#DE"
HY2 = "hysteria2://secret@hy.example.com:443?sni=hy.example.com#HY"
# 0.5.2: REALITY servers for «REALITY для новых серверов» (the key is a test one, of no server)
_REALITY = "vless://11111111-2222-4333-8444-555555555555@%s:443?security=reality&sni=example.com&sid=0123abcd" \
           "&pbk=VBLTFurPATdgnowsUgJCSRUPVRoNABSz8_is59-Usjs&%s"
REALITY_TCP = _REALITY % ("re.example.com", "type=tcp&flow=xtls-rprx-vision#RE")
# 0.5.4: a server with Xray's TCP mask header-custom (one 00 byte from the server), dialled through the
# mask relay: its outbound's detour is the relay's SOCKS outbound
MASKED_TCP = _REALITY % ("mask.example.com", "type=tcp&flow=xtls-rprx-vision&fm=" + urllib.parse.quote(json.dumps(
    {"tcp": [{"type": "header-custom", "settings": {"clients": [[]], "servers": [[{"type": "hex", "packet": "00"}]]}}]},
    separators=(",", ":"))) + "#MASK")
REALITY_XHTTP = _REALITY % ("rx.example.com", "type=xhttp&path=%2Fx#RX")
# 0.8.5: an xhttp server with a separate download by name
XHTTP_DOWNLOAD = _REALITY % ("203.0.113.8", "type=xhttp&path=%2Fx&alpn=h3%2Ch2&extra=" + urllib.parse.quote(json.dumps(
    {"downloadSettings": {"address": "cdn.example.com", "port": 443, "network": "xhttp", "security": "tls",
                          "tlsSettings": {"serverName": "cdn.example.com", "alpn": ["h3"], "fingerprint": "chrome"},
                          "xhttpSettings": {"path": "/x"}}}), safe="") + "#DOWN")
NOW = time.mktime((2026, 12, 14, 12, 0, 0, 0, 0, -1))  # a weekday at noon: the schedule scenarios


def base():
    """The shipped example: what a new user starts from."""
    with open(os.path.join(ROOT, "examples", "config.example.json"), encoding="utf-8") as f:
        return json.load(f)


def _section(c, action):
    return next(s for s in c["sections"] if s["action"] == action)


def scenarios():
    """(name, config) pairs: the example, then one feature at a time."""
    out = [("example", base())]

    def variant(name, fn):
        c = base()
        fn(c)
        out.append((name, c))

    variant("dpi-record", lambda c: _section(c, "bypass").update(tls_fragment="record"))
    variant("dpi-tcp", lambda c: _section(c, "bypass").update(tls_fragment="tcp"))
    variant("on-failure-block", lambda c: c["settings"].update(on_failure="block"))
    variant("dns-singbox", lambda c: c["settings"].update(dns_mode="singbox", fakeip=False))
    # 0.5.8: the section's own servers resolve with the gateway's resolver (domain_resolver), not dns-main
    variant("dns-section", lambda c: c["settings"].update(dns_mode="singbox", fakeip=False,
                                                           dns_detour_section=_section(c, "connection")["name"]))

    def dns_section_download(c):  # 0.8.5: the way out of a download by name: the core looks for it while it builds the server
        s = _section(c, "connection")
        s["connections"] = s["connections"] + [{"type": "link", "name": "DOWN", "link": XHTTP_DOWNLOAD}]
        c["settings"].update(dns_mode="singbox", fakeip=False, dns_detour_section=s["name"])
    variant("dns-section-download", dns_section_download)
    variant("fakeip", lambda c: c["settings"].update(dns_mode="singbox", fakeip=True, dns_devices=["192.168.0.0/24"]))

    def fallback(c):
        s = _section(c, "connection")
        s["urltest"] = {"enabled": False}
        s["fallback"] = {"enabled": True, "groups": [
            {"name": "NL", "mode": "only", "include": ["NL"]},
            {"name": "Остальные", "mode": "rest", "urltest": True},
            {"name": "Напрямую", "mode": "direct"}]}
    variant("fallback", fallback)

    def fallback_groups(c):  # 0.8.5: an auto-select for each group, named as the owner named it
        s = _section(c, "connection")
        s["connections"] = s["connections"] + [{"type": "link", "name": n, "link": SS} for n in ("A", "B", "C")]
        s["urltest"] = {"enabled": False}
        s["fallback"] = {"enabled": True, "groups": [
            {"name": "А/Б: «свои» #1", "mode": "only", "include": ["B", "A"], "urltest": True},
            {"name": "Остальные", "mode": "rest", "urltest": True, "order": ["C"]}]}
    variant("fallback-groups", fallback_groups)

    def shared(c):  # a server of the config's own list, used by two sections
        c["servers"] = [{"type": "link", "name": "Общий", "link": SS}]
        for s in c["sections"]:
            if s["action"] == "connection":
                s["connections"] = [{"type": "server", "name": "Общий"}] + s["connections"]

    variant("shared-server", shared)

    def shared_wireguard(c):  # 0.8.5: one endpoint, and a group of one for the second section
        c["servers"] = [{"type": "wireguard", "name": "Дом", "conf": "[Interface]\nPrivateKey = %s\nAddress = 10.9.0.2/32\n"
                         "[Peer]\nPublicKey = %s\nEndpoint = 203.0.113.9:51820\nAllowedIPs = 0.0.0.0/0\n" % keypair()}]
        s = _section(c, "connection")
        s.update(connections=[{"type": "server", "name": "Дом"}], urltest={"enabled": False}, fallback={"enabled": False})
        c["sections"].insert(0, dict(s, name="Вторая", destinations="work.example", all_traffic=False, lists=[]))
    variant("shared-wireguard", shared_wireguard)

    # 0.8.5: the DNS of the second process: a DNS server by its address, by its name, at home, and «DNS через секцию»
    def amneziawg(**settings):
        def fn(c):
            c["sections"].insert(0, dict(_section(c, "connection"), name="AWG", destinations="awg.example", all_traffic=False, lists=[],
                                         urltest={"enabled": False}, fallback={"enabled": False}, connections=[
                {"type": "wireguard", "name": "AWG", "conf": "[Interface]\nPrivateKey = %s\nAddress = 10.8.0.2/32\nJc = 4\nJmin = 40\n"
                 "Jmax = 70\nS1 = 15\nS2 = 25\nH1 = 11\nH2 = 22\nH3 = 33\nH4 = 44\n[Peer]\nPublicKey = %s\nEndpoint = 203.0.113.9:51820\n"
                 "AllowedIPs = 0.0.0.0/0\n" % keypair()}]))
            c["settings"].update(dict(dict(dns_mode="singbox", fakeip=True, dns_devices=["192.168.0.0/24"]), **settings))
        return fn
    variant("amneziawg", amneziawg())
    variant("amneziawg-dns-name", amneziawg(dns_servers=["https://dns.example/dns-query"]))
    variant("amneziawg-dns-home", amneziawg(dns_servers=["192.168.0.42"]))
    variant("amneziawg-dns-section", amneziawg(dns_detour_section="AWG"))

    def narrow(c):  # «Только для устройств», ports, a rule set by URL
        s = _section(c, "connection")
        s.update(devices=["192.168.0.20"], ports="443, 50000-65535",
                 rule_sets=[{"url": "https://example.com/list.srs", "with_ips": False}])
    variant("devices-ports-ruleset", narrow)
    variant("quic-off-no-private", lambda c: c["settings"].update(disable_quic=True, private_direct=False))

    # A schedule off now: the sections keep their servers and selectors, with no rule to reach them
    # (on, it is the example itself)
    def schedule_off(c):
        for s in c["sections"]:
            s["schedule"] = {"days": [(time.localtime(NOW).tm_wday + 1) % 7], "from": "09:00", "to": "18:00"}
    variant("schedule-off", schedule_off)

    # 0.7.1: a patch with fields some protocols lack, over a subscription that has Shadowsocks, VLESS and Hysteria2
    def patch(c):
        for own in _section(c, "connection")["connections"]:
            if own["type"] == "subscription":
                own["patch"] = {"multiplex": {"enabled": True}, "packet_encoding": "xudp", "udp_over_tcp": False,
                                "up_mbps": 50, "down_mbps": 100}
    variant("subscription-patch", patch)

    # 0.5.2: «REALITY для новых серверов» on. Extended gets the option (in the outbound, and in the xhttp
    # link its own parser reads); the official sing-box must not get a field it refuses the config for.
    def reality_pq(c):
        s = _section(c, "connection")
        for own in s["connections"]:
            if own["type"] == "subscription":
                own["reality_pq"] = True
        s["connections"] = s["connections"] + [
            {"type": "link", "name": "REALITY", "link": REALITY_TCP, "reality_pq": True},
            {"type": "link", "name": "REALITY xhttp", "link": REALITY_XHTTP, "reality_pq": True}]
    variant("reality-pq", reality_pq)

    # 0.5.3: for some servers of a subscription only: the ones left out are built as without the switch
    def reality_pq_some(c):
        reality_pq(c)
        for own in _section(c, "connection")["connections"]:
            if own["type"] == "subscription":
                own["reality_pq_filter"] = {"mode": "except", "exclude": ["P-RE"]}
    variant("reality-pq-some", reality_pq_some)
    return out


def example_subs():
    """The example's subscription, as if it had been downloaded. 0.5.3: under the key of a shared server —
    the model keeps every server in the shared list, and the section's key found nothing."""
    return {subscription_key("Заблокированное", "Провайдер", True): [
        SS, HY2, REALITY_TCP.replace("#RE", "#P-RE"), REALITY_XHTTP.replace("#RX", "#P-RX"), MASKED_TCP.replace("#MASK", "#P-MASK")]}


def runner():
    """The prefix that runs an arm64 binary here: nothing on arm64, qemu elsewhere."""
    if platform.machine() in ("aarch64", "arm64"):
        return []
    q = shutil.which("qemu-aarch64-static") or shutil.which("qemu-aarch64")
    if not q:
        sys.exit("an arm64 core needs qemu-aarch64-static here (apt install qemu-user-static, or qemu-user)")
    # the official sing-box is linked against glibc: qemu takes the arm64 one from libc6-arm64-cross
    sysroot = "/usr/aarch64-linux-gnu"
    return [q, "-L", sysroot] if os.path.isdir(sysroot) else [q]


def rule_set_files(prefix, binary, cfg, folder):
    """The lists' rule-set files, as the gateway has them: .srs compiled by this core, and the
    FakeIP twins as source. One small rule each: sing-box checks that it can read them."""
    from unikop.generator import DNS_TWIN_TAG, wanted_rule_sets
    files = {}
    for key, _, _, _ in wanted_rule_sets(cfg):
        src = os.path.join(folder, key + ".json")
        with open(src, "w", encoding="utf-8") as f:
            json.dump({"version": 3, "rules": [{"domain_suffix": ["example.org"]}]}, f)
        srs = os.path.join(folder, key + ".srs")
        if not os.path.exists(srs):
            subprocess.run(prefix + [binary, "rule-set", "compile", "-o", srs, src], check=True,
                           stdout=subprocess.DEVNULL)
        files[key] = srs
        files[key + DNS_TWIN_TAG] = src
    return files


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--core", default="all", choices=["all", "extended", "sing-box"])
    ap.add_argument("--root", help="where to keep the downloaded cores (default: a temporary folder)")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.root) if a.root else tempfile.mkdtemp(prefix="unikop-sbcheck-")
    core.set_root(root)
    os.makedirs(core.P.bin, exist_ok=True)
    os.makedirs(core.P.run, exist_ok=True)
    prefix = runner()
    real_run = core.run

    def run(*args, **kw):  # install_core asks the new binary for its version: through qemu too
        if args and str(args[0]).startswith(core.P.bin):
            args = tuple(prefix) + args
        return real_run(*args, **kw)
    core.run = run
    names = ["extended", "sing-box"] if a.core == "all" else [a.core]
    failed = 0
    for name in names:
        binary = core.core_path(name)
        for needed in ("sing-box", "forkop") if name == "sing-box" else (name,):
            if not os.path.exists(core.core_path(needed)):
                core.install_core(needed)
        ver = subprocess.run(prefix + [binary, "version"], stdout=subprocess.PIPE, universal_newlines=True).stdout.split("\n")[0]
        print("== %s: %s" % (name, ver))
        keys = {}
        for e in base()["entries"]:
            sp, spub = keypair()
            cp, cpub = keypair()
            keys[e["id"]] = {"server_private": sp, "server_public": spub, "client_private": cp, "client_public": cpub}
        subs = example_subs()
        for title, cfg in scenarios():
            cfg["core"] = name
            folder = os.path.join(core.P.run, "lists-" + name)
            os.makedirs(folder, exist_ok=True)
            files = rule_set_files(prefix, binary, cfg, folder)
            # 0.8.5: as on a gateway: UniFi's client is known, and so are the devices («Сохранять IP устройств»)
            sb, _, items = generate_all(cfg, keys, subs, "secret", os.path.join(core.P.run, "cache.db"),
                                        rule_set_files=files, now=NOW, listed=["192.168.0.20", "192.168.0.21"],
                                        client_ports={e["port"]: 40404 for e in cfg["entries"]})
            checks = [(title, binary, sb)]
            if items:
                checks.append((title + "-second", core.core_path("forkop"), sidecar.sidecar_config(items, "warn", cfg["settings"])))
            for what, by, built in checks:
                path = os.path.join(core.P.run, "check-%s-%s.json" % (name, what))
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(built, f, ensure_ascii=False, indent=1)
                p = subprocess.run(prefix + [by, "check", "-c", path, "-D", core.P.run], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, universal_newlines=True, timeout=120)
                ok = p.returncode == 0
                failed += not ok
                print("  %s %s%s" % ("ok  " if ok else "FAIL", what, "" if ok else "\n    " + p.stdout.strip().replace("\n", "\n    ")))
    if not a.root:
        shutil.rmtree(root, ignore_errors=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
