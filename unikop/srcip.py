"""Keep device IPs on the way into our entry, so sections can match «Только для устройств».

UniFi masquerades what leaves through a VPN Client interface (wgcltN), so sing-box would see every
device as the tunnel address 10.77.N.2. A nat POSTROUTING exemption, first in the chain and only for
the wgclt interfaces whose peer is our 127.0.0.1:<entry port>, sends packets with the LAN source
instead. Nothing else on the gateway changes: other VPN clients and the WAN keep their NAT.

Replies come back through the same tunnel: sing-box answers to the device address and UniFi's peer
accepts 0.0.0.0/0, so conntrack sees an ordinary routed flow.
"""
import collections
import os
import time

from . import core
from .i18n import tr

CHAIN = "UNIKOP_SRC"
# Where UniFi's peer may point at our entry. 169.254.77.2 is the core in its namespace: UniFi dials
# 127.0.0.1, but when conntrack is flushed (a WAN change, re-provisioning) the core's next packet comes
# back un-NATed from 169.254.77.2 and WireGuard moves the peer there; the tunnel works the same.
OUR_HOSTS = ("127.0.0.1", "[::1]", "169.254.77.2")


def run(*args, check=True):
    return core.run(*args, check=check)


def entry_interfaces(ports=None):
    """{interface: port} for UniFi WireGuard interfaces whose peer endpoint is one of our entries."""
    ports = set(ports if ports is not None else core.entry_ports())
    out = {}
    p = run("wg", "show", "all", "endpoints", check=False)
    if p.returncode != 0:
        return out
    for line in (p.stdout or "").splitlines():
        fields = line.split()
        if len(fields) < 3 or not fields[0].startswith("wgclt"):
            continue
        host, _, port = fields[2].rpartition(":")
        # 0.4.6: the moved peer was not ours: «Нет VPN Client» and every device as 10.77.N.2
        if host in OUR_HOSTS and port.isdigit() and int(port) in ports:
            out[fields[0]] = int(port)
    return out


def _rules():
    listed = run("iptables", "-w", "-t", "nat", "-S", CHAIN, check=False)
    if listed.returncode != 0:
        return None
    return [l.strip() for l in listed.stdout.splitlines() if l.startswith("-A %s " % CHAIN)]


def wanted_rules(ifaces):
    return ["-A %s -o %s -j ACCEPT" % (CHAIN, i) for i in sorted(ifaces)]


def apply(enabled, ifaces=None):
    """Make the exemption match the setting. Returns a note when something changed, else None."""
    from .sidecar import _ensure_first_jump
    if not enabled:
        return remove()
    ifaces = entry_interfaces() if ifaces is None else ifaces
    current = _rules()
    want = wanted_rules(ifaces)
    note = None
    if current is None:
        run("iptables", "-w", "-t", "nat", "-N", CHAIN)
        current = []
    if current != want:
        run("iptables", "-w", "-t", "nat", "-F", CHAIN)
        for i in sorted(ifaces):
            run("iptables", "-w", "-t", "nat", "-A", CHAIN, "-o", i, "-j", "ACCEPT")
        note = (tr("IP устройств сохраняются для %s") % ", ".join(sorted(ifaces))) if ifaces else None
    before = run("iptables", "-w", "-t", "nat", "-S", "POSTROUTING").stdout
    _ensure_first_jump("nat", "POSTROUTING", CHAIN)
    if note is None and run("iptables", "-w", "-t", "nat", "-S", "POSTROUTING").stdout != before:
        note = tr("исключение из NAT для точек входа восстановлено")
    return note


def remove():
    if _rules() is None:
        return None
    for _ in range(4):
        if run("iptables", "-w", "-t", "nat", "-D", "POSTROUTING", "-j", CHAIN, check=False).returncode != 0:
            break
    run("iptables", "-w", "-t", "nat", "-F", CHAIN, check=False)
    run("iptables", "-w", "-t", "nat", "-X", CHAIN, check=False)
    return tr("исключение из NAT снято")


def _hold_path():
    return os.path.join(core.P.run, "srcip-check")


def hold(seconds):
    """0.7.1: a check has the exemption on while the setting is off: the timer, another process, leaves it
    alone until then. It took it away in the middle, and the check said «включать бесполезно». With an
    end, so what a killed check left behind is still taken away."""
    try:
        os.makedirs(core.P.run, mode=0o700, exist_ok=True)
        core.write_atomic(_hold_path(), str(int(time.time() + seconds) + 10))
    except OSError:
        pass  # no room for the mark: the check goes on as it did before


def release():
    try:
        os.unlink(_hold_path())
    except OSError:
        pass


def _held():
    try:
        with open(_hold_path()) as f:
            return time.time() < int(f.read())
    except (OSError, ValueError):
        return False


def maint():
    try:
        cfg = core.load_config()
    except core.UnikopError:
        return None
    on = bool(cfg["settings"].get("preserve_source_ip"))
    return None if not on and _held() else apply(on)


def observed_sources(connections):
    """Count source addresses of live connections that came in through our entries."""
    seen = collections.Counter()
    for c in connections or []:
        meta = c.get("metadata", {})
        if str(meta.get("type", "")).startswith("wireguard") or str(meta.get("inboundName", "")).startswith("in-"):
            seen[meta.get("sourceIP", "")] += 1
    return seen


def verdict(sources):
    """What the counted sources say: 'preserved' | 'masqueraded' | 'no-traffic'."""
    if not sources:
        return "no-traffic"
    tunnel = [s for s in sources if s.startswith("10.77.")]
    return "masqueraded" if len(tunnel) == len(sources) else "preserved"


_checking = __import__("threading").Lock()


def check(wait=20, clash=None, sleep=None, clock=None):
    """The panel's «Проверить и включить»: the exemption on for `wait` seconds (it goes back off unless
    the setting is on), the sources of new connections through our entries counted meanwhile.
    {"verdict": "preserved" | "masqueraded" | "no-traffic" | "no-entry", "sources": [[ip, n], …]}"""
    clash = clash or core.clash
    sleep, clock = sleep or time.sleep, clock or time.time
    if not _checking.acquire(blocking=False):
        raise core.UnikopError(tr("проверка уже идёт — дождитесь её итога"))
    try:
        on = bool(core.load_config()["settings"].get("preserve_source_ip"))
        ifaces = entry_interfaces()
        if not ifaces:
            return {"verdict": "no-entry", "sources": []}
        wait = max(5, min(int(wait), 60))
        hold(wait)
        apply(True, ifaces)
        seen = collections.Counter()
        try:
            deadline = clock() + wait
            while clock() < deadline:
                for k, v in observed_sources(clash("/connections").get("connections")).items():
                    seen[k] = max(seen[k], v)
                sleep(2)
        finally:
            if not on:
                apply(False)
            release()
        return {"verdict": verdict(seen), "sources": [list(x) for x in seen.most_common(10)]}
    finally:
        _checking.release()
