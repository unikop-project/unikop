"""Keep device IPs on the way into our entry, so sections can match «Только для устройств».

UniFi masquerades what leaves through a VPN Client interface (wgcltN), so sing-box would see every
device as the tunnel address 10.77.N.2. A nat POSTROUTING exemption, first in the chain and only for
the wgclt interfaces whose peer is our 127.0.0.1:<entry port>, sends packets with the LAN source
instead. Nothing else on the gateway changes: other VPN clients and the WAN keep their NAT.

Replies come back through the same tunnel: sing-box answers to the device address and UniFi's peer
accepts 0.0.0.0/0, so conntrack sees an ordinary routed flow.
"""
import collections

from . import core
from .i18n import tr

CHAIN = "UNIKOP_SRC"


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
        if host in ("127.0.0.1", "[::1]") and port.isdigit() and int(port) in ports:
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


def maint():
    try:
        cfg = core.load_config()
    except core.UnikopError:
        return None
    return apply(bool(cfg["settings"].get("preserve_source_ip")))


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
