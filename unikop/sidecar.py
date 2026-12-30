"""Sidecar for what only sing-box-forkop can run — AmneziaWG and xhttp — in its own network namespace.

Why: sing-box 1.14 (the only core with AmneziaWG) looks for the default route in table main;
UniFi keeps it in per-WAN tables and checks main first (pref 32000), so adding one there would
reroute the gateway. Inside a namespace the core gets a main table with a default route of its
own and never pauses. Verified cause on a UDM-SE (UniFi OS 6.0.19): "missing default interface".

    root ns: sing-box 1.13 (UniFi side, sections)  --socks-->  169.254.77.2:52080+i
    ns unikop-awg: sing-box-forkop, one mixed inbound per AmneziaWG connection -> its endpoint
    ns default route -> 169.254.77.1 (veth) -> UniFi routing -> WAN, MASQUERADE

The root side needs: FORWARD accept for the veth, MASQUERADE for the namespace address. UniFi
rewrites its iptables on provisioning, so the maintenance timer re-asserts both chains.

The same namespace also carries the main core itself when that is sing-box-extended (1.14, with
AmneziaWG and xhttp built in): then there is no sidecar, and the gateway reaches the core through NAT
(see main_firewall):

    UniFi VPN Client -> udp 127.0.0.1:<entry> --DNAT--> 169.254.77.2:<entry>  (SNAT 169.254.77.1,
                                                         route_localnet on the veth)
    devices' DNS :53 --DNAT--> 169.254.77.2:5399;  the core's own "local" DNS -> 169.254.77.1:53
                                                    --DNAT--> the API's relay on 127.0.0.1:5398
                                                    --> the gateway's resolver on 127.0.0.1:53
    servers with Xray's TCP mask (0.5.4) -> socks 169.254.77.1:5397 --DNAT--> the API's mask relay
                                                    on 127.0.0.1:5397 (maskrelay.py) --> the server
    Clash API and the lists proxy: 169.254.77.2, from the gateway only (FORWARD drops the LAN)
"""
import ipaddress
import os
import re
import shutil
import time

from . import core, dnsrelay, maskrelay
from .core import UnikopError
from .generator import DNS_PORT, dns_server, route_resolver
from .i18n import tr

NS = "unikop-awg"
VETH_ROOT, VETH_NS = "unikop-awg0", "unikop-awg1"
ROOT_IP, NS_IP, PREFIX = "169.254.77.1", "169.254.77.2", 30
BASE_PORT = 52080
FWD_CHAIN, NAT_CHAIN = "UNIKOP_AWG_FWD", "UNIKOP_AWG_NAT"
# The main core in the namespace (sing-box-extended): the gateway's way in, and the core's way to its resolver
OUT_CHAIN, RESOLVER_CHAIN = "UNIKOP_NS_OUT", "UNIKOP_NS_DNS"
RESOLV_CONF = os.environ.get("UNIKOP_RESOLV_CONF", "/etc/resolv.conf")
SERVICE = core.SERVICE + "-awg"
DNS = os.environ.get("UNIKOP_AWG_DNS", "1.1.1.1")


def run(*args, check=True, timeout=None):
    return core.run(*args, check=check, timeout=timeout) if timeout else core.run(*args, check=check)


def run_dir():
    return os.path.join(core.P.run, "awg")


def config_path():
    return os.path.join(run_dir(), "config.json")


# ---------------------------------------------------------------- config

def socks_outbound(tag, index):
    return {"type": "socks", "tag": tag, "server": NS_IP, "server_port": BASE_PORT + index, "version": "5"}


def _leads_to(endpoint, host, dns_section):
    """Is the DNS server reached through this tunnel? A name is taken for a public server; a private address is one
    behind «DNS через секцию», so only behind the servers of that section."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True
    return (dns_section or ip.is_global) and \
        any(ipaddress.ip_interface(a).version == ip.version for a in endpoint.get("address") or []) and \
        any(ip in ipaddress.ip_network(n) for p in endpoint.get("peers") or [] for n in p.get("allowed_ips") or [])


def _signature(value):
    """0.8.5: I1–I5 as sing-box-forkop takes them. It dies as it starts, with every AmneziaWG and xhttp server, on the counter
    <c> and on a length outside 0…65535; its `check` says nothing. These packets are decoys: four random bytes do for a counter."""
    def tag(m):
        words = m.group(1).split()
        if words[:1] == ["c"]:
            return "<r 4>"
        if words[:1] and words[0] in ("r", "rc", "rd", "dz") and len(words) > 1 and not 0 <= int(words[1]) <= 65535:
            return "<%s %d>" % (words[0], 0 if int(words[1]) < 0 else 65535)
        return m.group(0)
    return re.sub(r"<([^>]*)>", tag, value)


def sidecar_config(items, log_level="warn", settings=None, refused=()):
    """items: [(tag, kind, payload)] in the port order the main config used.

    kind "awg": payload is an AmneziaWG endpoint. kind "link": payload is a share link only
    sing-box-forkop can dial (xhttp); it goes in as a "parser" outbound, so the core's own link
    parser reads every xhttp parameter — the same way Forkop adds links pasted by hand.
    Two-element (tag, endpoint) items are AmneziaWG, for older callers.
    settings: 0.8.5, those of config.json, for the DNS of the names dialled here.
    refused: 0.8.5, the numbers of the items the core does not take: their ports answer with a refusal.
    """
    inbounds, endpoints, outbounds, rules = [], [], [{"type": "direct", "tag": "direct"}], []
    # 0.8.5: a site dialled by its name (FakeIP) resolves here for AmneziaWG, as WireGuard carries addresses only, and
    # the provider read every such name in plain DNS, past the DNS server of the settings. The names of the servers
    # themselves stay with DNS: asked through a section, they would wait for one another.
    dns = {"servers": [{"type": "udp", "tag": "dns", "server": DNS}], "final": "dns"}
    settings, dns_rules, last = settings or {}, [], {}
    main, via = next((x for x in settings.get("dns_servers") or [] if str(x).strip()), ""), settings.get("dns_detour_section")
    if route_resolver(settings, "") != "dns-main":
        main = ""
    for i, item in enumerate(items):
        if len(item) == 2:
            item = (item[0], "awg", item[1])
        tag, kind, payload = item
        itag = "socks-%d" % i
        inbounds.append({"type": "mixed", "tag": itag, "listen": NS_IP, "listen_port": BASE_PORT + i})
        if i in refused:
            rules.append({"inbound": [itag], "action": "reject"})
            continue
        if kind == "awg":
            e = dict(payload)
            e["tag"] = "awg-%d" % i
            if e.get("amnezia"):
                e["amnezia"] = {k: _signature(v) if k in ("i1", "i2", "i3", "i4", "i5") and isinstance(v, str) else v for k, v in e["amnezia"].items()}
            endpoints.append(e)
            target = e["tag"]
            ways = ["main"] if main else []
            own = dns_server(main, "dns-%d" % i, "dns", target) if main else None
            if own and _leads_to(e, own["server"], via and tag.startswith(via + "/")):
                if "domain_resolver" in own and _leads_to(e, DNS, False):
                    # its own name too: asked outside the tunnel it hung for 10 s where the provider blocks plain DNS
                    own["domain_resolver"] = "name-%d" % i
                    dns["servers"].append({"type": "udp", "tag": "name-%d" % i, "server": DNS, "detour": target})
                dns["servers"].append(own)
                # 0.8.5: each server asks through itself, and without «DNS через секцию» in the other way when that fails.
                # The main core's DNS alone took servers that work for dead ones: the provider blocks the DNS server; 0.8.0
                # is back («Вернуть»), and its guard keeps this process out; a dead server in the DNS section. The
                # tunnel alone does too: the DNS server may not answer where it leads, or be the provider's own.
                # One given by name comes second: that name is asked first, in plain DNS, which the server may not let out.
                ways = [own["tag"]] if via else ["main", own["tag"]] if "domain_resolver" in own else [own["tag"], "main"]
            if len(ways) > 1:
                dns_rules += [{"inbound": [itag], "action": "evaluate", "server": ways[0], "timeout": "2s"},
                              {"inbound": [itag], "match_response": True, "response_rcode": "NOERROR", "action": "respond"}]
            if ways:
                last.setdefault(ways[-1], []).append(itag)
        else:
            target = "link-%d" % i
            outbounds.append({"type": "parser", "tag": target, "link": payload})
        rules.append({"inbound": [itag], "action": "route", "outbound": target})
    # Only the SOCKS bridges route (an AmneziaWG endpoint is an inbound too: its peer must not get out
    # through here), and only to public addresses: private ones go direct in the main core already.
    rules[:0] = [{"inbound": ["socks-%d" % i for i in range(len(items))], "invert": True, "action": "reject"},
                 {"ip_is_private": True, "action": "reject"}]
    dns_rules += [{"inbound": tags, "action": "route", "server": way} for way, tags in sorted(last.items())]
    if any(r.get("server") == "main" for r in dns_rules):
        # 0.8.5: the main core's DNS (dns-in) reaches what this namespace does not: a server at home or on the gateway
        dns["servers"].append({"type": "udp", "tag": "main", "server": ROOT_IP, "server_port": DNS_PORT})
    if dns_rules:
        dns["rules"] = dns_rules
    return {
        "log": {"level": log_level, "timestamp": True},
        "dns": dns,
        "inbounds": inbounds,
        "endpoints": endpoints,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "direct", "default_domain_resolver": "dns"},
    }


# ---------------------------------------------------------------- namespace and firewall

def _exists_ns():
    out = run("ip", "netns", "list", check=False).stdout or ""
    return any(line.split()[0] == NS for line in out.splitlines() if line.strip())


def _ns_usable():
    """A namespace `ip netns list` shows may be only an empty file in /run/netns: one made by a process
    with its own mount namespace (the panel API runs with ProtectHome=) is a bind mount that process
    alone sees. Everyone else then fails to enter it and to move a link into it ("Invalid argument")."""
    return run("ip", "netns", "exec", NS, "true", check=False).returncode == 0


def private_mounts():
    """True in a process with a mount namespace of its own: a netns made or removed here would not be
    the one the rest of the system sees."""
    try:
        return os.readlink("/proc/self/ns/mnt") != os.readlink("/proc/1/ns/mnt")
    except OSError:
        return False


def _on_host(action):
    """Run `awg-netns <action>` as a transient unit of PID 1: in the system's own mount namespace."""
    run("systemd-run", "--wait", "--pipe", "--quiet", "--collect", core.P.app_bin, "awg-netns", action, timeout=60)


def _link_exists(name, ns=None):
    args = (["ip", "netns", "exec", ns] if ns else []) + ["ip", "link", "show", name]
    return run(*args, check=False).returncode == 0


def ns_exec(*args, check=True):
    return run("ip", "netns", "exec", NS, *args, check=check)


def _subnet_taken():
    """Another interface already in 169.254.77.0/30? Then do not touch anything."""
    out = run("ip", "-4", "-o", "addr", "show", check=False).stdout or ""
    for line in out.splitlines():
        parts = line.split()
        if len(parts) > 3 and parts[1].rstrip(":").split("@")[0] != VETH_ROOT:
            addr = parts[3].split("/")[0]
            if addr.startswith("169.254.77.") and int(addr.rsplit(".", 1)[1]) < 4:
                return parts[1]
    return None


def root_resolvers(path=None):
    """The gateway's resolvers as the namespace sees them: ([nameserver lines], loopback target or None).
    A resolver on 127.0.0.x (UniFi's dnsmasq: DHCP hostnames, local zones) is not reachable from the
    namespace, so it becomes 169.254.77.1, which main_firewall forwards to it."""
    servers, target = [], None
    try:
        with open(path or RESOLV_CONF) as f:
            for line in f:
                parts = line.split()
                if len(parts) < 2 or parts[0] != "nameserver":
                    continue
                addr = parts[1]
                if addr.startswith("127."):
                    if target is None:
                        target = addr
                        servers.append(ROOT_IP)
                elif ":" not in addr and addr not in servers:  # the namespace has no IPv6
                    servers.append(addr)
    except OSError:
        pass
    return (servers or [DNS]), target


def ns_resolv_text(main):
    """The main core resolves its servers' names (and direct traffic) with these. The gateway's own
    resolver comes first; a public one always follows, so a resolver the namespace cannot reach
    (refused, filtered) does not leave the core unable to find even its proxy servers. At most three:
    the resolver library reads no more."""
    if not main:
        return "nameserver %s\n" % DNS
    servers = root_resolvers()[0]
    if DNS not in servers:
        servers = servers[:2] + [DNS]
    return "".join("nameserver %s\n" % a for a in servers)


def ns_up(main=None):
    """Idempotent: namespace, veth, addresses, default route, resolv.conf, firewall.
    main: the main core runs in the namespace (sing-box-extended); None: as the selected core says."""
    if private_mounts():
        return _on_host("up")
    if main is None:
        main = core.ns_core()
    taken = _subnet_taken()
    if taken:
        raise UnikopError(tr("подсеть 169.254.77.0/30 уже занята интерфейсом %s — пространство AmneziaWG не поднято") % taken)
    if _exists_ns() and not _ns_usable():
        run("ip", "netns", "del", NS, check=False)  # an empty file left from another mount namespace
    if not _exists_ns():
        run("ip", "netns", "add", NS)
    if _link_exists(VETH_ROOT) and not _link_exists(VETH_NS, NS):
        # Half-built by an earlier run (the move into the namespace failed): start the pair over.
        run("ip", "link", "del", VETH_ROOT, check=False)
    if not _link_exists(VETH_ROOT):
        if _link_exists(VETH_NS, NS):
            ns_exec("ip", "link", "del", VETH_NS, check=False)
        run("ip", "link", "add", VETH_ROOT, "type", "veth", "peer", "name", VETH_NS)
        run("ip", "link", "set", VETH_NS, "netns", NS)
    run("ip", "addr", "replace", "%s/%d" % (ROOT_IP, PREFIX), "dev", VETH_ROOT)
    run("ip", "link", "set", VETH_ROOT, "up")
    ns_exec("ip", "addr", "replace", "%s/%d" % (NS_IP, PREFIX), "dev", VETH_NS)
    ns_exec("ip", "link", "set", "lo", "up")
    ns_exec("ip", "link", "set", VETH_NS, "up")
    ns_exec("ip", "route", "replace", "default", "via", ROOT_IP, "dev", VETH_NS)
    # The gateway's own traffic to 127.0.0.1:<entry> is NATed onto the veth when the main core runs in
    # the namespace: the kernel routes a loopback source or destination there only with route_localnet.
    # The sidecar needs none of that, so it is off again after a switch back.
    set_route_localnet(main)
    write_ns_resolv(main)
    firewall()


NS_RESOLV = "/etc/netns/%s/resolv.conf" % NS


def _gateway_has_resolvers():
    try:
        with open(RESOLV_CONF) as f:
            return any(line.split()[:1] == ["nameserver"] for line in f)
    except OSError:
        return False


def write_ns_resolv(main):
    """Writes the namespace's resolv.conf if it differs; True when it changed. A file that exists is
    rewritten in place: `ip netns exec` bind-mounts it into the running core, which would keep reading
    the old inode of an atomic rename until a restart."""
    text = ns_resolv_text(main)
    try:
        with open(NS_RESOLV, "r+") as f:
            if f.read() == text:
                return False
            f.seek(0)
            f.write(text)
            f.truncate()
        return True
    except FileNotFoundError:
        pass
    except OSError:
        return False
    try:
        core.write_atomic(NS_RESOLV, text, 0o644)
    except OSError:
        return False  # the sidecar uses its own DNS server anyway; the main core then has 1.1.1.1 only
    return True


# Our own chains in shared parents. Their rules never overlap, so their order among themselves does
# not matter: each only has to come before UniFi's rules. Without this, srcip and the sidecar would
# keep moving each other out of first place and logging a "restore" every time.
OUR_CHAINS = ("UNIKOP_GUARD", "UNIKOP_SRC", "UNIKOP_DNS", FWD_CHAIN, NAT_CHAIN, OUT_CHAIN, RESOLVER_CHAIN)


def _ensure_first_jump(table, parent, chain):
    core.ensure_first_jump("iptables", table, parent, chain, OUR_CHAINS, runner=run)


def firewall():
    """Forwarding for the namespace and NAT out of the gateway; our chains, first in line."""
    run("iptables", "-w", "-N", FWD_CHAIN, check=False)
    run("iptables", "-w", "-F", FWD_CHAIN)
    run("iptables", "-w", "-A", FWD_CHAIN, "-i", VETH_ROOT, "-s", "%s/32" % NS_IP, "-j", "ACCEPT")
    run("iptables", "-w", "-A", FWD_CHAIN, "-o", VETH_ROOT, "-m", "conntrack", "--ctstate",
        "RELATED,ESTABLISHED", "-j", "ACCEPT")
    # Our own DNAT into the namespace (devices' DNS to the main core there): nothing else is let in.
    run("iptables", "-w", "-A", FWD_CHAIN, "-o", VETH_ROOT, "-d", "%s/32" % NS_IP, "-m", "conntrack", "--ctstate",
        "DNAT", "-j", "ACCEPT")
    # The namespace's SOCKS inbounds have no auth. The main core reaches them from the gateway itself
    # (OUTPUT, not FORWARD); nothing routed from the LAN may open a connection to them.
    run("iptables", "-w", "-A", FWD_CHAIN, "-o", VETH_ROOT, "-j", "DROP")
    _ensure_first_jump("filter", "FORWARD", FWD_CHAIN)
    run("iptables", "-w", "-t", "nat", "-N", NAT_CHAIN, check=False)
    run("iptables", "-w", "-t", "nat", "-F", NAT_CHAIN)
    run("iptables", "-w", "-t", "nat", "-A", NAT_CHAIN, "-s", "%s/32" % NS_IP, "!", "-o", VETH_ROOT,
        "-j", "MASQUERADE")
    # The gateway's 127.0.0.1 -> namespace (main_firewall's DNAT): the namespace answers to the veth.
    run("iptables", "-w", "-t", "nat", "-A", NAT_CHAIN, "-s", "127.0.0.0/8", "-o", VETH_ROOT,
        "-j", "SNAT", "--to-source", ROOT_IP)
    _ensure_first_jump("nat", "POSTROUTING", NAT_CHAIN)


def firewall_present():
    """Our jumps are there and nothing of UniFi's comes before them."""
    def first(table, parent, chain):
        p = run("iptables", "-w", "-t", table, "-S", parent, check=False)
        ours = {"-A %s -j %s" % (parent, c) for c in OUR_CHAINS}
        for line in (p.stdout or "").splitlines():
            line = line.strip()
            if not line.startswith("-A "):
                continue
            if line == "-A %s -j %s" % (parent, chain):
                return True
            if line not in ours:
                return False
        return False
    return first("filter", "FORWARD", FWD_CHAIN) and first("nat", "POSTROUTING", NAT_CHAIN)


def set_route_localnet(on):
    try:
        with open("/proc/sys/net/ipv4/conf/%s/route_localnet" % VETH_ROOT, "w") as f:
            f.write("1" if on else "0")
    except OSError:
        if on:
            raise UnikopError(tr("не удалось включить route_localnet на %s") % VETH_ROOT)


def _main_rules(ports, dns):
    """nat rules of the main core in the namespace: {(parent, chain): [rule args]}."""
    out = [["-d", "127.0.0.1/32", "-p", "udp", "-m", "udp", "--dport", str(p), "-j", "DNAT",
            "--to-destination", "%s:%d" % (NS_IP, p)] for p in ports]
    pre = []
    if dns:
        # Not to the resolver itself: UniFi's dnsmasq binds its sockets to its own interfaces and refuses
        # a packet from the veth. The API's relay (dnsrelay.py) on loopback asks it over lo instead,
        # UDP and TCP (a truncated answer is asked again over TCP).
        for proto in ("udp", "tcp"):
            # in `iptables -S` order (-s -d -i -p), so an unchanged chain compares equal and stays as it is
            pre.append(["-s", "%s/32" % NS_IP, "-d", "%s/32" % ROOT_IP, "-i", VETH_ROOT, "-p", proto, "-m", proto,
                        "--dport", "53", "-j", "DNAT", "--to-destination", "%s:%d" % (dnsrelay.RELAY_HOST, dnsrelay.RELAY_PORT)])
    # 0.5.4: the core's way to the mask relay (maskrelay.py), in the API like the DNS relay
    pre.append(["-s", "%s/32" % NS_IP, "-d", "%s/32" % ROOT_IP, "-i", VETH_ROOT, "-p", "tcp", "-m", "tcp",
                "--dport", str(maskrelay.RELAY_PORT), "-j", "DNAT", "--to-destination",
                "%s:%d" % (maskrelay.RELAY_HOST, maskrelay.RELAY_PORT)])
    return {("OUTPUT", OUT_CHAIN): out, ("PREROUTING", RESOLVER_CHAIN): pre}


def _tunnel_silent(ports):
    """UniFi's client dials one of these entries and has no session: no handshake in the 180 s a session lives."""
    try:
        now = time.time()
        return any(port in ports and abs(now - (t["handshake"] or 0)) > 180 for port, t in (core.tunnels() or {}).items())
    except (UnikopError, OSError):
        return False


def drop_stale_flows(ports, on=True):
    """0.8.5: the kernel decides on NAT at a flow's first packet and keeps to it. UniFi's client that dialled
    127.0.0.1:<entry> before our rules were there (a gateway boots, UniFi wrote its tables anew) goes on from the
    same port every 5 s, so its conntrack entry never expired and no rule ever saw it: no internet, whatever was
    restarted or applied. Dropped, the next packet takes the rules as they are now.
    on, the core in the namespace: the entries without its DNAT or our SNAT (their answers go to 127.0.0.1, those of
    one that works to 169.254.77.1) and the ones a core on the gateway began itself, from the entry port.
    Off, the core on the gateway: the entries that still lead to the namespace.
    Without the conntrack program all is as it was; nothing here is a reason for the caller to fail."""
    try:
        for port in map(str, ports if shutil.which("conntrack") else ()):
            dialled = ("--orig-dst", "127.0.0.1", "--orig-port-dst", port)
            for stale in (((*dialled, "--reply-dst", "127.0.0.1"), ("--orig-src", "127.0.0.1", "--orig-port-src", port))
                          if on else ((*dialled, "--reply-src", NS_IP),)):
                run("conntrack", "-D", "-p", "udp", *stale, check=False, timeout=5)
    except (UnikopError, OSError):
        pass


def main_firewall(ports, on=True):
    """The gateway's way into the main core in the namespace: its WireGuard entries at 127.0.0.1:<port>
    (UniFi's VPN Client dials them there), the core's way to the gateway's resolver and to the mask relay. Run by
    core.guard (start, apply, the timer every 30 s); off removes every trace. Returns True if it
    changed anything. 0.8.5: and UniFi's client meets the rules as they are now (drop_stale_flows)."""
    changed = False
    resolver = root_resolvers()[1] if on else None
    with core.iptables_lock():
        for (parent, chain), want in _main_rules(ports if on else [], resolver).items():
            listed = run("iptables", "-w", "-t", "nat", "-S", chain, check=False)
            have = [l.strip() for l in (listed.stdout or "").splitlines() if l.startswith("-A %s " % chain)]
            if not on:
                if listed.returncode == 0:
                    while run("iptables", "-w", "-t", "nat", "-D", parent, "-j", chain, check=False).returncode == 0:
                        pass
                    run("iptables", "-w", "-t", "nat", "-F", chain, check=False)
                    run("iptables", "-w", "-t", "nat", "-X", chain, check=False)
                    changed = True
                continue
            if listed.returncode != 0:
                run("iptables", "-w", "-t", "nat", "-N", chain)
            if have != ["-A %s %s" % (chain, " ".join(r)) for r in want]:
                run("iptables", "-w", "-t", "nat", "-F", chain)
                for r in want:
                    run("iptables", "-w", "-t", "nat", "-A", chain, *r)
                changed = True
            changed = core.ensure_first_jump("iptables", "nat", parent, chain, OUR_CHAINS, runner=run) or changed
    if on and _link_exists(VETH_ROOT):
        set_route_localnet(True)
    if changed or _tunnel_silent(ports):
        drop_stale_flows(ports, on)
    return changed


def ns_down():
    if private_mounts():
        return _on_host("down")
    main_firewall(core.entry_ports(), on=False)
    for table, parent, chain in (("filter", "FORWARD", FWD_CHAIN), ("nat", "POSTROUTING", NAT_CHAIN)):
        while run("iptables", "-w", "-t", table, "-D", parent, "-j", chain, check=False).returncode == 0:
            pass
        run("iptables", "-w", "-t", table, "-F", chain, check=False)
        run("iptables", "-w", "-t", table, "-X", chain, check=False)
    run("ip", "link", "del", VETH_ROOT, check=False)
    run("ip", "netns", "del", NS, check=False)


# ---------------------------------------------------------------- service

UNIT = """[Unit]
Description=unikop AmneziaWG sidecar (sing-box-forkop in netns {ns})
After=network-online.target
Wants=network-online.target
RequiresMountsFor=/data
# Keep retrying forever: a core that failed while the network was down must come back by itself.
StartLimitIntervalSec=0

[Service]
ExecStartPre=+{app} awg-netns up
ExecStart={ip} netns exec {ns} {core} run -c {config} -D {run}
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
OOMScoreAdjust=200
# `ip netns exec` needs CAP_SYS_ADMIN (setns and a /sys mount), so only what does not get in its way.
NoNewPrivileges=yes
ProtectHome=yes
ProtectKernelModules=yes

[Install]
WantedBy=multi-user.target
"""


def busy_note():
    """0.7.1: for tools/diag-*.py, which bring this very namespace up and remove it at the end: a core at
    work in it would lose its network until a restart. The text to stop with, or None. Before core.set_root()."""
    units = [SERVICE] + ([core.SERVICE] if core.ns_core() else [])
    states = [(run("systemctl", "is-active", u, check=False).stdout or "").strip() for u in units]
    if not (_exists_ns() or _link_exists(VETH_ROOT) or {"active", "activating", "reloading"} & set(states)):
        return None
    return tr("сетевое пространство %s уже занято: в нём работает ядро unikop, и эта проверка оборвала бы VPN. "
              "Проверьте серверы в панели (кнопка «Проверить») — или остановите VPN (Настройки → Система → «Остановить»), выполните "
              "unikop awg-netns down и повторите; потом запустите VPN снова.") % NS


def unit_text():
    ip = "/usr/sbin/ip" if os.path.exists("/usr/sbin/ip") else "/sbin/ip"
    return UNIT.format(ip=ip, ns=NS, app=core.P.app_bin, core=core.core_path("forkop"), config=config_path(),
                       run=run_dir())


def install_unit():
    from .system import SYSTEMD_DIR
    core.write_atomic(os.path.join(SYSTEMD_DIR, SERVICE + ".service"), unit_text(), 0o644)
    run("systemctl", "daemon-reload")


def prev_path():
    return config_path() + ".prev"


_touched = False  # did the last apply() change the sidecar? rollback() only undoes what it did


def touched():
    return _touched


def apply(tunnels, settings=None, log=print):
    """Bring the sidecar in line with the main config. `tunnels` are sidecar items, `settings` those the main
    config was built with. Returns warnings.

    The config it replaces is kept as config.json.prev until the next apply, so rollback() can put
    the sidecar back if the main core then refuses its new config."""
    import json
    import shutil
    global _touched
    _touched = False
    warnings = []
    if os.path.exists(prev_path()):
        os.unlink(prev_path())
    if not tunnels:
        from .system import SYSTEMD_DIR
        if os.path.exists(os.path.join(SYSTEMD_DIR, SERVICE + ".service")):
            if os.path.exists(config_path()) and \
                    run("systemctl", "is-active", SERVICE, check=False).stdout.strip() == "active":
                shutil.copy2(config_path(), prev_path())
            _touched = True
            run("systemctl", "disable", "--now", SERVICE, check=False)
        if (_exists_ns() or firewall_present()) and not core.ns_core():
            ns_down()  # no forwarding or NAT left behind for a namespace nobody uses
        return warnings
    if core.ns_core():
        raise UnikopError(tr("ядро sing-box-extended само ведёт AmneziaWG и xhttp — отдельный процесс не нужен"))
    try:
        if not core.core_runs("forkop"):  # 0.8.5: an empty file, after a power cut, is no core
            core.install_core("forkop", log=log)
        os.makedirs(run_dir(), mode=0o700, exist_ok=True)
        staged, refused = config_path() + ".new", {}
        while True:
            cfg = sidecar_config(tunnels, (settings or {}).get("log_level") or "warn", settings, refused)
            core.write_atomic(staged, json.dumps(cfg, ensure_ascii=False, indent=2))
            p = run(core.core_path("forkop"), "check", "-c", staged, "-D", run_dir(), check=False)
            if p.returncode == 0:
                break
            # 0.8.5: one odd link of a subscription stopped this process, and every section of AmneziaWG and xhttp with
            # it. The core names the server it does not take by its number in the list: the others go on without it.
            m = re.search(r"\b(outbound|endpoint)s?\[([0-9]+)\][^:]*: (.+)", re.sub(r"\x1b\[[0-9;]*m", "", p.stdout))
            tag = "".join(x["tag"] for x in cfg[m.group(1) + "s"][int(m.group(2)):][:1]) if m else ""
            if "-" not in tag:
                raise UnikopError(tr("sing-box-forkop отклонил конфиг AmneziaWG:\n") + p.stdout.strip())
            refused[int(tag.rpartition("-")[2])] = m.group(3).strip()[:200]
        for why in dict.fromkeys(refused.values()):
            names = [tunnels[i][0] for i in refused if refused[i] == why]
            warnings.append(tr("%s: пропущен сервер — %s") % (names[0], why) if len(names) == 1 else
                            tr("%s: пропущено серверов: %d — %s") % (", ".join(names[:5]), len(names), why))
    except UnikopError:
        # The main core is about to number its SOCKS ports for the new list: the old sidecar left
        # running would carry one section's traffic through another section's tunnel. Stop it (the
        # sections fail their checks and follow on_failure); rollback() restarts it with the main core.
        if run("systemctl", "is-active", SERVICE, check=False).stdout.strip() == "active":
            if os.path.exists(config_path()):
                shutil.copy2(config_path(), prev_path())
            _touched = True
            run("systemctl", "disable", "--now", SERVICE, check=False)
        raise
    if os.path.exists(config_path()):
        shutil.copy2(config_path(), prev_path())
    _touched = True
    os.replace(staged, config_path())
    try:
        install_unit()  # its ExecStartPre=+ brings the namespace up, in the system's mount namespace
        run("systemctl", "enable", SERVICE, check=False)
        run("systemctl", "restart", SERVICE)
    except UnikopError as exc:
        # Half-started: stop it rather than leave it (or let Restart= bring it back) on a port layout
        # nobody expects. The main core's new SOCKS outbounds then fail their checks and fall back;
        # if the main core is rolled back too, rollback() brings the previous sidecar back.
        run("systemctl", "stop", SERVICE, check=False)
        raise UnikopError("%s%s" % (exc, journal_tail()))
    return warnings


def journal_tail(lines=8):
    """The unit's last lines, so the panel says why it did not start rather than "see journalctl"."""
    try:
        p = run("journalctl", "-u", SERVICE, "-n", str(lines), "--no-pager", "-o", "cat", check=False)
    except UnikopError:
        return ""
    text = (p.stdout or "").strip()
    return tr("\nЖурнал %s:\n%s") % (SERVICE, text) if p.returncode == 0 and text else ""


def rollback():
    """Undo the last apply(): the previous config back and running, or the sidecar stopped if there
    was none. The main core's old config addresses the old SOCKS port layout."""
    if os.path.exists(prev_path()):
        os.replace(prev_path(), config_path())
        run("systemctl", "enable", SERVICE, check=False)
        run("systemctl", "restart", SERVICE, check=False)
    else:
        run("systemctl", "disable", "--now", SERVICE, check=False)


def maint():
    """UniFi provisioning can drop our chains; restore them while the sidecar, or the main core in the
    namespace, runs."""
    unit = core.SERVICE if core.ns_core() else SERVICE
    if run("systemctl", "is-active", unit, check=False).stdout.strip() != "active":
        return None
    if not firewall_present():
        firewall()
        if core.ns_core():  # a client that came between the guard's DNAT and this SNAT
            drop_stale_flows(core.entry_ports())
        return tr("правила iptables для AmneziaWG восстановлены")
    # 0.4.6: the gateway's resolvers change with its WAN (another provider, a router in front taken
    # away); the namespace kept the ones of the last start, a resolver that may no longer answer.
    # Not while the gateway's file is empty (rewritten by a DHCP renewal): that would be 1.1.1.1 alone for a moment.
    if core.ns_core() and _gateway_has_resolvers() and write_ns_resolv(True):
        return tr("DNS шлюза сменился — обновлён и для ядра")
    return None
