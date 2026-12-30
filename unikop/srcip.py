"""Keep device IPs on the way into our entry, so sections can match «Только для устройств».

UniFi masquerades what leaves through a VPN Client interface (wgcltN), so sing-box would see every
device as the tunnel address 10.77.N.2. A nat POSTROUTING exemption, first in the chain and only for
the wgclt interfaces whose peer is our 127.0.0.1:<entry port>, sends packets with the LAN source
instead. Nothing else on the gateway changes: other VPN clients and the WAN keep their NAT.

Replies come back through the same tunnel: sing-box answers to the device address and UniFi's peer
accepts 0.0.0.0/0, so conntrack sees an ordinary routed flow.
"""
import collections
import ipaddress
import json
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


def client_ports(ports):
    """0.8.1: {entry port: the UDP port UniFi's VPN Client listens on}, for generator.generate_all. Read when a
    config is built and before the core starts; without `wg`, or with two clients at one entry, that entry is left out."""
    out = {}
    try:
        for iface, port in entry_interfaces(ports).items():
            got = (run("wg", "show", iface, "listen-port", check=False).stdout or "").strip()
            out[port] = int(got) if got.isdigit() and port not in out else None
    except core.UnikopError:
        return {}
    return {port: got for port, got in out.items() if got}


LAN = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
TUNNEL = ipaddress.ip_network("10.77.0.0/16")
LISTED_MAX = 64  # each costs a step of that walk to a device that is not listed: its uploads are a fifth slower with 64, a third with 128
REACHED_MAX = 1000


def _device(text):
    """Whether it is an address a device may have: private IPv4, not of our tunnel."""
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return ip not in TUNNEL and any(ip in n for n in LAN)


def _tunnelled(meta):
    """Whether a connection came in through one of our entries."""
    return str(meta.get("type", "")).startswith("wireguard") or str(meta.get("inboundName", "")).startswith("in-")


def _history():
    """(the devices of the panel's history, the latest first; the ones they opened by IP in the 6 hours it keeps)"""
    seen, hosts = [], []
    try:  # the panel's process writes it every 5 minutes
        hist = core.read_json(os.path.join(core.P.run, "history.json"), {})
        clients, days = hist.get("clients") or {}, hist.get("days") or {}
        hosts += [host for c in clients.values() for host in c["hosts"] if _device(host)]
        seen += sorted(clients, key=lambda ip: -clients[ip]["series"][-1][0])
        for day in sorted(days, reverse=True)[:7]:
            seen += sorted(days[day]["devices"], key=lambda ip: -sum(days[day]["devices"][ip]))
    except (core.UnikopError, OSError, AttributeError, KeyError, IndexError, TypeError):
        pass  # damaged: what the core has open will do
    return seen, hosts


_known = (None, frozenset())  # run/lan-reached.json: which file it was, and the addresses in it


def _reached(found=()):
    """0.8.1: {address} of the devices something in the tunnel has ever got an answer from, `found` among them: written
    down as it happens (History.record_traffic, tick), because the history keeps 6 hours, and a name instead of the
    IP. Two processes write here, and mostly there is nothing new: one stat then."""
    global _known
    path, found = os.path.join(core.P.run, "lan-reached.json"), set(found)

    def stamp():
        try:
            st = os.stat(path)
            return path, st.st_ino, st.st_size, st.st_mtime_ns
        except OSError:
            return None
    if _known[0] and _known[0] == stamp() and found <= _known[1]:
        return _known[1]
    old = []
    try:
        with core.run_lock():
            try:
                old, damaged = [ip for ip in core.read_json(path) if isinstance(ip, str)], False
            except (core.UnikopError, OSError, TypeError):  # none yet, or damaged: what the history still knows
                old, damaged = list(dict.fromkeys(_history()[1])), True
            new = old + sorted(found - set(old))
            if damaged or new != old:
                core.write_atomic(path, json.dumps(new[-REACHED_MAX:]))
            _known = (stamp(), frozenset(new[-REACHED_MAX:]))
    except OSError:
        pass  # a full disk: tried again while the connection is open; no run/ yet: nothing has run here
    return found.union(old)


def note_reached(conns):
    """conns: the Clash API /connections "connections" list. The devices that have answered there, opened by IP or by name."""
    out = set()
    for c in conns or []:
        meta = c.get("metadata") or {}
        ip = str(meta.get("destinationIP") or "")
        if c.get("download") and ip.startswith(("10.", "172.", "192.168.")) and ip not in out and _tunnelled(meta) and _device(ip):
            out.add(ip)
    return _reached(out)


def listed_devices(conns=None):
    """0.8.1: the devices' addresses for the entry's own list (see "address" in generator.generate_all), with
    «Сохранять IP устройств» on: the ones seen as sources in the tunnel. Of too many, the ones with open connections
    now, then by their last traffic.

    The price: a connection through the tunnel TO a listed address is refused, the core takes it for one to itself.
    So never a device that something in the tunnel has connected to, nor the gateway. Read when a config is built
    anyway: a device that comes later is as slow beside a torrent as before 0.8.1, until the next build."""
    try:
        rows = [line.split() for line in (run("ip", "-4", "-o", "addr", "show").stdout or "").splitlines()]
    except core.UnikopError:
        rows = []
    own = {r[3].split("/")[0] for r in rows if len(r) > 3}
    if "127.0.0.1" not in own:
        return []  # the gateway's own addresses are not known
    if conns is None:
        conns = _open() if core.service_state() == "active" else []
    seen, hosts = _history()
    skip = own | note_reached(conns) | _reached(hosts)
    seen = [ip for ip, _ in observed_sources(conns).most_common()] + seen
    listed = [ip for ip in dict.fromkeys(seen) if _device(ip) and ip not in skip][:LISTED_MAX]
    return sorted(listed, key=ipaddress.IPv4Address)  # the same devices, the same config


def _open():
    try:
        return core.clash("/connections").get("connections") or []
    except core.UnikopError:
        return []


RELIST_AFTER = 600


def tick(now=None):
    """The timer's part, 0.8.1: the devices reached meanwhile, also while the panel's process is not there; and the list
    of devices once more after «Сохранять IP устройств» was turned on."""
    conns = _open()
    note_reached(conns)
    return _relist(conns, now if now is not None else time.time())


def _relist(conns, now):
    """Until the setting is on, UniFi's NAT hides the devices: the build that turns it on lists none of them, or the
    few a check has just seen, and beside a torrent all the others stayed slow until some later rebuild. So the timer
    builds what runs once more, when there have been devices for RELIST_AFTER.

    run/relist.json: {"off"}: it was off; {"since"}: devices are seen; {"done": what is applied}: written before the
    rebuild, so that there is one, whatever comes of it."""
    path = os.path.join(core.P.run, "relist.json")
    cfg = core.applied_config()
    if cfg is None:
        return None
    try:
        state = core.read_json(path, {})
    except core.UnikopError:
        state = {}
    state = state if isinstance(state, dict) else {}

    def note(**new):
        try:
            if new != state:
                core.write_atomic(path, json.dumps(new))
            return True
        except OSError:
            return False  # a full disk: nothing is rebuilt that cannot be told from done
    if not cfg["settings"].get("preserve_source_ip"):
        note(off=True)
        return None
    revision = core.applied_revision()
    if state.get("done") == revision:
        return None
    try:
        listed = {a.split("/")[0] for e in core.read_json(core.P.run_config)["endpoints"] if str(e.get("tag", "")).startswith("in-")
                  for a in e["address"][:-2]}  # the last two are the tunnel's own
    except (core.UnikopError, OSError, AttributeError, KeyError, TypeError):
        return None
    if core.rebuild_wanted() or (listed and not ("off" in state or "since" in state)):
        return None  # built by an older unikop: an update rebuilds nothing by itself
    if not any(_device(ip) for ip in observed_sources(conns)):
        return None
    since = state.get("since")
    if not isinstance(since, (int, float)) or since > now:
        note(since=int(now))
        return None
    if now - since < RELIST_AFTER or not note(done=revision) or set(listed_devices(conns)) <= listed:
        return None
    try:
        core.apply(cfg=cfg, if_revision=revision)
    except core.Superseded:
        return None
    return tr("видны IP устройств — конфиг пересобран, чтобы торрент не замедлял остальных")


def _call_back(entries):
    """entries: {port: the endpoint of run/config.json}, for a core in the namespace. Without the conntrack program
    (sidecar.drop_stale_flows) the greeting of a core on the gateway runs into the old entry of the one in the
    namespace and leaves from another port. UniFi's client goes after it, and is still there when the core is back in
    the namespace: no internet. Its peer is pointed at our entry again, as its .conf has it. Only then (before_start):
    after a change of the entry's port its .conf has the old one. Pointed at the new one it worked until UniFi wrote its
    client anew, and nothing said that it needs the new .conf."""
    from .generator import inbound_tag
    keys = core.read_json(core.P.keys, {})
    ours = {k.get("server_public"): port for i, k in keys.items() for port, e in entries.items() if e["tag"] == inbound_tag(i)}
    try:
        lines = (run("wg", "show", "all", "endpoints", check=False).stdout or "").splitlines()
    except core.UnikopError:
        return  # no `wg` here
    for iface, key, endpoint in (line.split() for line in lines if len(line.split()) == 3):
        host, _, port = endpoint.rpartition(":")
        if iface.startswith("wgclt") and key in ours and host in OUR_HOSTS and port != str(ours[key]):
            run("wg", "set", iface, "peer", key, "endpoint", "127.0.0.1:%d" % ours[key], check=False)


def before_start():
    """0.8.1: before the core starts (cmd_guard): run/config.json gets the port UniFi's client has now. UniFi makes its
    VPN Client anew with another one, and the core greeted the old one: 15 s without internet at every restart, until
    the next build."""
    from .generator import NS_CORES, NS_IP, greeting
    if not os.path.exists(core.P.run_config):
        return  # nothing applied yet
    sb = core.read_json(core.P.run_config)
    ns = sb["experimental"]["clash_api"]["external_controller"].startswith(NS_IP + ":")
    # a server of a section named «in-…» has no port
    entries = {e["listen_port"]: e for e in sb["endpoints"] if str(e["tag"]).startswith("in-") and "listen_port" in e}
    # 0.8.1: whether the core before this one was on the gateway. applied.json does not know of one that passed its check
    # and died at the start: UniFi's client had gone after its greeting, and stayed without internet for good. By the core
    # that starts, not by its config: the way back of a failed switch first tries the old config with the wrong core
    mark = os.path.join(core.P.run, "gateway-core")
    if not core.ns_core():
        try:
            if not os.path.exists(mark):
                core.write_atomic(mark, "")
        except OSError:
            pass  # a full disk: as without the mark
    elif ns and (os.path.exists(mark) or (core.read_json(core.applied_path(), {}) or {}).get("core") not in NS_CORES):
        _call_back(entries)
        if os.path.exists(mark):
            os.unlink(mark)
    ports = client_ports(entries)
    with core.run_lock():  # an apply may be putting its config there
        sb, changed = core.read_json(core.P.run_config), False
        for e in sb["endpoints"]:
            port, peers = ports.get(e.get("listen_port")), e.get("peers") or []
            if port and str(e["tag"]).startswith("in-") and len(peers) == 1 and peers[0].get("port") != port:
                peers[0].update(greeting(port, ns))
                changed = True
        if changed:
            core.rewrite_run_config(sb)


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
        if _tunnelled(meta):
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
