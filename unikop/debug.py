"""The panel's «Отладка» page: network commands on the gateway and «Куда пойдёт сайт?».

Commands run on the gateway itself, outside the sections: ping and traceroute show the gateway's own
way out (the WAN), not a section's server. What goes through a section is checked through the core
(the Clash API's delay test of that outbound).

Every host comes from the panel, so it is checked strictly (a domain or an IP address, nothing that
could read as an option) and passed as one argv item; one command runs at a time, each with a timeout.
"""
import ipaddress
import json
import os
import re
import shutil
import socket
import struct
import threading
import time
import urllib.parse

from . import core
from .i18n import tr

OUTPUT_LIMIT = 20000
_busy = threading.Lock()
_LABEL = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


class DebugError(core.UnikopError):
    pass


def validate_host(value):
    """A domain (IDN as punycode) or an IP address, lower case; else DebugError.
    A whole link is fine too: «https://Example.com/path» → «example.com»."""
    s = str(value or "").strip()
    if "://" in s:
        s = urllib.parse.urlsplit(s).hostname or ""
    elif "/" in s:
        s = s.split("/", 1)[0]
    s = s.strip().strip("[]").rstrip(".").lower()
    # the error repeats what was typed, not its punycode or a Python repr
    bad = tr("«%s» — не домен и не IP-адрес; нужно, например, youtube.com или 1.1.1.1") % str(value or "").strip()[:80]
    if not s or len(s) > 253:
        raise DebugError(tr("укажите домен или IP-адрес"))
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        pass
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        raise DebugError(bad)
    if not all(_LABEL.match(label) for label in s.split(".")) or s.replace(".", "").isdigit():
        raise DebugError(bad)
    return s


def _port(value, default=443):
    if value in (None, ""):
        return default
    try:
        p = int(value)
    except (TypeError, ValueError):
        p = 0
    if not 1 <= p <= 65535:
        raise DebugError(tr("порт — число от 1 до 65535"))
    return p


def _ip(value):
    if value in (None, ""):
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise DebugError(tr("устройство — IP-адрес, например 192.168.1.23"))


def exclusive(fn):
    def wrapper(*args, **kwargs):
        if not _busy.acquire(blocking=False):
            raise DebugError(tr("уже выполняется другая команда — дождитесь её итога"))
        try:
            return fn(*args, **kwargs)
        finally:
            _busy.release()
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


def _clip(text):
    text = text or ""
    return text if len(text) <= OUTPUT_LIMIT else text[:OUTPUT_LIMIT] + "\n…"


def tools():
    """What the gateway has: {"ping": bool, "traceroute": bool}."""
    return {"ping": bool(shutil.which("ping")),
            "traceroute": bool(shutil.which("traceroute") or shutil.which("tracepath") or shutil.which("busybox"))}


def resolve(host, timeout=5, family=socket.AF_UNSPEC):
    """The gateway's own resolver: [address] (IPv4 first); [] when the name does not resolve in time."""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    out = []

    def look():
        try:
            for info in socket.getaddrinfo(host, None, family, socket.SOCK_STREAM):
                if info[4][0] not in out:
                    out.append(info[4][0])
        except OSError:
            pass
    t = threading.Thread(target=look, daemon=True)
    t.start()
    t.join(timeout)
    return sorted(list(out), key=lambda a: ":" in a)


# ---------------------------------------------------------------- commands

@exclusive
def ping(host, count=4):
    host = validate_host(host)
    p = core.run("ping", "-c", str(int(count)), "-W", "2", host, check=False, timeout=8 + 3 * int(count))
    text = p.stdout or ""
    m = re.search(r"(\d+) packets transmitted, (\d+) (?:packets )?received", text)
    rtt = re.search(r"= [\d.]+/([\d.]+)/", text)
    summary = {"sent": int(m.group(1)), "received": int(m.group(2))} if m else None
    if summary and rtt:
        summary["avg_ms"] = float(rtt.group(1))
    return {"host": host, "ok": p.returncode == 0, "output": _clip(text), "summary": summary}


@exclusive
def traceroute(host):
    host = validate_host(host)
    if shutil.which("traceroute"):
        args = ("traceroute", "-n", "-w", "2", "-q", "1", "-m", "20", host)
    elif shutil.which("tracepath"):
        args = ("tracepath", "-n", "-m", "20", host)
    else:
        args = ("busybox", "traceroute", "-n", "-w", "2", "-q", "1", "-m", "20", host)
    try:
        p = core.run(*args, check=False, timeout=70)
    except core.UnikopError as exc:
        return {"host": host, "ok": False, "output": str(exc), "hops": 0}
    text = p.stdout or ""
    rows = parse_hops(text)
    last = next((r for r in reversed(rows) if r["addr"]), None)
    return {"host": host, "ok": p.returncode == 0 and reached(text, host, rows, last), "output": _clip(text),
            "hops": last["n"] if last else 0, "rows": rows[:40]}


def reached(text, host, rows, last):
    """0.7.1: whether the target itself answered. traceroute ends with code 0 also when only stars came
    after some hop: a blocked site read «Есть ответ · 20 узлов до цели»."""
    if not last:
        return False
    if re.search(r"^\s*\d+:.*\breached\b", text, re.M):  # tracepath says so
        return True
    m = re.search(r"^traceroute to \S+ \(([0-9a-fA-F:.]+)\)", text, re.M)
    try:
        return ipaddress.ip_address(last["addr"]) == ipaddress.ip_address(m.group(1) if m else host)
    except ValueError:  # the target's address is not known: the last line has to be an answer
        return rows[-1] is last and not re.search(r"^\s*\d+\??:", text, re.M)


def parse_hops(text):
    """traceroute / tracepath lines as [{"n", "addr" (None: no answer), "ms"}]."""
    rows = []
    for line in text.splitlines():
        m = re.match(r"^\s*(\d+):?\s+(.*)$", line)
        if not m:
            continue
        rest = m.group(2)
        addr = next((t for t in rest.split() if re.match(r"^[0-9a-fA-F.:]+$", t) and any(c.isdigit() for c in t)
                     and not re.match(r"^[\d.]+ms$", t)), None)
        ms = re.search(r"([\d.]+)\s*ms", rest)
        if addr and ms and addr == ms.group(1):
            addr = None
        if rows and rows[-1]["n"] == int(m.group(1)):
            continue  # tracepath repeats a hop it is still probing
        rows.append({"n": int(m.group(1)), "addr": addr, "ms": float(ms.group(1)) if ms and addr else None})
    return rows


def dns_query(server, name, qtype=1, port=53, timeout=3):
    """One UDP question («A» by default): the addresses in the answer. Raises OSError / ValueError."""
    qid = int(time.time() * 1000) & 0xFFFF
    q = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        q += bytes([len(label)]) + label.encode("ascii")
    q += b"\0" + struct.pack(">HH", qtype, 1)
    with socket.socket(socket.AF_INET6 if ":" in server else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.sendto(q, (server, port))
        data, _ = s.recvfrom(4096)
    rid, flags, qd, an = struct.unpack(">HHHH", data[:8])
    if rid != qid:
        raise ValueError("bad id")
    rcode = flags & 0xF
    if rcode:
        raise ValueError({2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}.get(rcode, "rcode %d" % rcode))
    pos = 12

    def skip_name(pos):
        while True:
            n = data[pos]
            if n == 0:
                return pos + 1
            if n & 0xC0 == 0xC0:
                return pos + 2
            pos += n + 1
    for _ in range(qd):
        pos = skip_name(pos) + 4
    out = []
    for _ in range(an):
        pos = skip_name(pos)
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", data[pos:pos + 10])
        pos += 10
        rd = data[pos:pos + rdlen]
        pos += rdlen
        if rtype == 1 and rdlen == 4:
            out.append(socket.inet_ntop(socket.AF_INET, rd))
        elif rtype == 28 and rdlen == 16:
            out.append(socket.inet_ntop(socket.AF_INET6, rd))
    return out


@exclusive
def dns(host, cfg=None):
    """The name through the gateway's resolver, through sing-box's DNS (when it answers the devices) and
    through 1.1.1.1 straight from the gateway, side by side: [{"via", "addresses" | "error", "ms"}]."""
    host = validate_host(host)
    try:
        ipaddress.ip_address(host)
        raise DebugError(tr("для DNS укажите домен, а не IP-адрес"))
    except ValueError:
        pass
    cfg = cfg or core.applied_config() or core.load_config()
    rows = []
    t = time.monotonic()
    found = resolve(host)
    rows.append({"via": "system", "addresses": found, "ms": int((time.monotonic() - t) * 1000),
                 "error": None if found else tr("имя не найдено или резолвер не ответил")})
    servers = []
    if (cfg.get("settings") or {}).get("dns_mode") == "singbox":
        from .generator import DNS_PORT
        servers.append(("singbox", core.core_host(), DNS_PORT))
    servers.append(("1.1.1.1", "1.1.1.1", 53))
    for via, server, port in servers:
        t = time.monotonic()
        try:
            got = dns_query(server, host, 1, port) + dns_query(server, host, 28, port)
            rows.append({"via": via, "addresses": got, "ms": int((time.monotonic() - t) * 1000),
                         "error": None if got else tr("нет адресов в ответе")})
        except socket.timeout:
            rows.append({"via": via, "addresses": [], "ms": None, "error": tr("не ответил за 3 с")})
        except (OSError, ValueError, IndexError, struct.error) as exc:
            words = {"NXDOMAIN": tr("такого имени нет (NXDOMAIN)"), "SERVFAIL": tr("сервер не смог ответить (SERVFAIL)"),
                     "REFUSED": tr("сервер отказал (REFUSED)")}
            rows.append({"via": via, "addresses": [], "ms": None,
                         "error": words.get(str(exc)) or str(exc) or exc.__class__.__name__})
    return {"host": host, "rows": rows, "dns_mode": (cfg.get("settings") or {}).get("dns_mode")}


@exclusive
def port(host, number):
    """A TCP connection from the gateway, outside the sections."""
    host = validate_host(host)
    number = _port(number)
    addrs = resolve(host)
    if not addrs:
        return {"host": host, "port": number, "ok": False, "error": tr("имя не найдено или резолвер не ответил")}
    t = time.monotonic()
    try:
        with socket.create_connection((addrs[0], number), timeout=5):
            pass
    except socket.timeout:
        return {"host": host, "port": number, "address": addrs[0], "ok": False, "error": tr("не ответил за 5 с")}
    except OSError as exc:
        return {"host": host, "port": number, "address": addrs[0], "ok": False, "error": exc.strerror or str(exc)}
    return {"host": host, "port": number, "address": addrs[0], "ok": True, "ms": int((time.monotonic() - t) * 1000)}


@exclusive
def http(host, outbound):
    """The site's answer through one outbound of the running core («direct» = straight from the core)."""
    raw = str(host or "").strip()
    url = raw if re.match(r"^https?://", raw, re.I) else "https://%s/" % validate_host(raw)
    validate_host(url)
    outbound = str(outbound or "")
    if outbound != "direct":
        try:
            known = (core.clash("/proxies", timeout=5).get("proxies") or {})
        except core.UnikopError as exc:
            raise DebugError(str(exc))
        if outbound not in known:
            raise DebugError(tr("ядро не знает выхода %r — примените конфигурацию") % outbound)
    t = time.monotonic()
    delay = core.test_proxy(outbound, url).get("delay")
    return {"url": url, "outbound": outbound, "ok": bool(delay), "delay": delay,
            "ms": int((time.monotonic() - t) * 1000)}


# ---------------------------------------------------------------- «Куда пойдёт сайт?»

DEST_FIELDS = ("domain", "domain_suffix", "domain_keyword", "domain_regex", "ip_cidr", "ip_is_private", "rule_set")


def _list(v):
    return v if isinstance(v, list) else [v]


def _suffix(domain, sfx):
    if sfx.startswith("."):
        return domain.endswith(sfx)
    return domain == sfx or domain.endswith("." + sfx)


def _in_net(ips, nets):
    for ip in ips:
        a = ipaddress.ip_address(ip)
        for n in _list(nets):
            try:
                if a in ipaddress.ip_network(str(n), strict=False):
                    return True
            except ValueError:
                continue
    return False


def dest_hit(rule, domain, ips, match_set=None):
    """What of the rule's destination matches: (field, value) or None; ("", "") when it has none."""
    if not any(f in rule for f in DEST_FIELDS):
        return ("", "")
    d = domain or ""
    for v in _list(rule.get("domain", [])):
        if d and d == v:
            return ("domain", v)
    for v in _list(rule.get("domain_suffix", [])):
        if d and _suffix(d, v):
            return ("domain_suffix", v)
    for v in _list(rule.get("domain_keyword", [])):
        if d and v in d:
            return ("domain_keyword", v)
    for v in _list(rule.get("domain_regex", [])):
        try:
            if d and re.search(v, d):
                return ("domain_regex", v)
        except re.error:
            continue
    for v in _list(rule.get("ip_cidr", [])):
        if _in_net(ips, [v]):
            return ("ip_cidr", v)
    if rule.get("ip_is_private") and any(_private(i) for i in ips):
        return ("ip_is_private", "")
    if rule.get("rule_set") and match_set:
        key = match_set(_list(rule["rule_set"]))
        if key:
            return ("rule_set", key)
    return None


_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")]


def _private(ip):
    """As sing-box's ip_is_private: RFC 1918 / ULA, loopback, link-local, multicast, unspecified
    (not the documentation ranges Python also calls private)."""
    a = ipaddress.ip_address(ip)
    return any(a in n for n in _PRIVATE if n.version == a.version) or a.is_loopback or a.is_link_local or \
        a.is_multicast or a.is_unspecified


def _ports(rule, port):
    if "port" not in rule and "port_range" not in rule:
        return True
    if port in [int(p) for p in _list(rule.get("port", []))]:
        return True
    for r in _list(rule.get("port_range", [])):
        a, _, b = str(r).partition(":")
        if (int(a) if a else 0) <= port <= (int(b) if b else 65535):
            return True
    return False


class Probe:
    """The synthetic connection: a device opens host:port through one entry."""

    def __init__(self, domain, ips, port, source, inbound, match_set):
        self.domain, self.ips, self.port, self.source, self.inbound = domain, ips, port, source, inbound
        self.match_set = match_set
        self.needs_device = False  # a rule was passed over only because no device was given

    def match(self, rule):
        """(matched, detail) for a route rule (or a logical rule's part)."""
        if rule.get("type") == "logical":
            parts = [self.match(r) for r in rule.get("rules") or []]
            mode_and = rule.get("mode", "and") == "and"
            ok = all(p[0] for p in parts) if mode_and else any(p[0] for p in parts)
            detail = next((p[1] for p in parts if p[0] and p[1] and p[1][0]), None)
            return (ok != bool(rule.get("invert"))), detail
        if "protocol" in rule or "network" in rule and "tcp" not in _list(rule["network"]):
            return False, None
        ok, detail = True, None
        if "inbound" in rule and self.inbound not in _list(rule["inbound"]):
            ok = False
        if ok and "source_ip_cidr" in rule:
            if not self.source:
                self.needs_device = self.needs_device or not rule.get("invert")
                ok = False
            elif not _in_net([self.source], rule["source_ip_cidr"]):
                ok = False
        if ok and not _ports(rule, self.port):
            ok = False
        if ok:
            detail = dest_hit(rule, self.domain, self.ips, self.match_set)
            ok = detail is not None
        return (ok != bool(rule.get("invert"))), detail


def source_rule_set_match(path, queries):
    """A rule set in sing-box's source format, matched here: True / False."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    for r in data.get("rules") or []:
        for q in queries:
            try:
                ipaddress.ip_address(q)
                domain, ips = None, [q]
            except ValueError:
                domain, ips = q, []
            hit = dest_hit(r, domain, ips) if any(f in r for f in DEST_FIELDS if f != "rule_set") else None
            if (hit is not None) != bool(r.get("invert")):
                return True
    return False


def binary_rule_set_match(path, queries):
    """A compiled .srs through `sing-box rule-set match`: True / False / None (no binary)."""
    if not os.path.exists(core.P.singbox):
        return None
    for q in queries:
        p = core.run(core.P.singbox, "rule-set", "match", "-f", "binary", path, q, check=False, timeout=20)
        if p.returncode == 0 and "match" in (p.stdout or ""):
            return True
    return False


def device_ips(domain, cfg):
    """(addresses, "singbox" | "system"): the IPv4 a device gets for the name. 0.7.1: with the devices' DNS in
    sing-box its answer counts, not the router's resolver's: a provider's stub from that one (10.x, 127.0.0.1)
    read as «адрес локальной сети — напрямую» while the site really went through its section."""
    if (cfg.get("settings") or {}).get("dns_mode") == "singbox" and not core.dns_suspended():
        from .generator import DNS_PORT, FAKEIP_RANGE
        try:
            got = dns_query(core.core_host(), domain, 1, DNS_PORT)
        except (OSError, ValueError, IndexError, struct.error):  # the core is stopped, or has no answer
            got = []
        got = [a for a in got if not _in_net([a], FAKEIP_RANGE)]  # a fake address meets no rule by IP
        if got:
            return got, "singbox"
    return resolve(domain, family=socket.AF_INET), "system"


def fake_address(sb, domain, source, match_set):
    """0.8.1: does the device `source` get FakeIP's address for the name? The DNS rules in their order, as the core
    reads them for the device's query: static records and local names stand above FakeIP."""
    query = Probe(domain, [], None, source, "dns-in", match_set)
    for rule in (sb.get("dns") or {}).get("rules") or []:
        if "A" in rule.get("query_type", ["A"]) and query.match(rule)[0]:
            return rule.get("server") == "fakeip"
    return False


def present_rule_sets(cfg):
    """{key: path} of the sections' lists that are downloaded now (newest of .srs / .json), and of their copies with
    names alone, for FakeIP (0.8.1)."""
    from .generator import DNS_TWIN_TAG, wanted_rule_sets
    folder = os.path.join(core.P.root, "rulesets")
    out = {}
    for key, _, _, _ in wanted_rule_sets(cfg):
        found = [os.path.join(folder, key + ext) for ext in (".srs", ".json")]
        found = [x for x in found if os.path.exists(x)]
        if found:
            out[key] = max(found, key=os.path.getmtime)
            twin = os.path.join(folder, key + core.DNS_TWIN_EXT)
            if os.path.exists(twin) and os.path.getsize(twin):  # empty: the list has no names
                out[key + DNS_TWIN_TAG] = twin
    return out


def list_titles(cfg):
    from .catalog import files as list_files, title as list_title
    from .generator import rule_set_key
    out = {}
    for s in cfg.get("sections") or []:
        for name in s.get("lists") or []:
            for k, _, _ in list_files(name):
                out.setdefault(k, list_title(name))
        for rs in s.get("rule_sets") or []:
            out.setdefault(rule_set_key(rs["url"], bool(rs.get("with_ips"))), rs["url"])
    return out


def _now_server(tag):
    """Which server a group (or a failover selector) uses now, following the choice down; None if unknown."""
    seen = []
    try:
        proxies = core.clash("/proxies", timeout=4).get("proxies") or {}
    except core.UnikopError:
        return None
    while tag in proxies and proxies[tag].get("now") and tag not in seen and len(seen) < 5:
        seen.append(tag)
        tag = proxies[tag]["now"]
    return tag if seen else None


@exclusive
def route(query, device=None, port_number=None, entry=None, cfg=None, matchers=None):
    """Which rule of the running config a device's connection to `query` meets, and so where it goes.

    The config is generated again from what is applied (the cached subscriptions, the downloaded
    lists), with each rule's owner noted; rules that need what a lookup cannot know (the protocol of
    the stream) are passed over."""
    from .generator import ConfigError, fakeip_active, generate_all, inbound_tag, validate_entries
    from .model import parse_devices, schedule_on
    host = validate_host(query)
    port_number = _port(port_number)
    device = _ip(device)
    applied = cfg or core.applied_config()
    cfg = applied or core.load_config()
    entries = validate_entries(cfg)
    ids = [e["id"] for e in entries]
    if entry and entry not in ids:
        raise DebugError(tr("нет точки входа %r") % entry)
    entry = entry or (ids[0] if ids else None)
    keys = dict(core.read_json(core.P.keys, {}) or {})
    from .wgkeys import keypair
    for e in ids:
        if not (keys.get(e) or {}).get("server_private"):
            sp, spub = keypair()
            keys[e] = {"server_private": sp, "server_public": spub, "client_private": sp, "client_public": spub}
    subs = {k: core._cached_links(k) for k, _ in core.section_subscriptions(cfg)}
    files = present_rule_sets(cfg)
    meta = {}
    try:
        sb, _, _ = generate_all(cfg, keys, subs, "x", rule_set_files=files, meta=meta)
    except ConfigError as exc:
        raise DebugError(str(exc))
    ips_via, domain = None, None
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        domain, ips = host, []
    unchecked = []
    cache = {}
    matchers = matchers or {"source": source_rule_set_match, "binary": binary_rule_set_match}

    def match_set(keys_):
        for k in keys_:
            if k not in cache:
                path = files.get(k)
                if not path:
                    cache[k] = False
                    continue
                kind = "source" if path.endswith(".json") else "binary"
                try:
                    got = matchers[kind](path, ([domain] if domain else []) + ips)
                except (OSError, ValueError, core.UnikopError):
                    got = None
                if got is None and k not in unchecked:
                    unchecked.append(k)
                cache[k] = bool(got)
            if cache[k]:
                return k
        return None

    # 0.8.1: a device that gets a fake address reaches the core with the site's name alone: rules by address pass it
    # by. Its DNS query has its own address whatever «Сохранять IP устройств» says; no device named: one of FakeIP's.
    settings, faked, assumed = cfg.get("settings") or {}, False, None
    if domain and fakeip_active(settings) and not core.dns_suspended():
        asks = device or parse_devices(settings.get("dns_devices"))[0]
        faked = fake_address(sb, domain, asks.split("/")[0], match_set)
        assumed = asks if faked and not device else None
    if domain and not faked:
        ips, ips_via = device_ips(host, cfg)

    # without «Сохранять IP устройств» every device reaches the core with the tunnel's address
    preserve = bool((cfg.get("settings") or {}).get("preserve_source_ip"))
    probe = Probe(domain, ips, port_number, device if preserve else None,
                  inbound_tag(entry) if entry else None, match_set)
    rules = sb["route"]["rules"]
    notes = meta.get("rules") or [None] * len(rules)
    titles = list_titles(cfg)
    hit, device_sections, tried = None, [], set()
    for i, rule in enumerate(rules):
        if rule.get("action") not in ("route", "reject") or rule.get("clash_mode"):
            continue  # «Всё напрямую» is a mode of the core, not a rule a connection meets
        probe.needs_device = False
        ok, detail = probe.match(rule)
        section = (notes[i] or {}).get("section")
        if section:
            tried.add(section)
        if probe.needs_device and section and section not in device_sections:
            device_sections.append(section)
        if ok:
            note = notes[i] or {}
            hit = {"index": i, "kind": note.get("kind") or "other", "section": note.get("section"),
                   "action": rule["action"], "outbound": rule.get("outbound")}
            if detail and detail[0] == "rule_set":
                hit["list"] = titles.get(detail[1], detail[1])
            elif detail and detail[0]:
                hit["item"] = {"field": detail[0], "value": detail[1]}
            break
    if port_number != 53 and any(i in own_addresses(entry) for i in ips):
        hit = {"index": None, "kind": "own", "section": None, "action": "reject", "outbound": None}
        tried.clear()
    if hit is None:
        hit = {"index": None, "kind": "final", "section": None, "action": "route", "outbound": sb["route"]["final"]}
    if hit["action"] == "route" and hit["outbound"] not in (None, "direct"):
        outs = {o.get("tag"): o for o in sb.get("outbounds") or []}
        tag = hit["outbound"]
        # down through groups of one (a section with one server still has its failover selector)
        def servers(t):
            return [m for m in outs[t].get("outbounds") or [] if m not in ("direct", "block")]
        while (outs.get(tag) or {}).get("type") in ("selector", "urltest") and len(servers(tag)) == 1:
            tag = servers(tag)[0]
        group = (outs.get(tag) or {}).get("type") in ("selector", "urltest")
        hit["server"] = _now_server(hit["outbound"]) or (None if group else tag)
    # the sections in their order, and how each one met the connection
    trail = []
    for s in cfg.get("sections") or []:
        name = s.get("name")
        if not s.get("enabled", True):
            state = "off"
        elif not schedule_on(s):  # 0.7.1: not in the running config now; it read as «не подошла»
            state = "paused"
        elif name == hit.get("section"):
            state = "hit"
        elif name in device_sections:
            state = "device"
        elif name in tried:
            state = "miss"
        else:
            state = "after" if hit.get("section") or hit["kind"] != "final" else "miss"
        trail.append({"section": name, "state": state})
    return {"host": host, "shown": shown_host(host), "domain": domain, "ips": ips, "ips_via": ips_via,
            "port": port_number, "fakeip": faked, "fakeip_device": assumed,
            "device": device, "device_ignored": bool(device) and not preserve, "entry": entry,
            "applied": applied is not None, "verdict": hit, "device_sections": device_sections,
            "trail": trail, "unchecked": [titles.get(k, k) for k in unchecked]}


def own_addresses(entry):
    """0.8.1: the devices the running core takes for itself (generator, "address" of an entry): a connection to one
    through the tunnel is refused before any rule, except for DNS."""
    from .generator import inbound_tag
    try:
        for e in core.read_json(core.P.run_config, {}).get("endpoints") or []:
            if e.get("tag") == inbound_tag(entry):
                return {a.split("/")[0] for a in e["address"][:-2]}  # the last two are the tunnel's own
    except (core.UnikopError, AttributeError, KeyError, TypeError):
        pass
    return set()


def shown_host(host):
    """An IDN as its owner typed it (пример.рф), not as punycode."""
    try:
        return host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        return host
