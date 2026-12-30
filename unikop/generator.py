"""Forkop-style sections (config model v2, see model.py) -> sing-box 1.13 config for a UniFi gateway.

Topology (same trick proxy-unifi uses, proven on UniFi OS):

    LAN client -> UniFi Policy Engine -> UniFi WireGuard VPN Client "<entry>"
        -> udp 127.0.0.1:<port> -> sing-box WireGuard endpoint "in-<entry>"
        -> sections, top to bottom (route rules) -> section connection / direct / reject

A section is a rule with an action, and owns its connections, as in Forkop. Members are tagged
"<section>/<name>"; a section with several of them goes through a selector "s:<section>", a URLTest
"ut:<section>" or a Fallback "fb:<section>" (a selector the health check keeps on the first
working member; there a group with «самый быстрый» is the URLTest "ut:<section>/<group>", then its servers).
What only sing-box-forkop can run (AmneziaWG, xhttp) is reached over SOCKS in the sidecar namespace.
With on_failure "direct" every section target is wrapped in "fo:<target>".
"""
import copy
import hashlib
import ipaddress
import re
from urllib.parse import urlsplit

from .formats import link_format, outbound_format
from .links import (MASK_DETOUR, PQ_FINGERPRINTS, DeadServer, LinkError, check_forkop_link, link_summary, needs_forkop,
                    parse_link, check_plugin_opts, reality_pq_link)
from .model import (ModelError, duration_seconds, name_filter, normalize, parse_destinations, parse_devices,
                    parse_hosts, parse_ports, parse_rename, re2_refused)
from .wgconf import WgConfError, needs_forkop_core, parse_conf
from .i18n import tr

MAX_ENTRIES = 4
ENTRY_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,15}$")
WG_MTU = 1340
# 0.8.5: of an entry whose keys are made from now on (core.ensure_keys): a torrent's datagram, some 1400 bytes,
# goes as one packet and not as two. No larger behind the namespace's veth (NS_CORES): 1440 and WireGuard's own
# 60 bytes are its 1500, and a packet that does not fit is lost without a word.
NEW_MTU = NS_MTU = 1440
WG_KEEPALIVE = 25
LISTS_PROXY_PORT = 9091
# 0.5.0: «Замерить скорость»: a proxy on the gateway whose only way out is the selector below, set to
# one server for the length of a test (core.speed_test) and back to direct after it
SPEED_PORT = 9097
SPEED_TAG = "speedtest"
# 0.6.0: the Telegram bot's own way out: its long poll stays open, so it cannot share the speed test's selector
BOT_PORT = 9098
BOT_TAG = "unikop-bot"
OWN_SELECTORS = (SPEED_TAG, BOT_TAG)  # unikop's own, no section's
DNS_PORT = 5399  # dns_mode "singbox": devices' port 53 to the gateway is redirected here
# Names only the gateway's own resolver knows: DHCP hostnames, local zones, reverse lookups.
# Reverse zones only of private ranges: a public address's name is no business of the ISP's resolver.
LOCAL_DNS = {"domain_suffix": ["lan", "local", "localdomain", "home.arpa", "internal",
                               "10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa"] +
             ["%d.172.in-addr.arpa" % n for n in range(16, 32)] +
             ["d.f.ip6.arpa", "c.f.ip6.arpa"] + ["%s.e.f.ip6.arpa" % c for c in "89ab"],
             "domain_regex": ["^[^.]+$"]}
FAILOVER_PREFIX = "fo:"
# FakeIP (dns_mode "singbox" + fakeip): devices get these addresses for the sections' domains, and a
# connection to one is dialled by its name. IPv4 only, like the tunnel: AAAA gets an empty answer.
FAKEIP_RANGE = "198.18.0.0/15"
DNS_TWIN_TAG = "-dns"  # a list's domain-only copy (core.dns_twin): a DNS rule may not hold addresses
DNS_FIELDS = ("domain", "domain_suffix", "domain_keyword", "domain_regex")
CORES = ("sing-box", "forkop", "extended")
# Cores that run in our network namespace (sing-box-extended, see sidecar.py): their local services
# listen on the namespace's address, which only the gateway reaches.
NS_CORES = ("extended",)
NS_IP = "169.254.77.2"
NS_GATEWAY = "169.254.77.1"  # the gateway as the core in the namespace sees it (sidecar.ROOT_IP)
# Addresses a routed connection must never be dialled to from the gateway itself: its loopback (0.0.0.0
# dials it too), our entry and sidecar subnets. sing-box rewrites a connection to an endpoint's own
# address to 127.0.0.1, so without this a peer could reach the gateway's local-only services.
GATEWAY_ONLY = ["0.0.0.0/8", "127.0.0.0/8", "10.77.0.0/16", "169.254.77.0/30", "::/128", "::1/128"]


MASK_TAG = "mask:"  # 0.5.4: the mask relay's SOCKS outbounds; ":" is in no section's name


class ConfigError(ValueError):
    pass


class ListMissing(ConfigError):
    """0.7.1: a section that must not leak has a list that was never downloaded (core.build may know why)."""


def inbound_tag(entry_id):
    return "in-" + entry_id


def entry_addresses(index):
    """(sing-box side, UniFi side) /32 addresses for the index-th entry."""
    return "10.77.%d.1/32" % (index + 1), "10.77.%d.2/32" % (index + 1)


def entry_mtu(e, keys, core):
    """The MTU of an entry's tunnel, for the core and for the .conf alike. A larger one on our end alone can hang
    uploads, so an entry imported into UniFi before 0.8.5 keeps its 1340: what a new one gets is kept with its keys."""
    mtu = e.get("mtu") or keys.get("mtu") or WG_MTU
    return min(mtu, NS_MTU) if core in NS_CORES else mtu


# UDP ports UniFi OS itself uses: a DROP from our guard there would cut the gateway's own services.
UNIFI_UDP_PORTS = {1194: "OpenVPN", 1701: "L2TP", 1900: "SSDP", 3478: "STUN", 4500: "IPsec NAT-T",
                   5353: "mDNS", 5514: "syslog", 10001: "device discovery", 10003: "device discovery"}


def validate_entries(cfg):
    entries = cfg.get("entries") or []
    if not entries:
        raise ConfigError(tr("нужна хотя бы одна точка входа (entries)"))
    if len(entries) > MAX_ENTRIES:
        raise ConfigError(tr("не больше %d точек входа") % MAX_ENTRIES)
    ids, ports = set(), set()
    for e in entries:
        eid, port = e.get("id"), e.get("port")
        if not isinstance(eid, str) or not ENTRY_ID.match(eid):
            raise ConfigError(tr("entries: id %r — только a-z, 0-9 и '-', до 16 символов") % (eid,))
        if not isinstance(port, int) or not 1024 <= port <= 65535:
            raise ConfigError(tr("entries[%s]: порт должен быть 1024..65535") % eid)
        if port in UNIFI_UDP_PORTS:
            raise ConfigError(tr("entries[%s]: UDP-порт %d занят службами UniFi (%s)") % (eid, port, UNIFI_UDP_PORTS[port]))
        mtu = e.get("mtu", WG_MTU)
        if isinstance(mtu, bool) or not isinstance(mtu, int) or not 1280 <= mtu <= 1500:
            raise ConfigError(tr("entries[%s]: MTU должен быть числом 1280..1500") % eid)
        if eid in ids or port in ports:
            raise ConfigError(tr("entries: повтор id или порта (%s, %s)") % (eid, port))
        ids.add(eid)
        ports.add(port)
    return entries


# ---------------------------------------------------------------- keys for files and tags

def short_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:10]


def list_key(name):
    from .catalog import key
    return key(name)


def rule_set_key(url, with_ips=False):
    """One file per URL and setting: the same list with and without addresses are different files."""
    return "rs-" + short_hash(url) + ("-ip" if with_ips else "")


def subscription_key(section, name, shared=False):
    """The cache key of a subscription: per section, or one for a shared server («:» never stands in a
    section's name, so the two kinds cannot meet)."""
    return ":servers/" + name if shared else "%s/%s" % (section, name)


def section_target_tag(s):
    if s.get("fallback", {}).get("enabled"):
        return "fb:" + s["name"]
    if s.get("urltest", {}).get("enabled"):
        return "ut:" + s["name"]
    return "s:" + s["name"]


# ---------------------------------------------------------------- subscriptions

# Outbound types a JSON connection or a subscription patch may produce. Tor (executable_path, torrc,
# data_directory) and the legacy WireGuard outbound are left out: the first starts a program, the second
# has its own connection type.
JSON_OUTBOUND_TYPES = ("direct", "block", "socks", "http", "shadowsocks", "vmess", "trojan",
                       "hysteria", "hysteria2", "shadowtls", "tuic", "vless", "anytls", "ssh")
# Fields that make the core read files or run programs. The core runs as root, and a UniFi administrator
# who edits the panel has no shell: the panel must not become one.
FORBIDDEN_FIELD_NAMES = ("executable_path", "extra_args", "torrc", "data_directory")
FORBIDDEN_FIELD_SUFFIXES = ("_path", "_directory", "_file")


def _forbidden_field(obj, trail=""):
    if isinstance(obj, dict):
        for key, value in obj.items():
            k = str(key)
            here = trail + "." + k if trail else k
            if k.lower() in FORBIDDEN_FIELD_NAMES or k.lower().endswith(FORBIDDEN_FIELD_SUFFIXES):
                return here
            found = _forbidden_field(value, here)
            if found:
                return found
    elif isinstance(obj, list):
        for i, value in enumerate(obj):
            found = _forbidden_field(value, "%s[%d]" % (trail, i))
            if found:
                return found
    return None


def check_outbound(ob, where, plugin=True):
    """Refuse outbounds that would make the root core read local files or start programs. plugin: 0.7.1, the
    options of a Shadowsocks plugin too (links.check_plugin_opts); off only where the saved config is read,
    which must open for the owner to take such an option out."""
    if not isinstance(ob, dict) or "type" not in ob:
        raise ConfigError(tr("%s: нужен объект outbound sing-box с полем type") % where)
    if ob["type"] not in JSON_OUTBOUND_TYPES:
        raise ConfigError(tr("%s: тип outbound %r не разрешён (можно: %s)")
                          % (where, ob["type"], ", ".join(JSON_OUTBOUND_TYPES)))
    field = _forbidden_field(ob)
    if field:
        raise ConfigError(tr("%s: поле %s не разрешено — ядро не читает файлы и не запускает программы")
                          % (where, field))
    for key, value in ob.items() if plugin else ():
        if str(key).casefold() == "plugin_opts" and isinstance(value, str):  # Go matches names in any case
            try:
                check_plugin_opts(str(next((v for k, v in ob.items() if str(k).casefold() == "plugin"), ""))[:40], value)
            except LinkError as exc:
                raise ConfigError("%s: %s" % (where, exc))
    return ob


# 0.7.1: fields the core knows for some protocols only (checked with `sing-box check` of 1.14.10). One Hysteria2
# server added by the provider got the «multiplex» meant for the others, and the core refused the whole config.
PATCH_ONLY = {"multiplex": ("vless", "vmess", "trojan", "shadowsocks"), "packet_encoding": ("vless", "vmess"),
              "udp_over_tcp": ("shadowsocks", "socks"), "flow": ("vless",),
              **{k: ("hysteria", "hysteria2") for k in ("up_mbps", "down_mbps", "obfs", "server_ports", "hop_interval")},
              **{k: ("tuic",) for k in ("congestion_control", "udp_relay_mode", "udp_over_stream", "zero_rtt_handshake")},
              "security": ("vmess",), "alter_id": ("vmess",)}
QUIC = ("hysteria", "hysteria2", "tuic")  # their TLS is QUIC's own: with uTLS or REALITY the core never connects


def patch_outbound(ob, patch, nested=False):
    """Forkop's subscription JSON: nested objects are merged, null deletes, and tls/transport and the
    fields of PATCH_ONLY are not added to protocols that have none (a patch for VLESS must not touch
    Shadowsocks)."""
    for key, value in (patch or {}).items():
        if key == "tls" and isinstance(value, dict) and not nested and ob.get("type") in QUIC:
            value = {k: v for k, v in value.items() if k not in ("utls", "reality") or v is None}
        if value is None:
            ob.pop(key, None)
        elif isinstance(value, dict) and isinstance(ob.get(key), dict):
            patch_outbound(ob[key], value, True)
        elif isinstance(value, dict) and key in ("tls", "transport") and key not in ob:
            continue
        elif not nested and key not in ob and ob.get("type") not in PATCH_ONLY.get(key, (ob.get("type"),)):
            continue
        else:
            ob[key] = copy.deepcopy(value)
    return ob


# 0.5.2: «REALITY для новых серверов» (reality_pq of a link or a subscription). xtls/reality since
# 2026-09 (Xray 26.9+) drops a ClientHello without the X25519MLKEM768 key share, and sing-box-extended
# sends it only when asked to (tls.reality.support_x25519mlkem768; off by default, because a server on
# Xray older than 25.6 then fails instead). The official sing-box has no such option; sing-box-forkop
# always sends the share.
REALITY_PQ_CORES = ("extended",)


def _reality(ob):
    tls = ob.get("tls")
    reality = tls.get("reality") if isinstance(tls, dict) else None
    return isinstance(reality, dict) and bool(reality.get("enabled"))


def reality_pq_outbound(ob):
    """The outbound with the key share turned on, or as it is when it has no REALITY. A fingerprint whose
    hello has no such share (links.PQ_FINGERPRINTS) becomes chrome: the option only keeps what is there."""
    if not _reality(ob) or "support_x25519mlkem768" in ob["tls"]["reality"]:
        return ob
    tls = dict(ob["tls"], reality=dict(ob["tls"]["reality"], support_x25519mlkem768=True))
    utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
    if not utls.get("enabled") or utls.get("fingerprint") not in PQ_FINGERPRINTS:
        tls["utls"] = dict(utls, enabled=True, fingerprint="chrome")
    return dict(ob, tls=tls)


def reality_pq_warning(warnings, name):
    """Once per server: a shared one is built for every section that uses it."""
    text = _reality_pq_warning(name)
    if text not in warnings:
        warnings.append(text)


def _reality_pq_warning(name):
    return tr("%s: «REALITY для новых серверов» работает только с ядром sing-box-extended — с выбранным ядром "
              "настройка не действует") % name


def reality_pq_for(f):
    """0.5.3: (name, numbered) -> is «REALITY для новых серверов» on for that server. A provider's servers can
    share a name; the panel shows the second «DE» as «DE #2», so either way of naming one is understood:
    «DE» stands for all of them, «DE #2» for that one."""
    ok = name_filter(f)
    if (f or {}).get("mode", "all") == "only":
        return lambda name, numbered: ok(name) or ok(numbered)
    return lambda name, numbered: ok(name) and ok(numbered)


def subscription_nodes(conn, links, warnings, core=None):
    """Raw links -> [(display name, kind, payload)] after rename, prefix/suffix and filter.
    kind "outbound" (payload: sing-box outbound) or "sidecar" (payload: a link for sing-box-forkop)."""
    rules = parse_rename(conn.get("rename", ""))
    keep = name_filter(conn.get("filter"))
    allow = bool(conn.get("allow_insecure"))
    pq = bool(conn.get("reality_pq"))
    # 0.5.3: which of its servers; all unless said. Built only when on: a pattern left there with the switch
    # off is never compiled.
    pq_for = reality_pq_for(conn.get("reality_pq_filter")) if pq else None
    seen = {}  # name -> how many servers of the subscription had it so far
    pq_unused = False  # a REALITY server the chosen core cannot turn the key share on for
    unpatched = 0  # 0.8.5: xhttp servers the JSON patch passes by: they go to the core as links, not as objects
    out = []
    skipped = {}  # reason -> [servers, the first one's own message]: one line per reason, not per server

    def skip(exc, kind=None):
        row = skipped.setdefault(kind or str(exc), [0, str(exc)])
        row[0] += 1
    for link in links:
        try:
            forkop = needs_forkop(link)
            if forkop:
                name = link_summary(link)[0]
                payload = check_forkop_link(link, allow, core)
            else:
                name, payload = parse_link(link, allow, core)
        except LinkError as exc:
            skip(exc, exc.kind)
            continue
        name = name or tr("сервер")
        for rx, repl in rules:
            name = rx.sub(repl, name)
        name = (conn.get("prefix", "") + name + conn.get("suffix", "")).replace("/", "∕").strip() or tr("сервер")
        if not keep(name):
            continue
        seen[name] = seen.get(name, 0) + 1
        on = pq and pq_for(name, "%s #%d" % (name, seen[name]) if seen[name] > 1 else name)
        if on and core in REALITY_PQ_CORES:  # before the patch: what the patch says about it wins
            payload = reality_pq_link(payload) if forkop else reality_pq_outbound(payload)
        if forkop and conn.get("patch"):
            unpatched += 1
        if not forkop and conn.get("patch"):
            payload = patch_outbound(payload, conn["patch"])
            try:
                check_outbound(payload, conn["name"])
            except ConfigError as exc:
                skip(exc)
                continue
        if on and core == "sing-box" and not forkop and _reality(payload):
            pq_unused = True
        out.append((name, "sidecar" if forkop else "outbound", payload))
    if pq_unused:
        reality_pq_warning(warnings, conn["name"])
    if unpatched:
        text = tr("%s: «JSON-правка серверов» не действует на серверы xhttp (их %d) — они работают без неё") % (conn["name"], unpatched)
        if text not in warnings:
            warnings.append(text)
    for reason, (n, first) in skipped.items():
        warnings.append(tr("%s: пропущен сервер — %s") % (conn["name"], first) if n == 1 else
                        tr("%s: пропущено серверов: %d — %s") % (conn["name"], n, reason))
    return out


# ---------------------------------------------------------------- members of a section

class Built:
    def __init__(self, native=False, core="sing-box"):
        self.outbounds, self.endpoints, self.items, self.warnings = [], [], [], []
        self.tags = {"direct"}
        self.unloaded = set()  # 0.7.1: sections with a subscription that has no servers now
        self.bypass = []      # 0.8.0: (section, kind, what): what does not go as set up, for bypass.py
        # The main core runs AWG and xhttp itself (sing-box-forkop, sing-box-extended): no sidecar.
        self.native = native or core in ("forkop", "extended")
        self.core = core
        self.wg_keys = {}     # private key -> (tag, endpoint without tag, where)
        self.formats = {}     # member tag -> «VLESS · REALITY · TCP», for the panel (run/formats.json)

    def shared_wireguard(self, tag, ep, where):
        """A WireGuard/AmneziaWG key already used by another section: the same endpoint is reused
        (one device per key, like Forkop); different settings with the same key are refused, since
        the server keeps one session per key and two devices would keep taking it from each other."""
        body = {k: v for k, v in ep.items() if k != "tag"}
        seen = self.wg_keys.get(ep.get("private_key"))
        if seen is None:
            self.wg_keys[ep.get("private_key")] = (tag, body, where)
            return None
        if seen[1] != body:
            raise ConfigError(tr("%s: тот же ключ WireGuard, что у %s, но с другими настройками — сервер держит "
                              "один сеанс на ключ, и серверы секций отбирали бы его друг у друга") % (where, seen[2]))
        return seen[0]

    def add_outbound(self, tag, ob):
        ob = dict(ob)
        ob["tag"] = tag
        self.outbounds.append(ob)
        self.tags.add(tag)

    def mask_detour(self, ob):
        """0.5.4: a server with Xray's TCP mask (links.MASK_DETOUR) dials through the mask relay: one SOCKS
        outbound per mask, shared by the servers that have it."""
        detour = str(ob.get("detour") or "")
        if not detour.startswith(MASK_DETOUR):
            return ob
        from .maskrelay import socks_outbound
        spec = detour[len(MASK_DETOUR):]
        tag = MASK_TAG + short_hash(spec)
        if tag not in self.tags:
            self.add_outbound(tag, socks_outbound(tag, spec, self.core in NS_CORES))
        ob = dict(ob)
        ob["detour"] = tag
        return ob

    def to_sidecar(self, tag, kind, payload):
        if self.native:
            if kind == "awg":
                ep = dict(payload)
                ep["tag"] = tag
                if self.core == "extended":  # AmneziaWG is a WireGuard endpoint with "amnezia" there
                    ep["type"] = "wireguard"
                self.endpoints.append(ep)
                self.tags.add(tag)
            else:
                self.add_outbound(tag, {"type": "parser", "link": payload})
            return
        from .sidecar import socks_outbound
        self.add_outbound(tag, socks_outbound(tag, len(self.items)))
        self.items.append((tag, kind, payload))


def build_members(s, b, subscription_links):
    """Every connection of a section -> member tags in section order, with their display names."""
    members = []  # (tag, short name)
    taken = set()

    def unique(name):
        base, n, name = name, 2, name
        while name in taken:
            name = "%s #%d" % (base, n)
            n += 1
        taken.add(name)
        return name

    for c in s.get("connections") or []:
        ctype, cname = c["type"], c["name"]
        where = tr("секция «%s», сервер «%s»") % (s["name"], cname)
        if ctype == "subscription":
            links = subscription_links.get(subscription_key(s["name"], cname, c.get("shared")), [])
            if not links:
                b.warnings.append(tr("%s: подписка ещё не загружена или пуста") % where)
                b.unloaded.add(s["name"])
            for name, kind, payload in subscription_nodes(c, links, b.warnings, b.core):
                name = unique(name)
                tag = "%s/%s" % (s["name"], name)
                if kind == "sidecar":
                    b.to_sidecar(tag, "link", payload)
                    b.formats[tag] = link_format(payload)
                else:
                    b.add_outbound(tag, b.mask_detour(payload))
                    b.formats[tag] = outbound_format(payload)
                members.append((tag, name))
            continue
        name = unique(cname)
        tag = "%s/%s" % (s["name"], name)
        if ctype == "link":
            link = str(c.get("link", ""))
            try:
                forkop = needs_forkop(link)
                if forkop:
                    _, _, server, port = link_summary(link)
                    link = check_forkop_link(link, bool(c.get("allow_insecure")), b.core)
                else:
                    _, ob = parse_link(link, bool(c.get("allow_insecure")), b.core)
            except DeadServer as exc:
                # 0.7.1: built as 0.7.0 did, not left out: a section with this server alone keeps its «При сбое»
                # and its alert, and the timer goes on rebuilding the config for all the others
                _, ob = exc.built
                b.warnings.append(tr("%s: %s — скорее всего, такой сервер не отвечает. Возьмите у провайдера новую "
                                     "ссылку или уберите сервер из секции") % (where, exc))
            except LinkError as exc:
                raise ConfigError("%s: %s" % (where, exc))
            b.formats[tag] = link_format(link)
            if forkop:
                if not server or not port:
                    raise ConfigError(tr("%s: в ссылке нет адреса или порта сервера") % where)
            if c.get("reality_pq"):  # 0.5.2
                if b.core in REALITY_PQ_CORES:
                    if forkop:
                        link = reality_pq_link(link)
                    else:
                        ob = reality_pq_outbound(ob)
                elif b.core == "sing-box" and not forkop and _reality(ob):
                    reality_pq_warning(b.warnings, tr("сервер «%s»") % cname)
            if forkop:
                b.to_sidecar(tag, "link", link)
            else:
                b.add_outbound(tag, b.mask_detour(ob))
        elif ctype == "wireguard":
            try:
                _, ep, _ = parse_conf(str(c.get("conf", "")))
            except WgConfError as exc:
                raise ConfigError("%s: %s" % (where, exc))
            b.formats[tag] = outbound_format(ep)
            existing = b.shared_wireguard(tag, ep, where)
            if existing:
                if all(t != existing for t, _ in members):  # not twice in one group
                    members.append((existing, name))
                continue
            if needs_forkop_core(ep):
                b.to_sidecar(tag, "awg", ep)
            else:
                ep["tag"] = tag
                b.endpoints.append(ep)
                b.tags.add(tag)
        elif ctype == "json":
            ob = check_outbound(c.get("outbound"), where)
            b.add_outbound(tag, ob)
            b.formats[tag] = outbound_format(ob)
        members.append((tag, name))
    return members


def group_order(g, members):
    """0.8.5: the tags of a «По приоритету» group's servers in the order they are tried: «order» first, as the owner has
    put them, the others after them as in the section. Names picked one by one are an order themselves."""
    listed = g.get("mode", "only") == "only" and not g.get("include_regex")
    at = {}
    for n in g.get("include" if listed else "order") or []:
        at.setdefault(n, len(at))
    return [t for t, n in sorted(members, key=lambda m: at.get(m[1], len(at)))]


def build_section_target(s, members, settings, b):
    """The outbound a connection section routes to, or None when it has no members."""
    if not members:
        return None
    tags = [t for t, _ in members]
    waits = s["name"] in b.unloaded  # a subscription of it has no servers yet: not the owner's choice to mend
    test_url = settings.get("latency_test_url") or "https://www.gstatic.com/generate_204"
    ut_cfg, fb_cfg = s.get("urltest") or {}, s.get("fallback") or {}
    groups = fb_cfg.get("groups") or [{"mode": "rest"}]
    ut_tag, chosen = None, []

    def fastest(tag, among):
        interval, idle = ut_cfg.get("interval") or "3m", ut_cfg.get("idle_timeout") or "30m"
        if duration_seconds(idle) < duration_seconds(interval):
            idle = interval  # 0.7.1: or the core exits at start («interval must be less or equal than idle_timeout»)
        ob = {"type": "urltest", "tag": tag, "outbounds": among, "url": ut_cfg.get("url") or test_url,
              "interval": interval, "tolerance": int(ut_cfg.get("tolerance", 50)), "idle_timeout": idle}
        if ut_cfg.get("interrupt"):
            ob["interrupt_exist_connections"] = True
        b.outbounds.append(ob)
        b.tags.add(tag)
        return tag

    # 0.8.0: said of an auto-select that is used: «По приоритету» has none without a group that asks for it
    if any(g.get("urltest") and g.get("mode") != "direct" for g in groups) if fb_cfg.get("enabled") else ut_cfg.get("enabled"):
        f = ut_cfg.get("filter") or {}
        keep = name_filter(f)
        chosen = [t for t, n in members if keep(n)]
        if not chosen:
            # 0.7.1: said aloud: the provider renamed the servers, and the ones left out on purpose carry traffic.
            # Not while a subscription has no servers (its own line says so), nor of a list nobody filled in.
            if f.get("mode") != "only" or f.get("include") or f.get("include_regex"):
                if not waits:
                    b.warnings.append(tr("%s: под «Какие серверы участвуют» не подошёл ни один сервер — участвуют все. "
                                         "Возможно, провайдер их переименовал: выберите серверы заново.") % (tr("секция %r") % s["name"]))
                b.bypass.append((s["name"], "missing" if waits else "all", ""))
            chosen = tags
        if not fb_cfg.get("enabled"):
            ut_tag = fastest("ut:" + s["name"], chosen)
    if fb_cfg.get("enabled"):
        order, assigned, lost = [], set(), []
        for i, g in enumerate(groups):
            mode = g.get("mode", "only")
            if mode == "direct":
                if "direct" not in order:
                    order.append("direct")
                continue
            keep = name_filter(dict(g, mode="only" if mode == "only" else "except"))
            # 0.7.1: by name, not by what the group got: a group above may have taken its servers
            if mode == "only" and (g.get("include") or g.get("include_regex")) and not any(keep(n) for _, n in members):
                if not waits:
                    b.warnings.append(tr("%s: под группу «%s» не подошёл ни один сервер — возможно, провайдер их переименовал. "
                                         "Выберите серверы группы заново.") % (tr("секция %r") % s["name"], g.get("name") or "?"))
                lost.append(str(g.get("name") or "?"))
            own = group_order(g, [(t, n) for t, n in members if t not in assigned and keep(n)])
            assigned.update(own)
            # 0.8.5: the fastest of this group. It was the fastest of all the section's servers: a group «Европа» on top
            # went through any other server that was quicker. Those «Какие серверы участвуют» leaves out stay after it
            among = [t for t in own if t in chosen] if g.get("urltest") else []
            if len(among) > 1 or among and ut_cfg.get("url"):  # one is asked by the section's own address then, not the common one
                tag = base = "ut:%s/%s" % (s["name"], str(g.get("name") or "").strip() or i + 1)
                n = 2
                while tag in b.tags:
                    tag, n = "%s #%d" % (base, n), n + 1
                order.append(fastest(tag, among))
                # and its servers one by one: when several fall silent at once, the core may keep the auto-select on a dead
                # one for minutes. The timer goes on to the first of them that answers, and not past the group
                own = among + [t for t in own if t not in among]
            order += own
        if not order:
            order = tags
            if any(g.get(k) for g in groups for k in ("include", "include_regex", "exclude", "exclude_regex")):
                b.bypass.append((s["name"], "missing" if waits else "all", ""))
                lost = []
        if order == ["direct"] and any(g.get("mode", "only") != "direct" for g in groups):
            b.warnings.append(tr("%s: в группах «По приоритету» не осталось серверов — трафик секции идёт напрямую")
                              % (tr("секция %r") % s["name"]))
        # the step «Напрямую» came to the top: everything goes there, whatever stands below it
        if order[0] == "direct" and groups[0].get("mode", "only") != "direct":
            b.bypass.append((s["name"], "unloaded" if waits else "order", ""))
        elif lost:
            b.bypass.append((s["name"], "missing", "") if waits else (s["name"], "group", ", ".join(lost)))
        fb_tag = "fb:" + s["name"]
        b.outbounds.append({"type": "selector", "tag": fb_tag, "outbounds": order, "default": order[0],
                            "interrupt_exist_connections": bool(fb_cfg.get("interrupt"))})
        b.tags.add(fb_tag)
        return fb_tag
    if ut_tag:
        return ut_tag
    # 0.8.5: a WireGuard server that another section has too bears that section's name: this one goes through a group
    # of its own, or its traffic, its bypass and its alerts would all be said of the other one
    if len(tags) == 1 and tags[0] == "%s/%s" % (s["name"], members[0][1]):
        return tags[0]
    sel = "s:" + s["name"]
    b.outbounds.append({"type": "selector", "tag": sel, "outbounds": tags, "default": tags[0]})
    b.tags.add(sel)
    return sel


# ---------------------------------------------------------------- rule-sets

def wanted_rule_sets(cfg):
    """Every rule-set file the sections need: [(key, url, kind, with_ips)]. kind: list | user."""
    out, seen = [], set()
    for s in cfg.get("sections") or []:
        if not s.get("enabled", True):
            continue
        for name in s.get("lists") or []:
            from .catalog import files
            for key, url, with_ips in files(name):
                if key not in seen:
                    seen.add(key)
                    out.append((key, url, "list", with_ips))
        for rs in s.get("rule_sets") or []:
            key = rule_set_key(rs["url"], bool(rs.get("with_ips")))
            if key not in seen:
                seen.add(key)
                out.append((key, rs["url"], "user", bool(rs.get("with_ips"))))
    return out


def must_not_leak(s, settings):
    """A section whose traffic must not go past it: it blocks, or goes through a server with «При сбое: блокировать»."""
    return s.get("action") == "block" or (s.get("action") == "connection" and settings.get("on_failure", "direct") == "block")


def rule_set_format(path):
    return "source" if path.endswith(".json") else "binary"


# ---------------------------------------------------------------- DNS

def dns_server(spec, tag, resolver, detour=None):
    import ipaddress
    spec = str(spec).strip()
    bad = ConfigError(tr("DNS-сервер %r: ожидается IP, udp://, tcp://, tls://, https://, quic:// или h3://") % spec)
    try:
        ipaddress.ip_address(spec)  # a bare address, IPv6 included (2001:4860:4860::8888)
        spec_url = "udp://[%s]" % spec if ":" in spec else "udp://" + spec
    except ValueError:
        spec_url = spec if "://" in spec else "udp://" + spec
    try:
        parts = urlsplit(spec_url)
        port = parts.port
    except ValueError:
        raise bad
    kind = {"https": "https", "tls": "tls", "udp": "udp", "tcp": "tcp", "quic": "quic", "h3": "h3"}.get(parts.scheme)
    if not kind or not parts.hostname:
        raise bad
    s = {"type": kind, "tag": tag, "server": parts.hostname}
    if port:
        s["server_port"] = port
    if kind in ("https", "h3") and parts.path and parts.path != "/dns-query":
        s["path"] = parts.path
    try:
        ipaddress.ip_address(parts.hostname)
    except ValueError:
        s["domain_resolver"] = resolver
    if detour and detour != "direct":
        s["detour"] = detour
    return s


def fakeip_active(settings):
    """FakeIP answers only the devices of «Только для устройств»: a 198.18.x.x address is reachable only
    through unikop, and only the user knows which devices UniFi's Policy Engine sends here."""
    return bool(settings.get("fakeip")) and settings.get("dns_mode") == "singbox" and \
        bool(parse_devices(settings.get("dns_devices")))


def devices_meet(one, other):
    """Do these lists of addresses and networks have an address in common?"""
    nets = [[ipaddress.ip_network(x) for x in part] for part in (one, other)]
    return any(a.version == b.version and a.overlaps(b) for a in nets[0] for b in nets[1])


def build_dns(settings, section_targets, fakeip_rules=(), warnings=None, sidecar_asks=False):
    """fakeip_rules: the sections' domain conditions, answered with fake addresses (FakeIP on).
    sidecar_asks: 0.8.5, there are AmneziaWG servers in the second process, which asks here (sidecar.sidecar_config).
    section_targets: the usable sections only (enabled, with a server). A DNS section that is not one of
    them never turns into a silent direct path: with on_failure "block" the queries fail instead."""
    warnings = warnings if warnings is not None else []
    servers, rules = [{"type": "local", "tag": "local"}], []
    resolver = "local"
    boot = [x for x in settings.get("bootstrap_dns") or [] if str(x).strip()]
    if boot:
        servers.append(dns_server(boot[0], "bootstrap", "local"))
        resolver = "bootstrap"
    final = "local"
    main = [x for x in settings.get("dns_servers") or [] if str(x).strip()]
    via = settings.get("dns_detour_section") or ""
    refuse = False
    if via and not main:
        # A DNS section with no DNS server to send through it: the gateway's resolver would get the names.
        if settings.get("on_failure", "direct") == "block":
            refuse = True
            warnings.append(tr("DNS через секцию %r: не задан DNS-сервер — DNS-запросы отклоняются (при сбое: "
                               "блокировать). Укажите DNS-сервер в настройках DNS.") % via)
        else:
            warnings.append(tr("DNS через секцию %r: не задан DNS-сервер — запросы идут на DNS роутера, мимо "
                               "секции. Укажите DNS-сервер в настройках DNS.") % via)
    if main:
        detour = section_targets.get(via)
        if via and not detour:
            if settings.get("on_failure", "direct") == "block":
                refuse = True
                warnings.append(tr("DNS через секцию %r: секция выключена или без серверов — DNS-запросы "
                                   "отклоняются, пока она не заработает (при сбое: блокировать)") % via)
            else:
                warnings.append(tr("DNS через секцию %r: секция выключена или без серверов — DNS-сервер "
                                   "спрашивается напрямую (при сбое: напрямую)") % via)
        if not refuse:
            servers.append(dns_server(main[0], "dns-main", resolver, detour))
            final = "dns-main"
            if servers[-1]["type"] in ("udp", "tcp") and "/" in str(main[0]).split("://")[-1].strip().rstrip("/"):
                # 0.7.1: «1.1.1.1/dns-query» was meant as DoH and ran as plain DNS without a word
                warnings.append(tr("DNS-сервер %r: запросы идут без шифрования, путь после адреса не действует. "
                                   "Для DoH впишите адрес с https:// в начале.") % str(main[0]).strip())
    hosts = parse_hosts(settings.get("static_hosts", ""))
    if hosts:
        servers.append({"type": "hosts", "tag": "hosts", "predefined": hosts})
        # 0.7.1: the hosts server has addresses only and says «no such name» to HTTPS, SVCB or TXT, which a
        # resolver may keep for the whole name: those get an empty answer, as with FakeIP below
        rules.append({"domain": sorted(hosts), "query_type": ["A", "AAAA"], "action": "route", "server": "hosts"})
        rules.append({"domain": sorted(hosts), "action": "predefined", "rcode": "NOERROR"})
    if settings.get("dns_mode") == "singbox":
        # devices' own queries now come here: local names still go to UniFi's resolver
        rules.append(dict(LOCAL_DNS, action="route", server="local"))
    if fakeip_active(settings):
        # Always there while FakeIP is on, rules or not: devices keep a fake address for its TTL, and a
        # section whose servers are briefly gone must not turn those addresses into dead ends.
        servers.append({"type": "fakeip", "tag": "fakeip", "inet4_range": FAKEIP_RANGE})
        # Only the devices' own queries (dns-in): the core resolves the real name for the server and
        # for direct connections through default_domain_resolver, which no rule reaches.
        if sidecar_asks and final == "dns-main":  # with «Только для устройств» 0.0.0.0/0 it is one of the devices
            rules.append({"inbound": ["dns-in"], "source_ip_cidr": [NS_IP + "/32"], "action": "route", "server": final})
        for cond in fakeip_rules:
            rules.append(dict(cond, inbound=["dns-in"], query_type=["A", "AAAA"], action="route", server="fakeip"))
            # HTTPS/SVCB records carry the real addresses (ipv4hint) and ECH: Chrome and Apple would
            # connect to those instead of the fake one. An empty answer sends them to A/AAAA.
            rules.append(dict(cond, inbound=["dns-in"], query_type=["HTTPS", "SVCB"], action="predefined",
                              rcode="NOERROR"))
    if refuse:
        # Everything the rules above did not send to a local answer: no server may see it right now.
        rules.append({"action": "predefined", "rcode": "SERVFAIL"})
    out = {"servers": servers, "final": final, "strategy": settings.get("dns_strategy", "prefer_ipv4")}
    if rules:
        out["rules"] = rules
    return out, resolver


def _is_ip(host):
    try:
        ipaddress.ip_address(str(host or "").strip("[]"))
        return True
    except ValueError:
        return False


def route_resolver(settings, resolver, dns=None):
    """Who resolves a name the core dials itself (FakeIP and sniffed domains going direct). With the
    devices' DNS in sing-box, the DNS server of the settings: the gateway's resolver would hand the name
    to the ISP and could get its stub, or an upstream FakeIP, which is what FakeIP is there to avoid."""
    if settings.get("dns_mode") == "singbox" and any(str(x).strip() for x in settings.get("dns_servers") or []) \
            and (dns is None or any(x.get("tag") == "dns-main" for x in dns.get("servers", []))):
        return "dns-main"
    return resolver


def _server_hosts(x):
    """The names an outbound or endpoint dials: its server, its peers', the host of a parser's link."""
    if x.get("type") == "parser":
        try:
            return [urlsplit(x.get("link") or "").hostname]
        except ValueError:
            return []
    return [x.get("server")] + [p.get("address") for p in x.get("peers") or []]


# 0.8.5: the way of an xhttp download leg in a checked link (links._download_for_core)
DOWNLOAD_DIRECT, DOWNLOAD_TAG = "%22detour%22%3A%22direct%22", "direct-download"


def dns_section_servers_resolver(config, resolver):
    """0.5.8: «DNS через секцию» with the devices' DNS in sing-box. The core resolves a server's name by
    default_domain_resolver, dns-main, and dns-main goes through that very section: a server of it named by
    a domain was never reached ("DNS resolution loop detected") and the whole section stayed dead. Its
    servers, and whatever they go through, resolve with the gateway's resolver (or bootstrap), as with the
    router's DNS; the servers of other sections keep the DNS of the settings."""
    main = next((x for x in config["dns"]["servers"] if x.get("tag") == "dns-main" and x.get("detour")), None)
    if not main or config["route"].get("default_domain_resolver") != "dns-main":
        return
    endpoints = {x["tag"] for x in config.get("endpoints", []) if x.get("tag")}
    by_tag = {x["tag"]: x for x in config.get("outbounds", []) + config.get("endpoints", []) if x.get("tag")}
    seen, todo = set(), [main["detour"]]
    while todo:
        tag = todo.pop()
        if tag in seen or tag not in by_tag:
            continue
        seen.add(tag)
        x = by_tag[tag]
        detour = x.get("detour")
        todo += list(x.get("outbounds") or []) + ([detour] if detour else [])
        # A chained outbound (a JSON connection or a patch with a detour) hands its name on to the next
        # hop unresolved, and the far side resolves it: no resolver, or the name would resolve here.
        # Not the mask relay (the 0.5.6 resolver it needs) nor a WireGuard endpoint (resolves here anyway).
        chained = detour and tag not in endpoints and not str(detour).startswith(MASK_TAG) and \
            by_tag.get(detour, {}).get("type") != "direct"
        if x.get("type") == "parser" and DOWNLOAD_DIRECT in x.get("link", ""):
            # 0.8.5: the name of its download leg resolves as "direct" does, by dns-main: the same loop. A way out of
            # its own, before the server (the core looks for it while it builds that one); the traffic that goes
            # direct keeps the DNS of the settings.
            x["link"] = x["link"].replace(DOWNLOAD_DIRECT, DOWNLOAD_DIRECT.replace("direct", DOWNLOAD_TAG))
            if DOWNLOAD_TAG not in by_tag:
                by_tag[DOWNLOAD_TAG] = {"type": "direct", "tag": DOWNLOAD_TAG, "domain_resolver": resolver}
                config["outbounds"].insert(1, by_tag[DOWNLOAD_TAG])
        hosts = [h for h in _server_hosts(x) if h]
        if hosts and not chained and x.get("domain_resolver") in (None, "dns-main") and \
                not all(_is_ip(h) for h in hosts):
            x["domain_resolver"] = resolver


# ---------------------------------------------------------------- failover wrapper

def failover_tag(settings, target):
    """Sections reach their connection through a selector [target, direct]: the health check flips it
    to direct while the target is down, so a dead proxy never cuts the network (on_failure: direct).
    on_failure: block keeps the old behaviour — no wrapper, a dead proxy drops that traffic."""
    if target in (None, "direct") or settings.get("on_failure", "direct") != "direct":
        return target
    return FAILOVER_PREFIX + target


def failover_selectors(rules):
    used = []
    for r in rules:
        t = r.get("outbound", "")
        if t.startswith(FAILOVER_PREFIX) and t not in used:
            used.append(t)
    return [{"type": "selector", "tag": t, "outbounds": [t[len(FAILOVER_PREFIX):], "direct"],
             "default": t[len(FAILOVER_PREFIX):], "interrupt_exist_connections": True} for t in used]


def own_selector(b, tag):
    """Every server of every section, and direct to compare with (see SPEED_TAG, BOT_TAG)."""
    # 0.5.4: not the mask relay's SOCKS outbounds (Built.mask_detour): a way to servers, not one
    servers = [o["tag"] for o in b.outbounds if o.get("type") not in ("selector", "urltest")
               and not o["tag"].startswith(MASK_TAG)] + \
        [e["tag"] for e in b.endpoints]
    return {"type": "selector", "tag": tag, "outbounds": ["direct"] + [t for t in servers if t != "direct"],
            "default": "direct"}


# ---------------------------------------------------------------- the whole config

def generate(cfg, keys, subscription_links=None, clash_secret="", cache_path="cache.db", log_level=None,
             rule_set_files=None, now=None):
    """keys: {entry_id: {"server_private": str, "client_public": str}}. Returns (config, warnings)."""
    config, warnings, _ = generate_all(cfg, keys, subscription_links, clash_secret, cache_path, log_level,
                                       rule_set_files, now=now)
    return config, warnings


def strip_notes(rules, meta):
    """Takes «_note» out of every route rule; with meta, keeps them as meta["rules"] (rule by rule)."""
    notes = [r.pop("_note", None) for r in rules]
    if meta is not None:
        meta["rules"] = notes
    return rules


def greeting(port, ns):
    """0.8.5: in an entry's peer: where UniFi's client is, so that the core comes to it first. ns: the core is in the namespace."""
    return {"address": NS_GATEWAY if ns else "127.0.0.1", "port": port, "persistent_keepalive_interval": WG_KEEPALIVE}


def generate_all(cfg, keys, subscription_links=None, clash_secret="", cache_path="cache.db", log_level=None,
                 rule_set_files=None, strict_lists=False, meta=None, now=None, without=(), listed=(), client_ports=None):
    """generate() plus the sidecar items: [(tag, "awg" | "link", endpoint | link)] in port order.

    rule_set_files: {key: path} of downloaded rule-sets (see wanted_rule_sets); None = all present
    (validation only: paths are placeholders).
    strict_lists: a section that must not leak (it blocks, or it goes through a server with
    on_failure "block") but whose list was never downloaded refuses the whole config, so the running
    one stays. Without it (nothing runs yet) the section is left out with a warning that says so.
    without: 0.8.5: {key} of the lists the running config has no copy of either: no reason to refuse.
    meta: a dict to receive what is not sing-box config: "formats" {member tag: «VLESS · REALITY · TCP»}.
    listed, client_ports: 0.8.5, what only the gateway knows: srcip.listed_devices() and srcip.client_ports()."""
    try:
        cfg = normalize(cfg)
    except ModelError as exc:
        raise ConfigError(str(exc))
    settings = cfg["settings"]
    entries = validate_entries(cfg)
    entry_ids = [e["id"] for e in entries]
    subscription_links = subscription_links or {}
    core = cfg.get("core") or "sing-box"
    b = Built(core=core)
    host = NS_IP if core in NS_CORES else "127.0.0.1"  # where the gateway reaches the core's own services

    sections = [s for s in cfg["sections"] if s.get("enabled", True)]
    targets = {}
    for s in sections:
        if s["action"] != "connection":
            continue
        from .model import section_connections
        members = build_members(dict(s, connections=section_connections(cfg, s)), b, subscription_links)
        target = build_section_target(s, members, settings, b)
        if target is None:
            b.warnings.append(tr("секция %r: нет ни одного сервера — её трафик идёт %s") % (
                s["name"], tr("напрямую") if settings["on_failure"] == "direct" else tr("в блокировку")))
            waits = s["name"] in b.unloaded
            b.bypass.append((s["name"], ("unloaded" if waits else "empty") if settings["on_failure"] == "direct" else
                             "waiting" if waits else "blocked", ""))
        targets[s["name"]] = target

    wanted = wanted_rule_sets(cfg)
    fakeip = fakeip_active(settings)
    if rule_set_files is not None:
        files = rule_set_files
    else:
        files = {k: "/validate/%s.srs" % k for k, _, _, _ in wanted}
        if fakeip:
            files.update({k + DNS_TWIN_TAG: "/validate/%s.dns.json" % k for k, _, _, _ in wanted})
    rule_sets = [{"type": "local", "tag": k, "format": rule_set_format(files[k]), "path": files[k]}
                 for k, _, _, _ in wanted if k in files]
    if fakeip:
        rule_sets += [{"type": "local", "tag": k + DNS_TWIN_TAG, "format": "source", "path": files[k + DNS_TWIN_TAG]}
                      for k, _, _, _ in wanted if k in files and k + DNS_TWIN_TAG in files]
    present = {r["tag"] for r in rule_sets}

    def action(s, rule):
        if s["action"] == "block":
            rule["action"] = "reject"
            return rule
        if s["action"] == "bypass":
            target = "direct"
            # 0.4.8: the handshake split so that DPI matching the server name misses it
            if s.get("tls_fragment") == "record":
                rule["tls_record_fragment"] = True
            elif s.get("tls_fragment") == "tcp":
                rule["tls_fragment"] = True
        else:
            target = targets.get(s["name"])
            if target is None:
                if settings["on_failure"] == "direct":
                    target = "direct"
                else:
                    rule["action"] = "reject"
                    return rule
        rule["action"] = "route"
        rule["outbound"] = failover_tag(settings, target)
        return rule

    # Only our own inbounds route: a WireGuard endpoint of a section is an inbound too, and whatever its
    # server (or another client of that server) opens towards us must not leave through the gateway.
    dns_in = settings.get("dns_mode") == "singbox"
    own = [inbound_tag(e) for e in entry_ids] + (["lists-in"] if settings.get("lists_via_section") else []) + \
        (["dns-in"] if dns_in else []) + ["speed-in", "bot-in"]
    rules = [{"inbound": own, "invert": True, "action": "reject", "_note": {"kind": "foreign"}}]
    inbounds = []
    if dns_in:
        # IPv4 only, like the tunnel: "::" would stop the core on a kernel without IPv6
        inbounds.append({"type": "direct", "tag": "dns-in", "listen": "0.0.0.0" if host == "127.0.0.1" else host,
                         "listen_port": DNS_PORT})
        rules.append({"inbound": ["dns-in"], "action": "hijack-dns", "_note": {"kind": "dns"}})
        if not [x for x in settings.get("dns_servers") or [] if str(x).strip()]:
            b.warnings.append(tr("DNS через sing-box без своих DNS-серверов: запросы всё равно уходят резолверу "
                                 "роутера, а через него провайдеру. Укажите DNS-сервер (например, https://1.1.1.1/dns-query)."))
    if listed:
        # 0.8.5: a DNS server at home may be a listed device, and what is sent to it comes as 127.0.0.1 (see
        # "address" of the entries): answered here, as any DNS from a device, and not refused with the rest
        rules.append({"inbound": [inbound_tag(e["id"]) for e in entries], "ip_cidr": ["127.0.0.1/32"], "port": 53,
                      "action": "hijack-dns", "_note": {"kind": "dns"}})
    rules += [{"ip_cidr": GATEWAY_ONLY, "action": "reject", "_note": {"kind": "gateway"}}, {"action": "sniff"},
              {"protocol": "dns", "action": "hijack-dns", "_note": {"kind": "dns"}}]
    excluded = parse_devices(settings.get("excluded_devices"))
    if excluded:
        rules.append({"source_ip_cidr": excluded, "action": "route", "outbound": "direct", "_note": {"kind": "excluded"}})
    via = settings.get("lists_via_section")
    if via:
        inbounds.append({"type": "mixed", "tag": "lists-in", "listen": host, "listen_port": LISTS_PROXY_PORT})
        target = targets.get(via)
        if target:
            rules.append({"inbound": ["lists-in"], "action": "route", "outbound": failover_tag(settings, target)})
        elif settings.get("on_failure", "direct") == "block":
            # the lists' sources must not see the gateway's own address: no download until it works again
            rules.append({"inbound": ["lists-in"], "action": "reject"})
            b.warnings.append(tr("Списки через секцию %r: секция выключена или без серверов — списки не "
                                 "скачиваются, пока она не заработает (при сбое: блокировать)") % via)
        else:
            rules.append({"inbound": ["lists-in"], "action": "route", "outbound": "direct"})
            b.warnings.append(tr("Списки через секцию %r: секция выключена или без серверов — списки "
                                 "скачиваются напрямую (при сбое: напрямую)") % via)
    inbounds.append({"type": "mixed", "tag": "speed-in", "listen": host, "listen_port": SPEED_PORT})
    rules.append({"inbound": ["speed-in"], "action": "route", "outbound": SPEED_TAG, "_note": {"kind": "speedtest"}})
    inbounds.append({"type": "mixed", "tag": "bot-in", "listen": host, "listen_port": BOT_PORT})
    rules.append({"inbound": ["bot-in"], "action": "route", "outbound": BOT_TAG, "_note": {"kind": "bot"}})
    # 0.4.7: «Всё напрямую» on «Отладка» switches the core's Clash mode to Direct for a while (fixes.py):
    # every section is passed by, the lists above keep their own way.
    rules.append({"clash_mode": "Direct", "action": "route", "outbound": "direct", "_note": {"kind": "direct-mode"}})
    if settings.get("private_direct", True):
        rules.append({"ip_is_private": True, "action": "route", "outbound": "direct", "_note": {"kind": "private"}})
    if settings.get("bittorrent_direct"):
        rules.append({"protocol": "bittorrent", "action": "route", "outbound": "direct", "_note": {"kind": "bittorrent"}})
    if settings.get("disable_quic"):
        rules.append({"protocol": "quic", "action": "reject", "_note": {"kind": "quic"}})

    fakeip_rules = []
    by_address = []  # 0.8.5: sections of addresses alone: a device that gets a fake address of a site never meets them
    from .model import schedule_on
    # 0.5.0: a section off by its schedule routes nothing now; its servers stay (DNS or the lists may go
    # through it) and so do its lists. The timer rebuilds when that changes (core.schedule_tick).
    for s in [s for s in sections if schedule_on(s, now)]:
        where = tr("секция %r") % s["name"]
        for e in s.get("entries") or []:
            if e not in entry_ids:
                raise ConfigError(tr("%s: неизвестная точка входа %r") % (where, e))
        inbound = [inbound_tag(e) for e in s.get("entries") or []]
        dest = parse_destinations(s.get("destinations", ""))
        for rx in dest.get("domain_regex", []):
            # 0.7.1: here, not in normalize: a section switched off with such a line loads today and must go on
            if re2_refused(rx):
                raise ConfigError(tr("%s: регулярное выражение %r — sing-box (RE2) не поддерживает %s") % (where, rx, re2_refused(rx)))
            if not rx.isascii():
                b.warnings.append(tr("%s: «regex:%s» может не сработать: в соединениях такие имена записаны как xn--…. "
                                     "Впишите домен целиком или зону, например .рф") % (where, rx))
        for word in dest.get("domain_keyword", []):
            if not word.isascii():
                b.warnings.append(tr("%s: «keyword:%s» не сработает: в соединениях такие имена записаны как xn--…. "
                                     "Впишите домен целиком или зону, например .рф") % (where, word))
        sets, missing = [], []
        from .catalog import files as list_files, title as list_title
        missing_labels = []
        for name in s.get("lists") or []:
            for k, _, _ in list_files(name):
                (sets if k in present else missing).append(k)
                if k not in present and list_title(name) not in missing_labels:
                    missing_labels.append(list_title(name))
        for rs in s.get("rule_sets") or []:
            k = rule_set_key(rs["url"], bool(rs.get("with_ips")))
            (sets if k in present else missing).append(k)
            if k not in present and tr("набор правил") not in missing_labels:
                missing_labels.append(tr("набор правил"))
        strict = must_not_leak(s, settings)
        if strict and strict_lists and any(k not in without for k in missing):
            raise ListMissing(tr("%s: %s не скачан(ы), а без них секция не действует (%s) — применение отменено, "
                                 "работает прежняя конфигурация. Проверьте загрузку списков или уберите их из секции.")
                              % (where, ", ".join(missing_labels),
                                 tr("блокировка") if s["action"] == "block" else tr("при сбое: блокировать")))
        # 0.7.1: what the section still catches without those lists (its ports only narrow it)
        rest = bool(dest or sets or s.get("all_traffic") or parse_devices(s.get("all_traffic_devices")))
        if missing and strict and not rest:
            b.warnings.append(tr("%s: %s ещё не скачан(ы) — секция пока не действует, этот трафик идёт по секциям ниже "
                                 "(в итоге напрямую). Она заработает после загрузки списков.") % (where, ", ".join(missing_labels)))
        elif missing and strict:
            b.warnings.append(tr("%s: %s ещё не скачан(ы) — остальные условия секции работают, а этот трафик идёт по секциям "
                                 "ниже (в итоге напрямую)") % (where, ", ".join(missing_labels)))
        elif missing:
            b.warnings.append(tr("%s: %s ещё не скачан(ы), секция работает без них") % (where, ", ".join(missing_labels)))
        if missing and s["action"] == "connection":
            # 0.8.5: noted in Russian whatever the language is now: it is said later, perhaps in another one (bypass.current)
            b.bypass.append((s["name"], "lists", ", ".join("набор правил" if x == tr("набор правил") else x for x in missing_labels)))
        ports, ranges = parse_ports(s.get("ports", ""))
        devices = parse_devices(s.get("devices"))
        narrow = {}  # what narrows the section: ports, «Только для устройств», UniFi entries
        if ports:
            narrow["port"] = ports
        if ranges:
            narrow["port_range"] = ranges
        if devices:
            narrow["source_ip_cidr"] = devices
        if inbound:
            narrow["inbound"] = inbound
        # As Forkop does: own domains/IPs and rule sets are separate rules. sing-box ANDs a rule set of
        # more than one rule with the domains of the rule naming it, and a rule set's own ports or
        # addresses would widen the section, so a narrowed rule-set rule becomes logical AND.
        section_rules = []
        # «_note» says whose rule it is (the panel's «Куда пойдёт сайт?»); taken out before the config is written
        if dest:
            section_rules.append(dict(dest, _note={"kind": "dest", "section": s["name"]}, **narrow))
        if sets:
            note = {"kind": "lists", "section": s["name"]}
            if narrow:
                section_rules.append({"type": "logical", "mode": "and",
                                      "rules": [{"rule_set": sets}, dict(narrow)], "_note": note})
            else:
                section_rules.append({"rule_set": sets, "_note": note})
        # ports alone narrow nothing down when the section's lists are just not downloaded yet
        if not dest and not sets and not missing and (ports or ranges):
            section_rules.append(dict(narrow, _note={"kind": "ports", "section": s["name"]}))
        if section_rules:
            for rule in section_rules:
                rules.append(action(s, rule))
            # FakeIP for what goes through a server; ports and entries are unknown to a DNS query,
            # and a fake address of a connection that goes direct after all is dialled by name too.
            if fakeip and s["action"] == "connection" and targets.get(s["name"]) not in (None, "direct"):
                names = {k: v for k, v in dest.items() if k in DNS_FIELDS}
                twins = [k + DNS_TWIN_TAG for k in sets if k + DNS_TWIN_TAG in files]
                for cond in ([names] if names else []) + ([{"rule_set": twins}] if twins else []):
                    cond["source_ip_cidr"] = devices or parse_devices(settings.get("dns_devices"))
                    fakeip_rules.append(cond)
        elif missing and not strict and not rest:
            b.warnings.append(tr("%s: пропущена — кроме не скачанных списков условий нет") % where)
        whole = parse_devices(s.get("all_traffic_devices"))
        # 0.8.5: what the section does not do, though it looks so
        if (devices or inbound) and not (section_rules or missing or whole or s.get("all_traffic")) and \
                s["name"] not in (settings.get("dns_detour_section"), settings.get("lists_via_section")):
            b.warnings.append((tr("%s: условий нет, секция ничего не поймает. «Только для устройств» лишь сужает другие "
                                  "условия. Нужен весь трафик этих устройств — перенесите их в «Весь трафик устройств».")
                               if devices else
                               tr("%s: условий нет, секция ничего не поймает. «Только для точек входа» лишь сужает другие "
                                  "условия. Нужно всё — отметьте «Весь трафик этих точек входа».")) % where)
        if (ports or ranges) and s.get("all_traffic"):
            b.warnings.append(tr("%s: «Порты» не сужают «Весь трафик этих точек входа» — секция забирает всё, а не только "
                                 "порты %s. Нужны только порты — снимите эту отметку.") % (where, s["ports"]))
        elif (ports or ranges) and whole and not (dest or sets or missing):
            b.warnings.append((tr("%s: «Порты» не сужают «Весь трафик устройств» — от этих устройств секция забирает всё, от "
                                  "устройств из «Только для устройств» порты %s. Нужны только порты этих устройств — перенесите "
                                  "их в «Только для устройств».")
                               if devices else
                               tr("%s: «Порты» не сужают «Весь трафик устройств» — от этих устройств секция забирает всё, от остальных "
                                  "порты %s. Нужны только порты этих устройств — перенесите их в «Только для устройств»."))
                              % (where, s["ports"]))
        if fakeip and (dest or sets):
            if not any(k in DNS_FIELDS for k in dest) and not any(k + DNS_TWIN_TAG in files for k in sets):
                if not s.get("all_traffic") and not missing:
                    by_address.append((s["name"], devices, inbound, []))
            elif s["action"] == "connection" and targets.get(s["name"]) not in (None, "direct"):
                asked = devices or parse_devices(settings.get("dns_devices"))
                for _, their, entry, below in by_address:
                    if (not their or devices_meet(their, asked)) and (not entry or not inbound or set(entry) & set(inbound)):
                        below.append("«%s»" % s["name"])
        if whole:
            rule = {"source_ip_cidr": whole, "_note": {"kind": "devices", "section": s["name"]}}
            if inbound:
                rule["inbound"] = inbound
            rules.append(action(s, rule))
        if s.get("all_traffic"):
            rule = {"inbound": inbound or [inbound_tag(e) for e in entry_ids], "_note": {"kind": "all_traffic", "section": s["name"]}}
            if devices:
                rule["source_ip_cidr"] = devices
            rules.append(action(s, rule))
    for name, _, _, below in by_address:
        if below:
            b.warnings.append(tr("%s: в ней только IP-адреса, а сайты секций ниже (%s) при включённом FakeIP определяются по "
                                 "имени и сюда не попадут. Чтобы сайт шёл по этой секции, впишите в неё его имя.")
                              % (tr("секция %r") % name, ", ".join(below)))

    dns, resolver = build_dns(settings, {n: failover_tag(settings, t) for n, t in targets.items() if t}, fakeip_rules,
                              b.warnings, any(kind == "awg" for _, kind, _ in b.items))
    if settings.get("fakeip") and settings.get("dns_mode") == "singbox" and not fakeip and \
            any(s["action"] == "connection" for s in sections):
        b.warnings.append(tr("FakeIP ждёт устройств: укажите в Настройках → DNS «Только для устройств» те "
                             "устройства или сети, что Policy Engine направляет в unikop."))

    # 0.5.6: a server with a mask is dialed through the relay; sing-box hands a name on to a detour
    # unresolved unless the outbound has its own resolver. The relay then asked the gateway's resolver,
    # not the DNS of the settings (DoH, the strategy) that resolves every other server.
    # 0.5.8: with "DNS через секцию" too: dns_section_servers_resolver gives the gateway's resolver (or
    # bootstrap) to the servers of that section only; a masked server of another section keeps the DNS
    # of the settings, as its other servers do.
    mask_resolver = route_resolver(settings, resolver, dns)
    for ob in b.outbounds:
        if str(ob.get("detour") or "").startswith(MASK_TAG) and not ob.get("domain_resolver") and not _is_ip(ob.get("server")):
            ob["domain_resolver"] = mask_resolver

    endpoints = []
    for index, e in enumerate(entries):
        k = keys.get(e["id"]) or {}
        if not k.get("server_private") or not k.get("client_public"):
            raise ConfigError(tr("нет ключей для точки входа %r — выполните `unikop init`") % e["id"])
        local, remote = entry_addresses(index)
        mtu = entry_mtu(e, k, core)
        if mtu < e.get("mtu", 0):
            b.warnings.append(tr("точка входа «%s»: MTU %d для этого ядра велик, взят %d") % (e.get("name") or e["id"], e["mtu"], mtu))
        peer = {"public_key": k["client_public"], "allowed_ips": ["0.0.0.0/0"]}
        if (client_ports or {}).get(e["port"]):
            # 0.8.5: a restarted core does not know where UniFi's client is, and the client goes on with the old
            # session until 15 s of silence: that long the devices had no internet. With its port the core
            # greets it first. A port that is wrong by then changes nothing: the client comes by itself, as before.
            peer.update(greeting(client_ports[e["port"]], core in NS_CORES))
        endpoints.append({
            "type": "wireguard", "tag": inbound_tag(e["id"]), "system": False, "mtu": mtu,
            # 0.8.5: the core looks the source of every packet up here, and one it does not find costs a walk
            # over all the addresses it has open: with a torrent's hundreds of peers the whole entry was 3-20
            # times slower. remote is the source after UniFi's NAT; without it (preserve_source_ip) the devices'
            # own addresses are, hence listed. local stays the last one: the core dials from that.
            "address": ["%s/32" % ip for ip in listed] + [remote, local], "private_key": k["server_private"],
            "listen_port": e["port"], "peers": [peer],
        })

    config = {
        "log": {"level": log_level or settings.get("log_level", "warn"), "timestamp": True},
        "dns": dns,
        "endpoints": endpoints + b.endpoints,
        # DNS servers can go through a section that no route rule uses (one with no conditions)
        "outbounds": [{"type": "direct", "tag": "direct"}] + b.outbounds + failover_selectors(
            rules + [{"outbound": srv.get("detour", "")} for srv in dns["servers"]]) + [own_selector(b, tag) for tag in OWN_SELECTORS],
        "route": {"rules": strip_notes(rules, meta), "final": "direct", "default_domain_resolver": route_resolver(settings, resolver, dns)},
        "experimental": {
            # store_fakeip: devices keep a fake address for its TTL, a restarted core must still know it
            "cache_file": dict({"enabled": True, "path": cache_path}, **({"store_fakeip": True} if fakeip else {})),
            "clash_api": {"external_controller": "%s:9090" % host, "secret": clash_secret, "default_mode": "Rule"},
        },
    }
    dns_section_servers_resolver(config, resolver)
    if inbounds:
        config["inbounds"] = inbounds
    if rule_sets:
        config["route"]["rule_set"] = rule_sets
    if meta is not None:
        meta["formats"] = {t: f for t, f in b.formats.items() if f}
        # a section off by its schedule goes nowhere now: nothing to say of it
        meta["bypass"] = [x for x in dict.fromkeys(b.bypass) if any(s["name"] == x[0] and schedule_on(s, now) for s in sections)]
        # what each section goes through; not of one whose first step is «Напрямую» by choice: no VPN there
        meta["through"] = {s["name"]: targets[s["name"]] for s in sections if targets.get(s["name"]) and not (
            (s.get("fallback") or {}).get("enabled") and (s["fallback"].get("groups") or [{}])[0].get("mode") == "direct")}
    return config, b.warnings, b.items


def client_dns(settings):
    """The DNS line UniFi insists on. Queries that come through the tunnel are answered by sing-box
    (hijack-dns) whatever the address, so it only matters while the core is down and UniFi sends
    them straight out: a public IPv4 from the settings, else 1.1.1.1. Never our 10.77.N.1 — the
    route rejects 10.77.0.0/16 before DNS is recognised, and it is gone when the core stops."""
    for x in list(settings.get("bootstrap_dns") or []) + list(settings.get("dns_servers") or []):
        try:
            ip = ipaddress.ip_address(str(x).strip())
        except ValueError:
            continue
        if ip.version == 4 and ip.is_global:
            return str(ip)
    return "1.1.1.1"


def client_conf(cfg, keys, entry_id):
    """WireGuard .conf to upload in UniFi: Settings -> VPN -> VPN Client -> WireGuard."""
    entries = validate_entries(cfg)
    for index, e in enumerate(entries):
        if e["id"] != entry_id:
            continue
        k = keys[entry_id]
        _, remote = entry_addresses(index)
        return ("[Interface]\nPrivateKey = %s\nAddress = %s\nDNS = %s\nMTU = %d\n\n"
                "[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:%d\nAllowedIPs = 0.0.0.0/0\n"
                "PersistentKeepalive = %d\n") % (
                    k["client_private"], remote, client_dns(cfg.get("settings") or {}), entry_mtu(e, k, cfg.get("core") or "sing-box"),
                    k["server_public"], e["port"], WG_KEEPALIVE)
    raise ConfigError(tr("нет точки входа %r") % entry_id)
