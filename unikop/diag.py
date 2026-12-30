"""A diagnostic archive for an issue: versions, state, the config and the running sing-box config,
the units' logs and the network bits unikop touches, with the secrets taken out.

What is hidden: share links (only protocol and format stay), subscription addresses (host kept,
path and query gone), WireGuard and AmneziaWG configs, UUIDs, passwords, keys, HWID, the Clash
secret, server addresses (only the top-level domain stays), public IP addresses and MAC addresses.
What stays: section names, list names, the sections' own addresses, settings, private (LAN) addresses;
with the logs also the sites the devices open — the log is about them. README.txt inside says so, and
the panel too.
"""
import io
import ipaddress
import json
import os
import platform
import re
import tarfile
import time
import urllib.parse

from . import __version__, core
from .i18n import tr

HIDDEN = "<hidden>"
# keys whose values are secrets wherever they appear (sing-box outbounds, raw outbounds, patches)
SECRET_KEYS = {"uuid", "password", "private_key", "pre_shared_key", "psk", "secret", "short_id", "auth",
               "auth_str", "token", "hwid", "public_key", "peer_public_key", "reserved", "obfs_password",
               "username", "certificate", "certificate_path", "key_path",
               # 0.8.1: VLESS Encryption; SSH; the client's certificate of TLS; Hysteria v1's password (a string,
               # Hysteria 2 has a dictionary there, whose own fields are looked at)
               "encryption", "user", "private_key_passphrase", "host_key", "client_key", "client_certificate", "obfs"}
# public resolvers say which DNS is used, not who the user is
KNOWN_PUBLIC = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "77.88.8.8", "77.88.8.1",
                "94.140.14.14", "208.67.222.222", "2606:4700:4700::1111", "2001:4860:4860::8888"}
# keys that hold the address of a VPN server
SERVER_KEYS = {"server", "address", "endpoint"}
# 0.7.1: public DNS services say which DNS is used, like KNOWN_PUBLIC; under the second list the first
# label is the owner's profile there
PUBLIC_DNS = ("dns.google", "cloudflare-dns.com", "one.one.one.one", "quad9.net", "nextdns.io", "adguard-dns.com",
              "controld.com", "opendns.com", "yandex.net", "mullvad.net", "comss.one")
DNS_PROFILES = ("dns.nextdns.io", "d.adguard-dns.com", "dns.controld.com", "cloudflare-gateway.com")
# «<» and «>» of a server's placeholder until the file is ready: with real ones a link would end there
# for LINK_RE, and the rest of it (the keys) would stay
OPEN, CLOSE = "\ue000", "\ue001"
LINK_RE = re.compile(r"\b(vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|wireguard|wg|awg|socks5?|happ|sing-box)://[^\s\"'<>]+", re.I)
URL_RE = re.compile(r"\b(https?)://([^/\s\"'<>?#]+)([/?#][^\s\"'<>]*)?", re.I)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
MAC_RE = re.compile(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", re.I)
KEY_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/]{42,43}=(?![A-Za-z0-9+/=])")  # WireGuard keys
# 0.7.1: the same keys in hex: the core prints them so when a WireGuard server does not start
HEXKEY_RE = re.compile(r"\b(\w*_key=)[0-9a-f]{64}\b", re.I)
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
# 0.7.1: «2001:db8::5: no such host»: the last colon is the sentence's; with it nothing was hidden
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{1,4}:){1,6}:(?:[0-9A-Fa-f:]*[0-9A-Fa-f])?|(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4})"
                     r"(?![0-9A-Fa-f]|:[0-9A-Fa-f:])")
LOG_LINES = 1500
LOCAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8",
    "224.0.0.0/4", "255.255.255.255/32", "fc00::/7", "fe80::/10", "::1/128", "::/128", "ff00::/8")]


def _keep_ip(text):
    """LAN, loopback and link-local addresses say how the box is wired; public ones say who it is."""
    if text in KNOWN_PUBLIC:
        return True
    try:
        ip = ipaddress.ip_network(text, strict=False) if "/" in text else ipaddress.ip_network(text + ("/128" if ":" in text else "/32"))
    except ValueError:
        return True  # not an address after all (a version number, a time)
    # an explicit list: Python's is_private also covers documentation and reserved ranges
    return any(ip.version == n.version and ip.subnet_of(n) for n in LOCAL_NETS)


def mask_host(host):
    """A server address: whether it is an IP or a name, and the name's top-level domain."""
    host = str(host or "").strip().strip("[]")
    if not host or OPEN in host:  # nothing, or a placeholder already
        return host
    try:
        ip = ipaddress.ip_network(host, strict=False) if "/" in host else ipaddress.ip_address(host)
        return host if _keep_ip(host) else "<IPv%d>" % ip.version
    except ValueError:
        tld = host.rsplit(".", 1)[-1] if "." in host else ""
        return "<host>." + tld if tld else "<host>"


def mask_url(url):
    m = URL_RE.match(str(url or "").strip())
    if not m:
        return HIDDEN if url else url
    # 0.8.1: without the login: https://name:password@host
    return "%s://%s%s" % (m.group(1), m.group(2).rpartition("@")[2], "/…" if m.group(3) else "")


def text(s):
    """Free text (a log line, a command's output) with links, keys and public addresses taken out."""
    s = LINK_RE.sub(lambda m: "<%s link>" % m.group(1).lower(), s)
    s = URL_RE.sub(lambda m: mask_url(m.group(0)), s)
    s = UUID_RE.sub("<uuid>", s)
    s = MAC_RE.sub("<mac>", s)
    s = HEXKEY_RE.sub(r"\1<key>", KEY_RE.sub("<key>", s))
    s = IPV4_RE.sub(lambda m: m.group(1) if _keep_ip(m.group(1)) else "<IPv4>", s)
    s = IPV6_RE.sub(lambda m: m.group(1) if ":" not in m.group(1).strip(":") or _keep_ip(m.group(1)) else "<IPv6>", s)
    return s


def tree(value, key=None):
    """A JSON value (sing-box config, a raw outbound, a patch) with secret fields hidden."""
    k = str(key or "").lower()
    if isinstance(value, dict):
        if k == "headers":  # 0.8.1: Authorization, Cookie and whatever a provider calls its own
            return {kk: tree(vv, kk) if str(kk).lower() == "host" else HIDDEN for kk, vv in value.items()}
        return {kk: tree(vv, kk) for kk, vv in value.items()}
    if isinstance(value, list):
        if k in SECRET_KEYS and value:
            return [HIDDEN]
        if k in SERVER_KEYS:
            return [mask_host(v) if isinstance(v, str) else tree(v) for v in value]
        return [tree(v, key) for v in value]
    if isinstance(value, str):
        if k in SECRET_KEYS and value:
            return HIDDEN
        if k in SERVER_KEYS:
            host, sep, port = value.rpartition(":") if value.count(":") == 1 else (value, "", "")
            return mask_host(host) + (sep + port if sep else "")
        return text(value)
    return value


# ---------------------------------------------------------------- the owner's servers (0.7.1)
# Their addresses also stand where no field says so: the SNI and the Host header, the tag of a server
# without a name («Видео/203.0.113.7», a key of runtime.json), a line of the log. So they are collected
# first and replaced everywhere, each by a placeholder of its own: the same server reads the same in
# every file.

def _dials(value, add):
    """Every address and TLS / HTTP name an outbound or an endpoint uses; a REALITY SNI is someone else's site."""
    if isinstance(value, list):
        for v in value:
            _dials(v, add)
    if not isinstance(value, dict):
        return
    reality = value.get("reality")
    foreign = isinstance(reality, dict) and reality.get("enabled", True)
    for k, v in value.items():
        k = str(k).lower()
        if k in ("realitysettings", "reality_settings"):  # the same of an xhttp link's extra (Xray's names)
            continue
        if k == "link":  # 0.7.1: an xhttp server is in the running config as its link (type parser)
            _link_dials(v, add)
        if k in ("server", "address", "endpoint", "host") or k in ("server_name", "servername") and not foreign:
            for x in v if isinstance(v, list) else [v]:
                if isinstance(x, str) and "/" not in x:  # a prefix is the tunnel's own address
                    add(x)
        elif k == "plugin_opts":
            for x in re.findall(r"host=([^;]+)", str(v)):
                add(x)
        if isinstance(v, (dict, list)):
            _dials(v, add)


def _link_dials(link, add):
    from .links import DeadServer, _b64decode, link_summary, parse_link
    try:
        return _dials(parse_link(link, True)[1], add)
    except DeadServer as exc:  # 0.7.1: refused, but it may run from before
        _dials(exc.built[1], add)
    except Exception:  # xhttp has no outbound of the main core; another the core would not take
        pass
    try:
        if str(link).strip().lower().startswith("vmess://"):
            q = json.loads(_b64decode(str(link).strip()[len("vmess://"):]))
            add(q.get("add"))
        else:
            add(link_summary(link)[2])
            q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(link.strip()).query))
    except Exception:  # not a link at all
        return
    # 0.7.1: the core says the Host and the SNI of such a server in its errors too
    q = {str(k).lower(): v for k, v in q.items()}
    for k in ("host",) if q.get("security") == "reality" else ("host", "sni", "peer", "host_sni", "servername"):
        for x in str(q.get(k) or "").split(","):
            add(x)
    try:
        extra = q.get("extra") or "{}"  # downloadSettings there: a second server, for the way back
        _dials(json.loads(extra if extra.startswith("{") else _b64decode(extra)), add)
    except Exception:  # not JSON: the core does not take it either
        pass


def servers(cfg, extra=""):
    """{address: placeholder} of the servers that run, those of the config and of the cached subscriptions.
    extra: a text whose links count too (a config.json that cannot be read)."""
    masks = {}

    def add(host, dns=False):
        host = str(host or "").strip().lower()
        if host.count(":") == 1:
            host = host.split(":")[0]
        host = host.strip("[]").rstrip(".")
        if host in masks or not host:
            return
        n = len(set(masks.values())) + 1
        if mask_host(host).startswith("<IP"):
            masks[host] = "%sIPv%d-%d%s" % (OPEN, 6 if ":" in host else 4, n, CLOSE)
            return
        if "." not in host or _is_ip(host):  # a tag or «localhost»; a LAN address
            return
        tail = host.rsplit(".", 1)[-1]
        if dns:
            tail = next((p for p in DNS_PROFILES if host.endswith("." + p)), None)
            if not tail and any(host == p or host.endswith("." + p) for p in PUBLIC_DNS):
                return
            tail = tail or host.rsplit(".", 1)[-1]
        masks[host] = "%shost-%d%s.%s" % (OPEN, n, CLOSE, tail)
        try:
            masks.setdefault(host.encode("ascii").decode("idna"), masks[host])  # as its owner reads it
        except UnicodeError:
            pass

    def running(path):
        conf = core.read_json(path)
        for k in ("outbounds", "endpoints"):
            _dials(conf.get(k), add)
        for s in (conf.get("dns") or {}).get("servers") or []:
            add(s.get("server"), dns=True)

    def dns_settings():
        st = cfg.get("settings") or {}
        for v in [x for k in ("dns_servers", "bootstrap_dns") for x in st.get(k) or []]:
            v = str(v).strip()
            add(urllib.parse.urlsplit(v if "://" in v else "//" + v).hostname if v.count(":") < 2 or "://" in v else v, dns=True)

    def connections():
        lists = [cfg.get("servers") or []] + [s.get("connections") or [] for s in cfg.get("sections") or []]
        for c in [c for conns in lists for c in conns]:
            if c.get("link"):
                _link_dials(c["link"], add)
            for k in ("outbound", "patch"):
                _dials(c.get(k), add)
            for k in ("config", "conf"):
                for ep in re.findall(r"(?im)^\s*Endpoint\s*=\s*(\S+?)(?::\d+)?\s*$", str(c.get(k) or "")):
                    add(ep)

    def loose():
        for m in LINK_RE.finditer(extra):
            _link_dials(m.group(0), add)

    def subscriptions():
        for key, _ in core.section_subscriptions(cfg, unused=True):
            for link in core._cached_links(key):
                _link_dials(link, add)
    from . import sidecar
    for fn in (lambda: running(core.P.run_config), lambda: running(sidecar.config_path()), connections, loose, subscriptions, dns_settings):
        try:
            fn()
        except Exception:  # not there, or damaged: the other sources still count
            continue
    return masks


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


# from the start of a word only: tried from every letter of a long run (the hex of an AmneziaWG packet) it
# took seconds
_HOSTLIKE = re.compile(r"(?<![^\W_])[^\W_]+(?:[-._]+[^\W_]+)+")
_WORD = re.compile(r"[^\W_]+")


def known(value, masks):
    """A text or a JSON value, its keys too, with the servers' addresses replaced. A name is looked up as
    part of a longer one as well: «NL-vpn.example.org», «vpn.example.org.localdomain»."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            k = text(known(k, masks)) if isinstance(k, str) else k
            while k in out:  # never one server's numbers under another's
                k += "'"
            out[k] = known(v, masks)
        return out
    if isinstance(value, list):
        return [known(v, masks) for v in value]
    if not isinstance(value, str) or not masks:
        return value

    def name(m):
        s, words = m.group(0), [w.span() for w in _WORD.finditer(m.group(0))]
        out, i, done = [], 0, 0
        while i < len(words):
            for j in range(min(len(words), i + 20) - 1, i, -1):
                got = masks.get(s[words[i][0]:words[j][1]].lower())
                if got:
                    out += [s[done:words[i][0]], got]
                    done, i = words[j][1], j
                    break
            i += 1
        return "".join(out) + s[done:]
    value = _HOSTLIKE.sub(name, value)
    return IPV6_RE.sub(lambda m: masks.get(m.group(1).lower(), m.group(1)), value)


def _format(link):
    if re.fullmatch(r"<[^<>@/]*>", str(link)):  # done already
        return link
    try:
        from .formats import link_format
        return "<%s>" % link_format(link)
    except Exception:  # an odd link must not cost the whole archive
        return "<%s link>" % str(link).split("://", 1)[0][:12]


def _connection(c):
    """A server of a section or of «Серверы»: its kind and format, never its address or keys."""
    out = {k: v for k, v in c.items() if k in ("name", "type", "update_interval", "filter", "prefix", "suffix",
                                              "allow_insecure", "reality_pq", "reality_pq_filter", "user_agent",
                                              "enabled")}
    if c.get("link"):
        out["link"] = _format(c["link"])
    if c.get("url"):
        out["url"] = mask_url(c["url"])
    if c.get("hwid"):
        out["hwid"] = HIDDEN
    for k in ("config", "conf"):
        if c.get(k):
            out[k] = "<%d lines>" % len(str(c[k]).splitlines())
    for k in ("outbound", "patch"):
        if c.get(k):
            out[k] = tree(c[k])
    if c.get("rename"):
        out["rename"] = "<%d rules>" % len(str(c["rename"]).splitlines())
    return out


def config(cfg, masks=None):
    """config.json as it is, except the servers: sections, lists, devices and settings are the point."""
    cfg = json.loads(json.dumps(cfg))
    # the formats first: with a placeholder for its IPv6 address a link cannot be read any more
    for c in (cfg.get("servers") or []) + [c for s in cfg.get("sections") or [] for c in s.get("connections") or []]:
        if c.get("link"):
            c["link"] = _format(c["link"])
    cfg = known(cfg, masks)
    for s in cfg.get("sections") or []:
        s["connections"] = [_connection(c) for c in s.get("connections") or []]
    cfg["servers"] = [_connection(c) for c in cfg.get("servers") or []]
    st = cfg.get("settings") or {}
    for k in ("dns_servers", "bootstrap_dns", "dns_bootstrap"):
        if isinstance(st.get(k), list):  # 0.7.1: h3:// keeps the profile in the path as https:// does
            st[k] = [mask_url(v) if str(v).startswith("http") else re.sub(r"^(\w+://[^/]+)/.+", r"\1/…", str(v)) for v in st[k]]
    return _strings(cfg)


def singbox(conf):
    """The running core config. 0.7.1: the path of a DNS server is a profile's id («/abc123» of NextDNS)."""
    out = tree(conf)
    for s in (out.get("dns") or {}).get("servers") or []:
        if s.get("path"):
            s["path"] = "/…"
    return out


def _strings(value):
    """Every remaining string through text(): a link or a public address pasted where it was not expected."""
    if isinstance(value, dict):
        return {k: _strings(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_strings(v) for v in value]
    return text(value) if isinstance(value, str) else value


def _run(*args, timeout=8):
    try:
        p = core.run(*args, check=False, timeout=timeout)
        return (p.stdout or "") + (p.stderr or "")
    except Exception as exc:  # the tool is missing on this box, or hung
        return "(%s: %s)\n" % (args[0], exc)


def _read(path, limit=4096):
    try:
        with open(path, errors="replace") as f:
            return f.read(limit).strip()
    except OSError:
        return ""


def _ok(*args):
    """A command's output when it worked, else nothing (a probe for a value, not a report)."""
    try:
        p = core.run(*args, check=False, timeout=8)
        return p.stdout or "" if p.returncode == 0 else ""
    except Exception:  # missing on this box
        return ""


def device():
    """What the box is: model and firmware where UniFi OS tells, the Network app, kernel, Python."""
    def first(*cands):
        for c in cands:
            c = (c or "").strip()
            if c and not c.startswith("("):
                return c.splitlines()[0]
        return "?"
    return {
        "model": first(_ok("ubnt-device-info", "model"), _read("/etc/board.info").partition("board.name=")[2]),
        "unifi_os": first(_ok("ubnt-device-info", "firmware"), _read("/usr/lib/version")),
        "network": first(_ok("dpkg-query", "-W", "-f=${Version}", "unifi")),
        "kernel": platform.release(),
        "python": platform.python_version(),
        "arch": platform.machine(),
    }


def summary(dev, st, cfg, broken=None):
    lines = ["unikop %s" % __version__]
    try:
        from .update import build_info
        b = build_info()
        if b:
            lines.append("dev build %s" % b.get("commit", "")[:12])
    except Exception:
        pass
    try:
        cur = core.current_core()
        lines.append("core: %s %s" % (cur, (core.installed_version(cur) or "?") if cur else "-"))
    except Exception as exc:  # no core yet, or it does not start
        lines.append("core: ? (%s)" % exc)
    lines += ["%s: %s" % (k, v) for k, v in dev.items()]
    lines.append("service: %s" % st.get("service"))
    try:
        from . import persist
        ps = persist.status()
        lines.append("after firmware update: %s (package %s, cache %s, stored %s, on_boot.d %s)" % (
            ps["state"], ps.get("package") or "-", ps.get("registered"), ps.get("stored"), ps.get("hook")))
    except Exception as exc:
        lines.append("after firmware update: ? (%s)" % exc)
    lines.append("dns: %s, redirect %s" % ((cfg.get("settings") or {}).get("dns_mode", "?"), st.get("dns_redirect")))
    lines.append("preserve_source_ip: %s" % bool((cfg.get("settings") or {}).get("preserve_source_ip")))
    for e in st.get("entries") or []:
        lines.append("entry %s port %s: %s, handshake %s" % (e.get("id"), e.get("port"), e.get("iface") or "no VPN Client",
                                                           time.strftime("%Y-%m-%d %H:%M", time.localtime(e["handshake"])) if e.get("handshake") else "never"))
    for key, info in (st.get("subscriptions") or {}).items():
        lines.append("subscription %s: %s servers, updated %s, %s" % (
            key, info.get("nodes"), time.strftime("%Y-%m-%d %H:%M", time.localtime(info["updated"])) if info.get("updated") else "never",
            ", ".join("%s ×%d" % (k, n) for k, n in (info.get("formats") or {}).items()) or "-"))
    if broken:  # 0.7.1: as the panel does; without a word the archive looked like a wiped config
        lines.append("config.json: not readable, so what runs is shown instead: %s" % broken)
    lines.append("sections: %d, servers: %d" % (len(cfg.get("sections") or []), len(cfg.get("servers") or [])))
    return "\n".join(lines) + "\n"


def network(masks=None):
    """The bits of the box unikop changes: its units, NAT and filter rules, policy routing, tunnels."""
    out = []
    for title, args in (
            ("systemctl status", ["systemctl", "--no-pager", "--lines=0", "status", core.SERVICE + "*"]),
            ("unikop-boot", ["sh", "-c", "dpkg-query -W unikop-boot 2>&1; grep -H . /etc/default/ubnt-dpkg-* 2>&1 | head -n 30; "
                             "ls /persistent/dpkg/*/packages/unikop-boot_* /persistent/dpkg/*/status/unikop-boot 2>&1; ls /data/on_boot.d 2>&1"]),
            ("iptables -t nat (unikop)", ["sh", "-c", "iptables -t nat -S | grep -i -E 'unikop|51[89][0-9]{2}' || true"]),
            ("iptables (unikop)", ["sh", "-c", "iptables -S | grep -i -E 'unikop|51[89][0-9]{2}' || true"]),
            ("ip rule", ["ip", "rule"]),
            ("wg (handshakes)", ["wg", "show", "all", "latest-handshakes"]),
            ("wg (endpoints)", ["wg", "show", "all", "endpoints"]),
            ("df /data", ["df", "-h", "/data"]),
            ("free", ["free", "-m"]),
            ("uptime", ["uptime"])):
        out.append("## %s\n%s" % (title, _run(*args).rstrip()))
    return text(known("\n\n".join(out), masks)) + "\n"


def logs_text(masks=None, needed=()):
    from . import logs
    r = logs.read(None, "info", LOG_LINES, "", needed)
    rows = ["%s [%s] %s: %s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])), e["source"], e["level"], e["text"])
            for e in r.get("entries") or []]
    p = r.get("peers")
    if p:  # 0.8.1: said, or a reader takes the log for whole
        rows.insert(0, tr("(не вошли строки о попытках торрентов, на которые никто не ответил: %s, с %s)") % (
            (tr("не меньше %d") if p["more"] else "%d") % p["lines"], time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(p["since"]))))
    if r.get("error"):
        rows.insert(0, r["error"])
    return text(known("\n".join(rows), masks)) + "\n"


README = """unikop diagnostic archive / диагностический архив unikop

summary.txt   versions, service state, entries, subscriptions / версии, служба, точки входа, подписки
status.json   what the panel's Overview reads / то, что читает «Обзор»
config.json   unikop settings and sections / настройки и секции
sing-box.json the running core config / работающий конфиг ядра
runtime.json  server groups and delays / группы серверов и задержки
network.txt   units, iptables, ip rule, wg / службы, iptables, ip rule, wg
logs.txt      last %d log lines of the unikop units / последние строки журнала служб unikop

Hidden / скрыто: share links (protocol and format stay), subscription paths, WireGuard configs,
UUIDs, passwords, keys, HWID, server addresses (the top-level domain stays), public IP and MAC
addresses. <host-1>.net and <IPv4-2> are the same server in every file / один и тот же сервер.
Kept / оставлено: section and list names, the sections' own addresses, settings, LAN addresses.
With the logs also the sites the devices open: in logs.txt and in the connections of runtime.json.
Look through both before you attach the archive to a public issue.
Если архив с логами, просмотрите logs.txt и runtime.json перед тем, как прикладывать его к публичному
issue: в журнале и в открытых соединениях остаются сайты, которые открывают устройства.
""" % LOG_LINES


def build(include_logs=True, needed=()):
    """(file name, gzip bytes). Every part is best effort: a broken piece says so in its file. needed: see logs.read."""
    files = {"README.txt": README}
    masks = {}

    def part(name, fn):
        try:
            v = fn()
            files[name] = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, indent=1) + "\n"
        except Exception as exc:  # one failing part (no journal, a broken config) must not lose the rest
            files[name] = "(%s)\n" % text(known(str(exc), masks))
        files[name] = files[name].replace(OPEN, "<").replace(CLOSE, ">")
    broken = raw = ""
    try:
        cfg = core.load_config()
    except Exception as exc:
        cfg = core.applied_config() or dict(core.DEFAULT_CONFIG)
        if os.path.exists(core.P.config):
            broken, raw = str(exc), _read(core.P.config, 1 << 24)
    masks.update(servers(cfg, raw))
    st = {}
    try:
        st = core.status()
    except Exception as exc:
        st = {"error": str(exc)}
    dev = device()

    def runtime():
        rt = core.runtime()
        if not include_logs:  # 0.7.1: which device has which site open is as private as the log
            rt.pop("connections", None)
        return tree(known(rt, masks))
    part("summary.txt", lambda: text(known(summary(dev, st, cfg, broken), masks)))
    part("status.json", lambda: tree(known(st, masks)))
    part("config.json", lambda: config(cfg, masks))
    part("sing-box.json", lambda: singbox(known(core.read_json(core.P.run_config), masks)) if os.path.exists(core.P.run_config)
         else {"note": tr("ядро ещё не запускалось")})
    part("runtime.json", runtime)
    part("network.txt", lambda: network(masks))
    if include_logs:
        part("logs.txt", lambda: text(known(logs_text(masks, needed), masks)))
    stamp = time.strftime("%Y%m%d-%H%M")
    name = "unikop-diag-%s-%s.tar.gz" % (__version__, stamp)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        root = name[:-len(".tar.gz")]
        for fname, body in files.items():
            data = body.encode("utf-8")
            info = tarfile.TarInfo("%s/%s" % (root, fname))
            info.size, info.mtime, info.mode = len(data), int(time.time()), 0o644
            tar.addfile(info, io.BytesIO(data))
    return name, buf.getvalue()
