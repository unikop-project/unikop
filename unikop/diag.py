"""A diagnostic archive for an issue: versions, state, the config and the running sing-box config,
the units' logs and the network bits unikop touches, with the secrets taken out.

What is hidden: share links (only protocol and format stay), subscription addresses (host kept,
path and query gone), WireGuard and AmneziaWG configs, UUIDs, passwords, keys, HWID, the Clash
secret, server addresses (only the top-level domain stays), public IP addresses and MAC addresses.
What stays: section names, list names, settings, private (LAN) addresses and the domains sites were
opened by — the log is about them. README.txt inside says so, and the panel too.
"""
import io
import ipaddress
import json
import os
import platform
import re
import tarfile
import time

from . import __version__, core
from .i18n import tr

HIDDEN = "<hidden>"
# keys whose values are secrets wherever they appear (sing-box outbounds, raw outbounds, patches)
SECRET_KEYS = {"uuid", "password", "private_key", "pre_shared_key", "psk", "secret", "short_id", "auth",
               "auth_str", "token", "hwid", "public_key", "peer_public_key", "reserved", "obfs_password",
               "username", "certificate", "certificate_path", "key_path"}
# public resolvers say which DNS is used, not who the user is
KNOWN_PUBLIC = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "77.88.8.8", "77.88.8.1",
                "94.140.14.14", "208.67.222.222", "2606:4700:4700::1111", "2001:4860:4860::8888"}
# keys that hold the address of a VPN server
SERVER_KEYS = {"server", "address", "endpoint"}
LINK_RE = re.compile(r"\b(vless|vmess|trojan|ss|ssr|hysteria2?|hy2|tuic|wireguard|wg|awg|socks5?|happ|sing-box)://[^\s\"'<>]+", re.I)
URL_RE = re.compile(r"\b(https?)://([^/\s\"'<>?#]+)([/?#][^\s\"'<>]*)?", re.I)
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
MAC_RE = re.compile(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", re.I)
KEY_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/]{42,43}=(?![A-Za-z0-9+/=])")  # WireGuard keys
IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f:]*)(?![0-9A-Fa-f:])")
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
    if not host:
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
    return "%s://%s%s" % (m.group(1), m.group(2), "/…" if m.group(3) else "")


def text(s):
    """Free text (a log line, a command's output) with links, keys and public addresses taken out."""
    s = LINK_RE.sub(lambda m: "<%s link>" % m.group(1).lower(), s)
    s = URL_RE.sub(lambda m: mask_url(m.group(0)), s)
    s = UUID_RE.sub("<uuid>", s)
    s = MAC_RE.sub("<mac>", s)
    s = KEY_RE.sub("<key>", s)
    s = IPV4_RE.sub(lambda m: m.group(1) if _keep_ip(m.group(1)) else "<IPv4>", s)
    s = IPV6_RE.sub(lambda m: m.group(1) if ":" not in m.group(1).strip(":") or _keep_ip(m.group(1)) else "<IPv6>", s)
    return s


def tree(value, key=None):
    """A JSON value (sing-box config, a raw outbound, a patch) with secret fields hidden."""
    k = str(key or "").lower()
    if isinstance(value, dict):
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


def _connection(c):
    """A server of a section or of «Серверы»: its kind and format, never its address or keys."""
    out = {k: v for k, v in c.items() if k in ("name", "type", "update_interval", "filter", "prefix", "suffix",
                                              "allow_insecure", "reality_pq", "reality_pq_filter", "user_agent",
                                              "enabled")}
    if c.get("link"):
        try:
            from .formats import link_format
            out["link"] = "<%s>" % link_format(c["link"])
        except Exception:  # an odd link must not cost the whole archive
            out["link"] = "<%s link>" % str(c["link"]).split("://", 1)[0][:12]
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


def config(cfg):
    """config.json as it is, except the servers: sections, lists, devices and settings are the point."""
    cfg = json.loads(json.dumps(cfg))
    for s in cfg.get("sections") or []:
        s["connections"] = [_connection(c) for c in s.get("connections") or []]
    cfg["servers"] = [_connection(c) for c in cfg.get("servers") or []]
    st = cfg.get("settings") or {}
    for k in ("dns_servers", "dns_bootstrap"):
        if isinstance(st.get(k), list):
            st[k] = [mask_url(v) if str(v).startswith("http") else v for v in st[k]]
    return _strings(cfg)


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


def summary(dev, st, cfg):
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
    lines.append("sections: %d, servers: %d" % (len(cfg.get("sections") or []), len(cfg.get("servers") or [])))
    return "\n".join(lines) + "\n"


def network():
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
    return text("\n\n".join(out)) + "\n"


def logs_text():
    from . import logs
    r = logs.read(None, "info", LOG_LINES)
    rows = ["%s [%s] %s: %s" % (time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e["ts"])), e["source"], e["level"], e["text"])
            for e in r.get("entries") or []]
    if r.get("error"):
        rows.insert(0, r["error"])
    return text("\n".join(rows)) + "\n"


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
addresses.
Kept / оставлено: section and list names, settings, LAN addresses and the domains of sites in the
log. Look through logs.txt before you attach the archive to a public issue.
Просмотрите logs.txt перед тем, как прикладывать архив к публичному issue: в журнале остаются
домены сайтов.
""" % LOG_LINES


def build(include_logs=True):
    """(file name, gzip bytes). Every part is best effort: a broken piece says so in its file."""
    files = {"README.txt": README}

    def part(name, fn):
        try:
            v = fn()
            files[name] = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, indent=1) + "\n"
        except Exception as exc:  # one failing part (no journal, a broken config) must not lose the rest
            files[name] = "(%s)\n" % text(str(exc))
    try:
        cfg = core.load_config()
    except Exception:
        cfg = dict(core.DEFAULT_CONFIG)
    st = {}
    try:
        st = core.status()
    except Exception as exc:
        st = {"error": str(exc)}
    dev = device()
    part("summary.txt", lambda: text(summary(dev, st, cfg)))
    part("status.json", lambda: tree(st))
    part("config.json", lambda: config(cfg))
    part("sing-box.json", lambda: tree(json.load(open(core.P.run_config))) if os.path.exists(core.P.run_config)
         else {"note": tr("ядро ещё не запускалось")})
    part("runtime.json", lambda: tree(core.runtime()))
    part("network.txt", network)
    if include_logs:
        part("logs.txt", lambda: text(logs_text()))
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
