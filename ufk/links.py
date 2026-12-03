"""Share links (vless://, vmess://, trojan://, ss://, hysteria2://, tuic://) to sing-box outbounds.

Targets sing-box 1.13 outbound syntax. Stdlib only, Python 3.9+ (UniFi OS 4 ships Debian 11).
Anything that would silently weaken security (allowInsecure, insecure=1) is refused unless the
connection explicitly opts in with "allow_insecure": true.
"""
import base64
import binascii
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit


class LinkError(ValueError):
    pass


SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,19}://")


def _b64decode(text):
    text = text.strip().replace("\n", "").replace("\r", "")
    pad = "=" * (-len(text) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return decoder(text + pad).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    raise LinkError("не удалось декодировать base64")


def _query(parts):
    return {k: v[-1] for k, v in parse_qs(parts.query, keep_blank_values=True).items()}


def _first(q, *names, default=""):
    for n in names:
        if q.get(n, "") != "":
            return q[n]
    return default


def _truthy(value):
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _port(value, scheme):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise LinkError(scheme + ": не указан порт")
    if not 0 < port < 65536:
        raise LinkError(scheme + ": некорректный порт %s" % value)
    return port


def _host_port(parts, scheme):
    host = parts.hostname
    if not host:
        raise LinkError(scheme + ": не указан адрес сервера")
    try:
        port = parts.port
    except ValueError:
        raise LinkError(scheme + ": некорректный порт")
    return host, _port(port, scheme)


def _name(parts, default):
    return unquote(parts.fragment).strip() or default


def _check_insecure(q, allow_insecure, scheme):
    flag = _truthy(_first(q, "allowInsecure", "allow_insecure", "insecure", "skip-cert-verify"))
    if flag and not allow_insecure:
        raise LinkError(scheme + ": ссылка отключает проверку сертификата (insecure); "
                        "разрешите явно через \"allow_insecure\": true")
    return flag


def _tls(q, host, insecure, default_alpn=None):
    tls = {"enabled": True}
    sni = _first(q, "sni", "peer", "host_sni")
    tls["server_name"] = sni or host
    alpn = _first(q, "alpn")
    if alpn:
        tls["alpn"] = [a for a in unquote(alpn).split(",") if a]
    elif default_alpn:
        tls["alpn"] = list(default_alpn)
    if insecure:
        tls["insecure"] = True
    fp = _first(q, "fp", "fingerprint")
    if fp and fp != "none":
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def _transport(q, scheme):
    net = _first(q, "type", "net", default="tcp").lower()
    host = unquote(_first(q, "host"))
    path = unquote(_first(q, "path"))
    if net in ("tcp", "raw", ""):
        if _first(q, "headerType").lower() == "http":
            t = {"type": "http"}
            if host:
                t["host"] = [h for h in host.split(",") if h]
            if path:
                t["path"] = path
            return t
        return None
    if net == "ws":
        t = {"type": "ws", "path": path or "/"}
        if "?ed=" in t["path"]:
            base, _, ed = t["path"].partition("?ed=")
            t["path"] = base or "/"
            try:
                t["max_early_data"] = int(ed.split("&")[0])
                t["early_data_header_name"] = "Sec-WebSocket-Protocol"
            except ValueError:
                pass
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "grpc":
        return {"type": "grpc", "service_name": unquote(_first(q, "serviceName", "service_name", "path"))}
    if net in ("h2", "http"):
        t = {"type": "http"}
        if host:
            t["host"] = [h for h in host.split(",") if h]
        if path:
            t["path"] = path
        return t
    if net == "httpupgrade":
        t = {"type": "httpupgrade", "path": path or "/"}
        if host:
            t["host"] = host
        return t
    raise LinkError("%s: транспорт %r не поддерживается sing-box" % (scheme, net))


def _apply_security(out, q, host, insecure, scheme):
    security = _first(q, "security", default="none").lower()
    if security in ("tls", "xtls"):
        out["tls"] = _tls(q, host, insecure)
    elif security == "reality":
        pbk = _first(q, "pbk", "publicKey", "public_key")
        if not pbk:
            raise LinkError(scheme + ": REALITY без публичного ключа (pbk)")
        tls = _tls(q, host, False)
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": _first(q, "sid", "shortId", "short_id")}
        tls.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
        out["tls"] = tls
    elif security not in ("none", ""):
        raise LinkError("%s: security=%s не поддерживается" % (scheme, security))


def parse_vless(link, allow_insecure=False):
    parts = urlsplit(link)
    q = _query(parts)
    host, port = _host_port(parts, "vless")
    uuid = unquote(parts.username or "")
    if not uuid:
        raise LinkError("vless: не указан UUID")
    insecure = _check_insecure(q, allow_insecure, "vless")
    out = {"type": "vless", "server": host, "server_port": port, "uuid": uuid, "packet_encoding": "xudp"}
    flow = _first(q, "flow")
    if flow:
        out["flow"] = flow
    _apply_security(out, q, host, insecure, "vless")
    transport = _transport(q, "vless")
    if transport:
        out["transport"] = transport
    return _name(parts, host), out


def parse_trojan(link, allow_insecure=False):
    parts = urlsplit(link)
    q = _query(parts)
    host, port = _host_port(parts, "trojan")
    password = unquote(parts.username or "")
    if not password:
        raise LinkError("trojan: не указан пароль")
    insecure = _check_insecure(q, allow_insecure, "trojan")
    out = {"type": "trojan", "server": host, "server_port": port, "password": password}
    q.setdefault("security", "tls")
    _apply_security(out, q, host, insecure, "trojan")
    transport = _transport(q, "trojan")
    if transport:
        out["transport"] = transport
    return _name(parts, host), out


def parse_vmess(link, allow_insecure=False):
    data = _b64decode(link[len("vmess://"):])
    try:
        v = json.loads(data)
    except ValueError:
        raise LinkError("vmess: поддерживается только формат v2rayN (base64 JSON)")
    host = str(v.get("add", "")).strip()
    if not host:
        raise LinkError("vmess: не указан адрес сервера")
    port = _port(v.get("port"), "vmess")
    q = {
        "type": str(v.get("net", "tcp")), "host": str(v.get("host", "")), "path": str(v.get("path", "")),
        "headerType": str(v.get("type", "")), "security": "tls" if str(v.get("tls", "")) == "tls" else "none",
        "sni": str(v.get("sni", "")), "alpn": str(v.get("alpn", "")), "fp": str(v.get("fp", "")),
        "allowInsecure": str(v.get("allowInsecure", v.get("skip-cert-verify", ""))),
    }
    if q["type"] == "grpc":
        q["serviceName"] = q["path"]
    insecure = _check_insecure(q, allow_insecure, "vmess")
    out = {"type": "vmess", "server": host, "server_port": port, "uuid": str(v.get("id", "")),
           "security": str(v.get("scy", "") or "auto"), "alter_id": int(v.get("aid", 0) or 0),
           "packet_encoding": "xudp"}
    if not out["uuid"]:
        raise LinkError("vmess: не указан UUID")
    _apply_security(out, q, host, insecure, "vmess")
    transport = _transport(q, "vmess")
    if transport:
        out["transport"] = transport
    return str(v.get("ps", "")).strip() or host, out


SS_PLUGINS = {"obfs-local": "obfs-local", "simple-obfs": "obfs-local", "v2ray-plugin": "v2ray-plugin"}


def parse_ss(link, allow_insecure=False):
    body = link[len("ss://"):]
    body, _, fragment = body.partition("#")
    name = unquote(fragment).strip()
    if "@" not in body:  # legacy: ss://base64(method:password@host:port)
        body, _, query = body.partition("?")
        decoded = _b64decode(body)
        body = decoded + ("?" + query if query else "")
    userinfo, _, rest = body.rpartition("@")
    if ":" not in userinfo:
        userinfo = _b64decode(unquote(userinfo))
    else:
        userinfo = unquote(userinfo)
    method, sep, password = userinfo.partition(":")
    if not sep or not method or not password:
        raise LinkError("ss: не удалось разобрать метод и пароль")
    parts = urlsplit("ss://x@" + rest)
    q = _query(parts)
    host, port = _host_port(parts, "ss")
    out = {"type": "shadowsocks", "server": host, "server_port": port, "method": method.lower(), "password": password}
    plugin = unquote(_first(q, "plugin"))
    if plugin:
        pname, _, opts = plugin.partition(";")
        if pname not in SS_PLUGINS:
            raise LinkError("ss: плагин %r не поддерживается" % pname)
        out["plugin"] = SS_PLUGINS[pname]
        if opts:
            out["plugin_opts"] = opts
    if _truthy(_first(q, "uot", "udp-over-tcp")):
        out["udp_over_tcp"] = True
    return name or host, out


def _hy2_ports(netloc_port):
    # "443" or "443,20000-30000"
    items = [p for p in netloc_port.split(",") if p]
    main = None
    ranges = []
    for item in items:
        if "-" in item:
            a, b = item.split("-", 1)
            ranges.append("%d:%d" % (_port(a, "hysteria2"), _port(b, "hysteria2")))
        elif main is None:
            main = _port(item, "hysteria2")
        else:
            p = _port(item, "hysteria2")
            ranges.append("%d:%d" % (p, p))
    return main, ranges


def parse_hysteria2(link, allow_insecure=False):
    scheme = "hysteria2"
    raw = link.split("://", 1)[1]
    raw_netloc = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    userinfo, _, hostport = raw_netloc.rpartition("@")
    if hostport.startswith("["):
        host, _, port_part = hostport[1:].partition("]")
        port_part = port_part.lstrip(":")
    else:
        host, _, port_part = hostport.partition(":")
    if not host:
        raise LinkError("hysteria2: не указан адрес сервера")
    parts = urlsplit("hysteria2://x@h" + link.split(raw_netloc, 1)[1])
    q = _query(parts)
    main_port, ranges = _hy2_ports(port_part or "443")
    mport = _first(q, "mport", "ports")
    for item in (mport.split(",") if mport else []):
        if "-" in item:
            a, b = item.split("-", 1)
            ranges.append("%d:%d" % (_port(a, scheme), _port(b, scheme)))
        elif item:
            p = _port(item, scheme)
            ranges.append("%d:%d" % (p, p))
    if _first(q, "pinSHA256", "pinsha256"):
        raise LinkError("hysteria2: pinSHA256 не поддерживается sing-box")
    insecure = _check_insecure(q, allow_insecure, scheme)
    out = {"type": "hysteria2", "server": host, "password": unquote(userinfo)}
    if main_port is None:
        main_port = 443
    out["server_port"] = main_port
    if ranges:
        out["server_ports"] = ranges
        hop = _first(q, "hop-interval", "hop_interval", "hopInterval")
        if hop:
            out["hop_interval"] = hop if hop[-1].isalpha() else hop + "s"
    obfs = _first(q, "obfs").lower()
    if obfs and obfs != "none":
        if obfs != "salamander":
            raise LinkError("hysteria2: obfs=%s не поддерживается" % obfs)
        out["obfs"] = {"type": "salamander", "password": unquote(_first(q, "obfs-password", "obfs_password"))}
    for key, field in (("upmbps", "up_mbps"), ("up", "up_mbps"), ("downmbps", "down_mbps"), ("down", "down_mbps")):
        val = _first(q, key)
        if val and field not in out:
            try:
                out[field] = int(float(val.split()[0]))
            except ValueError:
                pass
    q.pop("fp", None)  # uTLS does not apply over QUIC
    out["tls"] = _tls(q, host, insecure, default_alpn=None)
    return _name(parts, host), out


def parse_tuic(link, allow_insecure=False):
    parts = urlsplit(link)
    q = _query(parts)
    host, port = _host_port(parts, "tuic")
    uuid = unquote(parts.username or "")
    password = unquote(parts.password or "")
    if not uuid or not password:
        raise LinkError("tuic: нужны UUID и пароль (tuic://uuid:password@host:port)")
    insecure = _check_insecure(q, allow_insecure, "tuic")
    out = {"type": "tuic", "server": host, "server_port": port, "uuid": uuid, "password": password,
           "congestion_control": _first(q, "congestion_control", "congestion-control", default="bbr"),
           "udp_relay_mode": _first(q, "udp_relay_mode", "udp-relay-mode", default="native")}
    q.pop("fp", None)
    tls = _tls(q, host, insecure, default_alpn=["h3"])
    if _truthy(_first(q, "disable_sni", "disable-sni")):
        tls["disable_sni"] = True
    out["tls"] = tls
    return _name(parts, host), out


PARSERS = {
    "vless": parse_vless,
    "vmess": parse_vmess,
    "trojan": parse_trojan,
    "ss": parse_ss,
    "hysteria2": parse_hysteria2,
    "hy2": parse_hysteria2,
    "tuic": parse_tuic,
}


def parse_link(link, allow_insecure=False):
    """Return (display_name, outbound_without_tag)."""
    link = link.strip()
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    parser = PARSERS.get(scheme)
    if not parser:
        # Only a scheme-shaped prefix is echoed: these errors end up in the panel's warnings.
        raise LinkError("протокол %r не поддерживается" % (scheme if SCHEME_RE.match(link) else "?"))
    return parser(link, allow_insecure)


FORKOP_TRANSPORTS = ("xhttp", "splithttp")


def needs_forkop(link):
    """Links that only sing-box-forkop can dial (VLESS/VMess/Trojan over xhttp). They are handed
    to the sidecar as they are: its own parser reads every xhttp parameter (extra, xmux, download)."""
    link = link.strip()
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    if scheme in ("vless", "trojan"):
        q = _query(urlsplit(link))
        return _first(q, "type", "net").lower() in FORKOP_TRANSPORTS
    if scheme == "vmess":
        try:
            v = json.loads(_b64decode(link[len("vmess://"):]))
        except (LinkError, ValueError):
            return False
        return str(v.get("net", "")).lower() in FORKOP_TRANSPORTS
    return False


def link_summary(link):
    """Display name, scheme, server and port of any share link, without building an outbound."""
    parts = urlsplit(link.strip())
    try:
        port = parts.port
    except ValueError:
        port = None
    return _name(parts, parts.hostname or ""), parts.scheme.lower(), parts.hostname, port


def with_fragment(link, name):
    """The same link with its #name replaced; the sidecar addresses nodes by these names."""
    from urllib.parse import quote
    base = link.strip().split("#", 1)[0]
    return base + "#" + quote(name)


def parse_subscription(body):
    """Split a subscription body into share links. Returns (links, errors)."""
    text = body.strip()
    if "://" not in text:
        try:
            text = _b64decode(text)
        except LinkError:
            return [], ["подписка: тело не похоже ни на список ссылок, ни на base64"]
    links, errors = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not SCHEME_RE.match(line):
            errors.append("пропущена строка без схемы: %s" % line[:40])
            continue
        links.append(line)
    return links, errors
