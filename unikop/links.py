"""Share links (vless://, vmess://, trojan://, ss://, hysteria2://, tuic://) to sing-box outbounds.

Targets sing-box 1.13 outbound syntax. Stdlib only, Python 3.9+ (UniFi OS 4 ships Debian 11).
Anything that would silently weaken security (allowInsecure, insecure=1) is refused unless the
connection explicitly opts in with "allow_insecure": true.
"""
import base64
import binascii
import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit
from .i18n import tr


class LinkError(ValueError):
    pass


SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,19}://")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
# uTLS fingerprints sing-box knows; anything else fails `sing-box check` and with it the whole apply.
UTLS = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}
SS2022_KEY_BYTES = {"2022-blake3-aes-128-gcm": 16, "2022-blake3-aes-256-gcm": 32,
                    "2022-blake3-chacha20-poly1305": 32}


def _b64decode(text):
    text = text.strip().replace("\n", "").replace("\r", "")
    pad = "=" * (-len(text) % 4)
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return decoder(text + pad).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
    raise LinkError(tr("не удалось декодировать base64"))


def _query(parts):
    """Query parameters. A decoded newline in an SNI or Host would reach the config and the wire, and
    one parameter given twice with different values is ambiguous (proxy-unifi refuses both too)."""
    out = {}
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if CONTROL_RE.search(k + v):
            raise LinkError(tr("параметр %r содержит управляющие символы") % CONTROL_RE.sub("?", k))
        if k in out and out[k] != v:
            raise LinkError(tr("параметр %r указан дважды с разными значениями") % k)
        out[k] = v
    return out


def _first(q, *names, default=""):
    for n in names:
        if q.get(n, "") != "":
            return q[n]
    return default


def _truthy(value):
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _int(value, what):
    try:
        return int(str(value).strip())
    except ValueError:
        raise LinkError(tr("%s: нужно число, а не %r") % (what, str(value)[:20]))


def _port(value, scheme):
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise LinkError(scheme + tr(": не указан порт"))
    if not 0 < port < 65536:
        raise LinkError(scheme + tr(": некорректный порт %s") % value)
    return port


def _host_port(parts, scheme):
    host = parts.hostname
    if not host:
        raise LinkError(scheme + tr(": не указан адрес сервера"))
    try:
        port = parts.port
    except ValueError:
        raise LinkError(scheme + tr(": некорректный порт"))
    return host, _port(port, scheme)


def _name(parts, default):
    return unquote(parts.fragment).strip() or default


def _check_insecure(q, allow_insecure, scheme):
    flag = _truthy(_first(q, "allowInsecure", "allow_insecure", "insecure", "skip-cert-verify"))
    if flag and not allow_insecure:
        raise LinkError(scheme + tr(": ссылка отключает проверку сертификата (insecure); "
                        "разрешите явно через \"allow_insecure\": true"))
    return flag


def _tls(q, host, insecure, default_alpn=None):
    tls = {"enabled": True}
    sni = _first(q, "sni", "peer", "host_sni")
    tls["server_name"] = sni or host
    alpn = _first(q, "alpn")
    if alpn:
        tls["alpn"] = [a for a in alpn.split(",") if a]
    elif default_alpn:
        tls["alpn"] = list(default_alpn)
    if insecure:
        tls["insecure"] = True
    fp = _first(q, "fp", "fingerprint").lower()
    if fp and fp != "none":
        if fp not in UTLS:
            raise LinkError(tr("отпечаток fp=%s не поддерживается sing-box") % fp[:20])
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def _refuse_unsupported_security(q, scheme):
    """Options that harden a connection and that sing-box 1.13 cannot express. Dropping them would
    leave a dead node (VLESS Encryption) or a quietly weaker one (pinning, ECH, post-quantum check)."""
    enc = _first(q, "encryption").lower()
    if enc and enc != "none":
        raise LinkError(tr("%s: encryption=%s (VLESS Encryption) не поддерживается sing-box") % (scheme, enc[:24]))
    for key, what in (("pcs", tr("закрепление сертификата (pcs)")), ("vcn", tr("проверка сертификата по имени (vcn)")),
                      ("ech", "ECH"), ("pqv", tr("постквантовая проверка REALITY (pqv)"))):
        if _first(q, key):
            raise LinkError(tr("%s: %s не поддерживается sing-box — без него соединение было бы слабее") % (scheme, what))


def _transport(q, scheme):
    """Query values are already percent-decoded once by _query (and vmess JSON is not encoded at all):
    decoding again would turn a literal %20 in a path into a space."""
    net = _first(q, "type", "net", default="tcp").lower()
    host = _first(q, "host")
    path = _first(q, "path")
    if net in ("tcp", "raw", ""):
        if _first(q, "headerType").lower() == "http":
            if _first(q, "security", default="none").lower() != "none":
                # Xray sends an HTTP/1.1 disguise inside TLS; sing-box's http transport over TLS is
                # HTTP/2, so the node would never connect.
                raise LinkError(tr("%s: tcp с headerType=http поверх TLS не поддерживается sing-box") % scheme)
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
        return {"type": "grpc", "service_name": _first(q, "serviceName", "service_name", "path")}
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
    raise LinkError(tr("%s: транспорт %r не поддерживается sing-box") % (scheme, net))


def _reality_key(pbk, scheme):
    try:
        raw = base64.urlsafe_b64decode(pbk + "=" * (-len(pbk) % 4))
    except (ValueError, binascii.Error):
        raw = b""
    if len(raw) != 32:
        raise LinkError(tr("%s: REALITY публичный ключ (pbk) — 32 байта в base64url") % scheme)


# sing-box speaks Vision only; Xray's -udp443 variant differs in letting QUIC to port 443 through.
VLESS_FLOWS = {"xtls-rprx-vision": "xtls-rprx-vision", "xtls-rprx-vision-udp443": "xtls-rprx-vision"}


def _apply_security(out, q, host, insecure, scheme):
    security = _first(q, "security", default="none").lower()
    if security in ("tls", "xtls"):
        out["tls"] = _tls(q, host, insecure)
    elif security == "reality":
        pbk = _first(q, "pbk", "publicKey", "public_key")
        if not pbk:
            raise LinkError(scheme + tr(": REALITY без публичного ключа (pbk)"))
        _reality_key(pbk, scheme)
        sid = _first(q, "sid", "shortId", "short_id")
        # sing-box decodes these at start-up and would refuse the whole config over one node
        if len(sid) > 16 or len(sid) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", sid):
            raise LinkError(tr("%s: REALITY short id (sid) — до 16 шестнадцатеричных символов, чётное число") % scheme)
        tls = _tls(q, host, False)
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid}
        tls.setdefault("utls", {"enabled": True, "fingerprint": "chrome"})
        out["tls"] = tls
    elif security not in ("none", ""):
        raise LinkError(tr("%s: security=%s не поддерживается") % (scheme, security))


def parse_vless(link, allow_insecure=False):
    parts = urlsplit(link)
    q = _query(parts)
    host, port = _host_port(parts, "vless")
    uuid = unquote(parts.username or "")
    if not uuid:
        raise LinkError(tr("vless: не указан UUID"))
    insecure = _check_insecure(q, allow_insecure, "vless")
    _refuse_unsupported_security(q, "vless")
    out = {"type": "vless", "server": host, "server_port": port, "uuid": uuid, "packet_encoding": "xudp"}
    flow = _first(q, "flow")
    if flow:
        if flow.lower() not in VLESS_FLOWS:
            raise LinkError(tr("vless: flow %r не поддерживается sing-box") % flow[:40])
        out["flow"] = VLESS_FLOWS[flow.lower()]
    _apply_security(out, q, host, insecure, "vless")
    transport = _transport(q, "vless")
    if transport:
        out["transport"] = transport
    return _name(parts, host), out


def parse_trojan(link, allow_insecure=False):
    parts = urlsplit(link)
    q = _query(parts)
    host, port = _host_port(parts, "trojan")
    # The whole userinfo is the password: urlsplit would cut "pa:ss" at the colon.
    password = unquote(parts.netloc.rpartition("@")[0])
    if not password:
        raise LinkError(tr("trojan: не указан пароль"))
    insecure = _check_insecure(q, allow_insecure, "trojan")
    _refuse_unsupported_security(q, "trojan")
    if _first(q, "flow"):
        raise LinkError(tr("trojan: flow не поддерживается"))
    out = {"type": "trojan", "server": host, "server_port": port, "password": password}
    if not q.get("security"):
        q["security"] = "tls"  # an empty security= must not send the password in the clear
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
        raise LinkError(tr("vmess: поддерживается только формат v2rayN (base64 JSON)"))
    if not isinstance(v, dict):
        raise LinkError(tr("vmess: поддерживается только формат v2rayN (base64 JSON)"))
    host = str(v.get("add", "")).strip()
    if not host:
        raise LinkError(tr("vmess: не указан адрес сервера"))
    port = _port(v.get("port"), "vmess")
    q = {
        "type": str(v.get("net", "tcp")), "host": str(v.get("host", "")), "path": str(v.get("path", "")),
        "headerType": str(v.get("type", "")), "security": "tls" if str(v.get("tls", "")) == "tls" else "none",
        "sni": str(v.get("sni", "")), "alpn": str(v.get("alpn", "")), "fp": str(v.get("fp", "")),
        "allowInsecure": str(v.get("allowInsecure", v.get("skip-cert-verify", ""))),
    }
    if any(CONTROL_RE.search(v) for v in q.values()):
        raise LinkError(tr("vmess: в параметрах управляющие символы"))
    if q["type"] == "grpc":
        q["serviceName"] = q["path"]
    insecure = _check_insecure(q, allow_insecure, "vmess")
    out = {"type": "vmess", "server": host, "server_port": port, "uuid": str(v.get("id", "")),
           "security": str(v.get("scy", "") or "auto"), "alter_id": _int(v.get("aid", 0) or 0, "vmess aid"),
           "packet_encoding": "xudp"}
    if not out["uuid"]:
        raise LinkError(tr("vmess: не указан UUID"))
    _apply_security(out, q, host, insecure, "vmess")
    transport = _transport(q, "vmess")
    if transport:
        out["transport"] = transport
    return str(v.get("ps", "")).strip() or host, out


def _ss2022_key(method, password):
    """SS2022 takes fixed-length base64 PSKs (several, colon-separated, for multi-user AES). A wrong
    length fails `sing-box check`; missing padding is restored, as proxy-unifi does."""
    size = SS2022_KEY_BYTES.get(method)
    if not size:
        raise LinkError(tr("ss: метод %s не поддерживается") % method[:40])
    parts = password.split(":")
    if not 1 <= len(parts) <= 8 or any(not p for p in parts):
        raise LinkError(tr("ss: ключ SS2022 — от 1 до 8 частей через «:»"))
    if len(parts) > 1 and method == "2022-blake3-chacha20-poly1305":
        raise LinkError(tr("ss: несколько ключей SS2022 возможны только с AES-GCM"))
    out = []
    for n, part in enumerate(parts, 1):
        padded = part + "=" * (-len(part) % 4)
        try:
            raw = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            raise LinkError(tr("ss: ключ SS2022 №%d — не base64") % n)
        if len(raw) != size:
            raise LinkError(tr("ss: ключ SS2022 №%d должен быть %d байт, а не %d") % (n, size, len(raw)))
        out.append(padded)
    return ":".join(out)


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
    userinfo = unquote(userinfo)  # "method%3Apassword" is the plain form too
    if ":" not in userinfo:
        userinfo = _b64decode(userinfo)
    method, sep, password = userinfo.partition(":")
    if not sep or not method or not password:
        raise LinkError(tr("ss: не удалось разобрать метод и пароль"))
    if method.lower().startswith("2022-"):
        password = _ss2022_key(method.lower(), password)
    parts = urlsplit("ss://x@" + rest)
    q = _query(parts)
    host, port = _host_port(parts, "ss")
    out = {"type": "shadowsocks", "server": host, "server_port": port, "method": method.lower(), "password": password}
    plugin = _first(q, "plugin")
    if plugin:
        pname, _, opts = plugin.partition(";")
        if pname not in SS_PLUGINS:
            raise LinkError(tr("ss: плагин %r не поддерживается") % pname)
        out["plugin"] = SS_PLUGINS[pname]
        if opts:
            out["plugin_opts"] = opts
    if _truthy(_first(q, "uot", "udp-over-tcp")):
        out["udp_over_tcp"] = True
    return name or host, out


def _port_range(a, b, scheme):
    a, b = _port(a, scheme), _port(b, scheme)
    if a > b:
        raise LinkError(tr("%s: диапазон портов %d-%d перевёрнут") % (scheme, a, b))
    return "%d:%d" % (a, b)


def _hy2_ports(netloc_port):
    # "443" or "443,20000-30000"
    items = [p for p in netloc_port.split(",") if p]
    main = None
    ranges = []
    for item in items:
        if "-" in item:
            a, b = item.split("-", 1)
            ranges.append(_port_range(a, b, "hysteria2"))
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
        raise LinkError(tr("hysteria2: не указан адрес сервера"))
    parts = urlsplit("hysteria2://x@h" + link.split(raw_netloc, 1)[1])
    q = _query(parts)
    main_port, ranges = _hy2_ports(port_part or "443")
    mport = _first(q, "mport", "ports")
    for item in (mport.split(",") if mport else []):
        if "-" in item:
            a, b = item.split("-", 1)
            ranges.append(_port_range(a, b, scheme))
        elif item:
            p = _port(item, scheme)
            ranges.append("%d:%d" % (p, p))
    if _first(q, "pinSHA256", "pinsha256"):
        raise LinkError(tr("hysteria2: pinSHA256 не поддерживается sing-box"))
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
            raise LinkError(tr("hysteria2: obfs=%s не поддерживается") % obfs)
        obfs_pw = _first(q, "obfs-password", "obfs_password")
        if not obfs_pw:
            raise LinkError(tr("hysteria2: obfs=salamander без obfs-password"))
        out["obfs"] = {"type": "salamander", "password": obfs_pw}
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
        raise LinkError(tr("tuic: нужны UUID и пароль (tuic://uuid:password@host:port)"))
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


def _guarded(fn):
    """Links come from subscriptions: whatever a malformed one makes the parsers trip over becomes a
    LinkError, so the node is skipped with a warning instead of failing the whole config."""
    import functools

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except LinkError:
            raise
        except (ValueError, TypeError, AttributeError, KeyError, IndexError, UnicodeError) as exc:
            raise LinkError(tr("ссылка не разбирается: %s") % type(exc).__name__)
    return wrapper


@_guarded
def parse_link(link, allow_insecure=False):
    """Return (display_name, outbound_without_tag)."""
    link = link.strip()
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    parser = PARSERS.get(scheme)
    if not parser:
        # Only a scheme-shaped prefix is echoed: these errors end up in the panel's warnings.
        raise LinkError(tr("протокол %r не поддерживается") % (scheme if SCHEME_RE.match(link) else "?"))
    return parser(link, allow_insecure)


FORKOP_TRANSPORTS = ("xhttp", "splithttp")


@_guarded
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
        return isinstance(v, dict) and str(v.get("net", "")).lower() in FORKOP_TRANSPORTS
    return False


@_guarded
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
            return [], [tr("подписка: тело не похоже ни на список ссылок, ни на base64")]
    links, errors = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if not SCHEME_RE.match(line):
            errors.append(tr("пропущена строка без схемы: %s") % line[:40])
            continue
        links.append(line)
    return links, errors
