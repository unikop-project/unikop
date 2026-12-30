"""Share links (vless://, vmess://, trojan://, ss://, hysteria2://, tuic://) to sing-box outbounds.

Targets sing-box 1.13 outbound syntax. Stdlib only, Python 3.9+ (UniFi OS 4 ships Debian 11).
Anything that would silently weaken security (allowInsecure, insecure=1) is refused unless the
connection explicitly opts in with "allow_insecure": true.
"""
import base64
import binascii
import json
import re
import uuid
from urllib.parse import parse_qsl, unquote, urlsplit
from .i18n import tr


class LinkError(ValueError):
    """kind: the reason without what differs from link to link (a path, a name), so a subscription
    with many such servers says it once."""
    def __init__(self, message, kind=None):
        super().__init__(message)
        self.kind = kind


class DeadServer(LinkError):
    """0.7.1: the core takes this outbound, but such a server cannot answer. Refused where a link is added or
    comes with a subscription. built: (name, outbound) as 0.7.0 built it, for a server saved by hand long ago:
    refusing that one would stop every rebuild of the config (generator.build_members)."""
    def __init__(self, message, built):
        super().__init__(message)
        self.built = built


SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,19}://")
CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
# uTLS fingerprints sing-box knows; anything else fails `sing-box check` and with it the whole apply.
UTLS = {"chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized"}
# Shadowsocks: AEAD and 2022 methods are safe; "none" and the stream ciphers (no authentication,
# known redirect attacks) sing-box still accepts, so they need the same explicit opt-in as insecure TLS.
SS_AEAD = {"aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305"}
SS_WEAK = {"none", "plain", "rc4-md5", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "aes-128-cfb", "aes-192-cfb",
           "aes-256-cfb", "chacha20-ietf", "xchacha20"}
# 0.8.5: Xray's other names of the same ciphers (cipherFromString); the core knows the ones above only
SS_SAME = {"plain": "none", "chacha20-poly1305": "chacha20-ietf-poly1305", "xchacha20-poly1305": "xchacha20-ietf-poly1305",
           "aead_aes_128_gcm": "aes-128-gcm", "aead_aes_256_gcm": "aes-256-gcm",
           "aead_chacha20_poly1305": "chacha20-ietf-poly1305", "aead_xchacha20_poly1305": "xchacha20-ietf-poly1305"}
VMESS_SECURITY = {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}
REALITY_KEY = re.compile(r"^[A-Za-z0-9_-]{43}$")
BAD_ESCAPE = re.compile(r"%(?![0-9A-Fa-f]{2})")  # 0.7.1: Go's URL parser refuses it, and the core with it the config
BAD_HOST = re.compile(r"[\x00-\x20\x7f%\\^`{|}]")  # 0.8.5: the same, in the server's address (a space, an IPv6 zone)
# 0.5.4: the outbound of a server with Xray's TCP mask header-custom dials through the mask relay:
# its "detour" is this prefix and the mask's spec, which generator.mask_detour turns into the relay's
# SOCKS outbound. Left as it is (a caller that does not know it), the core refuses the config: never a
# server quietly without its mask.
MASK_DETOUR = "unikop-mask:"
MASK_PARAMS = ("fm", "finalmask")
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


def _clean(text):
    """0.7.1: a name cut in the middle of an emoji leaves half of a surrogate pair, which no file can hold."""
    return text.encode("utf-8", "replace").decode() if isinstance(text, str) else text


def _check_path(path, scheme):
    if BAD_ESCAPE.search(str(path or "")):
        raise LinkError(tr("%s: в пути (path) после «%%» нет двух шестнадцатеричных цифр — ядро такой не примет, "
                           "возьмите у провайдера новую ссылку") % scheme)


def _check_insecure(q, allow_insecure, scheme):
    flag = _truthy(_first(q, "allowInsecure", "allow_insecure", "insecure", "skip-cert-verify"))
    if flag and not allow_insecure:
        raise LinkError(scheme + tr(": ссылка отключает проверку сертификата (insecure); "
                        "разрешите явно через \"allow_insecure\": true"))
    return flag


def _check_plain(allow_insecure, scheme, what):
    """No encryption at all: the server credentials and the traffic itself cross the ISP in the clear."""
    if not allow_insecure:
        raise LinkError(tr("%s: %s — соединение без шифрования; разрешите явно через \"allow_insecure\": true")
                        % (scheme, what))


def _tls(q, host, insecure, default_alpn=None, utls_default=True):
    tls = {"enabled": True}
    sni = _first(q, "sni", "peer", "host_sni")
    if not sni and _is_ip(host):
        # a CDN link names the site only in Host; Go sends no SNI for an IP (v2rayN falls back the same way)
        front = _first(q, "host").split(",")[0].strip()
        sni = front if front and not _is_ip(front) else ""
    tls["server_name"] = sni or host
    alpn = _first(q, "alpn")
    if alpn:
        tls["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
    elif default_alpn:
        tls["alpn"] = list(default_alpn)
    if insecure:
        tls["insecure"] = True
    # A link without fp means Chrome (share-link standard): Go's own TLS hello is easy to fingerprint.
    fp = _first(q, "fp", "fingerprint").lower() or ("chrome" if utls_default else "")
    fp = {"randomizednoalpn": "randomized"}.get(fp, fp)  # Xray's name; sing-box has the one
    if fp and fp != "none":
        if fp not in UTLS:
            raise LinkError(tr("отпечаток fp=%s не поддерживается sing-box") % fp[:20])
        tls["utls"] = {"enabled": True, "fingerprint": fp}
    return tls


def _vless_encryption(enc, scheme):
    """Xray's VLESS Encryption as sing-box-extended parses it (protocol/vless parseClientEncryption):
    mlkem768x25519plus.<native|xorpub|random>.<0rtt|1rtt>[.<padding>...].<key>[.<key>...], keys in
    raw base64url of 32 or 1184 bytes. Checked here: the core would refuse the whole config over one node."""
    bad = LinkError(tr("%s: encryption — не похоже на VLESS Encryption (mlkem768x25519plus.…)") % scheme)
    parts = enc.split(".")
    if len(parts) < 4 or parts[0] != "mlkem768x25519plus" or parts[1] not in ("native", "xorpub", "random") \
            or parts[2] not in ("0rtt", "1rtt"):
        raise bad
    keys, padding, lens = 0, True, []
    for seg in parts[3:]:
        if padding and len(seg) < 20 and re.fullmatch(r"[0-9]+-[0-9]+-[0-9]+", seg):
            lens.append([int(x) for x in seg.split("-")])
            continue
        padding = False
        if not re.fullmatch(r"[A-Za-z0-9_-]+", seg):
            raise bad
        try:
            raw = base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))
        except (ValueError, binascii.Error):
            raise bad
        if len(raw) not in (32, 1184):
            raise bad
        keys += 1
    if not keys:
        raise bad
    # 0.8.5: chance-from-to of a length, then of a gap, and so on; the limits are the core's ParsePadding
    if lens and (lens[0][0] < 100 or min(lens[0][1:]) < 35 or sum(max(x[1:]) for x in lens[::2]) > 65553):
        raise LinkError(tr("%s: в encryption неверные настройки padding — возьмите у провайдера новую ссылку") % scheme)
    return enc


def _refuse_unsupported_security(q, scheme, encryption_ok=False):
    """Options that harden a connection and that the core cannot express. Dropping them would leave a
    dead node (VLESS Encryption) or a quietly weaker one (pinning, ECH, post-quantum check).
    encryption_ok: the core is sing-box-extended, which speaks VLESS Encryption; returns it then."""
    enc = _first(q, "encryption")
    if enc and enc.lower() != "none":
        if not encryption_ok:
            raise LinkError(tr("%s: encryption=%s (VLESS Encryption) работает только с ядром sing-box-extended")
                            % (scheme, enc[:24]))
        enc = _vless_encryption(enc.strip(), scheme)
    else:
        enc = ""
    for key in REFUSED_PARAMS:
        if _first(q, key):
            raise LinkError(_unsupported_message(scheme, key))
    return enc


# What a link may say and the core cannot do; an Xray JSON config's own fields go to these names
# (_xray_query), so a server with them is refused on apply with its reason, not built without them.
REFUSED_PARAMS = ("pcs", "vcn", "ech", "pqv", "dialerProxy")


def _unsupported_message(scheme, key):
    if key == "dialerProxy":  # 0.5.4
        return tr("%s: сервер идёт через другой выход (sockopt.dialerProxy в конфиге Xray) — так unikop не умеет") % scheme
    what = {"pcs": tr("закрепление сертификата (pcs)"), "vcn": tr("проверка сертификата по имени (vcn)"),
            "ech": "ECH", "pqv": tr("постквантовая проверка REALITY (pqv)")}[key]
    return tr("%s: %s не поддерживается sing-box — без него соединение было бы слабее") % (scheme, what)


def _finalmask(value, scheme):
    """0.5.4: the fm= of a link (Xray's streamSettings.finalmask as JSON) -> the mask's spec or None."""
    from .finalmask import MaskError, from_xray
    if value in (None, "", {}):
        return None
    try:
        return from_xray(value)
    except MaskError as exc:
        raise LinkError("%s: %s" % (scheme, exc), kind="%s: %s" % (scheme, exc))


def _udp_masks(value):
    """Whether fm= holds masks for UDP or QUIC (finalmask.udp, quicParams), which xhttp over HTTP/3 would use."""
    from .finalmask import ci
    try:
        fm = json.loads(value) if isinstance(value, str) else value
    except ValueError:
        return False
    return isinstance(fm, dict) and bool(ci(fm, "udp") or ci(fm, "quicParams"))


def _set_mask(out, spec):
    if spec:
        out["detour"] = MASK_DETOUR + spec


def _drop_ed(path):
    """0.8.5: Xray's ?ed= in a path, of ws and httpupgrade alike, is a word to the client about early data: Xray takes
    it out before it asks the server, which knows no such path. (the path without it, its value)."""
    base, sep, pq = path.partition("?")
    items = [x.partition("=") for x in pq.split("&") if x]
    rest = "&".join("".join(x) for x in items if x[0] != "ed")
    return (base or "/") + ("?" + rest if rest else ""), next((x[2] for x in items if x[0] == "ed" and x[2]), "")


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
        path, ed = _drop_ed(path or "/")
        t = {"type": "ws", "path": path}
        ed = _first(q, "ed") or ed
        if ed:
            try:
                n = int(ed)
            except ValueError:
                n = 0
            if not 0 <= n <= 0xFFFFFFFF:  # sing-box reads it as uint32 and would refuse the whole config
                raise LinkError(tr("%s: ws early data ed=%s вне допустимого диапазона") % (scheme, ed[:12]))
            if n:
                t["max_early_data"] = n
                t["early_data_header_name"] = "Sec-WebSocket-Protocol"
        if host:
            t["headers"] = {"Host": host}
        return t
    if net == "grpc":
        name = _first(q, "serviceName", "service_name", "path")
        if name.startswith("/"):
            # Xray reads a leading "/" as a custom path (/a/b is the path itself, no /Tun); sing-box
            # always sends /<name>/Tun with the slashes escaped, so the server would never answer.
            raise LinkError(tr("%s: gRPC с собственным путём (serviceName=%s, формат Xray) не поддерживается "
                               "sing-box — сервер ждёт другой путь") % (scheme, name[:40]),
                            kind=tr("%s: gRPC с собственным путём (формат Xray) не поддерживается sing-box — "
                                    "сервер ждёт другой путь") % scheme)
        return {"type": "grpc", "service_name": name}
    if net in ("h2", "http"):
        t = {"type": "http"}
        if host:
            t["host"] = [h for h in host.split(",") if h]
        if path:
            t["path"] = path
        return t
    if net == "httpupgrade":
        bare, ed = _drop_ed(path or "/")
        t = {"type": "httpupgrade", "path": bare if ed else path or "/"}
        if host:
            t["host"] = host
        return t
    raise LinkError(tr("%s: транспорт %r не поддерживается sing-box") % (scheme, net))


def _set_transport(out, transport):
    """WebSocket and HTTPUpgrade are HTTP/1.1 upgrades: offered h2 in the link's alpn, a server that
    speaks both picks h2 and the upgrade never happens. sing-box adds http/1.1 only when alpn is empty."""
    if not transport:
        return
    _check_path(transport.get("path"), out["type"])
    out["transport"] = transport
    tls = out.get("tls") or {}
    sni = tls.get("server_name")
    if transport["type"] == "ws" and "headers" not in transport and sni and sni != out["server"] and not tls.get("reality"):
        # 0.8.5: as Xray does. The core would send the address with its port, and a CDN that picks the site by
        # Host finds none there
        transport["headers"] = {"Host": sni}
    if transport["type"] in ("ws", "httpupgrade") and tls.get("alpn"):
        tls["alpn"] = [a for a in tls["alpn"] if a not in ("h2", "h3")] or ["http/1.1"]
    elif transport["type"] in ("grpc", "http") and tls.get("alpn") and "h2" not in tls["alpn"]:
        # gRPC and the http transport are HTTP/2: sing-box adds h2 only when alpn is empty
        tls["alpn"] = ["h2"] + [a for a in tls["alpn"] if a != "http/1.1"]


def _check_grpc(name, out, core):
    """0.8.5: these cores take a serviceName with a slash for the whole path (v2raygrpclite/path.go), and the
    server waits for /a%2Fb/Tun: no spelling of the name gets there. The official sing-box escapes it."""
    t = out.get("transport") or {}
    if core in ("extended", "forkop") and t.get("type") == "grpc" and "/" in t.get("service_name", ""):
        raise DeadServer(tr("%s: gRPC с «/» в serviceName работает только с ядром sing-box") % out["type"], (name, out))


def _reality_key(pbk, scheme):
    # sing-box decodes it with strict RawURLEncoding: 43 characters of the URL alphabet, no padding
    raw = b""
    if REALITY_KEY.match(pbk):
        try:
            raw = base64.urlsafe_b64decode(pbk + "=")
        except (ValueError, binascii.Error):
            pass
    if len(raw) != 32:
        # Said about this link, with the likely cause: a key cut short or broken by copying.
        if len(pbk) != 43:
            raise LinkError(tr("%s: ключ REALITY (pbk) неверный — нужно 43 символа, в ссылке %d. Скорее всего, ссылка "
                               "скопирована не целиком: скопируйте её у провайдера ещё раз") % (scheme, len(pbk)))
        raise LinkError(tr("%s: ключ REALITY (pbk) неверный — в нём есть символы, которых в ключе не бывает (только "
                           "латиница, цифры, «-» и «_»). Скопируйте ссылку у провайдера ещё раз") % scheme)


def _reality_sid(sid, scheme):
    # sing-box decodes these at start-up and would refuse the whole config over one node
    if len(sid) > 16 or len(sid) % 2 or not re.fullmatch(r"[0-9a-fA-F]*", sid):
        raise LinkError(tr("%s: REALITY short id (sid) — до 16 шестнадцатеричных символов, чётное число") % scheme)


# sing-box speaks Vision only; Xray's -udp443 variant differs in letting QUIC to port 443 through.
VLESS_FLOWS = {"xtls-rprx-vision": "xtls-rprx-vision", "xtls-rprx-vision-udp443": "xtls-rprx-vision"}


def _apply_security(out, q, host, insecure, scheme):
    security = _first(q, "security", default="none").lower()
    if security in ("tls", "xtls"):
        out["tls"] = _tls(q, host, insecure)
    elif security == "reality":
        pbk = _first(q, "pbk", "publicKey", "public_key")
        if not pbk:
            raise LinkError(scheme + tr(": в ссылке нет ключа REALITY (pbk) — скорее всего, она скопирована не целиком"))
        _reality_key(pbk, scheme)
        if not _first(q, "sni", "peer", "host_sni"):
            # the server address (often an IP) never matches the REALITY server's serverNames
            raise LinkError(scheme + tr(": REALITY без имени сайта (sni)"))
        sid = _first(q, "sid", "shortId", "short_id")
        _reality_sid(sid, scheme)
        tls = _tls(q, host, False)
        tls["reality"] = {"enabled": True, "public_key": pbk, "short_id": sid}
        # 0.8.5: the hellos of android and 360 have no key share, and REALITY needs one: neither the cores nor Xray itself
        # open a server with them, and sing-box-forkop refuses its whole config. The server does not mind another one
        if (tls.get("utls") or {}).get("fingerprint") in (None, "android", "360"):
            tls["utls"] = {"enabled": True, "fingerprint": "chrome"}
        out["tls"] = tls
    elif security not in ("none", ""):
        raise LinkError(tr("%s: security=%s не поддерживается") % (scheme, security))
    return security if security not in ("", "xtls") else ("none" if not security else "tls")


def _is_ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(str(value).strip("[]"))
        return True
    except ValueError:
        return False


def parse_vless(link, allow_insecure=False, core=None):
    parts = urlsplit(link)
    q = _query(parts)
    host, port = _host_port(parts, "vless")
    uuid = unquote(parts.username or "")
    if not uuid:
        raise LinkError(tr("vless: не указан UUID"))
    insecure = _check_insecure(q, allow_insecure, "vless")
    enc = _refuse_unsupported_security(q, "vless", encryption_ok=core == "extended")
    mask = _finalmask(_first(q, *MASK_PARAMS), "vless")
    out = {"type": "vless", "server": host, "server_port": port, "uuid": uuid}
    if enc:
        out["encryption"] = enc
    pe = _first(q, "packetEncoding", "packet_encoding").lower()
    if pe in ("", "xudp", "packetaddr"):
        out["packet_encoding"] = pe or "xudp"
    elif pe != "none":
        raise LinkError(tr("vless: packetEncoding=%s не поддерживается") % pe[:20])
    flow = _first(q, "flow")
    if flow and flow.lower() not in VLESS_FLOWS:
        raise LinkError(tr("vless: flow %r не поддерживается sing-box") % flow[:40])
    security = _apply_security(out, q, host, insecure, "vless")
    if security == "none" and not enc:  # VLESS Encryption is made to run without TLS
        _check_plain(allow_insecure, "vless", "security=none")
    transport = _transport(q, "vless")
    if flow:
        # Vision works only on a raw TCP stream inside TLS or REALITY; anywhere else every
        # connection fails with "not a valid supported TLS connection"
        if transport or (security == "none" and not enc):
            raise LinkError(tr("vless: flow=%s работает только с type=tcp и TLS или REALITY") % flow[:40])
        out["flow"] = VLESS_FLOWS[flow.lower()]
    _set_transport(out, transport)
    _set_mask(out, mask)
    name = _name(parts, host)
    _check_grpc(name, out, core)
    return name, out


def parse_trojan(link, allow_insecure=False, core=None):
    parts = urlsplit(link)
    q = _query(parts)
    host, port = _host_port(parts, "trojan")
    # The whole userinfo is the password: urlsplit would cut "pa:ss" at the colon.
    password = unquote(parts.netloc.rpartition("@")[0])
    if not password:
        raise LinkError(tr("trojan: не указан пароль"))
    insecure = _check_insecure(q, allow_insecure, "trojan")
    _refuse_unsupported_security(q, "trojan")
    mask = _finalmask(_first(q, *MASK_PARAMS), "trojan")
    if _first(q, "flow"):
        raise LinkError(tr("trojan: flow не поддерживается"))
    out = {"type": "trojan", "server": host, "server_port": port, "password": password}
    if not q.get("security"):
        q["security"] = "tls"  # an empty security= must not send the password in the clear
    if _apply_security(out, q, host, insecure, "trojan") == "none":
        _check_plain(allow_insecure, "trojan", "security=none")
    transport = _transport(q, "trojan")
    _set_transport(out, transport)
    _set_mask(out, mask)
    name = _name(parts, host)
    _check_grpc(name, out, core)
    return name, out


def parse_vmess(link, allow_insecure=False, core=None):
    data = _b64decode(link[len("vmess://"):])
    try:
        v = json.loads(data)
    except ValueError:
        raise LinkError(tr("vmess: поддерживается только формат v2rayN (base64 JSON)"))
    if not isinstance(v, dict):
        raise LinkError(tr("vmess: поддерживается только формат v2rayN (base64 JSON)"))
    v = {k: _clean(x) for k, x in v.items() if x is not None}  # 0.7.1: null is a field left out, not the word «None»
    host = str(v.get("add", "")).strip()
    if not host:
        raise LinkError(tr("vmess: не указан адрес сервера"))
    port = _port(v.get("port"), "vmess")
    # 0.7.1: "tls": true is TLS too; what is not known is refused below, not dialled without TLS
    tls, dead = str(v.get("tls", "")).strip().lower(), None
    tls = {"true": "tls", "1": "tls", "": "none", "false": "none", "0": "none", "no": "none", "off": "none"}.get(tls, tls)
    if tls not in ("tls", "xtls", "none"):
        dead, tls = tr("%s: security=%s не поддерживается") % ("vmess", tls[:20]), "none"
    q = {
        "type": str(v.get("net", "tcp")), "host": str(v.get("host", "")), "path": str(v.get("path", "")),
        "headerType": str(v.get("type", "")), "security": tls,
        "sni": str(v.get("sni", "")), "alpn": str(v.get("alpn", "")), "fp": str(v.get("fp", "")),
        "allowInsecure": str(v.get("allowInsecure", v.get("skip-cert-verify", ""))),
    }
    if any(CONTROL_RE.search(v) for v in q.values()):
        raise LinkError(tr("vmess: в параметрах управляющие символы"))
    for key in REFUSED_PARAMS:  # 0.5.4: from an Xray JSON config (_xray_outbound_link)
        if v.get(key):
            raise LinkError(_unsupported_message("vmess", key))
    if q["type"] == "grpc":
        q["serviceName"] = q["path"]
    insecure = _check_insecure(q, allow_insecure, "vmess")
    if tls != "none" and str(v.get("tls")) != "tls":
        try:
            _apply_security({}, q, host, insecure, "vmess")
            _transport(q, "vmess")
        except LinkError as exc:  # 0.7.0 saw no TLS in "tls": true or "xtls", and built it without
            dead, q["security"] = str(exc), "none"
    scy = str(v.get("scy", "") or "auto").lower()
    if scy not in VMESS_SECURITY:
        raise LinkError(tr("vmess: шифрование scy=%s не поддерживается sing-box") % scy[:24])
    aid = _int(v.get("aid", 0) or 0, "vmess aid")
    if abs(aid) >= 2 ** 31:  # 0.7.1: the core has no such number and would refuse the whole config
        raise LinkError(tr("%s: нужно число, а не %r") % ("vmess aid", str(aid)[:20]))
    out = {"type": "vmess", "server": host, "server_port": port, "uuid": str(v.get("id", "")),
           "security": scy, "alter_id": aid,
           "packet_encoding": "xudp"}
    if not out["uuid"]:
        raise LinkError(tr("vmess: не указан UUID"))
    if _apply_security(out, q, host, insecure, "vmess") == "none" and scy in ("none", "zero"):
        _check_plain(allow_insecure, "vmess", tr("scy=%s без TLS") % scy)
    if out.get("tls") and scy in ("auto", "none", "zero"):
        # 0.8.5: over TLS the core makes "auto" into "zero", and Xray since 26.7.11 knows neither that nor "none" and
        # hangs up. Its own client reads all three as a cipher, which servers of any version take
        out["security"] = "aes-128-gcm"
    transport = _transport(q, "vmess")
    _set_transport(out, transport)
    _set_mask(out, _finalmask(v.get("fm", v.get("finalmask")), "vmess"))
    name = str(v.get("ps", "")).strip() or host
    if dead:
        raise DeadServer(dead, (name, out))
    _check_grpc(name, out, core)
    return name, out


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


# 0.7.1: what a Shadowsocks link may say only of a server inside another transport or TLS. Anything else there
# («tcp,udp», «none», «auto») says nothing of the kind and is passed over, as before.
SS_TRANSPORTS = {"ws", "websocket", "grpc", "gun", "http", "h2", "httpupgrade", "xhttp", "splithttp", "kcp", "mkcp", "quic"}
SS_PLUGINS = {"obfs-local": "obfs-local", "simple-obfs": "obfs-local", "v2ray-plugin": "v2ray-plugin"}


def _plugin_args(opts):
    """The core's own reading of plugin options (transport/sip003/args.go): k=v through «;», a backslash
    escapes the next character — in a key too. The first of several values counts."""
    out, key, word, i = {}, None, "", 0
    while i < len(opts):
        c = opts[i]
        if c == "\\":
            i += 1
            if i == len(opts):
                raise ValueError("\\")
            word += opts[i]
        elif c == "=" and key is None:
            key, word = word, ""
        elif c == ";":
            out.setdefault(*((word, "1") if key is None else (key, word)))
            key, word = None, ""
        else:
            word += c
        i += 1
    if key is not None or word:
        out.setdefault(*((word, "1") if key is None else (key, word)))
    if "" in out:
        raise ValueError("=")
    return out


def _is_cert(text):
    import ssl
    try:
        ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT).load_verify_locations(cadata=base64.b64decode(text, validate=True))
        return True
    except (ValueError, ssl.SSLError):
        return False


def check_plugin_opts(plugin, opts):
    """0.7.1: cert= of v2ray-plugin is a path the core, which runs as root, reads: a link or a provider could
    have it read any file, print it in the error or read /dev/zero until the memory is gone. The rest is what
    the core refuses, and with it the whole config; options it does not know it passes over, and so does this."""
    bad = tr("плагин %s: параметр %s ядро не примет")
    try:
        args = _plugin_args(opts)
    except ValueError as exc:
        raise LinkError(bad % (plugin, "«%s»" % exc))
    if "cert" in args:
        raise LinkError(tr("плагин %s: cert= — путь к файлу на роутере, а ядро файлы не читает: уберите этот параметр")
                        % plugin)
    wrong = None
    if plugin == "obfs-local":
        if args.get("obfs", "http") not in ("http", "tls"):
            wrong = "obfs"
    elif plugin == "v2ray-plugin":
        mode = args.get("mode", "websocket")
        if mode not in ("websocket", "quic") or (mode == "quic" and "tls" not in args):
            wrong = "mode"
        elif mode == "websocket" and not re.fullmatch(r"[+-]?[0-9]{1,9}", args.get("mux", "1")):
            wrong = "mux"
        elif mode == "websocket" and BAD_ESCAPE.search(args.get("path", "")):
            wrong = "path"
        elif "tls" in args and "certRaw" in args and not _is_cert(args["certRaw"]):
            wrong = "certRaw"
    if wrong:
        raise LinkError(bad % (plugin, "%s=%s" % (wrong, args.get(wrong, "")[:40])), kind=bad % (plugin, wrong))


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
    method = SS_SAME.get(method.lower(), method)
    if method.lower().startswith("2022-"):
        password = _ss2022_key(method.lower(), password)
    elif method.lower() in SS_WEAK:
        _check_plain(allow_insecure, "ss", tr("метод %s без аутентификации") % method.lower())
    elif method.lower() not in SS_AEAD:
        raise LinkError(tr("ss: метод %s не поддерживается") % method[:40])
    parts = urlsplit("ss://x@" + rest)
    q = _query(parts)
    host, port = _host_port(parts, "ss")
    out = {"type": "shadowsocks", "server": host, "server_port": port, "method": method.lower(), "password": password}
    plugin, dead = _first(q, "plugin"), None
    if plugin:
        pname, _, opts = plugin.partition(";")
        if pname not in SS_PLUGINS:
            raise LinkError(tr("ss: плагин %r не поддерживается") % pname)
        out["plugin"] = SS_PLUGINS[pname]
        if opts:
            try:
                check_plugin_opts(out["plugin"], opts)
            except LinkError as exc:
                raise LinkError("ss: %s" % exc, kind="ss: %s" % (exc.kind or exc))
            out["plugin_opts"] = opts
    else:
        # 0.7.1: Xray's Shadowsocks inside WebSocket or TLS; the core has only the plain one, and the server
        # would never answer it
        net, sec = _first(q, "type", "net", default="tcp").lower(), _first(q, "security", default="none").lower()
        if net in SS_TRANSPORTS or _first(q, "headerType").lower() == "http":
            dead = tr("%s: транспорт %r не поддерживается sing-box") % ("ss", net if net in SS_TRANSPORTS else "http")
        elif sec in ("tls", "xtls", "reality"):
            dead = tr("%s: security=%s не поддерживается") % ("ss", sec)
    if _truthy(_first(q, "uot", "udp-over-tcp")):
        out["udp_over_tcp"] = True
    if dead:
        raise DeadServer(dead, (name or host, out))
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
        # sing-box takes one interval; Xray's "10-30" range becomes its lower bound
        m = re.match(r"^\s*([0-9]+)\s*([smh]?)", hop)
        seconds = int(m.group(1)) * {"m": 60, "h": 3600}.get(m.group(2), 1) if m else 0
        # 0.7.1: past what a Go duration holds the core refuses the config; without it, its own interval
        if m and seconds < 2 ** 63 // 10 ** 9:
            # 0.8.5: sing-box-extended, as Hysteria's own client, dials nowhere with less than 5 seconds (0 is its default)
            out["hop_interval"] = "5s" if 0 < seconds < 5 else m.group(1) + (m.group(2) or "s")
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
                mbps = int(float(val.split()[0]))
            except (ValueError, OverflowError):  # 0.7.1: «inf» is an OverflowError
                continue
            if 0 <= mbps < 2 ** 31:  # 0.7.1: the core's int; a bigger one it refuses with the whole config
                out[field] = mbps
    q.pop("fp", None)  # uTLS does not apply over QUIC
    out["tls"] = _tls(q, host, insecure, default_alpn=None, utls_default=False)
    return _name(parts, host), out


def parse_tuic(link, allow_insecure=False):
    parts = urlsplit(link)
    q = _query(parts)
    host, port = _host_port(parts, "tuic")
    user = unquote(parts.username or "")
    password = unquote(parts.password or "")
    if not user or not password:
        raise LinkError(tr("tuic: нужны UUID и пароль (tuic://uuid:password@host:port)"))
    try:
        user = str(uuid.UUID(user))
    except ValueError:  # 0.7.1: the core takes nothing else here (VLESS and VMess it hashes) and refuses the config
        raise LinkError(tr("tuic: в ссылке неверный UUID — возьмите у провайдера новую ссылку"))
    insecure = _check_insecure(q, allow_insecure, "tuic")
    cc = _first(q, "congestion_control", "congestion-control", default="bbr").lower()
    relay = _first(q, "udp_relay_mode", "udp-relay-mode", default="native").lower()
    if cc not in ("bbr", "cubic", "new_reno"):
        raise LinkError(tr("tuic: congestion_control=%s не поддерживается") % cc[:20])
    if relay not in ("native", "quic"):
        raise LinkError(tr("tuic: udp_relay_mode=%s не поддерживается") % relay[:20])
    out = {"type": "tuic", "server": host, "server_port": port, "uuid": user, "password": password,
           "congestion_control": cc, "udp_relay_mode": relay}
    q.pop("fp", None)
    tls = _tls(q, host, insecure, default_alpn=["h3"], utls_default=False)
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


# 0.7.1: ArithmeticError — a number like 1e400; RecursionError — brackets nested without end
MALFORMED = (ValueError, TypeError, AttributeError, KeyError, IndexError, UnicodeError, ArithmeticError, RecursionError)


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
        except MALFORMED as exc:
            raise LinkError(tr("ссылка не разбирается: %s") % type(exc).__name__)
    return wrapper


@_guarded
def parse_link(link, allow_insecure=False, core=None):
    """Return (display_name, outbound_without_tag). core: the configured core ("extended" allows VLESS
    Encryption)."""
    link = link.strip()
    scheme = link.split("://", 1)[0].lower() if "://" in link else ""
    parser = PARSERS.get(scheme)
    if not parser:
        # Only a scheme-shaped prefix is echoed: these errors end up in the panel's warnings.
        if scheme in ("http", "https"):
            raise LinkError(tr("это адрес подписки, а не ссылка сервера: выберите тип «Подписка»"))
        if not SCHEME_RE.match(link):
            raise LinkError(tr("не похоже на ссылку сервера: нужна ссылка vless://, vmess://, trojan://, ss://, hysteria2:// или tuic://"))
        raise LinkError(tr("протокол %r не поддерживается: подходят vless, vmess, trojan, ss, hysteria2 и tuic") % scheme)
    if scheme not in ("vless", "trojan", "vmess"):
        _refuse_mask(link, scheme)
    return parser(link, allow_insecure, core) if scheme in ("vless", "trojan", "vmess") else parser(link, allow_insecure)


def _refuse_mask(link, scheme):
    """0.5.4: the TCP mask is for VLESS, Trojan and VMess over TCP; dropped anywhere else, the server
    would not answer."""
    q = dict(parse_qsl(urlsplit(link).query, keep_blank_values=True))
    if any(q.get(k) for k in MASK_PARAMS):
        raise LinkError(tr("%s: маскировка finalmask для этого протокола не поддерживается") % scheme)
    if q.get("dialerProxy"):  # an Xray JSON config's, carried by the shadowsocks link (_xray_outbound_link)
        raise LinkError(_unsupported_message(scheme, "dialerProxy"))


FORKOP_TRANSPORTS = ("xhttp", "splithttp")
XHTTP_NAMES = {"vmess": "VMess", "trojan": "Trojan"}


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


# What the cores' own link parsers read for security and transport. They match these names exactly and
# case-sensitively (extended: parser/link/vless.go), so a link is handed on with them rewritten from what
# was checked: TLS=, type=XHTTP, publicKey= or a serviceName= that overrides the SNI would otherwise be
# read differently from how it was checked, down to a plaintext connection.
_CANON = {"type", "net", "security", "insecure", "allowinsecure", "allow_insecure", "skip-cert-verify",
          "servicename", "service_name", "sni", "peer", "host_sni", "alpn", "fp", "fingerprint", "pbk",
          "publickey", "public_key", "sid", "shortid", "short_id", "flow", "encryption"}


def _xhttp_alpn(alpn, core, reality=False):
    """0.8.5: Xray (splithttp/dialer.go) speaks HTTP/1.1 or HTTP/3 to an xhttp server only when that is the one name in
    alpn, and HTTP/2 otherwise, over REALITY always. sing-box-extended goes by the first name, so h2 is put there. Not
    before http/1.1, which it spoke up to now: behind a front without HTTP/2 (nginx: listen 443 ssl) nothing else works. It
    goes alone then: of the two a front chooses h2."""
    if not reality and (len(alpn) == 1 or core == "extended" and alpn[0] == "http/1.1"):
        return alpn[:1]
    return ["h2"] + [a for a in alpn if a not in ("h2", "h3")]


def _canonical_link(link, security, tls, enc="", extra="", core=None):
    """extra: what stands there now, when it is not the link's own any more (_old_session_names, _download_for_core)."""
    from urllib.parse import quote
    parts = urlsplit(link)
    host, port = _host_port(parts, "vless")
    # 0.8.5: the head is written anew as well: the core refuses VLESS:// and Go's URL parser a space in the id, a
    # bare % in the name or a tab in the query (urlsplit drops those), and one such server was the whole config lost
    head = "vless://%s@%s:%d" % (quote(unquote(parts.username), safe=""), "[%s]" % host if ":" in host else host, port)
    hsep, frag = link.partition("#")[1:]
    frag = BAD_ESCAPE.sub("%25", frag)
    drop = _CANON | ({"extra"} if extra else set())
    keep = [item for item in parts.query.split("&") if item and unquote(item.partition("=")[0]).lower() not in drop]
    if extra:
        keep.append("extra=" + quote(extra, safe=""))
    fields = [("type", "xhttp"), ("security", security)]
    if enc:
        fields.append(("encryption", enc))
    if tls:
        fields.append(("sni", tls.get("server_name", "")))
        reality = tls.get("reality") or {}
        alpn = _xhttp_alpn(tls["alpn"], core, bool(reality)) if tls.get("alpn") else []
        if alpn:
            fields.append(("alpn", ",".join(alpn)))
        if tls.get("insecure"):
            fields.append(("insecure", "1"))
        if alpn != ["h3"]:  # 0.8.5: uTLS does not apply over QUIC, and sing-box-extended does not dial with it
            fields.append(("fp", (tls.get("utls") or {}).get("fingerprint") or "chrome"))
        if reality:
            fields += [("pbk", reality["public_key"]), ("sid", reality.get("short_id", ""))]
    keep += ["%s=%s" % (k, quote(v, safe=",")) for k, v in fields if v]
    return head + "?" + "&".join(keep) + hsep + frag


def _with_query(link, key, value):
    base, hsep, frag = link.partition("#")
    return base + ("&" if "?" in base else "?") + key + "=" + value + hsep + frag


# 0.5.2: uTLS fingerprints whose ClientHello carries the X25519MLKEM768 key share. The option of
# «REALITY для новых серверов» only keeps the share a hello has: with ios, edge, android, qq or 360 there
# is none to keep, and random(ized) may pick such a hello. Checked against Xray 26.11.9.
PQ_FINGERPRINTS = ("chrome", "firefox", "safari")


def reality_pq_link(link):
    """0.5.2: a REALITY + xhttp link for sing-box-extended's own parser, with the post-quantum key share
    turned on — «REALITY для новых серверов». The parser reads it from the query (parser/link/vless.go);
    a link that already says so, either way, keeps its own word (a link for an outbound of ours never had
    it read: there only the switch speaks). A fingerprint without the share becomes chrome. For a checked
    link (check_forkop_link): VLESS, security= and fp= canonical.
    0.8.5: the separate download leg of extra= is a REALITY connection of its own, whatever the main one is."""
    from urllib.parse import quote
    q = _query(urlsplit(link))
    fields = _extra_fields(q.get("extra", "")) or {}
    down = _download_leg(fields)
    leg = down.get("reality_settings", down.get("realitySettings")) if isinstance(down, dict) else None
    if isinstance(leg, dict) and not {"support_x25519mlkem768", "supportX25519MLKEM768"} & set(leg):
        leg["supportX25519MLKEM768"] = True
        if leg.get("fingerprint") not in PQ_FINGERPRINTS:
            leg["fingerprint"] = "chrome"
        base, hsep, frag = link.partition("#")
        extra = quote(json.dumps(fields, separators=(",", ":")), safe="")
        link = re.sub(r"([?&]extra=)[^&]*", lambda m: m.group(1) + extra, base, count=1) + hsep + frag
    if q.get("security") != "reality" or "support-x25519mlkem768" in q or "support_x25519mlkem768" in q:
        return link
    if q.get("fp") not in PQ_FINGERPRINTS:
        base, hsep, frag = link.partition("#")
        link = re.sub(r"([?&]fp=)[^&]*", r"\1chrome", base, count=1) + hsep + frag
    return _with_query(link, "support-x25519mlkem768", "true")


XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")


# 0.7.1: the values of option/v2ray_transport.go (checkV2RayXHTTPBaseOptions)
_XHTTP_PLACES = ("path", "cookie", "header", "query")
XHTTP_VALUES = (("session_placement", "sessionPlacement", _XHTTP_PLACES), ("seq_placement", "seqPlacement", _XHTTP_PLACES),
                ("x_padding_placement", "xPaddingPlacement", ("cookie", "header", "query", "queryInHeader")),
                ("x_padding_method", "xPaddingMethod", ("repeat-x", "tokenish")),
                ("uplink_data_placement", "uplinkDataPlacement", ("auto", "body", "cookie", "header")))


def _xhttp_range(value):
    """(from, to) as the core reads it: 5, "5", "1-5", {"from": 1, "to": 5}; zeros for what it passes over."""
    if isinstance(value, dict):
        return tuple(value.get(k) if isinstance(value.get(k), int) else 0 for k in ("from", "to"))
    if isinstance(value, int) and not isinstance(value, bool):
        return value, value
    m = re.fullmatch(r"\+?([0-9]{1,9})(?:-\+?([0-9]{1,9}))?", value) if isinstance(value, str) else None
    if not m or (m.group(2) and int(m.group(1)) > int(m.group(2))):
        return 0, 0
    return int(m.group(1)), int(m.group(2) or m.group(1))


def _extra_fields(extra):
    """The object of extra=, None when it is none: JSON as it is, or base64 of it (the core tries base64 first)."""
    text = extra
    b64 = extra.replace(" ", "-").replace("/", "_").replace("+", "-").replace("=", "")
    if re.fullmatch(r"[A-Za-z0-9_-]+", b64) and len(b64) % 4 != 1:
        try:
            text = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4)).decode("utf-8")
        except ValueError:
            text = extra
    try:
        fields = json.loads(text)
    except ValueError:
        return None
    return fields if isinstance(fields, dict) else None


def _download_leg(fields):
    """extra's settings of a separate download, as the core picks them (parser/link/vless.go)."""
    return next((fields[k] for k in ("download_settings", "downloadSettings", "download") if fields.get(k) is not None), None)


def _download_for_core(extra, host):
    """0.8.5: the separate download leg for sing-box-extended, where it needs what Xray does without: its alpn and
    fingerprint as in _canonical_link, and a resolver. The core gives the server's outbound one only when the server
    itself is a name; host is an address, a download from cdn.example.com ended in «domain not resolved». Through
    "direct" the name resolves like any other (see also generator.dns_section_servers_resolver).
    extra= with that, "" when there is nothing to change."""
    fields = _extra_fields(extra) or {}
    down = _download_leg(fields)
    if not isinstance(down, dict):
        return ""
    before = json.dumps(fields)
    tls = down.get("tls_settings", down.get("tlsSettings"))
    if isinstance(tls, dict) and tls.get("alpn"):
        names = tls["alpn"].split(",") if isinstance(tls["alpn"], str) else tls["alpn"]  # Xray takes both
        names = [a.strip() for a in names if a.strip()]
        if names:
            tls["alpn"] = _xhttp_alpn(names, "extended")
        if names == ["h3"]:
            tls.pop("fingerprint", None)
    server = down.get("server", down.get("address"))
    if server and not _is_ip(server) and _is_ip(host) and not down.get("detour"):
        down["detour"] = "direct"
    return json.dumps(fields, separators=(",", ":")) if json.dumps(fields) != before else ""


def _old_session_names(extra):
    """0.8.5: Xray renamed two xhttp fields in 26.6; the core knows only the old names, passes over the new ones and
    looks for the server's session where it is not. extra= with the old names, "" when there is nothing to rename."""
    fields = _extra_fields(extra) or {}
    legs, renamed = [fields], False
    for k in ("download_settings", "downloadSettings", "download"):
        if isinstance(fields.get(k), dict):
            legs += [fields[k]] + [fields[k][x] for x in ("xhttp_settings", "xhttpSettings", "splithttp_settings",
                                                          "splithttpSettings") if isinstance(fields[k].get(x), dict)]
    for leg in legs:
        for new, old, name in (("sessionIDPlacement", "sessionPlacement", "session_placement"),
                               ("sessionIDKey", "sessionKey", "session_key")):
            if new in leg and old not in leg and name not in leg:
                leg[old], renamed = leg.pop(new), True
    return json.dumps(fields, separators=(",", ":")) if renamed else ""


# 0.8.5: option/v2ray_transport.go (V2RayXHTTPPredefinedSessionIDTable): how many characters each has
SESSION_TABLES = {"ALPHABET": 26, "Alphabet": 52, "BASE36": 36, "Base62": 62, "HEX": 16, "alphabet": 26, "base36": 36,
                  "hex": 16, "number": 10}


def _session_table_bad(fields):
    """0.8.5: the core wants at least 2^31 different ids, and refuses the config otherwise."""
    def last(*names):
        return next((fields[k] for k in names if k in fields), None)
    table = last("session_id_table", "sessionIDTable", "session_table", "sessionTable")
    if not isinstance(table, str) or not table:
        return False
    low, high = _xhttp_range(last("session_id_length", "sessionIDLength", "session_length", "sessionLength"))
    size = SESSION_TABLES.get(table) or len(table)
    room = high - low + 1 if size == 1 else 2 ** 31 if high > 30 else sum(size ** n for n in range(max(low, 1), high + 1))
    return low <= 0 or room < 2 ** 31 or not table.isascii()


def _check_xhttp_fields(fields, mode, scheme):
    """0.7.1: one leg's settings, of extra or of its download. A field of a wrong type the core passes over."""
    def get(obj, name, alias):
        return obj[name] if name in obj else obj.get(alias)
    wrong = None
    for name, alias, known in XHTTP_VALUES:
        value = get(fields, name, alias)
        if isinstance(value, str) and value and (value not in known or (
                name == "uplink_data_placement" and value in ("cookie", "header") and mode != "packet-up")):
            wrong = "%s=%s" % (alias, value[:20])
    if str(get(fields, "uplink_http_method", "uplinkHTTPMethod")).upper() == "GET" and mode != "packet-up":
        wrong = "uplinkHTTPMethod=GET"
    xmux = fields.get("xmux")
    if isinstance(xmux, dict) and _xhttp_range(get(xmux, "max_connections", "maxConnections"))[1] > 0 \
            and _xhttp_range(get(xmux, "max_concurrency", "maxConcurrency"))[1] > 0:
        wrong = "xmux: maxConnections + maxConcurrency"
    for name, alias, needed in (("x_padding_bytes", "xPaddingBytes", True),
                                ("sc_max_each_post_bytes", "scMaxEachPostBytes", mode not in ("stream-one", "stream-up"))):
        span = _xhttp_range(get(fields, name, alias))
        if needed and span[1] and min(span) <= 0:
            wrong = "%s=%s" % (alias, "%d-%d" % span)
    if _session_table_bad(fields):
        wrong = "sessionIDTable, sessionIDLength"
    if wrong:
        raise LinkError(tr("%s: такие настройки xhttp ядро не примет: %s") % (scheme, wrong))


def _check_xhttp_params(q, scheme):
    """0.5.2: what sing-box-extended's link parser refuses in mode= and extra= since 2.7.5 — and one refused
    link is a config that does not start (2.7.4 read past these). Its own rules: parser/link/vless.go and
    option/v2ray_transport.go (Validate)."""
    mode, extra, fields = q.get("mode", ""), q.get("extra", ""), {}
    if extra:
        fields = _extra_fields(extra)
        if fields is None:
            raise LinkError(tr("%s: параметр extra у xhttp — не JSON-объект") % scheme)
        headers = fields.get("headers")
        if isinstance(headers, dict) and any(str(k).lower() == "host" for k in headers):
            raise LinkError(tr("%s: в extra.headers у xhttp не может быть Host — для него есть параметр host") % scheme)
        if not mode and isinstance(fields.get("mode"), str):
            mode = fields["mode"]
    if mode and mode not in XHTTP_MODES:
        raise LinkError(tr("%s: режим xhttp mode=%s ядро не знает") % (scheme, mode[:20]))
    if not q.get("path"):
        _check_path(fields.get("path"), scheme)
    _check_xhttp_fields(fields, mode, scheme)
    download = _download_leg(fields)
    # The separate download leg (parser/link/xhttp.go): the plain mistakes, not every field of it
    bad = LinkError(tr("%s: в extra у xhttp неверные настройки download (downloadSettings)") % scheme)
    if any(k in fields and fields[k] is None for k in ("download_settings", "downloadSettings")):
        raise bad
    if download is None:
        return
    if mode == "stream-one":
        raise LinkError(tr("%s: у xhttp в режиме stream-one не бывает отдельного download") % scheme)
    if not isinstance(download, dict):
        raise bad

    def get(name, alias):
        return download.get(name, download.get(alias)) if alias else download.get(name)
    names = (("server", "address"), ("server_port", "port"), ("security", ""), ("tls", ""), ("tls_settings", "tlsSettings"),
             ("reality_settings", "realitySettings"), ("xhttp_settings", "xhttpSettings"), ("splithttp_settings", "splithttpSettings"))
    if any(k in download and download[k] is None for pair in names for k in pair if k):
        raise bad
    port = get("server_port", "port")
    if port is not None and not (str(port).isdigit() and 0 < int(str(port)) < 65536):
        raise bad
    reality, security = get("reality_settings", "realitySettings"), get("security", "")
    if security not in (None, "", "none", "tls", "reality"):
        raise bad
    if security == "reality" or (not security and get("tls_settings", "tlsSettings") is None and reality is not None):
        if not isinstance(reality, dict):
            raise bad
        # 0.8.5: the key and the id are read as the server's own are, and refused the same way
        pbk = reality.get("public_key", reality.get("publicKey")) or reality.get("password")
        sid = reality.get("short_id", reality.get("shortId", ""))
        if not pbk or not isinstance(pbk, str) or not isinstance(sid, str):
            raise bad
        _reality_key(pbk, scheme)
        _reality_sid(sid, scheme)
        if not reality.get("fingerprint"):  # «uTLS is required by reality client»
            raise bad
    for part in (get("tls_settings", "tlsSettings"), reality):
        fp = part.get("fingerprint") if isinstance(part, dict) else None
        if isinstance(fp, str) and fp and fp not in UTLS:
            raise LinkError(tr("отпечаток fp=%s не поддерживается sing-box") % fp[:20])
    for leg in (download, get("xhttp_settings", "xhttpSettings") or get("splithttp_settings", "splithttpSettings")):
        if isinstance(leg, dict):
            if isinstance(leg.get("headers"), dict) and any(str(k).lower() == "host" for k in leg["headers"]):
                raise bad
            _check_path(leg.get("path"), scheme)
            _check_xhttp_fields(leg, mode, scheme)


@_guarded
def check_forkop_link(link, allow_insecure=False, core=None):
    """An xhttp link goes to sing-box-forkop's own parser as it is, so it passes the same checks a
    link for sing-box does first (insecure TLS, REALITY key and id, no encryption, refused hardening
    options). Returns the link to hand on: TLS or REALITY without fp= gets fp=chrome — what parse_link
    does too (REALITY needs uTLS: without a fingerprint sing-box-extended refuses the link). core
    "extended": its parser's own rules for mode= and extra= too (sing-box-forkop reads past what it does
    not know)."""
    link = link.strip()
    scheme = link.split("://", 1)[0].lower()
    if scheme != "vless":
        # The cores' link parser reads xhttp for VLESS only: a VMess or Trojan link with type=xhttp is
        # dialled as plain VMess/Trojan over TLS (sni and allowInsecure of a vmess link ignored too), and
        # the xhttp server answers with an HTTP error. Checked on sing-box-extended 1.14.6-extended-2.7.4.
        raise LinkError(tr("%s поверх xhttp ядро не поддерживает: xhttp работает только с VLESS") % XHTTP_NAMES[scheme])
    parts = urlsplit(link)
    q = _query(parts)
    host, _ = _host_port(parts, scheme)
    if BAD_HOST.search(host) or (":" in host and not _is_ip(host)):  # 0.8.5
        raise LinkError(tr("%s: в ссылке неверный адрес сервера — возьмите у провайдера новую ссылку") % scheme)
    if not parts.username:
        raise LinkError(tr("%s: не указан UUID или пароль") % scheme)
    insecure = _check_insecure(q, allow_insecure, scheme)
    # 0.7.1: sing-box-extended speaks VLESS Encryption over xhttp as well as over TCP
    enc = _refuse_unsupported_security(q, scheme, encryption_ok=core == "extended")
    _check_path(_first(q, "path"), scheme)
    # 0.5.4: the core's own parser would drop it. 0.5.6: only a mask that changes the stream — a TCP one,
    # or a UDP/QUIC one with HTTP/3 (QUIC); an empty one is no reason to skip the server
    fm = _first(q, *MASK_PARAMS)
    # 0.8.5: HTTP/3 as Xray picks it, see _xhttp_alpn
    if _finalmask(fm, scheme) or (_first(q, "alpn").strip().lower() == "h3" and _first(q, "security").lower() != "reality"
                                  and _udp_masks(fm)):
        raise LinkError(tr("%s: маскировка finalmask с xhttp не поддерживается") % scheme)
    if _first(q, "flow"):
        raise LinkError(tr("%s: flow не работает с xhttp") % scheme)
    extra = _old_session_names(q.get("extra", ""))
    if core == "extended":
        _check_xhttp_params(dict(q, extra=extra) if extra else q, scheme)
        extra = _download_for_core(extra or q.get("extra", ""), host) or extra
    out = {}
    security = _apply_security(out, q, host, insecure, scheme)
    if security == "none" and not enc:
        _check_plain(allow_insecure, scheme, "security=none")
    return _canonical_link(link, security, out.get("tls"), enc, extra, core)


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


# ------------------------------------------------------------- Xray JSON subscriptions
# Remnawave and similar panels answer Happ (and v2rayN, Streisand) with whole Xray configs, one per
# server, instead of share links. Each config's proxy outbound is turned back into the share link it
# stands for, so it goes through the same checks, names, filters and sidecar as any other link.
XRAY_PROXY = ("vless", "vmess", "trojan", "shadowsocks")


def _xray_first(value):
    return value[0] if isinstance(value, list) and value else (value if isinstance(value, dict) else {})


def _xray_server(settings, key):
    """Xray's long form (vnext/servers lists) or the flat form newer Xray accepts."""
    srv = _xray_first(settings.get(key))
    if not srv and settings.get("address"):
        srv = settings
    return srv


def _xray_host(host):
    host = str(host).strip()
    return "[%s]" % host if ":" in host and not host.startswith("[") else host


def _xray_query(stream):
    """streamSettings as share-link query parameters (the names v2rayN and Xray export)."""
    from urllib.parse import urlencode
    from .finalmask import ci
    st = stream if isinstance(stream, dict) else {}
    net = str(st.get("network") or "tcp").lower()
    sec = str(st.get("security") or "none").lower()
    q = {"type": net, "security": sec}
    if sec == "tls":
        t = st.get("tlsSettings") or {}
        alpn = t.get("alpn") or []  # 0.7.1: Xray takes a string with commas too
        q.update(sni=t.get("serverName", ""), fp=t.get("fingerprint", ""),
                 alpn=alpn if isinstance(alpn, str) else ",".join(alpn))
        if t.get("allowInsecure"):
            q["allowInsecure"] = "1"
        # 0.5.4: under the names of the share link, so they are refused as there, not dropped
        q.update(pcs=ci(t, "pinnedPeerCertSha256", ""), vcn=ci(t, "verifyPeerCertByName", ""),
                 ech=ci(t, "echConfigList", ""))
    elif sec == "reality":
        r = st.get("realitySettings") or {}
        q.update(sni=r.get("serverName", ""), fp=r.get("fingerprint", ""),
                 pbk=r.get("publicKey") or r.get("password") or "", sid=r.get("shortId", ""),
                 spx=r.get("spiderX", ""), pqv=ci(r, "mldsa65Verify", ""))
    if net in ("tcp", "raw"):
        hdr = (st.get("tcpSettings") or st.get("rawSettings") or {}).get("header") or {}
        if str(hdr.get("type", "")).lower() == "http":
            req = hdr.get("request") or {}
            hosts = (req.get("headers") or {}).get("Host") or []
            q.update(headerType="http", host=",".join(hosts if isinstance(hosts, list) else [hosts]),
                     path=_xray_first(req.get("path")) if isinstance(req.get("path"), list) else req.get("path", ""))
    elif net == "ws":
        w = st.get("wsSettings") or {}
        q.update(path=w.get("path", ""), host=w.get("host") or (w.get("headers") or {}).get("Host", ""))
    elif net == "grpc":
        g = st.get("grpcSettings") or {}
        q.update(serviceName=g.get("serviceName", ""), authority=g.get("authority", ""))
        if g.get("multiMode"):
            q["mode"] = "multi"
    elif net == "httpupgrade":
        h = st.get("httpupgradeSettings") or {}
        q.update(path=h.get("path", ""), host=h.get("host", ""))
    elif net in ("xhttp", "splithttp"):
        x = st.get("xhttpSettings") or st.get("splithttpSettings") or {}
        q.update(path=x.get("path", ""), host=x.get("host", ""), mode=x.get("mode", ""))
        extra = x.get("extra")
        if extra is None:  # 0.7.1: Xray takes the same settings right here too; an extra replaces them all
            extra = {k: v for k, v in x.items() if k not in ("path", "host", "mode", "extra") and v not in (None, "", {}, [])}
        if extra:
            q["extra"] = json.dumps(extra, separators=(",", ":"), ensure_ascii=False)
    elif net in ("h2", "http"):
        h = st.get("httpSettings") or {}
        hosts = h.get("host") or []
        q.update(path=h.get("path", ""), host=",".join(hosts if isinstance(hosts, list) else [hosts]))
    fm = ci(st, "finalmask")
    if fm:  # 0.5.4: checked by the link's parser (links._finalmask)
        q["fm"] = json.dumps(fm, separators=(",", ":"), ensure_ascii=False)
    q["dialerProxy"] = ci(ci(st, "sockopt") or {}, "dialerProxy", "")
    return urlencode({k: str(v) for k, v in q.items() if v not in ("", None)})


def _xray_outbound_link(ob, name):
    from urllib.parse import quote
    proto = str(ob.get("protocol", "")).lower()
    settings = ob.get("settings") or {}
    stream = ob.get("streamSettings") or {}
    frag = "#" + quote(name)
    if not isinstance(stream, dict):
        stream = {}
    if proto in ("vless", "vmess"):
        srv = _xray_server(settings, "vnext")
        user = _xray_first(srv.get("users")) or (srv if srv.get("id") else {})
        host, port, uid = srv.get("address", ""), srv.get("port", ""), user.get("id", "")
        if not (host and port and uid):
            raise LinkError(tr("%s: в конфиге Xray нет адреса, порта или id") % proto)
        if proto == "vmess":
            q = dict(parse_qsl(_xray_query(stream)))
            sec = q.get("security", "none")  # 0.7.1: REALITY is refused by the link's parser, not lost here
            v = {"v": "2", "ps": name, "add": host, "port": str(port), "id": uid, "aid": str(user.get("alterId", 0)),
                 "scy": user.get("security", "auto"), "net": q.get("type", "tcp"), "type": q.get("headerType", ""),
                 "host": q.get("host", ""), "path": q.get("path") or q.get("serviceName", ""),
                 "tls": "" if sec == "none" else sec, "sni": q.get("sni", ""),
                 "alpn": q.get("alpn", ""), "fp": q.get("fp", "")}
            for key in REFUSED_PARAMS + ("fm", "allowInsecure"):  # 0.5.4: for the parser to keep or refuse, not dropped here
                if q.get(key):
                    v[key] = q[key]
            return "vmess://" + base64.b64encode(json.dumps(v, ensure_ascii=False).encode()).decode()
        extra = []
        if user.get("flow"):
            extra.append("flow=" + quote(str(user["flow"])))
        enc = str(user.get("encryption") or "none")
        if enc != "none":
            extra.append("encryption=" + quote(enc, safe=""))
        query = "&".join([x for x in [_xray_query(stream)] + extra if x])
        return "vless://%s@%s:%s?%s%s" % (quote(str(uid), safe=""), _xray_host(host), port, query, frag)
    if proto == "trojan":
        srv = _xray_server(settings, "servers")
        if not (srv.get("address") and srv.get("port") and srv.get("password")):
            raise LinkError(tr("trojan: в конфиге Xray нет адреса, порта или пароля"))
        return "trojan://%s@%s:%s?%s%s" % (quote(str(srv["password"]), safe=""), _xray_host(srv["address"]),
                                           srv["port"], _xray_query(stream), frag)
    if proto == "shadowsocks":
        srv = _xray_server(settings, "servers")
        if not (srv.get("address") and srv.get("port") and srv.get("method") and srv.get("password")):
            raise LinkError(tr("shadowsocks: в конфиге Xray нет адреса, порта, метода или пароля"))
        user = base64.urlsafe_b64encode(("%s:%s" % (srv["method"], srv["password"])).encode()).decode().rstrip("=")
        # 0.5.4: a mask or a dialerProxy goes along, for parse_link to refuse with its reason
        # 0.7.1: so does a transport or TLS of its own
        q = {k: v for k, v in parse_qsl(_xray_query(stream)) if k in ("fm",) + REFUSED_PARAMS
             or (k in ("type", "security", "headerType") and v not in ("tcp", "raw", "none"))}
        from urllib.parse import urlencode
        return "ss://%s@%s:%s%s%s" % (user, _xray_host(srv["address"]), srv["port"],
                                      "?" + urlencode(q) if q else "", frag)
    raise LinkError(tr("протокол %s из конфига Xray не поддерживается") % proto[:20])


def _freedom_dialer_dropped(ob, cfg):
    """0.5.6: sockopt.dialerProxy to a freedom outbound of the same config (its fragment and noise against
    DPI) still reaches the server directly: built without it, as before 0.5.4. Through another proxy it
    does not, and the server is refused with that reason."""
    from .finalmask import ci
    stream = ob.get("streamSettings")
    sockopt = ci(stream, "sockopt") if isinstance(stream, dict) else None
    tag = ci(sockopt, "dialerProxy", "") if isinstance(sockopt, dict) else ""
    if not tag:
        return ob
    via = next((o for o in cfg.get("outbounds") or [] if isinstance(o, dict) and o.get("tag") == tag), None)
    if not via or str(via.get("protocol", "")).lower() != "freedom":
        return ob
    # a freedom that goes on elsewhere — through its own dialerProxy or proxySettings, or redirected — is a
    # hop, not just the way out: dropping it would dial the server directly where the config never does
    v_stream = ci(via, "streamSettings")
    v_sock = ci(v_stream, "sockopt") if isinstance(v_stream, dict) else None
    if ci(v_sock, "dialerProxy") or ci(via, "proxySettings") or ci(ci(via, "settings"), "redirect"):
        return ob
    sockopt = {k: v for k, v in sockopt.items() if k.lower() != "dialerproxy"}
    stream = {k: (sockopt if k.lower() == "sockopt" else v) for k, v in stream.items()}
    return dict(ob, streamSettings=stream)


def xray_configs_to_links(data):
    """Xray configs (a list of them, or one) to (links, errors). The proxy outbound is the one tagged
    «proxy», else the first with a proxy protocol; its name is the config's «remarks»."""
    configs = data if isinstance(data, list) else [data]
    links, errors = [], []
    for i, cfg in enumerate(configs, 1):
        if not isinstance(cfg, dict):
            continue
        name = "server-%d" % i
        try:
            obs = [o for o in cfg.get("outbounds") or [] if isinstance(o, dict)
                   and str(o.get("protocol", "")).lower() in XRAY_PROXY]
            if not obs:
                errors.append(tr("конфиг Xray №%d без поддерживаемого сервера") % i)
                continue
            ob = next((o for o in obs if o.get("tag") == "proxy"), obs[0])
            name = _clean(str(cfg.get("remarks") or ob.get("tag") or "")).strip() or name
            links.append(_xray_outbound_link(_freedom_dialer_dropped(ob, cfg), name))
        except LinkError as e:
            errors.append("%s: %s" % (name[:40], e))
        except MALFORMED as e:  # 0.7.1: one broken config is one server less, not the whole subscription
            errors.append(tr("%s: конфиг этого сервера не разбирается (%s)") % (name[:40], type(e).__name__))
    return links, errors


def _xray_json(text):
    if text[:1] not in "[{":
        return None
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None
    first = data[0] if isinstance(data, list) and data else data
    return data if isinstance(first, dict) and isinstance(first.get("outbounds"), list) else None


def parse_subscription(body):
    """Split a subscription body into share links. Returns (links, errors)."""
    text = body.lstrip("\ufeff").strip()
    data = _xray_json(text)
    if data is not None:
        return xray_configs_to_links(data)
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


# ---------------------------------------------------------------- app links to a subscription
# 0.4.7: providers hand out «Add to Happ» / «Open in v2RayTun» buttons: happ://add/https://…,
# v2raytun://import/https://…, incy://import/…, hiddify://import/…#name, clash://install-config?url=…
# They carry the subscription's https address; that address is what the router downloads.
APP_SCHEMES = ("happ", "v2raytun", "incy", "hiddify", "streisand", "karing", "v2rayng", "v2box",
               "clash", "clashmeta", "clashx", "sing-box", "foxray", "shadowrocket")
APP_LINK_RE = re.compile(r"^(%s)://" % "|".join(re.escape(s) for s in APP_SCHEMES), re.I)


def is_app_link(text):
    return bool(APP_LINK_RE.match(str(text or "").strip()))


def app_link_url(text):
    """(https address, name) from an app's import link; LinkError for an encrypted one (happ://crypt…)
    or one without an address. Not an app link: (None, "")."""
    t = str(text or "").strip()
    m = APP_LINK_RE.match(t)
    if not m:
        return None, ""
    rest = t[m.end():]
    if re.match(r"crypt\d*/", rest, re.I):
        raise LinkError(tr("зашифрованная ссылка Happ: адрес подписки в ней не прочитать — возьмите у провайдера "
                           "обычную ссылку https://"), "crypt")
    parts = urlsplit(t)
    name = unquote(parts.fragment or "")
    # 0.7.1: an address right after the verb is the subscription's, whatever url= of its own it carries (a converter)
    first = re.search(r"https?(://|%3A%2F%2F)", rest.split("?", 1)[0], re.I)
    for key, value in [] if first else parse_qsl(parts.query, keep_blank_values=True):
        if key.lower() in ("url", "config", "remote", "sub", "link") and re.match(r"^https?://", value, re.I):
            return value.strip(), name
    # the address follows the verb: happ://add/https://… (sometimes percent-encoded)
    found = re.search(r"https?(://|%3A%2F%2F)", rest, re.I)
    if not found:
        raise LinkError(tr("в ссылке %s:// нет адреса подписки") % m.group(1).lower(), "no-url")
    url = rest[found.start():]
    if url[:16].upper().replace("HTTPS", "HTTP").startswith("HTTP%3A%2F%2F"):
        url = unquote(url)
    if name and url.endswith("#" + parts.fragment):
        url = url[:-len(parts.fragment) - 1]
    return url.strip(), name
