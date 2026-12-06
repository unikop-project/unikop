"""What kind of connection a server is, in the words people use for it: «VLESS · REALITY · TCP · Vision»,
«Trojan · TLS · WS», «Hysteria2», «AmneziaWG 2.0». Read from a share link, a sing-box outbound or a
WireGuard endpoint; never raises (an unknown thing is shown by its own name, or not at all).
panel/1-core.js has the same rules for the editor's cards (linkFormat): change both together."""
import json
from urllib.parse import parse_qs, unquote, urlsplit

PROTO = {"vless": "VLESS", "vmess": "VMess", "trojan": "Trojan", "shadowsocks": "Shadowsocks", "ss": "Shadowsocks",
         "hysteria2": "Hysteria2", "hy2": "Hysteria2", "hysteria": "Hysteria", "tuic": "TUIC", "anytls": "AnyTLS",
         "wireguard": "WireGuard", "amneziawg": "AmneziaWG", "socks": "SOCKS", "socks5": "SOCKS", "http": "HTTP",
         "ssh": "SSH", "shadowtls": "ShadowTLS", "naive": "NaiveProxy", "tor": "Tor"}
TRANSPORT = {"tcp": "TCP", "raw": "TCP", "ws": "WS", "websocket": "WS", "grpc": "gRPC", "gun": "gRPC", "http": "H2",
             "h2": "H2", "httpupgrade": "HTTPUpgrade", "xhttp": "xhttp", "splithttp": "xhttp", "quic": "QUIC",
             "kcp": "mKCP"}
SECURITY = {"reality": "REALITY", "tls": "TLS", "xtls": "TLS"}
AWG2_KEYS = ("s3", "s4", "i1", "i2", "i3", "i4", "i5")


def _join(*parts):
    return " · ".join(p for p in parts if p)


def _stream(proto, security, transport, flow=""):
    """VLESS, VMess and Trojan: the protocol, then its security, transport and flow."""
    transport = str(transport or "tcp").strip().lower()
    return _join(PROTO[proto], SECURITY.get(str(security or "").strip().lower(), ""),
                 TRANSPORT.get(transport, transport.upper()[:16]), "Vision" if "vision" in str(flow or "").lower() else "")


def _b64(text):
    import base64
    text = str(text).strip()
    text += "=" * (-len(text) % 4)
    for decode in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            return decode(text).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
    return ""


def _ss(method):
    return "SS2022" if str(method or "").lower().startswith("2022-") else "Shadowsocks"


def link_format(link):
    try:
        link = str(link or "").strip()
        scheme = link.split("://", 1)[0].lower() if "://" in link else ""
        if scheme == "vmess":
            v = json.loads(_b64(link[len("vmess://"):]) or "{}")
            return _stream("vmess", "" if v.get("tls") == "none" else v.get("tls"), v.get("net"))
        parts = urlsplit(link)
        q = {k.lower(): v[0] for k, v in parse_qs(parts.query).items() if v}
        if scheme in ("vless", "trojan"):
            security = q.get("security") or ("tls" if scheme == "trojan" else "")
            return _stream(scheme, "" if security == "none" else security, q.get("type") or q.get("net"), q.get("flow"))
        if scheme == "ss":
            user = unquote(parts.username or "")
            method = user.split(":", 1)[0] if ":" in user else _b64(user).split(":", 1)[0]
            if not method and "@" not in link:  # ss://base64(method:pass@host:port)
                method = _b64(link[5:].split("#", 1)[0]).split(":", 1)[0]
            return _ss(method)
        return PROTO.get(scheme, scheme.upper()[:16])
    except Exception:  # a malformed link has no format, not an error
        return ""


def _awg_version(amnezia):
    a = amnezia if isinstance(amnezia, dict) else {}
    two = any(k in a for k in AWG2_KEYS) or any("-" in str(a.get(h, "")) for h in ("h1", "h2", "h3", "h4"))
    return "AmneziaWG 2.0" if two else "AmneziaWG"


def outbound_format(ob):
    """A sing-box outbound or endpoint (as generated: parser outbounds carry the link)."""
    try:
        t = str(ob.get("type") or "").lower()
        if t == "parser":
            return link_format(ob.get("link"))
        if t in ("wireguard", "amneziawg"):
            return _awg_version(ob.get("amnezia")) if t == "amneziawg" or ob.get("amnezia") else "WireGuard"
        if t == "shadowsocks":
            return _ss(ob.get("method"))
        if t in ("vless", "vmess", "trojan"):
            tls = ob.get("tls") or {}
            security = "reality" if (tls.get("reality") or {}).get("enabled") else "tls" if tls.get("enabled") else ""
            return _stream(t, security, (ob.get("transport") or {}).get("type"), ob.get("flow"))
        return PROTO.get(t, t.upper()[:16])
    except Exception:
        return ""


# What unikop turns into a server (links.PARSERS, xhttp through the core's parser); anything else in a
# subscription is skipped on apply, so it is not counted as if it were there.
USABLE_SCHEMES = ("vless", "vmess", "trojan", "ss", "hysteria2", "hy2", "tuic")
UNUSABLE = ("QUIC", "mKCP")


def usable(link, fmt):
    scheme = str(link or "").split("://", 1)[0].lower()
    return bool(fmt) and scheme in USABLE_SCHEMES and not any(u in fmt.split(" · ") for u in UNUSABLE)


def counts(links=(), formats=None):
    """{format: how many} servers, most common first: from formats already worked out (a subscription
    preview, after parsing and filters) or from a subscription's raw links (unusable ones left out)."""
    out = {}
    if formats is None:
        formats = []
        for link in links:
            f = link_format(link)
            if usable(link, f):
                formats.append(f)
    for f in formats:
        f = f or "?"
        out[f] = out.get(f, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: -kv[1]))
