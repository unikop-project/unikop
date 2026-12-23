"""WireGuard / AmneziaWG client .conf -> sing-box endpoint (outbound side).

Plain WireGuard runs on upstream sing-box. AmneziaWG needs the sing-box-forkop core, which
reads an "amneziawg" endpoint with an "amnezia" object (same layout Forkop emits). Checks
mirror Forkop's: the core accepts some invalid sets at `check` time and then fails to start.
"""
import base64
import binascii
import ipaddress
import re
from .i18n import tr


class WgConfError(ValueError):
    pass


# conf key (lowercased) -> (json key, kind, one_sided)
PARAMS = {
    "jc": ("jc", "count", True), "jmin": ("jmin", "count", True), "jmax": ("jmax", "count", True),
    "s1": ("s1", "padding", False), "s2": ("s2", "padding", False),
    "s3": ("s3", "padding", False), "s4": ("s4", "padding", False),
    "h1": ("h1", "range", False), "h2": ("h2", "range", False),
    "h3": ("h3", "range", False), "h4": ("h4", "range", False),
    "i1": ("i1", "signature", True), "i2": ("i2", "signature", True), "i3": ("i3", "signature", True),
    "i4": ("i4", "signature", True), "i5": ("i5", "signature", True),
    "headerprotectionkey": ("header_protection_key", "key", False),
    "contentpaddingaddition": ("content_padding_addition", "range", True),
    "rekeyaftertime": ("rekey_after_time", "range", True),
    "rekeytimeout": ("rekey_timeout", "range", True),
    "rejectaftertime": ("reject_after_time", "range", True),
    "keepalivetimeout": ("keepalive_timeout", "range", True),
    "maxhandshakeattempts": ("max_handshake_attempts", "range", True),
    "randomtrailers": ("random_trailers", "flag", False),
    "disablecookies": ("disable_cookies", "flag", False),  # both sides, as in Forkop's amnezia.uc
}
SIGNATURE_TAGS = {"b", "c", "t", "r", "rc", "rd", "d", "ds", "dz"}
U32 = 4294967295
# wg-quick allows these on several lines; they add up. Any other key repeated is an error.
MULTI = {"address", "dns", "allowedips"}
# AmneziaWG pads packets (S1–S4) on top of the payload; a conservative MTU keeps them under a
# PPPoE path. DjGreeZ/UniFi-AmneziaWG pins 1280 for the same reason.
AWG_DEFAULT_MTU = 1280


def _key(value, what):
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raw = b""
    if len(raw) != 32:
        raise WgConfError(tr("%s: ожидается ключ base64 на 32 байта") % what)
    return value


def _uint(value, maximum, what):
    if not re.match(r"^[0-9]+$", value) or int(value) > maximum:
        raise WgConfError(tr("%s: целое число от 0 до %d") % (what, maximum))
    return int(value)


def _range(value, what):
    parts = value.split("-")
    if len(parts) > 2:
        raise WgConfError(tr("%s: число или диапазон a-b") % what)
    nums = [_uint(p.strip(), U32, what) for p in parts]
    if len(nums) == 2 and nums[0] > nums[1]:
        raise WgConfError(tr("%s: начало диапазона больше конца") % what)
    return nums[0] if len(nums) == 1 else "%d-%d" % tuple(nums)


def _signature(value, what):
    tags = [t.split() or [""] for t in re.findall(r"<([^>]*)>", value)]
    if not tags or any(t[0] not in SIGNATURE_TAGS for t in tags) or value.count("<") != value.count(">"):
        raise WgConfError(tr("%s: ожидается сигнатура вида <b 0xdeadbeef><r 4>") % what)
    # 0.7.1: the core reads these only as it starts, dies on a bad one and takes the working VPN with it. It
    # reads the first word after the name; c, t, d and ds take anything.
    for tag in tags:
        arg = tag[1] if len(tag) > 1 else ""
        if tag[0] == "b" and not re.fullmatch(r"(0x)?([0-9A-Fa-f]{2})+", arg):
            raise WgConfError(tr("%s: в <b …> нужно чётное число шестнадцатеричных цифр после 0x — скорее всего, строка "
                                 "скопирована не целиком") % what)
        if tag[0] in ("r", "rc", "rd", "dz") and not re.fullmatch(r"[+-]?[0-9]{1,18}", arg):
            raise WgConfError(tr("%s: в <%s …> нужно число") % (what, tag[0]))
    return value


def _bounds(v):
    if isinstance(v, int):
        return v, v
    a, b = v.split("-")
    return int(a), int(b)


def _endpoint(value):
    value = value.strip()
    m = re.match(r"^\[([^\]]+)\]:(\d+)$", value) or re.match(r"^([^:]+):(\d+)$", value)
    if not m:
        raise WgConfError(tr("Endpoint: ожидается host:port"))
    port = int(m.group(2))
    if not 0 < port < 65536:
        raise WgConfError(tr("Endpoint: некорректный порт"))
    return m.group(1), port


def parse_conf(text):
    """Returns (kind, endpoint_without_tag, summary). kind: "wireguard" or "amneziawg"."""
    section, iface, peers, amnezia, seen = None, {}, [], {}, set()
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            if section == "peer":
                peers.append({})
            elif section != "interface":
                raise WgConfError(tr("строка %d: неизвестная секция %s") % (n, line))
            continue
        if "=" not in line or section is None:
            raise WgConfError(tr("строка %d: ожидается «Ключ = значение» внутри [Interface] или [Peer]") % n)
        key, value = (s.strip() for s in line.split("=", 1))
        k = key.lower()
        if not value:
            continue  # "I2 =" in exported configs means "not set"
        target = iface if section == "interface" else peers[-1]
        if k in MULTI and k in target:
            target[k] += "," + value
            continue
        if (k in target if section == "peer" or k not in PARAMS else PARAMS[k][0] in seen):
            raise WgConfError(tr("строка %d: параметр %s указан дважды") % (n, key))
        if section == "interface":
            if k in PARAMS:
                jkey, kind, _ = PARAMS[k]
                what = key
                if kind == "count":
                    amnezia[jkey] = _uint(value, U32, what)
                elif kind == "padding":
                    amnezia[jkey] = _uint(value, 65535, what)
                elif kind == "range":
                    amnezia[jkey] = _range(value, what)
                elif kind == "signature":
                    amnezia[jkey] = _signature(value, what)
                elif kind == "key":
                    amnezia[jkey] = _key(value, what)
                elif kind == "flag":
                    if value not in ("0", "1"):
                        raise WgConfError(tr("%s: 0 или 1") % key)
                    if value == "1":
                        amnezia[jkey] = True
                    else:
                        continue  # "= 0" is the default: a plain WireGuard config stays plain
                seen.add(jkey)
            elif k in ("privatekey", "address", "mtu", "dns", "listenport", "table", "fwmark",
                       "preup", "postup", "predown", "postdown", "saveconfig"):
                iface[k] = value
            else:
                raise WgConfError(tr("строка %d: неизвестный параметр %s") % (n, key))
        else:
            peer = peers[-1]
            if k not in ("publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive"):
                raise WgConfError(tr("строка %d: неизвестный параметр пира %s") % (n, key))
            peer[k] = value

    if "privatekey" not in iface:
        raise WgConfError(tr("в [Interface] нет PrivateKey"))
    if not peers:
        raise WgConfError(tr("нет секции [Peer]"))
    addresses = [a.strip() for a in iface.get("address", "").split(",") if a.strip()]
    if not addresses:
        raise WgConfError(tr("в [Interface] нет Address"))
    for i, a in enumerate(addresses):
        try:
            # sing-box wants a prefix; wg-quick allows a bare address (= /32 or /128)
            addresses[i] = str(ipaddress.ip_interface(a))
        except ValueError:
            raise WgConfError(tr("Address: некорректный адрес %s") % a)

    ep = {"type": "wireguard", "system": False, "address": addresses,
          "private_key": _key(iface["privatekey"], "PrivateKey"), "peers": []}
    if iface.get("mtu"):
        ep["mtu"] = _uint(iface["mtu"], 9000, "MTU")
        low = 1280 if any(":" in a for a in addresses) else 576  # IPv6 needs 1280 on every link
        if ep["mtu"] < low:
            raise WgConfError(tr("MTU: не меньше %d") % low)
    for p in peers:
        if "publickey" not in p or "endpoint" not in p:
            raise WgConfError(tr("у [Peer] нужны PublicKey и Endpoint"))
        host, port = _endpoint(p["endpoint"])
        allowed = []
        for a in (x.strip() for x in p.get("allowedips", "0.0.0.0/0").split(",")):
            if a:
                try:
                    allowed.append(str(ipaddress.ip_network(a, strict=False)))
                except ValueError:
                    raise WgConfError(tr("AllowedIPs: некорректная подсеть %s") % a)
        item = {"address": host, "port": port, "public_key": _key(p["publickey"], "PublicKey"),
                "allowed_ips": allowed}
        if p.get("presharedkey"):
            item["pre_shared_key"] = _key(p["presharedkey"], "PresharedKey")
        if p.get("persistentkeepalive") and p["persistentkeepalive"] != "0":
            item["persistent_keepalive_interval"] = _uint(p["persistentkeepalive"], 65535, "PersistentKeepalive")
        ep["peers"].append(item)

    two_sided = any(not PARAMS[k][2] for k in PARAMS if PARAMS[k][0] in seen)
    kind = "amneziawg" if two_sided else "wireguard"
    if amnezia:
        _check_set(amnezia)
        ep["amnezia"] = amnezia
        ep.setdefault("mtu", AWG_DEFAULT_MTU)
    ep["type"] = kind
    first = ep["peers"][0]
    summary = "%s · %s:%d" % (kind, first["address"], first["port"])
    return kind, ep, summary


def _check_set(a):
    hpk = a.get("header_protection_key")
    if hpk and not re.match(r"^A{43}=$", hpk):
        for s in ("s1", "s2", "s3", "s4"):
            if a.get(s, 0) < 12:
                raise WgConfError(tr("при HeaderProtectionKey %s должен быть не меньше 12") % s.upper())
    hs = ["h1", "h2", "h3", "h4"]
    if any(h in a for h in hs):
        bounds = [_bounds(a.get(h, i + 1)) for i, h in enumerate(hs)]
        for i in range(4):
            for j in range(i + 1, 4):
                if bounds[i][0] <= bounds[j][1] and bounds[j][0] <= bounds[i][1]:
                    raise WgConfError(tr("заголовки %s и %s пересекаются") % (hs[i].upper(), hs[j].upper()))
    if "jmin" in a and a["jmin"] > a.get("jmax", 0):  # no Jmax means 0 (Forkop refuses this too)
        raise WgConfError(tr("Jmin больше Jmax"))
    # amneziawg-go's own limits: junk packets and paddings have to fit a 1280-byte path
    for key, top in (("jc", 128), ("jmin", 1280), ("jmax", 1280), ("s1", 1132), ("s2", 1188)):
        if a.get(key, 0) > top:
            raise WgConfError(tr("%s: не больше %d") % (key.capitalize() if key[0] == "j" else key.upper(), top))
    if ("s1" in a or "s2" in a) and a.get("s1", 0) + 56 == a.get("s2", 0):
        raise WgConfError(tr("S1 + 56 не должно равняться S2: пакеты рукопожатия станут одного размера"))


def needs_forkop_core(endpoint):
    return endpoint["type"] == "amneziawg" or "amnezia" in endpoint
