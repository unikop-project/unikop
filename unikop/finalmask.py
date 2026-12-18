"""0.5.4: Xray's TCP mask «header-custom» (streamSettings.finalmask), which sing-box has none of.

A server with it talks a few agreed bytes before the protocol: the client sends its sequences, the server
answers with its own (Xray, transport/internet/finalmask/header/custom/tcp.go). A client that does not
know it gets, say, a lone 00 byte where the REALITY handshake should start, and fails with «first record
does not look like a TLS handshake». unikop dials such a server through its own relay (maskrelay.py), which
does the exchange first and then passes the connection on as it is.

What is supported, item by item: packet (type array, str, hex, base64), rand with randRange, delay.
capture is ignored (nothing reads it back: reuse and transform, which would, are refused). Any other mask
type, a UDP mask or several masks in a row are refused: without them the server would not answer.

The checked mask travels as a short spec (encode/decode): JSON {"c": client sequences, "s": server
sequences}, an item {"p": hex} or {"r": length, "a": low, "b": high}, either with "d": [ms, ms] —
base64url, so it fits the SOCKS password (255 bytes) the core hands the relay.
"""
import base64
import binascii
import json
import os
import random
import time

from .i18n import tr

SPEC_MAX = 255           # the SOCKS5 password it travels in
MAX_SEQUENCES = 16
MAX_ITEMS = 64
MAX_BYTES = 4096         # one sequence, written or read
MAX_DELAY_MS = 10000     # all the client's delays together: the core gives up on a dial sooner


class MaskError(ValueError):
    pass


_MISSING = object()


def ci(obj, key, default=None):
    """Go's encoding/json, which Xray reads its config with, matches a field name in any letter case:
    "finalMask" or "Settings" mean the same, and missing them would drop the mask again."""
    if not isinstance(obj, dict):
        return default
    if key in obj:
        return obj[key]
    low = key.lower()
    return next((v for k, v in obj.items() if str(k).lower() == low), default)


def _range(value, what):
    """Xray's Int32Range: a number, "a-b" or "a" (a string), ordered low to high."""
    if value is None or value == "":
        return 0, 0
    if isinstance(value, bool):
        raise MaskError(tr("маскировка: %s — не число") % what)
    if isinstance(value, int):
        return value, value
    if isinstance(value, str):
        s = value.strip()
        try:
            try:
                return int(s), int(s)  # "5", "-1", "+5" (Go's strconv.Atoi)
            except ValueError:
                pass
            if s.startswith("-"):
                head, _, tail = s[1:].partition("-")
                lo, hi = -int(head), int(tail)
            else:
                head, _, tail = s.partition("-")
                lo, hi = int(head), int(tail)
            return min(lo, hi), max(lo, hi)
        except ValueError:
            pass
    raise MaskError(tr("маскировка: %s — не число и не диапазон «a-b»") % what)


def _packet(data, typ):
    """Xray's PraseByteSlice: the bytes of an item's packet."""
    typ = str(typ or "").lower()
    if data is None:
        return b""
    try:
        if typ in ("", "array"):
            if isinstance(data, list):
                if not all(isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= 255 for b in data):
                    raise ValueError
                return bytes(data)
            if isinstance(data, str):  # Go reads a JSON string into []byte as base64
                return base64.b64decode(data, validate=True)
            raise ValueError
        if not isinstance(data, str):
            raise ValueError
        if typ == "str":
            return data.encode("utf-8")
        if typ == "hex":
            return bytes.fromhex(data)
        if typ == "base64":
            return base64.b64decode(data, validate=True)
    except (ValueError, binascii.Error):
        raise MaskError(tr("маскировка: packet не разбирается как %s") % (typ or "array"))
    raise MaskError(tr("маскировка: неизвестный type %r у packet") % typ[:20])


def _item(raw, client):
    """One TCPItem; fields Xray does not know are passed over, as Go does. client: the client's side,
    which writes — on the server's side a delay means nothing to us (reads have none)."""
    if not isinstance(raw, dict):
        raise MaskError(tr("маскировка: элемент последовательности — не объект"))
    if ci(raw, "reuse") or ci(raw, "transform") is not None:
        raise MaskError(tr("маскировка header-custom с reuse или transform не поддерживается"))
    rand = ci(raw, "rand") or 0
    if isinstance(rand, bool) or not isinstance(rand, int):
        raise MaskError(tr("маскировка: rand — не число"))
    rand = max(rand, 0)  # Xray: only rand > 0 makes a random item
    typ = str(ci(raw, "type") or "").lower()
    # Xray unmarshals the packet as a JSON string: with no key at all that fails, "" and null are an empty one
    if typ in ("str", "hex", "base64") and ci(raw, "packet", _MISSING) is _MISSING:
        raise MaskError(tr("маскировка: type %s без packet") % typ)
    packet = _packet(ci(raw, "packet"), ci(raw, "type"))
    if rand and packet:
        raise MaskError(tr("маскировка: у элемента и rand, и packet"))
    out = {}
    if rand:
        rr = ci(raw, "randRange")
        lo, hi = _range(rr, "randRange") if rr is not None else (0, 255)
        if lo < 0 or hi > 255:
            raise MaskError(tr("маскировка: randRange вне 0–255"))
        out.update(r=rand, a=lo, b=hi)
    elif packet:
        out["p"] = packet.hex()
    lo, hi = _range(ci(raw, "delay"), "delay")
    if client and hi > 0:
        out["d"] = [max(lo, 0), hi]
    return out


def _sequences(raw, what, client):
    if raw is None:
        return []
    if not isinstance(raw, list) or len(raw) > MAX_SEQUENCES:
        raise MaskError(tr("маскировка: %s — не список последовательностей") % what)
    out = []
    for seq in raw:
        if seq is None:
            seq = []
        if not isinstance(seq, list) or len(seq) > MAX_ITEMS:
            raise MaskError(tr("маскировка: %s — не список последовательностей") % what)
        items = [_item(i, client) for i in seq]
        if sum(i.get("r", 0) + len(i.get("p", "")) // 2 for i in items) > MAX_BYTES:
            raise MaskError(tr("маскировка: последовательность длиннее %d байт") % MAX_BYTES)
        out.append(items)
    return out


# Masks that change nothing the server reads (Xray: fragment splits what the client writes, filter only
# acts on the server's side).
CLIENT_ONLY = ("fragment", "filter")


def from_xray(fm):
    """streamSettings.finalmask of an Xray config (a dict, or its JSON text) -> the spec, or None when it
    masks nothing. MaskError names what unikop cannot do."""
    if isinstance(fm, str):
        try:
            fm = json.loads(fm)
        except ValueError:
            raise MaskError(tr("маскировка: finalmask — не JSON"))
    if fm is None:
        return None
    if not isinstance(fm, dict):
        raise MaskError(tr("маскировка: finalmask — не объект"))
    # udp and quicParams are for UDP transports (Xray reads them in DialUDP and QUIC only): a TCP stream,
    # the only kind that gets here, never uses them. xhttp over HTTP/3 (QUIC), which could, refuses them in
    # links.py.
    masks = ci(fm, "tcp") or []
    if not isinstance(masks, list):
        raise MaskError(tr("маскировка: finalmask.tcp — не список"))
    if not masks:
        return None
    # Xray finds a mask by its type in lower case (LoadWithID)
    kinds = [str(ci(m, "type", "")).lower() if isinstance(m, dict) else "?" for m in masks]
    # 0.5.6: fragment cuts the client's TLS records and filter is the server's: the server takes a
    # stream without them, as it did before 0.5.4 — passed over, not a reason to skip the server.
    masks = [m for m, k in zip(masks, kinds) if k not in CLIENT_ONLY]
    kinds = [k for k in kinds if k not in CLIENT_ONLY]
    other = [k for k in kinds if k != "header-custom"]
    if other:
        raise MaskError(tr("маскировка TCP «%s» (finalmask) не поддерживается") % other[0][:24])
    if not masks:
        return None
    if len(masks) > 1:
        raise MaskError(tr("маскировка: несколько масок TCP подряд не поддерживаются"))
    settings = ci(masks[0], "settings") or {}
    if not isinstance(settings, dict):
        raise MaskError(tr("маскировка: settings — не объект"))
    # errors: what a server sends a client that failed the exchange; a client never reads it.
    spec = {"c": _sequences(ci(settings, "clients"), "clients", True),
            "s": _sequences(ci(settings, "servers"), "servers", False)}
    if not any(spec["c"]) and not any(spec["s"]):
        return None
    if sum(i.get("d", [0, 0])[1] for seq in spec["c"] for i in seq) > MAX_DELAY_MS:
        raise MaskError(tr("маскировка: задержки клиента вместе дольше %d мс") % MAX_DELAY_MS)
    text = encode(spec)
    if len(text) > SPEC_MAX:
        raise MaskError(tr("маскировка header-custom слишком длинная: unikop передаёт до %d байт") % SPEC_MAX)
    return text


def encode(spec):
    raw = json.dumps(spec, separators=(",", ":"), sort_keys=True).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _no_constant(name):
    raise ValueError(name)  # Infinity, NaN: Python's json takes them, int() of one raises OverflowError


def decode(text):
    """The spec back, checked again (the relay takes it from a SOCKS password): sequences of items with
    "p" as bytes."""
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        spec = json.loads(raw.decode(), parse_constant=_no_constant)
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise MaskError("bad spec")
    if not isinstance(spec, dict) or set(spec) - {"c", "s"}:
        raise MaskError("bad spec")
    out = {}
    for side in ("c", "s"):
        seqs = spec.get(side) or []
        if not isinstance(seqs, list) or len(seqs) > MAX_SEQUENCES:
            raise MaskError("bad spec")
        out[side] = []
        for seq in seqs:
            if not isinstance(seq, list) or len(seq) > MAX_ITEMS:
                raise MaskError("bad spec")
            items, total = [], 0
            for it in seq:
                if not isinstance(it, dict) or set(it) - {"p", "r", "a", "b", "d"}:
                    raise MaskError("bad spec")
                try:
                    item = {"p": bytes.fromhex(it.get("p", "")), "r": int(it.get("r", 0)),
                            "a": int(it.get("a", 0)), "b": int(it.get("b", 255)), "d": [int(x) for x in it.get("d", [0, 0])]}
                except (TypeError, ValueError, OverflowError):
                    raise MaskError("bad spec")
                if (item["r"] < 0 or not 0 <= item["a"] <= item["b"] <= 255 or len(item["d"]) != 2
                        or not 0 <= item["d"][0] <= item["d"][1] <= MAX_DELAY_MS or (item["r"] and item["p"])):
                    raise MaskError("bad spec")
                total += item["r"] + len(item["p"])
                items.append(item)
            if total > MAX_BYTES:
                raise MaskError("bad spec")
            out[side].append(items)
    if sum(i["d"][1] for seq in out["c"] for i in seq) > MAX_DELAY_MS:
        raise MaskError("bad spec")
    return out


# ------------------------------------------------------------------ the client's side of the exchange

def _random_bytes(n, lo, hi):
    if lo == 0 and hi == 255:
        return os.urandom(n)
    rnd = random.SystemRandom()
    return bytes(rnd.randint(lo, hi) for _ in range(n))


def write_sequence(sock, seq, sleep=time.sleep):
    """Xray's writeSequenceWithContext: bytes merged up to a delay, which flushes them and waits."""
    merged = b""
    for item in seq:
        if item["d"][1] > 0:
            if merged:
                sock.sendall(merged)
                merged = b""
            sleep(random.SystemRandom().randint(item["d"][0], item["d"][1]) / 1000.0)
        if item["r"]:
            merged += _random_bytes(item["r"], item["a"], item["b"])
        else:
            merged += item["p"]
    if merged:
        sock.sendall(merged)


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise MaskError("closed")
        buf += chunk
    return buf


def read_sequence(sock, seq):
    """Xray's readSequenceWithContext: each item's length read in full; a packet must match, rand bytes
    are anything."""
    for item in seq:
        n = item["r"] or len(item["p"])
        if not n:
            continue
        got = _recv_exact(sock, n)
        if item["p"] and got != item["p"]:
            raise MaskError("server sequence differs")


def client_exchange(sock, spec, sleep=time.sleep):
    """Xray's tcpCustomClientConn.Write, done once before any data: each client sequence, each followed by
    the server's sequence of the same number while there is one; then the server's that are left."""
    j = 0
    for cseq in spec["c"]:
        write_sequence(sock, cseq, sleep)
        if j < len(spec["s"]):
            read_sequence(sock, spec["s"][j])
            j += 1
    while j < len(spec["s"]):
        read_sequence(sock, spec["s"][j])
        j += 1


def server_exchange(sock, spec, sleep=time.sleep):
    """The server's side (tcpCustomServerConn.Read), for tests and the bench: read each client sequence,
    answer with the server's of the same number; then the rest."""
    j = 0
    for cseq in spec["c"]:
        read_sequence(sock, cseq)
        if j < len(spec["s"]):
            write_sequence(sock, spec["s"][j], sleep)
            j += 1
    while j < len(spec["s"]):
        write_sequence(sock, spec["s"][j], sleep)
        j += 1

