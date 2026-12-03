"""WireGuard (X25519) key generation in pure Python, so no `wg` binary is needed.

Straight RFC 7748 Montgomery ladder; only used a handful of times at setup, speed is irrelevant.
"""
import base64
import os
from .i18n import tr

P = 2 ** 255 - 19
A24 = 121665


def _decode_scalar(k):
    b = bytearray(k)
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return int.from_bytes(bytes(b), "little")


def _x25519(k_bytes, u_bytes):
    k = _decode_scalar(k_bytes)
    u = int.from_bytes(u_bytes, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def public_key(private_b64):
    raw = base64.b64decode(private_b64)
    if len(raw) != 32:
        raise ValueError(tr("ключ WireGuard должен быть 32 байта"))
    return base64.b64encode(_x25519(raw, (9).to_bytes(32, "little"))).decode()


def generate_private():
    b = bytearray(os.urandom(32))
    b[0] &= 248
    b[31] &= 127
    b[31] |= 64
    return base64.b64encode(bytes(b)).decode()


def keypair():
    priv = generate_private()
    return priv, public_key(priv)
