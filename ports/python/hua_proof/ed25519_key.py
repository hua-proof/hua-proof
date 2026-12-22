"""Strict Ed25519 public key admission. Port of ``library/src/ed25519-key.mjs``.

OpenSSL verifies against any 32 bytes; a small-order key (the identity point, for example) lets anyone
forge a signature on any message. A key is admitted only if it is the canonical encoding of a point of the
curve, of prime order L, other than the identity (this also rejects mixed-order keys: key + torsion point).
"""
from __future__ import annotations

import threading
from typing import Any, Optional

from ._codec import InputError

P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)

Point = tuple[int, int, int, int]


def _decode(raw: bytes) -> Optional[Point]:
    y = int.from_bytes(raw, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        return None  # noncanonical y
    u = (y * y - 1) % P
    v = (D * y * y + 1) % P
    x = (u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P)) % P
    vx2 = (v * x * x) % P
    if vx2 != u:
        if vx2 == (-u) % P:
            x = (x * SQRT_M1) % P
        else:
            return None  # not on the curve
    if x == 0 and sign == 1:
        return None  # noncanonical sign of x = 0
    if (x & 1) != sign:
        x = (-x) % P
    return (x, y, 1, (x * y) % P)


def _add(p: Point, q: Point) -> Point:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (2 * D * t1 * t2) % P
    e = (2 * z1 * z2) % P
    f, g, h, k = (b - a) % P, (e - c) % P, (e + c) % P, (b + a) % P
    return ((f * g) % P, (k * h) % P, (g * h) % P, (f * k) % P)


def _multiply(point: Point, n: int) -> Point:
    r: Point = (0, 1, 1, 0)
    q = point
    while n > 0:
        if n & 1:
            r = _add(r, q)
        q = _add(q, q)
        n >>= 1
    return r


def _is_identity(p: Point) -> bool:
    return p[0] % P == 0 and (p[1] - p[2]) % P == 0


_admitted: set[bytes] = set()
_lock = threading.Lock()


def assert_strong_ed25519(raw: Any) -> bytes:
    """Raises :class:`InputError` unless ``raw`` is a canonical, prime-order Ed25519 public key."""
    if not isinstance(raw, (bytes, bytearray, memoryview)) or len(raw) != 32:
        raise InputError("invalid Ed25519 key length")
    raw = bytes(raw)
    with _lock:
        if raw in _admitted:
            return raw
    point = _decode(raw)
    if point is None:
        raise InputError("invalid Ed25519 public key encoding")
    if _is_identity(point) or not _is_identity(_multiply(point, L)):
        raise InputError("weak Ed25519 public key (not of prime order)")
    with _lock:
        if len(_admitted) >= 4096:
            _admitted.clear()
        _admitted.add(raw)
    return raw


def is_strong_ed25519(raw: Any) -> bool:
    try:
        assert_strong_ed25519(raw)
        return True
    except InputError:
        return False
