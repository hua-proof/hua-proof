"""Strict encodings shared by every profile, written to behave exactly like the JavaScript reference.

* JSON is parsed like ``JSON.parse`` and re-serialized like ``JSON.stringify`` (number formatting,
  string escaping, property order), so the "received bytes must equal the canonical serialization"
  rule accepts and rejects exactly the same inputs as the reference.
* base64url is canonical: alphabet ``A-Z a-z 0-9 - _``, no padding, decoded length in bounds, and the
  re-encoding must give back exactly the received text (like ``Buffer.from(x,'base64url')``).
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from decimal import Decimal
from typing import Any

MAX_SAFE_INTEGER = 9_007_199_254_740_991
ROLES = ("service", "installation", "device", "agent")
_ROLE_SET = frozenset(ROLES)
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}")
_B64_RE = re.compile(r"[A-Za-z0-9_-]+")
_INDEX_KEY_RE = re.compile(r"0|[1-9][0-9]*")
_ESCAPES = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}
_NEEDS_ESCAPE = re.compile('["\\\\\x00-\x1f\ud800-\udfff]')


class InputError(ValueError):
    """Invalid input from the integrator (bad identifier, bad time, bad key...)."""


# ---------------------------------------------------------------- identifiers and numbers

def identifier(value: Any, label: str = "identifier") -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise InputError("invalid " + label)
    return value


def role_name(value: Any) -> str:
    if not isinstance(value, str) or value not in _ROLE_SET:
        raise InputError("invalid role")
    return value


def is_safe_integer(value: Any) -> bool:
    """``Number.isSafeInteger`` (``True``/``False`` are not numbers, unlike Python's ``bool``)."""
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER
    if isinstance(value, float):
        return math.isfinite(value) and value.is_integer() and abs(value) <= MAX_SAFE_INTEGER
    return False


def int_range(value: Any, low: int, high: int, label: str) -> int:
    if not is_safe_integer(value) or value < low or value > high:
        raise InputError("invalid " + label)
    return int(value)


def millis(value: Any, label: str = "time") -> int:
    if not is_safe_integer(value) or value < 0:
        raise InputError("invalid " + label)
    return int(value)


def is_int(value: Any, expected: int) -> bool:
    """Strict ``value === expected`` for a JSON-decoded value (``true`` is not ``1``)."""
    return type(value) is int and value == expected  # noqa: E721 - bool must not match


# ---------------------------------------------------------------- base64url

def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(bytes(data)).decode("ascii").rstrip("=")


def canonical_b64(value: Any, minimum: int = 1, maximum: int = 120_000) -> bytes:
    if (not isinstance(value, str) or len(value) > -(-maximum * 4 // 3)
            or not _B64_RE.fullmatch(value)):
        raise InputError("invalid base64url")
    if len(value) % 4 == 1:  # the reference decoder drops the last char: never canonical
        raise InputError("noncanonical base64url")
    data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    if len(data) < minimum or len(data) > maximum or b64(data) != value:
        raise InputError("noncanonical base64url")
    return data


def digest(data: bytes) -> str:
    """SHA-256 in unpadded base64url."""
    return b64(hashlib.sha256(bytes(data)).digest())


def js_length(text: str) -> int:
    """``String.prototype.length`` (UTF-16 code units)."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def text_of(data: bytes) -> str:
    """``Buffer.toString('utf8')``: invalid sequences become U+FFFD instead of raising."""
    return bytes(data).decode("utf-8", "replace")


# ---------------------------------------------------------------- JSON like JavaScript

def _reject_constant(name: str) -> Any:
    raise InputError("invalid JSON literal " + name)


def js_parse(text: str) -> Any:
    """``JSON.parse``: NaN and Infinity literals are refused, numbers keep JavaScript magnitude."""
    return json.loads(text, parse_constant=_reject_constant)


def _js_number(value: int | float) -> str:
    if isinstance(value, int):
        if -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            return str(value)
        try:
            value = float(value)  # JavaScript keeps only a double
        except OverflowError:
            return "null"  # Infinity
    if not math.isfinite(value):
        return "null"
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    digits_tuple = Decimal(repr(abs(value))).normalize().as_tuple()
    digits = "".join(str(d) for d in digits_tuple.digits)
    k = len(digits)
    n = digits_tuple.exponent + k  # value = 0.digits * 10**n
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
        text = mantissa + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + text


def _escape(match: re.Match[str]) -> str:
    ch = match.group(0)
    return _ESCAPES.get(ch) or "\\u%04x" % ord(ch)


def _js_string(text: str) -> str:
    # Rejoin surrogate pairs (they are one character for JavaScript); lone surrogates stay and are escaped.
    text = text.encode("utf-16-le", "surrogatepass").decode("utf-16-le", "surrogatepass")
    return '"' + _NEEDS_ESCAPE.sub(_escape, text) + '"'


def _js_keys(obj: dict[str, Any]) -> list[str]:
    index = sorted((k for k in obj if _INDEX_KEY_RE.fullmatch(k) and int(k) < 4_294_967_295), key=int)
    taken = set(index)
    return index + [k for k in obj if k not in taken]


def js_stringify(value: Any) -> str:
    """Compact ``JSON.stringify`` of a JSON value."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _js_number(value)
    if isinstance(value, str):
        return _js_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(js_stringify(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(_js_string(k) + ":" + js_stringify(value[k]) for k in _js_keys(value)) + "}"
    raise InputError("value is not JSON")


def encode_json(value: Any) -> str:
    """base64url of the UTF-8 bytes of ``JSON.stringify(value)``."""
    return b64(js_stringify(value).encode("utf-8"))


def canonical_json_bytes(data: bytes) -> Any:
    """Parse bytes that must be exactly the compact serialization of their own value."""
    value = js_parse(text_of(data))
    if js_stringify(value).encode("utf-8") != bytes(data):
        raise InputError("noncanonical JSON")
    return value
