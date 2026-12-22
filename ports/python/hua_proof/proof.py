"""Profile 1 origin proofs (``hua-proof-v1``, Ed25519). Port of ``library/src/proof.mjs``."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .ed25519_key import assert_strong_ed25519, is_strong_ed25519
from ._codec import (InputError, b64, canonical_b64, digest, encode_json, identifier, int_range, is_int,
                     js_length, js_parse, millis, role_name, text_of, MAX_SAFE_INTEGER)

TYPE_V1 = "hua-proof-v1"
ALG_V1 = "Ed25519"
MAX_PAYLOAD = 65_536
MAX_PACKET = 120_000
MAX_TTL = 86_400_000
FUTURE_SKEW_MS = 30_000


@dataclass(frozen=True)
class Proof:
    """The signed content of an accepted proof."""
    subject: str
    role: str
    purpose: str
    audience: str
    id: str
    issued_at: int
    expires_at: int
    body: bytes
    kid: str


@dataclass(frozen=True)
class Verdict:
    """``status`` is ``accepted``, ``refused`` (proved false) or ``not_established`` (unknown)."""
    status: str
    reason: str
    proof: Optional[Proof] = None
    sequence: Optional[int] = None
    expires_at: Optional[int] = None

    @property
    def accepted(self) -> bool:
        return self.status == "accepted"


@dataclass(frozen=True)
class Expected:
    """What the integrator expects: who signed, for what purpose, for which audience."""
    subject: str
    role: str
    purpose: str
    audience: str


ExpectedLike = Union[Expected, Mapping[str, Any]]


@dataclass(frozen=True)
class Pin:
    """A pinned Ed25519 key: identity, role, raw 32-byte public key and whether it may sign."""
    id: str
    role: str
    raw: bytes
    active: bool = True

    @property
    def kid(self) -> str:
        return digest(self.raw)


def refused(reason: str) -> Verdict:
    return Verdict("refused", reason)


def not_established(reason: str) -> Verdict:
    return Verdict("not_established", reason)


def now_ms() -> int:
    return time.time_ns() // 1_000_000


def as_expected(expected: ExpectedLike) -> Expected:
    """``validateExpected``: an invalid expectation is an integration error and raises."""
    if isinstance(expected, Expected):
        e = expected
    elif isinstance(expected, Mapping):
        e = Expected(expected.get("subject"), expected.get("role"), expected.get("purpose"),
                     expected.get("audience"))
    else:
        raise InputError("invalid expected subject")
    identifier(e.subject, "expected subject")
    role_name(e.role)
    identifier(e.purpose, "expected purpose")
    identifier(e.audience, "expected audience")
    return e


def decision_time(now: Optional[int]) -> int:
    return now_ms() if now is None else millis(now)


def raw_ed25519(raw: Any) -> bytes:
    if not isinstance(raw, (bytes, bytearray, memoryview)) or len(raw) != 32:
        raise InputError("invalid Ed25519 key length")
    return assert_strong_ed25519(bytes(raw))  # canonical, on the curve, prime order


def fields(audit: Any, version: int = 1, max_payload: int = MAX_PAYLOAD) -> dict[str, Any]:
    """The nine payload fields, shared by profiles 1 and 2. Raises on any violation."""
    if not isinstance(audit, list) or len(audit) != 9 or not is_int(audit[0], version):
        raise InputError("invalid proof fields")
    _, subject, role, purpose, audience, nonce, issued_at, expires_at, encoded = audit
    identifier(subject)
    role_name(role)
    identifier(purpose, "purpose")
    identifier(audience, "audience")
    canonical_b64(nonce, 24, 24)
    millis(issued_at)
    millis(expires_at)
    if expires_at <= issued_at or expires_at - issued_at > MAX_TTL:
        raise InputError("invalid validity interval")
    body = canonical_b64(encoded, 1, max_payload)
    return {"subject": subject, "role": role, "purpose": purpose, "audience": audience, "id": nonce,
            "issued_at": int(issued_at), "expires_at": int(expires_at), "body": body}


def read_compact(token: Any, alg: str, typ: str, version: int, max_wire: int, signature_size: int):
    """Strict reading of a compact proof; raises on anything that is not exactly canonical."""
    if not isinstance(token, str) or len(token) > max_wire or js_length(token) > max_wire:
        raise InputError("invalid packet")
    chunks = token.split(".")
    if len(chunks) != 3:
        raise InputError("not a compact packet")
    h, p, s = chunks
    meta = js_parse(text_of(canonical_b64(h, 1, 256)))
    if not isinstance(meta, dict):
        raise InputError("invalid header")
    kid = meta.get("kid")
    canonical_b64(kid, 32, 32)
    if h != encode_json({"alg": alg, "typ": typ, "kid": kid}):
        raise InputError("unsupported profile or noncanonical header")
    payload = js_parse(text_of(canonical_b64(p, 1, 88_500)))
    if p != encode_json(payload):
        raise InputError("noncanonical payload")
    proof = Proof(kid=kid, **fields(payload, version))
    signature = canonical_b64(s, signature_size, signature_size)
    return proof, signature, (h + "." + p).encode("ascii")


def read_packet(token: Any):
    """Returns ``(proof, signature, signed_bytes)`` or raises :class:`InputError`."""
    return read_compact(token, ALG_V1, TYPE_V1, 1, MAX_PACKET, 64)


def _ed25519_valid(raw: bytes, signature: bytes, signed: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(raw).verify(signature, signed)
        return True
    except Exception:  # noqa: BLE001 - any failure is an invalid signature, never an exception
        return False


def inspect(pin_of: Callable[[str], Optional[Pin]], token: Any, expected: Expected, now: int) -> Verdict:
    """Checks in the reference order, without consuming anything."""
    try:
        proof, signature, signed = read_packet(token)
    except Exception:  # noqa: BLE001 - hostile input gives a verdict, never an exception
        return refused("malformed")
    pin = pin_of(proof.kid)
    if pin is None:
        return not_established("unknown_signer")
    if not pin.active:
        return refused("inactive_signer")
    # A weak key kept by an older export can never verify anything (like the reference).
    if not is_strong_ed25519(pin.raw) or not _ed25519_valid(pin.raw, signature, signed):
        return refused("invalid_signature")
    if (pin.id != proof.subject or pin.role != proof.role or proof.subject != expected.subject
            or proof.role != expected.role):
        return refused("unexpected_identity")
    if proof.purpose != expected.purpose or proof.audience != expected.audience:
        return refused("wrong_context")
    if now >= proof.expires_at or proof.issued_at > now + FUTURE_SKEW_MS:
        return refused("outside_validity_window")
    return Verdict("accepted", "verified", proof=proof)


def nonce() -> str:
    return b64(os.urandom(24))


def _body_bytes(body: Any) -> bytes:
    if not isinstance(body, (bytes, bytearray, memoryview)) or len(body) < 1 or len(body) > MAX_PAYLOAD:
        raise InputError("invalid body size")
    return bytes(body)


def _lifetime(now: Optional[int], ttl_ms: Any) -> tuple[int, int]:
    issued = decision_time(now)
    ttl = int_range(ttl_ms, 1, MAX_SAFE_INTEGER, "lifetime")
    return issued, issued + ttl


class Ed25519Identity:
    """An identity able to sign profile 1 proofs. The private key never appears in ``repr``."""

    __slots__ = ("id", "role", "_private")

    def __init__(self, id: str, role: str, private_key: Ed25519PrivateKey):
        if not isinstance(private_key, Ed25519PrivateKey):
            raise InputError("expected Ed25519 private key")
        self.id = identifier(id)
        self.role = role_name(role)
        self._private = private_key

    @classmethod
    def from_seed(cls, id: str, role: str, seed: bytes) -> "Ed25519Identity":
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise InputError("an Ed25519 seed is 32 bytes")
        return cls(id, role, Ed25519PrivateKey.from_private_bytes(bytes(seed)))

    @classmethod
    def generate(cls, id: str, role: str) -> "Ed25519Identity":
        return cls(id, role, Ed25519PrivateKey.generate())

    def private_seed(self) -> bytes:
        """The 32-byte secret seed, for the host to store privately. Never log it."""
        from cryptography.hazmat.primitives.serialization import NoEncryption, PrivateFormat
        return self._private.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())

    @property
    def public_key(self) -> bytes:
        return self._private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def kid(self) -> str:
        return digest(self.public_key)

    def pin(self, active: bool = True) -> Pin:
        return Pin(self.id, self.role, self.public_key, active)

    def __repr__(self) -> str:
        return f"Ed25519Identity(id={self.id!r}, role={self.role!r}, kid={self.kid!r})"

    def sign_packet(self, *, purpose: str, audience: str, body: bytes, now: Optional[int] = None,
                    ttl_ms: int = 300_000, id: Optional[str] = None) -> str:
        """Signs a profile 1 proof. Deterministic for a given seed, ``now``, ``ttl_ms`` and ``id``."""
        data = _body_bytes(body)
        issued, expires = _lifetime(now, ttl_ms)
        kid = self.kid
        payload = [1, self.id, self.role, purpose, audience, nonce() if id is None else id,
                   issued, expires, b64(data)]
        fields(payload)
        h = encode_json({"alg": ALG_V1, "typ": TYPE_V1, "kid": kid})
        p = encode_json(payload)
        return h + "." + p + "." + b64(self._private.sign((h + "." + p).encode("ascii")))
