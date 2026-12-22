"""Profile 3 origin proofs (``hua-proof-v3``): one proof, two signatures (ML-DSA-65 and Ed25519).

Port of ``library/src/hybrid.mjs``: both signatures are made over the same bytes and combined exactly as
RFC 10073 defines id-MLDSA65-Ed25519-SHA512. A proof is valid only if both signatures verify. Nothing
cryptographic is rewritten here: ``cryptography`` signs ML-DSA-65 and Ed25519; this module only assembles
the bytes. Verification is stateless, exactly like ``verifyHybridPinned``: it does not consume a receipt.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Optional, Union

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from ._codec import InputError, b64, canonical_b64, digest, encode_json, identifier, role_name
from .ed25519_key import assert_strong_ed25519
from .proof import (ExpectedLike, Verdict, _body_bytes, _lifetime, as_expected, decision_time, fields,
                    nonce, not_established, read_compact, refused, FUTURE_SKEW_MS)

TYPE_V3 = "hua-proof-v3"
ALG_V3 = "MLDSA65-Ed25519-SHA512"
ML_KEY = 1952
ML_SIGNATURE = 3309
KEY_SIZE = ML_KEY + 32            # the composite public key: ML-DSA-65 key, then Ed25519 key
SIGNATURE_SIZE = ML_SIGNATURE + 64
PRIVATE_KEY_SIZE = 64             # the RFC 10073 private key: ML-DSA-65 seed, then Ed25519 seed
MAX_WIRE = 125_000
_PREFIX = b"CompositeAlgorithmSignatures2025"
_LABEL = b"COMPSIG-MLDSA65-Ed25519-SHA512"
# The application context of RFC 10073 for this profile: a signature made by the same composite key for
# another use is never valid inside a proof.
CONTEXT = b"hua-proof-v3"


def representative(message: bytes, context: bytes = CONTEXT) -> bytes:
    """M' of RFC 10073, section 3.2: Prefix || Label || len(ctx) || ctx || SHA-512(M)."""
    if len(context) > 255:
        raise InputError("context too long")
    return _PREFIX + _LABEL + bytes([len(context)]) + bytes(context) + hashlib.sha512(message).digest()


@dataclass(frozen=True)
class CompositeKey:
    """A composite public key, read strictly: canonical ML-DSA-65 key, strong Ed25519 key."""
    mldsa65: MLDSA65PublicKey
    ed25519: Ed25519PublicKey
    raw: bytes

    @property
    def kid(self) -> str:
        return digest(self.raw)


def import_composite_public_key(encoded: Any) -> CompositeKey:
    """``importHybridPublicKey``: 1984 bytes in canonical base64url."""
    raw = canonical_b64(encoded, KEY_SIZE, KEY_SIZE)
    return composite_key_from_bytes(raw)


def composite_key_from_bytes(raw: bytes) -> CompositeKey:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != KEY_SIZE:
        raise InputError("invalid composite public key")
    raw = bytes(raw)
    ed_raw = assert_strong_ed25519(raw[ML_KEY:])
    try:
        ml = MLDSA65PublicKey.from_public_bytes(raw[:ML_KEY])
    except Exception as error:  # noqa: BLE001
        raise InputError("invalid ML-DSA-65 public key") from error
    if ml.public_bytes_raw() != raw[:ML_KEY]:
        raise InputError("noncanonical public key")
    return CompositeKey(ml, Ed25519PublicKey.from_public_bytes(ed_raw), raw)


def composite_verify(key: CompositeKey, message: bytes, signature: bytes, context: bytes = CONTEXT) -> bool:
    """RFC 10073, section 3.3: valid only if both signatures verify. Both are always checked."""
    if len(signature) != SIGNATURE_SIZE or len(context) > 255:
        return False
    m = representative(message, context)
    try:
        key.mldsa65.verify(signature[:ML_SIGNATURE], m, _LABEL)
        post = True
    except Exception:  # noqa: BLE001 - any failure is an invalid signature
        post = False
    try:
        key.ed25519.verify(signature[ML_SIGNATURE:], m)
        classical = True
    except Exception:  # noqa: BLE001
        classical = False
    return post and classical


@dataclass(frozen=True)
class CompositePin:
    id: str
    role: str
    public_key: str  # composite public key, base64url

    @property
    def kid(self) -> str:
        return digest(canonical_b64(self.public_key, KEY_SIZE, KEY_SIZE))


def read_composite(token: Any):
    return read_compact(token, ALG_V3, TYPE_V3, 3, MAX_WIRE, SIGNATURE_SIZE)


PinSource = Union[Callable[[str], Optional[CompositePin]], Mapping[str, CompositePin], Iterable[CompositePin]]


def _pin_lookup(pins: PinSource) -> Callable[[str], Optional[CompositePin]]:
    if callable(pins):
        return pins
    if isinstance(pins, Mapping):
        return pins.get
    table: dict[str, CompositePin] = {}
    for pin in pins:
        identifier(pin.id)
        role_name(pin.role)
        import_composite_public_key(pin.public_key)
        table[pin.kid] = pin
    return table.get


def verify_composite(token: Any, pins: PinSource, expected: ExpectedLike, now: Optional[int] = None) -> Verdict:
    """``verifyHybridPinned``: stateless, same checks and order as the reference. Any token that is not a
    profile-3 proof is malformed."""
    e = as_expected(expected)
    moment = decision_time(now)
    lookup = _pin_lookup(pins)
    try:
        proof, signature, signed = read_composite(token)
    except Exception:  # noqa: BLE001 - hostile input gives a verdict
        return refused("malformed")
    pin = lookup(proof.kid)
    if pin is None:
        return not_established("unknown_signer")
    try:
        key = import_composite_public_key(pin.public_key)
    except Exception:  # noqa: BLE001 - a key that cannot be read never verifies anything
        return refused("invalid_signature")
    if not composite_verify(key, signed, signature):
        return refused("invalid_signature")
    if (proof.subject != pin.id or proof.subject != e.subject or proof.role != pin.role
            or proof.role != e.role):
        return refused("unexpected_identity")
    if proof.audience != e.audience or proof.purpose != e.purpose:
        return refused("wrong_context")
    if proof.issued_at > moment + FUTURE_SKEW_MS or proof.expires_at <= moment:
        return refused("outside_validity_window")
    return Verdict("accepted", "verified", proof=proof)


class CompositeIdentity:
    """An identity able to sign profile 3 proofs. The private keys never appear in ``repr``."""

    __slots__ = ("id", "role", "_mldsa65", "_ed25519")

    def __init__(self, id: str, role: str, mldsa65: MLDSA65PrivateKey, ed25519: Ed25519PrivateKey):
        if not isinstance(mldsa65, MLDSA65PrivateKey) or not isinstance(ed25519, Ed25519PrivateKey):
            raise InputError("expected ML-DSA-65 and Ed25519 private keys")
        self.id = identifier(id)
        self.role = role_name(role)
        self._mldsa65 = mldsa65
        self._ed25519 = ed25519
        composite_key_from_bytes(self.public_key_bytes)  # refuses a weak Ed25519 half

    @classmethod
    def generate(cls, id: str, role: str) -> "CompositeIdentity":
        return cls(id, role, MLDSA65PrivateKey.generate(), Ed25519PrivateKey.generate())

    @classmethod
    def from_private_key(cls, id: str, role: str, key: bytes) -> "CompositeIdentity":
        """From the 64-byte RFC 10073 private key: the ML-DSA-65 seed, then the Ed25519 seed."""
        if not isinstance(key, (bytes, bytearray)) or len(key) != PRIVATE_KEY_SIZE:
            raise InputError("a composite private key is 64 bytes")
        key = bytes(key)
        return cls(id, role, MLDSA65PrivateKey.from_seed_bytes(key[:32]), Ed25519PrivateKey.from_private_bytes(key[32:]))

    def private_key(self) -> bytes:
        """The 64-byte RFC 10073 private key, for the host to store privately. Never log it."""
        return self._mldsa65.private_bytes_raw() + self._ed25519.private_bytes_raw()

    @property
    def public_key_bytes(self) -> bytes:
        return self._mldsa65.public_key().public_bytes_raw() + self._ed25519.public_key().public_bytes_raw()

    @property
    def public_key(self) -> str:
        return b64(self.public_key_bytes)

    @property
    def kid(self) -> str:
        return digest(self.public_key_bytes)

    def pin(self) -> CompositePin:
        return CompositePin(self.id, self.role, self.public_key)

    def __repr__(self) -> str:
        return f"CompositeIdentity(id={self.id!r}, role={self.role!r}, kid={self.kid!r})"

    def sign_packet(self, *, purpose: str, audience: str, body: bytes, now: Optional[int] = None,
                    ttl_ms: int = 300_000) -> str:
        data = _body_bytes(body)
        issued, expires = _lifetime(now, ttl_ms)
        payload = [3, self.id, self.role, purpose, audience, nonce(), issued, expires, b64(data)]
        fields(payload, 3)
        packet = encode_json({"alg": ALG_V3, "typ": TYPE_V3, "kid": self.kid}) + "." + encode_json(payload)
        m = representative(packet.encode("ascii"))
        signature = self._mldsa65.sign(m, _LABEL) + self._ed25519.sign(m)
        if not composite_verify(composite_key_from_bytes(self.public_key_bytes), packet.encode("ascii"), signature):
            raise InputError("composite signature does not verify")
        return packet + "." + b64(signature)
