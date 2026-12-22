"""Profile 2 origin proofs (``hua-proof-v2``, ML-DSA-65, pure mode, empty context).

Port of ``library/src/pq.mjs``. Verification here is stateless, exactly like ``verifyPQ``: it does not
consume a receipt. Stateful post-quantum flows (migration, switch-over) stay in the reference (bridge).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping, Optional, Union

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.serialization import (Encoding, PublicFormat, load_der_public_key)

from ._codec import InputError, b64, canonical_b64, digest, encode_json, identifier, role_name
from .proof import (ExpectedLike, Verdict, _body_bytes, _lifetime, as_expected, decision_time, fields,
                    nonce, not_established, read_compact, refused, FUTURE_SKEW_MS)

TYPE_V2 = "hua-proof-v2"
ALG_V2 = "ML-DSA-65"
SIGNATURE_SIZE = 3309
KEY_DER = 1974
MAX_WIRE = 125_000


def _spki(key: MLDSA65PublicKey) -> bytes:
    der = key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if len(der) != KEY_DER:
        raise InputError("unexpected public key serialization")
    return der


def import_pq_public_key(encoded: Any) -> MLDSA65PublicKey:
    """SPKI DER (1974 bytes) in canonical base64url, re-exported identically."""
    der = canonical_b64(encoded, KEY_DER, KEY_DER)
    try:
        key = load_der_public_key(der)
    except Exception as error:  # noqa: BLE001
        raise InputError("invalid ML-DSA-65 public key") from error
    if not isinstance(key, MLDSA65PublicKey) or _spki(key) != der:
        raise InputError("noncanonical public key")
    return key


def pq_fingerprint(spki_der: bytes) -> str:
    """``kid`` = SHA-256 of the SPKI DER, unpadded base64url."""
    return digest(spki_der)


@dataclass(frozen=True)
class PqPin:
    id: str
    role: str
    public_key: str  # SPKI DER, base64url

    @property
    def kid(self) -> str:
        return pq_fingerprint(canonical_b64(self.public_key, KEY_DER, KEY_DER))


def read_pq(token: Any):
    return read_compact(token, ALG_V2, TYPE_V2, 2, MAX_WIRE, SIGNATURE_SIZE)


PinSource = Union[Callable[[str], Optional[PqPin]], Mapping[str, PqPin], Iterable[PqPin]]


def _pin_lookup(pins: PinSource) -> Callable[[str], Optional[PqPin]]:
    if callable(pins):
        return pins
    if isinstance(pins, Mapping):
        return pins.get
    table: dict[str, PqPin] = {}
    for pin in pins:
        identifier(pin.id)
        role_name(pin.role)
        import_pq_public_key(pin.public_key)
        table[pin.kid] = pin
    return table.get


def verify_pq(token: Any, pins: PinSource, expected: ExpectedLike, now: Optional[int] = None) -> Verdict:
    """``verifyPQ``: stateless, same checks and order as the reference."""
    e = as_expected(expected)
    moment = decision_time(now)
    lookup = _pin_lookup(pins)
    try:
        proof, signature, signed = read_pq(token)
    except Exception:  # noqa: BLE001 - hostile input gives a verdict
        return refused("unsupported_profile_or_malformed")
    pin = lookup(proof.kid)
    if pin is None:
        return not_established("unknown_signer")
    try:
        import_pq_public_key(pin.public_key).verify(signature, signed)
    except Exception:  # noqa: BLE001
        return refused("invalid_signature")
    if (proof.subject != pin.id or proof.subject != e.subject or proof.role != pin.role
            or proof.role != e.role):
        return refused("unexpected_identity")
    if proof.audience != e.audience or proof.purpose != e.purpose:
        return refused("wrong_context")
    if proof.issued_at > moment + FUTURE_SKEW_MS or proof.expires_at <= moment:
        return refused("outside_validity_window")
    return Verdict("accepted", "verified", proof=proof)


class MlDsa65Identity:
    """An identity able to sign profile 2 proofs. The private key never appears in ``repr``."""

    __slots__ = ("id", "role", "_private")

    def __init__(self, id: str, role: str, private_key: MLDSA65PrivateKey):
        if not isinstance(private_key, MLDSA65PrivateKey):
            raise InputError("expected ML-DSA-65 private key")
        self.id = identifier(id)
        self.role = role_name(role)
        self._private = private_key

    @classmethod
    def generate(cls, id: str, role: str) -> "MlDsa65Identity":
        return cls(id, role, MLDSA65PrivateKey.generate())

    @classmethod
    def from_seed(cls, id: str, role: str, seed: bytes) -> "MlDsa65Identity":
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise InputError("an ML-DSA-65 seed is 32 bytes")
        return cls(id, role, MLDSA65PrivateKey.from_seed_bytes(bytes(seed)))

    def private_seed(self) -> bytes:
        """The 32-byte secret seed, for the host to store privately. Never log it."""
        return self._private.private_bytes_raw()

    @property
    def spki(self) -> bytes:
        return _spki(self._private.public_key())

    @property
    def public_key(self) -> str:
        return b64(self.spki)

    @property
    def kid(self) -> str:
        return pq_fingerprint(self.spki)

    def pin(self) -> PqPin:
        return PqPin(self.id, self.role, self.public_key)

    def __repr__(self) -> str:
        return f"MlDsa65Identity(id={self.id!r}, role={self.role!r}, kid={self.kid!r})"

    def sign_packet(self, *, purpose: str, audience: str, body: bytes, now: Optional[int] = None,
                    ttl_ms: int = 300_000) -> str:
        data = _body_bytes(body)
        issued, expires = _lifetime(now, ttl_ms)
        payload = [2, self.id, self.role, purpose, audience, nonce(), issued, expires, b64(data)]
        fields(payload, 2)
        packet = encode_json({"alg": ALG_V2, "typ": TYPE_V2, "kid": self.kid}) + "." + encode_json(payload)
        return packet + "." + b64(self._private.sign(packet.encode("ascii")))
