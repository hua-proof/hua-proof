"""Replay receipts, monotonic decision clock and the stateful profile 1 verifier.

Port of the ``clock`` and ``consume`` semantics of ``library/src/store.mjs`` and of ``verifyPacket``.
"""
from __future__ import annotations

import heapq
import threading
from typing import Any, Iterable, Optional

from ._codec import InputError, canonical_b64, identifier, millis, role_name
from .proof import (ExpectedLike, Pin, Verdict, as_expected, decision_time, inspect, raw_ed25519,
                    refused)

CLOCK_SLACK_MS = 30_000
STATE_FORMAT = "identity-core-python-v1"


class ClockRewindError(RuntimeError):
    """The decision clock moved backwards by more than 30 seconds: tampering, not a verdict."""


class ReplayStore:
    """Receipts keyed by (subject, audience, nonce) until expiry, and the last decision time seen.

    One store can be shared by several verifiers. Every public operation is atomic (one lock).
    """

    def __init__(self) -> None:
        self._seen: Optional[int] = None
        self._receipts: dict[tuple[str, str, str], int] = {}
        self._expiries: list[tuple[int, tuple[str, str, str]]] = []
        self.lock = threading.RLock()

    def clock(self, now: int) -> int:
        """Monotonic decision time: a step back of at most 30 s is evaluated at the latest time seen."""
        millis(now)
        with self.lock:
            if self._seen is not None and now < self._seen:
                if self._seen - now > CLOCK_SLACK_MS:
                    raise ClockRewindError("verification clock moved backwards")
                return self._seen
            self._seen = now
            return now

    def consume(self, subject: str, audience: str, nonce: str, expires_at: int, now: int) -> bool:
        """Records a receipt; ``False`` if the same proof was already received and has not expired."""
        with self.lock:
            heap = self._expiries
            while heap and heap[0][0] <= now:  # purge everything with expiry <= now, cheapest first
                expiry, old = heapq.heappop(heap)
                if self._receipts.get(old) == expiry:
                    del self._receipts[old]
            key = (subject, audience, nonce)
            if key in self._receipts:
                return False
            self._receipts[key] = expires_at
            heapq.heappush(heap, (expires_at, key))
            return True

    @property
    def last_seen(self) -> Optional[int]:
        return self._seen

    def export_state(self) -> dict[str, Any]:
        with self.lock:
            return {"clock": self._seen,
                    "receipts": [[s, a, n, e] for (s, a, n), e in sorted(self._receipts.items())]}

    @classmethod
    def import_state(cls, data: Any) -> "ReplayStore":
        if not isinstance(data, dict) or set(data) != {"clock", "receipts"}:
            raise InputError("invalid replay state")
        store = cls()
        if data["clock"] is not None:
            store._seen = millis(data["clock"], "stored clock")
        receipts = data["receipts"]
        if not isinstance(receipts, list):
            raise InputError("invalid replay state")
        for row in receipts:
            if not isinstance(row, list) or len(row) != 4:
                raise InputError("invalid receipt")
            subject, audience, nonce, expiry = row
            if not isinstance(subject, str) or not isinstance(audience, str):
                raise InputError("invalid receipt")
            identifier(subject)
            canonical_b64(nonce, 24, 24)
            key = (subject, audience, nonce)
            if key in store._receipts:
                raise InputError("duplicate receipt")
            store._receipts[key] = millis(expiry, "receipt expiry")
            heapq.heappush(store._expiries, (store._receipts[key], key))
        return store


class Verifier:
    """Verifies profile 1 proofs against pinned keys, refuses replays, keeps a monotonic clock."""

    def __init__(self, pins: Iterable[Pin] = (), store: Optional[ReplayStore] = None) -> None:
        self.store = store if store is not None else ReplayStore()
        self._pins: dict[str, Pin] = {}
        for pin in pins:
            self.add_pin(pin.id, pin.role, pin.raw, pin.active)

    def add_pin(self, id: str, role: str, public_key: bytes, active: bool = True) -> str:
        """Pins a raw 32-byte Ed25519 key. One identity keeps one role and at most one active key.

        A weak key (noncanonical, off the curve, or not of prime order) raises :class:`InputError`."""
        return self._restore_pin(id, role, raw_ed25519(public_key), active)

    def _restore_pin(self, id: str, role: str, raw: bytes, active: bool) -> str:
        # Also used for exports written before weak keys were refused: such a key is kept so that its
        # proofs are refused (invalid_signature, as in the reference store), but it can never verify.
        identifier(id)
        role_name(role)
        if not isinstance(raw, bytes) or len(raw) != 32:
            raise InputError("invalid Ed25519 key length")
        if not isinstance(active, bool):
            raise InputError("active must be a boolean")
        pin = Pin(id, role, raw, active)
        with self.store.lock:
            if pin.kid in self._pins:
                raise InputError("key already pinned")
            for other in self._pins.values():
                if other.id == id and (other.role != role or (active and other.active)):
                    raise InputError("identity already pinned with another role or an active key")
            self._pins[pin.kid] = pin
        return pin.kid

    def revoke(self, id: str) -> bool:
        """Every key of this identity becomes inactive (``inactive_signer``)."""
        identifier(id)
        changed = False
        with self.store.lock:
            for kid, pin in list(self._pins.items()):
                if pin.id == id and pin.active:
                    self._pins[kid] = Pin(pin.id, pin.role, pin.raw, False)
                    changed = True
        return changed

    def pins(self) -> list[Pin]:
        return list(self._pins.values())

    def verify(self, token: Any, expected: ExpectedLike, now: Optional[int] = None) -> Verdict:
        """``verifyPacket``. Raises only for integration errors or a clock rewind beyond 30 s."""
        e = as_expected(expected)
        moment = decision_time(now)
        with self.store.lock:
            moment = self.store.clock(moment)
            v = inspect(self._pins.get, token, e, moment)
            if v.status != "accepted":
                return v
            p = v.proof
            if not self.store.consume(p.subject, p.audience, p.id, p.expires_at, moment):
                return refused("already_received")
            return v

    def export_state(self) -> dict[str, Any]:
        """Everything needed to resume: pins, receipts and clock. Store it privately and atomically."""
        from ._codec import b64
        with self.store.lock:
            return {"format": STATE_FORMAT, "kind": "verifier",
                    "pins": [{"id": p.id, "role": p.role, "publicKey": b64(p.raw), "active": p.active}
                             for p in self._pins.values()],
                    "replay": self.store.export_state()}

    @classmethod
    def import_state(cls, data: Any, store: Optional[ReplayStore] = None) -> "Verifier":
        """Restores an export. Pass ``store`` to share an existing replay store (its own replay part is then ignored)."""
        if (not isinstance(data, dict) or data.get("format") != STATE_FORMAT or data.get("kind") != "verifier"
                or not isinstance(data.get("pins"), list)):
            raise InputError("invalid verifier state")
        verifier = cls(store=store if store is not None else ReplayStore.import_state(data.get("replay")))
        for p in data["pins"]:
            if not isinstance(p, dict) or set(p) != {"id", "role", "publicKey", "active"}:
                raise InputError("invalid pin")
            verifier._restore_pin(p["id"], p["role"], canonical_b64(p["publicKey"], 32, 32), p["active"])
        return verifier
