"""Distributed trust (profile 1): quorum-signed snapshots, history rules and managed packets.

Port of ``library/src/trust.mjs`` (makeConfig, rowsFromWire, closedSubjects, bodySnapshot, signedByRoster,
trustState, commitSnapshot, assessManaged, verifyManagedPacket, managedAudience) with the history tables
of ``library/src/store.mjs``. The post-quantum migration of a realm is not ported (use the bridge).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Optional, Sequence

from ._codec import (MAX_SAFE_INTEGER, InputError, b64, canonical_b64, canonical_json_bytes, digest,
                     identifier, int_range, is_int, js_length, js_parse, js_stringify, millis, role_name,
                     text_of)
from .ed25519_key import assert_strong_ed25519, is_strong_ed25519
from .proof import (Ed25519Identity, Expected, ExpectedLike, Pin, Proof, Verdict, as_expected,
                    decision_time, inspect, not_established, raw_ed25519, refused)
from .state import STATE_FORMAT, ReplayStore

PURPOSE = "distributed-trust-snapshot-v1"
MAX_ENTRIES = 256
MAX_KEYS = 7


def managed_audience(realm: str, audience: str) -> str:
    """``managed-v1:`` + SHA-256 (unpadded base64url) of the JSON ``[realm,audience]``."""
    value = [identifier(realm), identifier(audience)]
    return "managed-v1:" + digest(js_stringify(value).encode("utf-8"))


def sign_managed_packet(identity: Ed25519Identity, *, realm: str, audience: str, purpose: str, body: bytes,
                        now: Optional[int] = None, ttl_ms: int = 300_000, id: Optional[str] = None) -> str:
    return identity.sign_packet(purpose=purpose, audience=managed_audience(realm, audience), body=body,
                                now=now, ttl_ms=ttl_ms, id=id)


# ---------------------------------------------------------------- configuration

def _roster(values: Iterable[Any], strong: bool = True) -> list[list[str]]:
    values = list(values)
    if len(values) > MAX_KEYS:
        raise InputError("invalid authority roster")
    out = []
    for value in values:
        if not isinstance(value, (tuple, list)) or len(value) != 2:
            raise InputError("an authority is (id, raw 32-byte public key)")
        if strong:
            raw = raw_ed25519(value[1])
        elif isinstance(value[1], bytes) and len(value[1]) == 32:
            raw = value[1]
        else:
            raise InputError("invalid Ed25519 key length")
        out.append([identifier(value[0]), b64(raw)])
    return sorted(out, key=lambda row: row[0])


def make_config(authorities, recovery_authorities=(), threshold=2, recovery_threshold=2,
                min_sequence=1, max_age_ms=900_000, strong: bool = True) -> dict[str, Any]:
    a, r = _roster(authorities, strong), _roster(recovery_authorities, strong)
    int_range(threshold, 1, len(a), "threshold")
    if r:
        int_range(recovery_threshold, 2, len(r), "recovery threshold")
    else:
        recovery_threshold = 0
    both = a + r
    if len({x[0] for x in both}) != len(both) or len({x[1] for x in both}) != len(both):
        raise InputError("authority roles must use distinct identities and keys")
    return {"a": a, "r": r, "threshold": int(threshold), "recoveryThreshold": int(recovery_threshold),
            "minSequence": int_range(min_sequence, 1, MAX_SAFE_INTEGER, "sequence floor"),
            "maxAgeMs": int_range(max_age_ms, 1000, 1_800_000, "maximum trust document age")}


def config_digest(config: dict[str, Any]) -> str:
    return digest(js_stringify(config).encode("utf-8"))


# ---------------------------------------------------------------- snapshot documents

def rows_from_wire(values: Any, strong: bool = True) -> list:
    if not isinstance(values, list) or len(values) > MAX_ENTRIES:
        raise InputError("invalid entries")
    prev = None
    public_keys: set[str] = set()
    known: dict[str, str] = {}
    for row in values:
        if not isinstance(row, list) or len(row) != 4:
            raise InputError("invalid trust entry")
        id_, role, key, issuer = row
        identifier(id_)
        role_name(role)
        raw = canonical_b64(key, 32, 32)
        if strong:
            assert_strong_ed25519(raw)
        if issuer is not None:
            identifier(issuer)
        if (prev is not None and prev >= id_) or key in public_keys:
            raise InputError("duplicate or unordered entry")
        if issuer == id_ or (role == "service" and issuer is not None):
            raise InputError("invalid issuer")
        prev = id_
        public_keys.add(key)
        known[id_] = role
    for row in values:
        if row[3] is not None and known.get(row[3]) != "service":
            raise InputError("issuer not active in snapshot")
    return values


def closed_subjects(values: Any) -> list:
    if not isinstance(values, list) or len(values) > 256:
        raise InputError("invalid closed subjects")
    prev = None
    for subject in values:
        identifier(subject)
        if prev is not None and prev >= subject:
            raise InputError("duplicate or unordered closed subject")
        prev = subject
    return values


def body_snapshot(body: bytes) -> dict[str, Any]:
    parsed = canonical_json_bytes(body)
    if not isinstance(parsed, list) or len(parsed) != 7 or not is_int(parsed[0], 1):
        raise InputError("invalid trust metadata")
    _, realm, sequence, issued_at, expires_at, entries, closed = parsed
    identifier(realm)
    int_range(sequence, 1, MAX_SAFE_INTEGER, "sequence")
    millis(issued_at)
    millis(expires_at)
    int_range(expires_at - issued_at, 1000, 1_800_000, "trust lifetime")
    return {"realm": realm, "sequence": sequence, "issuedAt": issued_at, "expiresAt": expires_at,
            "entries": rows_from_wire(entries), "closed": closed_subjects(closed), "digest": digest(body)}


@dataclass(frozen=True)
class TrustEntry:
    id: str
    role: str
    public_key: bytes
    issuer: Optional[str] = None


@dataclass(frozen=True)
class TrustDocument:
    body: str
    realm: str
    sequence: int
    issued_at: int
    expires_at: int
    digest: str


def create_trust_document(*, realm: str, sequence: int, entries: Sequence[TrustEntry],
                          closed: Sequence[str] = (), now: Optional[int] = None,
                          ttl_ms: int = 300_000) -> TrustDocument:
    """For an authority written in Python: the signed body of a snapshot."""
    if len(entries) > MAX_ENTRIES:
        raise InputError("invalid trust entries")
    rows = sorted(([identifier(e.id), role_name(e.role), b64(raw_ed25519(e.public_key)),
                    None if e.issuer is None else identifier(e.issuer)] for e in entries), key=lambda x: x[0])
    rows_from_wire(rows)
    issued = decision_time(now)
    body = js_stringify([1, realm, sequence, issued, issued + int_range(ttl_ms, 1, MAX_SAFE_INTEGER, "lifetime"),
                         rows, closed_subjects(sorted(closed))]).encode("utf-8")
    info = body_snapshot(body)
    return TrustDocument(b64(body), info["realm"], info["sequence"], info["issuedAt"], info["expiresAt"],
                         info["digest"])


def sign_trust_document(signer: Ed25519Identity, document: TrustDocument) -> str:
    if signer.role != "service":
        raise InputError("snapshot authority required")
    body = canonical_b64(document.body, 1, 65_536)
    info = body_snapshot(body)
    if (info["realm"] != document.realm or info["sequence"] != document.sequence
            or info["expiresAt"] != document.expires_at or info["digest"] != document.digest):
        raise InputError("document metadata does not match its signed body")
    return signer.sign_packet(purpose=PURPOSE, audience=info["realm"], body=body, now=info["issuedAt"],
                              ttl_ms=info["expiresAt"] - info["issuedAt"])


# ---------------------------------------------------------------- verification

def _pins(rows: Iterable[Sequence[Any]]) -> dict[str, Pin]:
    out = {}
    for row in rows:
        raw = canonical_b64(row[2], 32, 32)
        if not is_strong_ed25519(raw):
            continue  # a weak key kept by an older export is never a usable pin (unknown signer)
        pin = Pin(row[0], row[1], raw, True)
        out[pin.kid] = pin
    return out


def authority_pins(config_rows: Iterable[Sequence[str]]) -> dict[str, Pin]:
    return _pins([id_, "service", raw, None] for id_, raw in config_rows)


def signed_by_roster(tokens: Any, config_rows, threshold: int, purpose: str, realm: str,
                     now: int) -> tuple[Verdict, Optional[bytes]]:
    if (not isinstance(tokens, (list, tuple)) or len(tokens) < threshold or len(tokens) > MAX_KEYS
            or threshold < 1):
        return not_established("insufficient_authority_signatures"), None
    pins = authority_pins(config_rows)
    subjects: set[str] = set()
    body: Optional[bytes] = None
    first: Optional[Proof] = None
    for token in tokens:
        try:
            if not isinstance(token, str) or len(token) > 120_000 or js_length(token) > 120_000:
                raise InputError("invalid token")
            header = js_parse(text_of(canonical_b64(token.split(".", 1)[0], 1, 256)))
            if header is None:
                raise InputError("null header")
            kid = header.get("kid") if isinstance(header, dict) else None
        except Exception:  # noqa: BLE001
            return refused("malformed_authority_proof"), None
        actor = pins.get(kid) if isinstance(kid, str) else None
        if actor is None:
            return refused("unapproved_authority"), None
        v = inspect(pins.get, token, Expected(actor.id, "service", purpose, realm), now)
        if v.status != "accepted":
            return v, None
        if actor.id in subjects:
            return refused("duplicate_authority"), None
        if body is not None and (body != v.proof.body or first.issued_at != v.proof.issued_at
                                 or first.expires_at != v.proof.expires_at):
            return refused("authority_payloads_disagree"), None
        body = v.proof.body
        if first is None:
            first = v.proof
        subjects.add(actor.id)
    if len(subjects) < threshold:
        return not_established("insufficient_authority_signatures"), None
    return Verdict("accepted", "authority_quorum", proof=first), body


class TrustRealm:
    """One managed realm: its authorities, its accepted snapshot, its whole history, and its own
    replay store and clock, shared by :meth:`apply_snapshot` and :meth:`verify_managed`."""

    def __init__(self, realm: str, authorities: Iterable[tuple[str, bytes]], threshold: int = 2, *,
                 max_age_ms: int = 900_000, min_sequence: int = 1,
                 recovery_authorities: Iterable[tuple[str, bytes]] = (), recovery_threshold: int = 2,
                 store: Optional[ReplayStore] = None, _legacy_keys: bool = False) -> None:
        self.realm = identifier(realm, "realm")
        # Every authority key must be strong. Only import_state may restore an older export's weak key:
        # it is kept in the policy but never becomes a usable pin (unapproved_authority, as in the reference).
        self._policy = make_config(authorities, recovery_authorities, threshold, recovery_threshold,
                                   min_sequence, max_age_ms, strong=not _legacy_keys)
        self.store = store if store is not None else ReplayStore()
        self._snapshot: Optional[dict[str, Any]] = None
        self._subjects: dict[str, dict[str, Any]] = {}
        self._authorities_seen: set[tuple[str, str]] = set()
        self._closed: set[str] = set()
        self._keys: dict[str, dict[str, Any]] = {}
        for id_, pub in self._policy["a"] + self._policy["r"]:
            self._authorities_seen.add((id_, pub))

    # -- history helpers (the tables of store.mjs)
    def _was_authority(self, id_: str, key: str) -> bool:
        return any(a == id_ or k == key for a, k in self._authorities_seen)

    @property
    def config_digest(self) -> str:
        return config_digest(self._policy)

    @property
    def sequence(self) -> Optional[int]:
        return None if self._snapshot is None else self._snapshot["sequence"]

    def replace_authorities(self, *, expected_config_digest: str, authorities, threshold: int = 2,
                            min_sequence: int, max_age_ms: int = 900_000, recovery_authorities=(),
                            recovery_threshold: int = 2) -> str:
        """``replaceTrustAuthorities``: explicit rotation that must raise the minimum sequence."""
        canonical_b64(expected_config_digest, 32, 32)
        nxt = make_config(authorities, recovery_authorities, threshold, recovery_threshold, min_sequence,
                          max_age_ms)
        with self.store.lock:
            if config_digest(self._policy) != expected_config_digest:
                raise InputError("trust configuration changed")
            floor = max(self._policy["minSequence"], self.sequence or 0)
            if nxt["minSequence"] <= floor:
                raise InputError("replacement must raise the minimum sequence")
            for id_, pub in nxt["a"] + nxt["r"]:
                if id_ in self._subjects or pub in self._keys:
                    raise InputError("workload identities or keys cannot be promoted to management")
            for id_, pub in nxt["a"] + nxt["r"]:
                self._authorities_seen.add((id_, pub))
            self._policy = nxt
            return config_digest(nxt)

    def trust_state(self, now: int, min_sequence: int = 1) -> Verdict:
        s = self._snapshot
        if (s is None or s["sequence"] < max(self._policy["minSequence"], min_sequence)
                or s["issuedAt"] > now or s["expiresAt"] <= now):
            return not_established("trust_state_missing_or_stale")
        return Verdict("accepted", "trust_fresh", sequence=s["sequence"], expires_at=s["expiresAt"])

    def apply_snapshot(self, tokens: Any, now: Optional[int] = None) -> Verdict:
        """``applyTrustSnapshot``: hostile tokens give a verdict; only a bad time or a clock rewind raise."""
        moment = decision_time(now)
        with self.store.lock:
            moment = self.store.clock(moment)
            return self._commit(tokens, moment)

    def _commit(self, tokens: Any, now: int) -> Verdict:
        policy = self._policy
        v, body = signed_by_roster(tokens, policy["a"], policy["threshold"], PURPOSE, self.realm, now)
        if v.status != "accepted":
            return v
        try:
            s = body_snapshot(body)
        except Exception:  # noqa: BLE001
            return refused("invalid_trust_metadata")
        if (s["realm"] != self.realm or s["issuedAt"] > now or s["expiresAt"] <= now
                or s["expiresAt"] - s["issuedAt"] > policy["maxAgeMs"]
                or s["issuedAt"] != v.proof.issued_at or s["expiresAt"] != v.proof.expires_at):
            return refused("unacceptable_trust_validity")
        old = self._snapshot
        if s["sequence"] < policy["minSequence"] or (old is not None and s["sequence"] < old["sequence"]):
            return refused("trust_rollback")
        if old is not None and s["sequence"] == old["sequence"]:
            if s["digest"] == old["digest"]:
                return Verdict("accepted", "trust_already_current", sequence=s["sequence"])
            return refused("conflicting_trust_sequence")
        if old is not None and s["issuedAt"] < old["issuedAt"]:
            return refused("trust_issued_before_previous")
        privileged = policy["a"] + policy["r"]
        actors = {x[0] for x in privileged}
        keys = {x[1] for x in privileged}
        latest = {x[2] for x in s["entries"]}
        closed = set(s["closed"])
        if old is not None and any(id_ not in closed for id_ in old["closed"]):
            return refused("closed_history_rollback")
        for id_, role, key, issuer in s["entries"]:
            if id_ in closed or id_ in self._closed:
                return refused("trust_subject_permanently_closed")
            if id_ in actors or key in keys or self._was_authority(id_, key):
                return refused("authority_key_used_as_workload")
            owner = self._keys.get(key)
            if owner is not None and (owner["retired"] == 1 or owner["subject"] != id_):
                return refused("retired_or_reassigned_trust_key")
            known = self._subjects.get(id_)
            if known is not None and (known["role"] != role or known["issuer"] != issuer):
                return refused("trust_subject_changed_role_or_issuer")
        for _, _, key, _ in (old["entries"] if old is not None else []):
            if key not in latest and key in self._keys:
                self._keys[key]["retired"] = 1
        for id_ in s["closed"]:
            self._closed.add(id_)
        for id_, role, key, issuer in s["entries"]:
            if id_ in self._subjects:
                self._subjects[id_]["lastKey"] = key
            else:
                self._subjects[id_] = {"role": role, "issuer": issuer, "lastKey": key}
            self._keys.setdefault(key, {"subject": id_, "retired": 0})
        self._snapshot = s
        return Verdict("accepted", "trust_updated", sequence=s["sequence"], expires_at=s["expiresAt"])

    def _assess(self, token: Any, e: Expected, now: int, min_sequence: int) -> Verdict:
        trust = self.trust_state(now, min_sequence)
        if trust.status != "accepted":
            return trust
        table = _pins(self._snapshot["entries"])
        return inspect(table.get, token, Expected(e.subject, e.role, e.purpose,
                                                  managed_audience(self.realm, e.audience)), now)

    def verify_managed(self, token: Any, expected: ExpectedLike, now: Optional[int] = None,
                       min_sequence: Optional[int] = None) -> Verdict:
        """``verifyManagedPacket``: ``expected.audience`` is the plain audience (hashed with the realm here)."""
        e = as_expected(expected)
        moment = decision_time(now)
        floor = 1 if min_sequence is None else int_range(min_sequence, 1, MAX_SAFE_INTEGER, "sequence floor")
        with self.store.lock:
            moment = self.store.clock(moment)
            v = self._assess(token, e, moment, floor)
            if v.status != "accepted":
                return v
            p = v.proof
            if not self.store.consume(p.subject, p.audience, p.id, p.expires_at, moment):
                return refused("already_received")
            plain = Proof(p.subject, p.role, p.purpose, e.audience, p.id, p.issued_at, p.expires_at, p.body,
                          p.kid)
            return Verdict("accepted", "verified_with_fresh_trust", proof=plain)

    # -- persistence
    def export_state(self) -> dict[str, Any]:
        """Policy, snapshot, full history, receipts and clock. Store it privately and atomically."""
        with self.store.lock:
            return {
                "format": STATE_FORMAT, "kind": "trust-realm", "realm": self.realm,
                "policy": js_parse(js_stringify(self._policy)),
                "snapshot": None if self._snapshot is None else js_parse(js_stringify(self._snapshot)),
                "subjects": [[k, v["role"], v["issuer"], v["lastKey"]] for k, v in sorted(self._subjects.items())],
                "authoritiesSeen": [list(x) for x in sorted(self._authorities_seen)],
                "closed": sorted(self._closed),
                "keys": [[k, v["subject"], v["retired"]] for k, v in sorted(self._keys.items())],
                "replay": self.store.export_state(),
            }

    @classmethod
    def import_state(cls, data: Any, store: Optional[ReplayStore] = None) -> "TrustRealm":
        """Restores an export, validating every part. Pass ``store`` to share an existing replay store."""
        expected_keys = {"format", "kind", "realm", "policy", "snapshot", "subjects", "authoritiesSeen",
                         "closed", "keys", "replay"}
        if (not isinstance(data, dict) or set(data) != expected_keys or data["format"] != STATE_FORMAT
                or data["kind"] != "trust-realm"):
            raise InputError("invalid trust realm state")
        p = data["policy"]
        if not isinstance(p, dict) or set(p) != {"a", "r", "threshold", "recoveryThreshold", "minSequence",
                                                  "maxAgeMs"}:
            raise InputError("invalid stored policy")
        for rows in (p["a"], p["r"]):
            if not isinstance(rows, list) or not all(isinstance(x, list) and len(x) == 2 for x in rows):
                raise InputError("invalid stored policy")
        try:
            realm = cls(data["realm"], [(x[0], canonical_b64(x[1], 32, 32)) for x in p["a"]], p["threshold"],
                        max_age_ms=p["maxAgeMs"], min_sequence=p["minSequence"],
                        recovery_authorities=[(x[0], canonical_b64(x[1], 32, 32)) for x in p["r"]],
                        recovery_threshold=p["recoveryThreshold"] if p["r"] else 2,
                        store=store if store is not None else ReplayStore.import_state(data["replay"]),
                        _legacy_keys=True)
        except InputError:
            raise
        except Exception as error:  # noqa: BLE001
            raise InputError("invalid stored policy") from error
        if realm._policy != p:
            raise InputError("stored policy is not canonical")
        snap = data["snapshot"]
        if snap is not None:
            fields = {"realm", "sequence", "issuedAt", "expiresAt", "entries", "closed", "digest"}
            if not isinstance(snap, dict) or set(snap) != fields or snap["realm"] != realm.realm:
                raise InputError("invalid stored snapshot")
            int_range(snap["sequence"], 1, MAX_SAFE_INTEGER, "stored sequence")
            millis(snap["issuedAt"])
            millis(snap["expiresAt"])
            rows_from_wire(snap["entries"], strong=False)  # weak legacy rows: inert, see _pins
            closed_subjects(snap["closed"])
            canonical_b64(snap["digest"], 32, 32)
            realm._snapshot = snap
        subjects, seen, closed, keys = data["subjects"], data["authoritiesSeen"], data["closed"], data["keys"]
        if not all(isinstance(x, list) for x in (subjects, seen, closed, keys)):
            raise InputError("invalid stored history")
        for row in subjects:
            if not isinstance(row, list) or len(row) != 4 or row[0] in realm._subjects:
                raise InputError("invalid stored subject")
            identifier(row[0])
            role_name(row[1])
            if row[2] is not None:
                identifier(row[2])
            canonical_b64(row[3], 32, 32)
            realm._subjects[row[0]] = {"role": row[1], "issuer": row[2], "lastKey": row[3]}
        for row in seen:
            if not isinstance(row, list) or len(row) != 2:
                raise InputError("invalid stored authority")
            identifier(row[0])
            canonical_b64(row[1], 32, 32)
            realm._authorities_seen.add((row[0], row[1]))
        for subject in closed:
            realm._closed.add(identifier(subject))
        for row in keys:
            if (not isinstance(row, list) or len(row) != 3 or row[0] in realm._keys
                    or not (is_int(row[2], 0) or is_int(row[2], 1))):
                raise InputError("invalid stored key")
            canonical_b64(row[0], 32, 32)
            identifier(row[1])
            realm._keys[row[0]] = {"subject": row[1], "retired": row[2]}
        return realm
