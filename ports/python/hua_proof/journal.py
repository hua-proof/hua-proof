"""Verification of an exported traceability journal and of its signed checkpoint (reference: ``library/JOURNAL.md``).

The port verifies a journal produced by the reference; it does not write one.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any, Optional

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from ._codec import (InputError, ROLES, b64, canonical_b64, digest, encode_json, identifier, is_safe_integer, js_parse,
                     js_stringify, text_of)
from .proof import raw_ed25519

JOURNAL = "hua-proof-journal-v1"
CHECKPOINT = "hua-proof-checkpoint-v1"
MAX_EXPORT = 1_000_000
_KINDS = frozenset(("packet", "managed", "agile", "media", "artifact", "enrollment-endorsement",
                    "enrollment-possession", "device-binding", "quorum-document", "proof"))
_STATUS = frozenset(("accepted", "refused", "not_established", "issued"))
_FIELDS = ("seq", "at", "direction", "kind", "subject", "role", "purpose", "audience", "profile", "kid", "status",
           "reason", "proof", "prev")
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}")
_REASON_RE = re.compile(r"[a-z0-9_]{1,96}")
_HASH_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_JOURNAL_ID_RE = re.compile(r"[A-Za-z0-9_-]{32}")


class _Broken(Exception):
    def __init__(self, reason: str, seq: int):
        super().__init__(reason)
        self.reason, self.seq = reason, seq


def _check(ok: bool, reason: str, seq: int) -> None:
    if not ok:
        raise _Broken(reason, seq)


def _sha(text: str) -> str:
    return b64(hashlib.sha256(text.encode("utf-8")).digest())


def genesis(journal_id: str) -> str:
    return _sha(js_stringify([JOURNAL, "genesis", journal_id]))


def line_hash(entry: dict[str, Any]) -> str:
    """The hash of a line covers every field, the format label and the hash of the previous line."""
    return _sha(js_stringify([JOURNAL] + [entry[name] for name in _FIELDS]))


def _natural(value: Any) -> bool:
    return is_safe_integer(value) and value >= 0


def _text(value: Any, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _well_formed(e: Any) -> bool:
    return (isinstance(e, dict) and _natural(e.get("seq")) and _natural(e.get("at"))
            and e.get("direction") in ("received", "issued") and isinstance(e.get("kind"), str) and e["kind"] in _KINDS
            and all(_text(e.get(k), _ID_RE) for k in ("subject", "purpose", "audience"))
            and isinstance(e.get("role"), str) and e["role"] in ROLES
            and is_safe_integer(e.get("profile")) and e["profile"] in (1, 2, 3)
            and isinstance(e.get("status"), str) and e["status"] in _STATUS
            and (e["status"] == "issued") == (e["direction"] == "issued")
            and _text(e.get("reason"), _REASON_RE)
            and all(_text(e.get(k), _HASH_RE) for k in ("kid", "proof", "prev", "hash")))


def read_checkpoint(token: Any) -> dict[str, Any]:
    """Strict reading of a checkpoint; raises :class:`InputError` on anything that is not exactly canonical."""
    if not isinstance(token, str) or len(token) > 2048:
        raise InputError("invalid checkpoint")
    parts = token.split(".")
    if len(parts) != 3:
        raise InputError("not a compact checkpoint")
    h, p, s = parts
    meta = js_parse(text_of(canonical_b64(h, 1, 256)))
    kid = meta.get("kid") if isinstance(meta, dict) else None
    canonical_b64(kid, 32, 32)
    if h != encode_json({"alg": "Ed25519", "typ": CHECKPOINT, "kid": kid}):
        raise InputError("unsupported checkpoint profile or noncanonical header")
    payload = js_parse(text_of(canonical_b64(p, 1, 1024)))
    if p != encode_json(payload) or not isinstance(payload, list) or len(payload) != 6 or payload[0] != 1 \
            or isinstance(payload[0], bool):
        raise InputError("invalid checkpoint payload")
    _, journal_id, seq, hash_, at, signer = payload
    if not _text(journal_id, _JOURNAL_ID_RE) or not _natural(seq) or not _text(hash_, _HASH_RE) \
            or not _natural(at):
        raise InputError("invalid checkpoint fields")
    identifier(signer, "checkpoint signer")
    return {"id": journal_id, "seq": int(seq), "hash": hash_, "at": int(at), "signer": signer, "kid": kid,
            "signed": (h + "." + p).encode("ascii"), "signature": canonical_b64(s, 64, 64)}


def _seal(checkpoint: Any, public_key: Any) -> Optional[dict[str, Any]]:
    try:
        seal = read_checkpoint(checkpoint)
        raw = raw_ed25519(public_key)
        if seal["kid"] != digest(raw):
            return None
        Ed25519PublicKey.from_public_bytes(raw).verify(seal["signature"], seal["signed"])
        return seal
    except Exception:  # noqa: BLE001 - a checkpoint that cannot be trusted evaluates nothing, it never raises
        return None


def _point(p: Any) -> bool:
    return isinstance(p, dict) and _natural(p.get("seq")) and _text(p.get("hash"), _HASH_RE)


def verify_journal_export(exported: Any, checkpoint: Optional[str] = None, public_key: Optional[bytes] = None) -> dict[str, Any]:
    """Three states: ``intact`` (matches the signed checkpoint), ``broken`` (alteration proven, with its line),
    ``not_evaluated`` (nothing trustworthy to compare with). ``public_key`` is the raw 32-byte Ed25519 key of the
    journal holder, obtained through an independent channel."""
    e = exported
    if (not isinstance(e, dict) or e.get("format") != JOURNAL or not _text(e.get("id"), _JOURNAL_ID_RE)
            or not _point(e.get("base")) or not _point(e.get("head")) or not isinstance(e.get("entries"), list)
            or len(e["entries"]) > MAX_EXPORT):
        raise InputError("invalid journal export")
    journal_id, base, head = e["id"], e["base"], e["head"]
    seq, prev, at, count = base["seq"], base["hash"], 0, 0
    seal, untrusted = None, False
    if checkpoint is not None:
        seal = _seal(checkpoint, public_key)
        untrusted = seal is None
    try:
        _check(base["seq"] > 0 or base["hash"] == genesis(journal_id), "genesis_mismatch", 0)
        for line in e["entries"]:
            _check(_well_formed(line), "line_malformed", seq + 1)
            _check(line["seq"] == seq + 1, "sequence_gap", seq + 1)
            _check(line["prev"] == prev, "chain_link_mismatch", line["seq"])
            _check(line["at"] >= at, "time_reversed", line["seq"])
            _check(line_hash(line) == line["hash"], "line_altered", line["seq"])
            _check(seal is None or seal["id"] != journal_id or line["seq"] != seal["seq"] or line["hash"] == seal["hash"],
                   "checkpoint_mismatch", line["seq"])
            seq, prev, at, count = line["seq"], line["hash"], line["at"], count + 1
        _check(head["seq"] == seq and head["hash"] == prev, "head_mismatch", seq)
        if seal is not None:
            _check(seal["id"] == journal_id, "checkpoint_for_another_journal", seal["seq"])
            _check(seal["seq"] <= seq, "truncated_after_checkpoint", seq)
            _check(seal["seq"] != base["seq"] or seal["hash"] == base["hash"], "checkpoint_mismatch", seal["seq"])
    except _Broken as broken:
        return {"status": "broken", "reason": broken.reason, "seq": broken.seq}
    facts = {"entries": count, "head": seq}
    if untrusted:
        return {"status": "not_evaluated", "reason": "checkpoint_signature_invalid", **facts}
    if seal is None:
        return {"status": "not_evaluated", "reason": "no_checkpoint", **facts}
    if seal["seq"] < base["seq"]:
        return {"status": "not_evaluated", "reason": "checkpoint_before_retained_history", **facts}
    return {"status": "intact", "reason": "matches_checkpoint", **facts, "sealedThrough": seal["seq"],
            "signer": seal["signer"]}
