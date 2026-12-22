"""Replays ``library/vectors/conformance-v1.json`` (91 cases produced by the reference)."""
from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._codec import InputError, canonical_b64
from .composite import CompositePin, import_composite_public_key, verify_composite
from .pq import PqPin, verify_pq
from .proof import Ed25519Identity
from .state import Verifier
from .trust import TrustRealm, managed_audience

DEFAULT_VECTORS = Path(__file__).resolve().parents[3] / "library" / "vectors" / "conformance-v1.json"


@dataclass(frozen=True)
class CaseResult:
    section: str
    label: str
    want: str
    got: str

    @property
    def ok(self) -> bool:
        return self.want == self.got


def load(path: Path = DEFAULT_VECTORS) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _verdict(v) -> str:
    return v.status + "/" + v.reason


def seeded(described: dict[str, Any]) -> Ed25519Identity:
    return Ed25519Identity.from_seed(described["id"], described["role"], canonical_b64(described["seed"], 32, 32))


def signing_tokens(vectors: dict[str, Any]) -> list[str]:
    identities = vectors["ed25519"]["identities"][:3]
    out = []
    for case in vectors["ed25519"]["signing"]:
        signer = seeded(next(d for d in identities if d["id"] == case["signer"]))
        i = case["input"]
        out.append(signer.sign_packet(purpose=i["purpose"], audience=i["audience"],
                                      body=canonical_b64(i["body"], 1, 65_536), now=i["now"],
                                      ttl_ms=i["ttlMs"], id=i["id"]))
    return out


def run(vectors: dict[str, Any]) -> list[CaseResult]:
    results: list[CaseResult] = []
    # 1. deterministic signing, byte-identical tokens
    for case, token in zip(vectors["ed25519"]["signing"], signing_tokens(vectors)):
        results.append(CaseResult("ed25519.signing", case["input"]["purpose"], case["token"], token))
    # 2. one shared verifier; the 4th identity is a stranger reusing the issuer's name: never pinned
    ed = vectors["ed25519"]
    verifier = Verifier()
    for d in ed["identities"][:3]:
        verifier.add_pin(d["id"], d["role"], canonical_b64(d["publicKey"], 32, 32), d["id"] not in ed["revoked"])
    for case in ed["verification"]:
        v = verifier.verify(case["token"], case["expected"], case["now"])
        results.append(CaseResult("ed25519.verification", case["label"],
                                  case["status"] + "/" + case["reason"], _verdict(v)))
    # 3. managed audience
    for case in vectors["managedAudience"]:
        results.append(CaseResult("managedAudience", case["realm"] + " " + case["audience"], case["value"],
                                  managed_audience(case["realm"], case["audience"])))
    # 4. one trust realm for all steps, in order
    t = vectors["trust"]
    p = t["policy"]
    realm = TrustRealm(t["realm"], [(a["id"], canonical_b64(a["publicKey"], 32, 32)) for a in p["authorities"]],
                       p["threshold"], max_age_ms=p["maxAgeMs"], min_sequence=p["minSequence"])
    for step in t["steps"]:
        if step["kind"] == "apply":
            v = realm.apply_snapshot(step["tokens"], step["now"])
        else:
            v = realm.verify_managed(step["token"], step["expected"], step["now"])
        results.append(CaseResult("trust", step["label"], step["status"] + "/" + step["reason"], _verdict(v)))
    # 5. ML-DSA-65, stateless
    pins = [PqPin(x["id"], x["role"], x["publicKey"]) for x in vectors["mldsa65"]["pins"]]
    for case in vectors["mldsa65"]["verification"]:
        v = verify_pq(case["token"], pins, case["expected"], case["now"])
        results.append(CaseResult("mldsa65", case["label"], case["status"] + "/" + case["reason"], _verdict(v)))
    # 6. weak Ed25519 keys: pinning must raise, a snapshot carrying the key must be refused (2 cases per key)
    for case in vectors.get("weakKeys", []):
        try:
            Verifier().add_pin("weak-key", "device", canonical_b64(case["publicKey"], 32, 32))
            got = "pinned"
        except InputError:
            got = "error"
        results.append(CaseResult("weakKeys.pinning", case["label"], case["pinning"], got))
        fresh = _realm(vectors)
        v = fresh.apply_snapshot(case["trust"]["tokens"], case["trust"]["now"])
        results.append(CaseResult("weakKeys.trust", case["label"],
                                  case["trust"]["status"] + "/" + case["trust"]["reason"], _verdict(v)))
    # 7. profile 3 (RFC 10073 composite ML-DSA-65 + Ed25519), stateless, then composite keys with a weak Ed25519
    # half, which must never be pinned. The section is required: a vector file without it is refused (KeyError).
    composite = vectors["composite"]
    cpins = [CompositePin(x["id"], x["role"], x["publicKey"]) for x in composite["pins"]]
    for pin, described in zip(cpins, composite["pins"]):
        if pin.kid != described["kid"]:
            raise InputError("composite kid differs")
    for case in composite["verification"]:
        v = verify_composite(case["token"], cpins, case["expected"], case["now"])
        results.append(CaseResult("composite.verification", case["label"], case["status"] + "/" + case["reason"],
                                  _verdict(v)))
    for case in composite["weakKeys"]:
        try:
            import_composite_public_key(case["publicKey"])
            got = "pinned"
        except InputError:
            got = "error"
        results.append(CaseResult("composite.weakKeys", case["label"], case["pinning"], got))
    return results


def _realm(vectors: dict[str, Any]) -> TrustRealm:
    t = vectors["trust"]
    p = t["policy"]
    return TrustRealm(t["realm"], [(a["id"], canonical_b64(a["publicKey"], 32, 32)) for a in p["authorities"]],
                      p["threshold"], max_age_ms=p["maxAgeMs"], min_sequence=p["minSequence"])
