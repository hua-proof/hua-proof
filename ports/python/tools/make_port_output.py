"""Writes ports/python/out/port-output.json in the format of ports/CONTRACT.md.

Then, from the library folder:  node --no-warnings tools/verify-port-output.mjs ../ports/python/out/port-output.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from hua_proof import CompositeIdentity, MlDsa65Identity, sign_managed_packet, verify_composite  # noqa: E402
from hua_proof import conformance  # noqa: E402

T = 1_800_000_000_000


def main() -> int:
    vectors = conformance.load()
    results = conformance.run(vectors)
    failed = [r for r in results if not r.ok]
    for r in failed:
        print("FAIL", r.section, r.label, "expected", r.want[:60], "got", r.got[:60])

    pq = MlDsa65Identity.generate("port-pq", "service")
    pq_expected = {"subject": "port-pq", "role": "service", "purpose": "door-command", "audience": "lock-17"}
    pq_token = pq.sign_packet(purpose="door-command", audience="lock-17", body=b"open", now=T, ttl_ms=60_000)

    # Profile-3 proof (one proof, two signatures) from a fresh port key, checked here before it is written.
    both = CompositeIdentity.generate("port-composite", "service")
    c_expected = {"subject": "port-composite", "role": "service", "purpose": "door-command", "audience": "lock-17"}
    c_token = both.sign_packet(purpose="door-command", audience="lock-17", body=b"open", now=T, ttl_ms=60_000)
    c_check = verify_composite(c_token, [both.pin()], c_expected, T)
    print("profile-3 self-check:", c_check.status + "/" + c_check.reason)

    control = conformance.seeded(next(d for d in vectors["trust"]["identities"] if d["id"] == "control-service"))
    managed_now = T + 100
    managed_token = sign_managed_packet(control, realm="conformance-realm", audience="machine-17",
                                        purpose="command", body=b"start from the Python port", now=managed_now)

    out = {
        "language": "python",
        "conformance": {"passed": len(results) - len(failed), "failed": len(failed)},
        "ed25519": {"signing": conformance.signing_tokens(vectors)},
        "mldsa65": {"id": pq.id, "role": pq.role, "publicKey": pq.public_key, "token": pq_token,
                    "expected": pq_expected, "now": T},
        "composite": {"id": both.id, "role": both.role, "publicKey": both.public_key, "token": c_token,
                      "expected": c_expected, "now": T},
        "managed": {"token": managed_token,
                    "expected": {"subject": "control-service", "role": "service", "purpose": "command",
                                 "audience": "machine-17"},
                    "now": managed_now},
    }
    target = ROOT / "out" / "port-output.json"
    target.parent.mkdir(exist_ok=True)
    target.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"{len(results) - len(failed)} cases passed out of {len(results)}; output written to {target}")
    return 1 if failed or len(results) != 91 or c_check.status != "accepted" else 0


if __name__ == "__main__":
    raise SystemExit(main())
