**English** · [Français](README.fr.md)

# Trust core — native Python implementation

This folder contains the Python port of the library's **trust core**. The reference implementation remains the
JavaScript version in the `library/` folder. This port returns exactly the same verdicts, with the same
reasons and in the same order of checks. This is not a written promise: it is a test that you can
rerun yourself (see below).

## What this port covers

1. **Proof of origin, profile 1 (Ed25519)**: create an identity (from a 32-byte seed, or at
   random), sign a proof, verify it against pinned keys. With the same seed, time, lifetime and identifier,
   the token produced is identical, byte for byte, to the one from the reference implementation.
2. **Proof of origin, profile 2 (ML-DSA-65)**: create a post-quantum identity, sign and verify.
   The public key is the 1,974-byte SPKI DER, the `kid` fingerprint is the SHA-256 of that DER, the signature
   is 3,309 bytes (pure mode, empty context). This verification is **stateless**, like `verifyPQ` in the
   reference implementation: it does not consume a receipt.
   **Profile 3 (ML-DSA-65 and Ed25519 together, RFC 10073 composite signature)**: `CompositeIdentity.generate`
   or `from_private_key`, `sign_packet`, `CompositePin`, `verify_composite`. One proof, two signatures over the same
   bytes, accepted only if both verify. Public key: 1,984 bytes (ML-DSA-65 then Ed25519), `kid` = SHA-256 of those
   bytes; signature: 3,373 bytes; private key: the two 32-byte seeds. Checked against the official RFC 10073 test
   vector. Stateless, like `verifyHybridPinned` in the reference implementation.
3. **Replay and clock** (`Verifier`, `ReplayStore`): an accepted proof is accepted only once; on the
   second pass you get `refused` / `already_received`. The decision time never goes backwards: a rewind
   of at most 30 seconds is evaluated at the last time seen; beyond that, a `ClockRewindError` exception is
   raised (this is an anomaly, not a verdict).
4. **Distributed trust** (`TrustRealm`): apply states signed by a quorum of authorities, with all
   the history rules of the reference implementation (identities closed forever, removed keys that do not come
   back, authority key forbidden as a working key, role and issuer frozen, rollback, conflict at
   equal number, reapplication with no effect), then verify "managed" packets. The realm keeps its own
   receipts and its own clock, shared between applying states and verifying packets.
5. **Managed audience**: `managed_audience(realm, audience)`.
6. **Refusal of weak Ed25519 keys**: every Ed25519 key must be canonically encoded, be a point
   on the curve and be of prime order. Without this check, the "identity point" key lets anyone
   forge a valid signature on any message. A weak key raises `InputError` when pinned or
   in the list of authorities; in a signed trust state, it gives `refused` / `invalid_trust_metadata`.
   A weak key inherited from an old export is never recognised as valid.
7. **State backup**: `export_state()` and `import_state()` as JSON (receipts, clock, pinned keys,
   trust history).

Three states, which are never confused: `accepted`, `refused` (proven false), `not_established` (unknown).
A received proof, even a hostile one, never raises an exception: it gives a verdict. On the other hand, an
integration error (invalid expected identifier, invalid time) raises `InputError`.

## Traceability journal

The reference implementation keeps a journal of every verdict: one line per decision, each line chained to the
previous one by SHA-256, with checkpoints signed by the holder of the journal (see `library/JOURNAL.md`).
This port does not write a journal. It verifies one that the reference implementation exported:

- `verify_journal_export(exported, checkpoint, public_key)` verifies an exported journal, alone or against a signed checkpoint and the
  Ed25519 public key of its holder, which you must obtain through an independent channel;
- `read_checkpoint(token)` reads a checkpoint strictly, without verifying its signature.

The answer takes one of three states that are never confused: `intact` (the journal matches the signed checkpoint),
`broken` (an alteration is proven, and the number of the first faulty line is given) and `not_evaluated` (nothing
trustworthy to compare with: no checkpoint, or a checkpoint whose signature is not valid). An input that is not a
journal export at all raises `InputError`. The 31 cases of `library/vectors/journal-v1.json` are replayed by the tests of this port
and give the same answers as the reference implementation.

## Installation

Python 3.11 or newer is required. The only dependency is `cryptography==51.0.1` (with `cffi` and
`pycparser`), pinned with the SHA-256 fingerprints of all its published files:

```
python -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements.txt
```

(On Linux or macOS: `.venv/bin/python` instead of `.venv\Scripts\python`, here and in every command below.)

This port is not published on PyPI yet. To use it from your own project, install the same dependency in your project's
environment, then make the folder `ports/python` visible to Python: either give its full path in the environment variable
`PYTHONPATH`, or copy the folder `hua_proof` next to your code. After that, `import hua_proof` works.

## Usage example

```python
from hua_proof import Ed25519Identity, Verifier

# Sender side: the seed is a secret, to keep in a private location.
sender = Ed25519Identity.generate("atlas", "service")
token = sender.sign_packet(purpose="door-command", audience="lock-17", body=b"open:gate-2")

# Verifier side: pin the public key (32 bytes) once and for all.
verifier = Verifier()
verifier.add_pin("atlas", "service", sender.public_key)

expected = {"subject": "atlas", "role": "service", "purpose": "door-command", "audience": "lock-17"}
verdict = verifier.verify(token, expected)
print(verdict.status, verdict.reason)        # accepted verified
print(verifier.verify(token, expected).reason)  # already_received
```

Distributed trust:

```python
from hua_proof import TrustRealm

realm = TrustRealm("my-realm", [("authority-a", key_a), ("authority-b", key_b)], threshold=2)
realm.apply_snapshot([authority_a_token, authority_b_token])        # accepted / trust_updated
realm.verify_managed(packet, {"subject": "control-service", "role": "service",
                              "purpose": "command", "audience": "machine-17"})
```

Backup: `state = verifier.export_state()` gives a JSON dictionary; `Verifier.import_state(state)`
restores it (same for `TrustRealm`). Keep this export in a private location, and write it
atomically (temporary file then rename). **Restoring an old export reopens the replay window**: this is
the same requirement as for the SQLite database of the reference implementation (see `library/SECURITY.md`).

## Running the conformance tests

From this `ports/python` folder:

```
.venv\Scripts\python -m unittest discover -s tests -v
```

The tests replay the 91 cases of `library/vectors/conformance-v1.json` (produced by the reference implementation itself):
3 signatures that must be identical byte for byte, 20 verifications with a single shared verifier,
3 managed audiences, 21 trust steps with a single realm, 6 ML-DSA-65 cases, 17 profile 3 verifications, 7 composite keys whose Ed25519 half is weak, and 14 weak-key cases
(7 keys, each refused when pinned and in a trust state). They also check that a
backup followed by a restore keeps the replay refusal, that a clock rewind of 30,001 ms raises an
exception, that hostile tokens never raise an exception, and they compare JSON handling with
Node (that particular test is skipped if Node is not installed; when Node is installed, it needs Node.js 24.24 or newer and the dependencies of the reference implementation: run `npm ci --ignore-scripts` once in the folder `library`). A control test deliberately alters three expectations
and checks that the three discrepancies are indeed detected.

Then the cross-check by the reference implementation, which needs Node.js 24.24 or newer and the dependencies of the reference implementation: run `npm ci --ignore-scripts` once in the folder `library`:

```
.venv\Scripts\python tools/make_port_output.py
cd ../../library
node --no-warnings tools/verify-port-output.mjs ../ports/python/out/port-output.json
```

The last line must be « Tous les contrôles croisés réussis. » ("All cross-checks passed.").

## What is not covered

The flows with rich state stay in the reference implementation. From Python, use the bridge (`library/bin/bridge.mjs`)
for:

- two-proof enrollment and enrollment delegation by an issuing service;
- WebAuthn presence;
- Android hardware attestation;
- recovery;
- the post-quantum switch-over of a realm (migration of distributed trust to ML-DSA-65);
- artifacts and media;
- the protected SQLite storage of the reference implementation (here, the state lives in memory and it is up to you to back up
  the export).

## Known differences from the reference implementation

- `verify_pq` checks the expectation and the time, and raises `InputError` if they are invalid; `verifyPQ` in the
  reference implementation does not check them. For valid inputs, the verdicts are identical.
- `Verifier.revoke(id)` makes inactive the keys of this identity only: this port does not have the notion
  of identities issued by another one (the cascading revocation of the reference implementation stays in the bridge).
