**English** · [Français](CONTRACT.fr.md)

# Common contract for the native implementations

The reference library (JavaScript, `library/` folder) is complete. The native implementations (Python, Java, C#, Go, Rust) carry its **trust core**. They must return exactly the same verdicts and the same reasons as the reference implementation. This is not a written promise: it is an executed test. Each implementation replays the 91 cases of `library/vectors/conformance-v1.json`, produced by the reference implementation itself, and then the reference implementation checks what the implementation signed (`node library/tools/verify-port-output.mjs`).

## What the core carries

1. **Proof of origin, profile 1 (Ed25519)**: sign and verify `hua-proof-v1`, in the format described in `library/FORMAT.md`.
2. **Proof of origin, profile 2 (ML-DSA-65)**: sign and verify `hua-proof-v2`, in the format described in `library/AGILITY.md`. The public key is the 1,974-byte SPKI DER; the `kid` fingerprint is the SHA-256 of that DER; the signature is 3,309 bytes, in pure mode, with an empty context.
3. **Proof of origin, profile 3 (ML-DSA-65 and Ed25519 together)**: sign and verify `hua-proof-v3`, in the format described in `library/AGILITY.md`: the RFC 10073 composite signature (id-MLDSA65-Ed25519-SHA512) over the RFC 10073 representative of the packet, with the application context `hua-proof-v3`. The public key is 1,984 bytes (the 1,952-byte ML-DSA-65 key, then the 32-byte Ed25519 key); the `kid` fingerprint is the SHA-256 of those 1,984 bytes; the signature is 3,373 bytes (3,309 then 64). A proof is accepted only if both signatures verify; any token that is not a profile 3 proof is `refused`/`malformed`. Verification is stateless, like `verifyHybridPinned`: the host keeps the replay check.
4. **Replay and clock**: an accepted proof is consumed only once per (subject, audience, identifier) until it expires. The decision time never goes backwards. A rewind of at most 30 seconds is evaluated at the last observed time. Beyond that, it is an error, not a verdict.
5. **Distributed trust (profile 1)**: apply states signed by a quorum of pinned authorities (`library/TRUST-MANAGED.md`), with all the history rules, and verify "managed" packets against the current state.
6. **Managed audience**: `managed-v1:` followed by the unpadded base64url SHA-256 of the JSON `[realm,audience]`.
7. **Weak keys refused**: an Ed25519 public key is admitted only if it is the canonical encoding of a point of prime order (y < p, no sign bit with x = 0, point on the curve, different from the identity, [L]·A = identity). Pinning a weak key, or giving it as an authority, raises an error; a signed trust state that contains one returns `refused`/`invalid_trust_metadata`; a weak key inherited from an old export is never recognised. `weakKeys` section of the vectors: two cases per key. A composite key whose Ed25519 half is weak is never pinned either (`composite.weakKeys` section: one case per key).

The flows with rich state stay in the reference implementation, reachable from any language through the bridge (`library/bin/bridge.mjs`): two-proof enrollment, WebAuthn presence, Android hardware attestation, recovery, post-quantum switch-over, the profile 3 key store (enrollment, rotation, encrypted key file), artifacts and media.

## Exact rules (identical to the reference implementation)

- **Identifiers** (subject, purpose, audience, realm): 1 to 128 ASCII characters, the first alphanumeric, then alphanumerics or `. _ : / @ -`. The possible roles are `service`, `installation`, `device` and `agent`.
- **Canonical base64url**: alphabet `A-Z a-z 0-9 - _`, no padding, decoded length within bounds, and re-encoding must give back exactly the received text.
- **Canonical JSON**: the received bytes must be exactly the compact JavaScript serialisation (`JSON.stringify`) of the decoded value. The header is the object `{"alg":…,"typ":…,"kid":…}` in that order. Numbers are safe integers (0 to 2^53-1), with no fraction or exponent.
- **Verifying a proof, in this order**: strict parsing (otherwise `refused`/`malformed`, or `unsupported_profile_or_malformed` for profile 2), then unknown key (`not_established`/`unknown_signer`), inactive signer (`refused`/`inactive_signer`), wrong signature (`refused`/`invalid_signature`), identity or role different from the pinned key or from what is expected (`refused`/`unexpected_identity`), purpose or audience (`refused`/`wrong_context`), then validity window (`refused`/`outside_validity_window`): refused if `now >= expiresAt` or if `issuedAt > now + 30000`. An accepted proof (`accepted`/`verified`) is then consumed; a second pass gives `refused`/`already_received`.
- **Distributed trust**: the order of checks and the reasons are those of `commitSnapshot` and `signedByRoster` in `library/src/trust.mjs`, and of `trustState` and `assessManaged` for managed packets.
- **Three states**: `accepted`, `refused` (proven false) and `not_established` (unknown). They are never confused.
- A usage error by the integrator (invalid expected identifier, invalid time) raises an exception. A received proof, even a hostile one, never raises an exception: it gives a verdict.

## State and persistence

Each implementation keeps its state (receipts, clock, trust history) in memory and can export it or re-import it as JSON. The host must store this export in a private location, atomically. Restoring an old export reopens the replay window: this is the same requirement as for the SQLite database of the reference implementation (see `library/SECURITY.md`).

## Expected output of each test

Each implementation writes `ports/<language>/out/port-output.json`:

```json
{"language":"…","conformance":{"passed":91,"failed":0},
 "ed25519":{"signing":["<token of case 1>","<case 2>","<case 3>"]},
 "mldsa65":{"id":"…","role":"service","publicKey":"<SPKI base64url>","token":"…","expected":{…},"now":…},
 "composite":{"id":"…","role":"service","publicKey":"<1,984 bytes base64url>","token":"…","expected":{…},"now":…},
 "managed":{"token":"…","expected":{"subject":"control-service","role":"service","purpose":"command","audience":"machine-17"},"now":1800000000100}}
```

## Verified state

The five implementations (`python`, `java`, `csharp`, `go`, `rust`) replay the 91 cases and pass the 50 cross-checks of the reference implementation (10 per port, among them the profile 3 proof signed by the port, then each of its halves altered): `npm run conformance` from `library/`. After any regeneration of the vectors (`npm run vectors`), rerun each port: the non-deterministic tokens change, the verdicts stay identical.
