**English** · [Français](README.fr.md)

# HuaProof for C# (.NET)

This folder contains the native C# implementation of the library's **trust core**. It returns
exactly the same verdicts and the same reasons as the JavaScript reference implementation
(`library/`), in the same order of checks. This is not a mere promise: you can check it
yourself with the commands below. It replays the 91 common cases of `library/vectors/conformance-v1.json`,
then the reference implementation checks what the port signed.

## What this port covers

1. **Ed25519 proof of origin (profile 1)**. You can create an identity from a
   32-byte seed or generate one, sign `hua-proof-v1` packets and verify them against pinned
   keys. Signing is deterministic: the same seed with the same inputs (identifier `Id`,
   time `Now`, lifetime `TtlMs`) gives a token byte-for-byte identical to the one from the reference implementation.
2. **ML-DSA-65 proof of origin (profile 2)**. You can generate an identity, or recreate it from its
   seed, then sign and verify `hua-proof-v2` packets. The public key is the
   1,974-byte SPKI DER, the `kid` fingerprint is the SHA-256 of that DER, and the signature is 3,309 bytes, in pure mode
   with an empty context.
   **Profile 3 (ML-DSA-65 and Ed25519 together, RFC 10073 composite signature)**: `CompositeIdentity.Generate` or
   `FromPrivateKey`, `SignPacket`, `CompositePin`, `Composite.Verify`. One proof, two signatures over the same bytes,
   accepted only if both verify. Public key: 1,984 bytes (ML-DSA-65 then Ed25519), `kid` = SHA-256 of those bytes;
   signature: 3,373 bytes; private key: the two 32-byte seeds. Checked against the official RFC 10073 test vector.
   Stateless, like `verifyHybridPinned` in the reference implementation.
3. **Stateful verifier (`Verifier`)**. It keeps the pinned keys, the receipts against replay and a
   clock that never goes backwards. An accepted proof is consumed: a second pass gives
   `refused`/`already_received`. A clock rewind of at most 30 seconds is evaluated at the last observed
   time. Beyond that, the call raises an exception. The verifier can be used from several
   threads at once.
4. **Distributed trust (`TrustRealm`)**. It applies states signed by a quorum of authorities, with
   all the history rules of the reference implementation: subjects closed forever, removed keys, authority
   keys never accepted as working keys, immutable role and issuer, rollback, fork
   and idempotence. It also verifies "managed" packets. Applying states and verifying
   packets share the same clock and the same receipts, as in the reference implementation.
5. **Managed audience**: `ManagedAudience.Of(realm, audience)`.
6. **Persistence**: `ExportState()` and `ImportState(json)` save and restore the whole state as JSON.

The canonical JSON check reproduces `JSON.stringify` byte for byte. Numbers must be
safe integers, from 0 to 2^53-1, with no fraction or exponent. The header must be exactly
`{"alg","typ","kid"}`, in that order. A hostile token never raises an exception: it receives a verdict.
A usage error on your part (invalid expected identifier, invalid time, malformed key) raises an
`ArgumentException`.

Each verdict is a `Verdict(Status, Reason, Proof?, Sequence?, ExpiresAt?)`. It takes one of three
states that are never confused:
- `accepted`: proven true;
- `refused`: proven false;
- `not_established`: unknown.

## Traceability journal

The reference implementation keeps a journal of every verdict: one line per decision, each line chained to the
previous one by SHA-256, with checkpoints signed by the holder of the journal (see `library/JOURNAL.md`).
This port does not write a journal. It verifies one that the reference implementation exported:

- `Journal.VerifyExport(exportedJson, checkpoint, publicKey)` verifies an exported journal, alone or against a signed checkpoint and the
  Ed25519 public key of its holder, which you must obtain through an independent channel;
- `Journal.TryReadCheckpoint(token)` reads a checkpoint strictly, without verifying its signature.

The answer takes one of three states that are never confused: `intact` (the journal matches the signed checkpoint),
`broken` (an alteration is proven, and the number of the first faulty line is given) and `not_evaluated` (nothing
trustworthy to compare with: no checkpoint, or a checkpoint whose signature is not valid). An input that is not a
journal export at all raises an `ArgumentException`. The 31 cases of `library/vectors/journal-v1.json` are replayed by the tests of this port
and give the same answers as the reference implementation.

## Installation

- Target: `net10.0` (.NET 10, supported by Microsoft until 14 November 2028). .NET 8 and .NET 9 are not targeted:
  their support ended on 10 November 2026. A test of the library fails if a target is out of support.
- A single dependency, at a fixed version: `BouncyCastle.Cryptography` **2.7.0**. It provides Ed25519 and
  ML-DSA-65.
- The exact versions are frozen in the `packages.lock.json` files (`RestorePackagesWithLockFile`).

The port is not published on NuGet yet. In your project file, reference it from the source repository:

```xml
<ProjectReference Include="/path/to/ports/csharp/src/HuaProof/HuaProof.csproj" />
```

By default, build outputs go to `ports/csharp/artifacts`. On Windows, choose a
short path to avoid path-length limits, for example
`--artifacts-path C:\hua-proof\dotnet-csharp`. You can also set the `HUA_PROOF_ARTIFACTS` environment variable.

## Usage

```csharp
using HuaProof;

// Sign (profile 1). Keep the seed in private storage, never in a log.
var service = Ed25519Identity.FromSeed("control-service", "service", seed32Bytes);
string token = service.SignPacket(new SignOptions("door-command", "lock-17", body) { TtlMs = 60_000 });

// Verify, with pinning, replay and clock
var verifier = new Verifier();
verifier.Pin("control-service", "service", service.PublicKey);       // raw 32-byte key
Verdict v = verifier.VerifyPacket(token, new Expected("control-service", "service", "door-command", "lock-17"),
                                  DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
if (v.IsAccepted) { /* v.Proof.Body ... */ }
verifier.Revoke("control-service");                                   // later proofs: inactive_signer

// Distributed trust
var realm = new TrustRealm("my-realm", new[] { new TrustAuthority("authority-a", keyA), new TrustAuthority("authority-b", keyB) },
                           threshold: 2, maxAgeMs: 900_000, minSequence: 1);
Verdict update = realm.ApplySnapshot(authorityTokens, now);           // trust_updated, trust_rollback, ...
string managed = service.SignManagedPacket("my-realm", new SignOptions("command", "machine-17", body));
Verdict r = realm.VerifyManagedPacket(managed, new Expected("control-service", "service", "command", "machine-17"), now);

// Profile 2 (ML-DSA-65), stateless verification like verifyPQ in the reference
var pq = MlDsa65Identity.Generate("port-pq", "service");
string pqToken = pq.SignPacket(new SignOptions("door-command", "lock-17", body));
Verdict vpq = MlDsa65.Verify(pqToken, new[] { pq.Pin }, new Expected("port-pq", "service", "door-command", "lock-17"), now);

// Persistence: write the export atomically (temporary file, then rename) into a private folder.
string state = verifier.ExportState();
var restored = Verifier.ImportState(state);
```

**Warning: restoring an old export reopens the replay window.** This is the same requirement as
for the SQLite database of the reference implementation (`library/SECURITY.md`). Always keep the latest state, store it
privately and atomically, and never go back to an older state.

## Running the conformance test

From `ports/csharp` (step 3 needs Node.js 24.24 or newer and the dependencies of the reference implementation: run `npm ci --ignore-scripts` once in the folder `library`):

```bash
# 1. Tests (91 shared cases, the RFC 10073 vector, 110 differential cases, 12 edge keys, persistence, clock, concurrency, robustness)
dotnet test tests/HuaProof.Tests.csproj -f net10.0

# 2. Port output: writes out/port-output.json
dotnet run --project port-output/PortOutput.csproj
# 3. Cross-check by the reference (from the library folder)
cd ../../library
node --no-warnings tools/verify-port-output.mjs ../ports/csharp/out/port-output.json
```

The tests find the vectors in `library/vectors/conformance-v1.json` by walking up the folders. You
can also give the path with the `HUA_PROOF_CONFORMANCE_VECTORS` variable.

The `tests/differential-vectors.json` file contains additional hostile cases: non-canonical JSON
headers and bodies, base64url with trailing bits, order of checks, rules for state bodies, clock
rewind. Their verdicts are **produced by the reference implementation itself**. To regenerate them:
`node --no-warnings tools/make-differential-vectors.mjs`, from `ports/csharp`.

## What is not covered (use the bridge)

The flows with rich state stay in the reference implementation. You reach them from C# through the bridge
`library/bin/bridge.mjs`: a local child process, with one JSON object per line. This port does not cover:

- two-proof enrollment (`approveEnrollment`, `enrollFromProofs`) and entity issuers;
  `Verifier.Revoke` therefore does not revoke in cascade the entities issued by the revoked identity;
- WebAuthn presence and Android hardware attestation;
- recovery (recovery authorities, `recoveryThreshold`) and the replacement of authorities
  (`replaceTrustAuthorities`);
- the post-quantum switch-over of realms (migration, emergency suspension) and stateful verification
  (replay) of profile 2 proofs; like `verifyPQ`, `MlDsa65.Verify` is stateless;
- artifact manifests, media commitments and the distribution of states;
- the export of encrypted private key files.

## Deliberate differences from the reference implementation (hardenings)

- **Weak Ed25519 keys (common rule, not a difference).** The port applies the rule of the reference implementation
  (`library/src/ed25519-key.mjs`): a key must be the canonical encoding of a point on the curve, of prime
  order, and different from the identity point. A weak key is handled as follows:
  - when pinned (`Verifier.Pin`) and in the authorities of a `TrustRealm`, it raises an `ArgumentException`;
  - in a line of a state signed by the quorum, it gives `refused`/`invalid_trust_metadata`, never an
    exception;
  - in an old exported state, it is restored but never recognised: as a pin, it gives
    `refused`/`invalid_signature`; in a trust state, it is not a pin
    (`not_established`/`unknown_signer`).

  The check relies on Bouncy Castle's `Ed25519.ValidatePublicKeyFull`. It gives the same result as the
  reference implementation on the 7 `weakKeys` cases and on 12 additional edge-case keys.
- **Expectation checked in profile 2.** `MlDsa65.Verify` checks the expectation and the time, and raises an
  exception if they are invalid. This is the contract's rule for usage errors.
- **One identifier, one key.** `Verifier.Pin` refuses an identifier or a key already pinned. This is the same
  rule as the uniqueness constraint of the reference implementation's database.
