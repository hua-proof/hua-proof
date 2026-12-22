**English** · [Français](README.fr.md)

# Java implementation of the trust core

This folder contains the native Java implementation of the library's trust core (package
`org.huaproof`). You can use it from Java, from Kotlin and on Android. It returns
**exactly** the same verdicts, with the same reasons and in the same order of checks, as the JavaScript reference
implementation in the `library/` folder. This is not a written promise: on every build, it replays the 91 cases of
`library/vectors/conformance-v1.json`, produced by the reference implementation itself. The reference implementation then checks what the port
signed.

## What is covered

| Function | Class | Equivalent in the reference implementation |
|---|---|---|
| Ed25519 identity (from a 32-byte seed, or generated) | `Ed25519Identity` | `createIdentity`, PKCS#8 key |
| Deterministic signing of a profile 1 proof (same seed, `id`, `now`, `ttlMs`: byte-for-byte identical token) | `Ed25519Identity.sign` | `signPacket` |
| Verification of a profile 1 proof against pinned keys, with anti-replay receipts and a monotonic clock | `Verifier.verify` | `verifyPacket` |
| ML-DSA-65 identity (generated, or rebuilt from its seed) | `MlDsa65Identity` | `createMigrationIdentity` |
| Signing and verification of a profile 2 proof (pure ML-DSA-65, empty context, 1,974-byte SPKI, 3,309-byte signature) | `MlDsa65Identity.sign`, `MlDsa65.verify` | `signPQ`, `verifyPQ` |
| Profile 3: one proof signed by ML-DSA-65 and Ed25519 together (RFC 10073 composite signature), accepted only if both verify; 1,984-byte public key, 3,373-byte signature, private key = the two 32-byte seeds; checked against the official RFC 10073 test vector | `Composite.Identity` (`generate`, `fromPrivateKey`, `sign`), `Composite.Pin`, `Composite.verify` | `createHybridIdentity`, `signHybridPacket`, `verifyHybridPinned` |
| Trust realm: states signed by a quorum of authorities, with all the history rules | `TrustRealm.applySnapshot` | `configureTrustRealm`, `applyTrustSnapshot`, `commitSnapshot` |
| "Managed" packets verified against the current state | `TrustRealm.verifyManaged`, `Ed25519Identity.signManaged` | `verifyManagedPacket`, `signManagedPacket` |
| Managed audience | `TrustRealm.managedAudience` | `managedAudience` |
| Export and import of the whole state as JSON | `exportState` / `importState` | SQLite database of the reference implementation |

The history rules applied are those of the reference implementation: identities closed forever, removed keys that
never come back, authority keys and identities never used as a workload, immutable role and issuer,
refusal of rollback, refusal of a different state at the same number (fork), and idempotent
reapplication of the same state.

The three states are never confused: `accepted` (accepted), `refused` (proven false) and `not_established`
(unknown). A received proof, even a hostile one, never raises an exception: it always gives a verdict. On the other hand,
a usage error on your part (invalid expected identifier, negative time, empty body when signing) raises an
`IllegalArgumentException`. A clock rewind of more than 30 seconds raises an `IllegalStateException`: this is an
error, not a verdict. A rewind of at most 30 seconds is evaluated at the last time already observed.

`Verifier` and `TrustRealm` are safe across several threads: all their public methods are
synchronised. The same proof presented at the same time by several threads is accepted only once (this is checked by
a test).

## Weak Ed25519 public keys

OpenSSL agrees to verify a signature with any 32 bytes. With a "weak" key, for example the identity
point (`01 00…00`), anyone can forge a valid signature on any message, without a private key.
Like the reference implementation (`library/src/ed25519-key.mjs`), the port admits a key only if:

- its encoding is canonical (y < p, and no x = 0 with the sign bit);
- it designates a point on the curve;
- that point is of prime order ([L]·A = identity) and is not the identity. Points of mixed order, that is, a
  real key plus a torsion point, are therefore refused as well.

This check relies on Bouncy Castle's `Ed25519.validatePublicKeyFull`. It applies everywhere an Ed25519 key
enters:

- pinning and rotation of a `Verifier` raise `IllegalArgumentException`;
- the authorities of a `TrustRealm` raise `IllegalArgumentException`;
- a line of a signed trust state gives the verdict `refused`/`invalid_trust_metadata`, never an exception;
- an old export that would contain a weak key is refused on import: it is never recognised.

The 7 weak keys of the `weakKeys` section of the vectors are refused, and the authentic keys of the vectors are
all admitted.

## Traceability journal

The reference implementation keeps a journal of every verdict: one line per decision, each line chained to the
previous one by SHA-256, with checkpoints signed by the holder of the journal (see `library/JOURNAL.md`).
This port does not write a journal. It verifies one that the reference implementation exported:

- `Journal.verifyExport(exportedJson, checkpoint, publicKey)` verifies an exported journal, alone or against a signed checkpoint and the
  Ed25519 public key of its holder, which you must obtain through an independent channel;
- `Journal.readCheckpoint(token)` reads a checkpoint strictly, without verifying its signature.

The answer takes one of three states that are never confused: `intact` (the journal matches the signed checkpoint),
`broken` (an alteration is proven, and the number of the first faulty line is given) and `not_evaluated` (nothing
trustworthy to compare with: no checkpoint, or a checkpoint whose signature is not valid). An input that is not a
journal export at all throws an `IllegalArgumentException`. The 31 cases of `library/vectors/journal-v1.json` are replayed by the tests of this port
and give the same answers as the reference implementation.

## Installation

Prerequisite: JDK 11 or newer. The build was verified with JDK 17 (Temurin 17.0.20.1). The compiled code
targets Java 11 bytecode (`--release 11`).

The only dependency is the Bouncy Castle provider `bcprov-jdk18on`, **version 1.87**. It is used for Ed25519 and for
ML-DSA-65 (JDK 17 does not know ML-DSA). It is already placed in `lib/`. To download it yourself from Maven
Central:

```
https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar
https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87/bcprov-jdk18on-1.87.jar.sha1
```

Fingerprints verified on 6 December 2026 against the files published next to the jar:

- SHA-1: `3cf2bbc1280a743fd3d4d7d556883c13e5d28be5` (identical to the published `.sha1` file)
- SHA-256: `12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa` (identical to the published `.sha256` file)
- Jar signature: `jarsigner -verify` answers "jar verified". The certificate is that of "Legion of the Bouncy
  Castle Inc.", issued by Oracle's JCE code signing authority.

The build scripts refuse to compile if the SHA-256 fingerprint of the jar present in `lib/` differs.

The port uses Bouncy Castle's lightweight API (`org.bouncycastle.crypto.*`). It registers no global JCA
provider, which avoids any conflict on Android. It uses `java.util.Base64`: on Android, API 26 or higher is therefore required.

## Build and conformance test

On Windows (PowerShell):

```
powershell -ExecutionPolicy Bypass -File build.ps1
```

On Linux, macOS or Git Bash:

```
sh build.sh
```

The compiled files go to the `hua-proof/java-out` folder of the temporary directory (`%TEMP%` on Windows, `/tmp` elsewhere). You can give
another folder as a parameter. The steps that use Node.js need version 24.24 or newer and the dependencies of the reference implementation: run `npm ci --ignore-scripts` once in the folder `library`. The script does, in order:

1. It checks the SHA-256 fingerprint of the Bouncy Castle jar.
2. It compiles the library (warnings treated as errors) and produces `huaproof.jar` in the output folder. The port is not published on Maven Central yet: to use it from your own project, put this jar and `lib/bcprov-jdk18on-1.87.jar` on the class path (`javac -cp` and `java -cp`).
3. If Node.js is present, it generates "differential" cases with `tools/differential.mjs`. These are about
   860 hostile or edge-case tokens (headers with duplicate keys, invalid UTF-8, non-canonical JSON, fractional
   numbers, random mutations, malformed trust states…). Their verdicts are computed by the reference implementation
   itself.
4. It runs `TestRunner`. This harness replays the 91 conformance cases (including the 14 weak-key cases and the 24 profile 3 cases), in order and with a single shared verifier and a single shared
   realm. It then runs the port's own tests: export then import, clock, concurrency, faulty
   usage, ML-DSA-65. Finally, it compares the differential cases with the reference implementation. It stops with exit code 1 at the first
   discrepancy.
5. It runs `PortOutput`, which writes `out/port-output.json` in the format of `ports/CONTRACT.md`.
6. If Node.js is present, it has this output verified by the reference implementation:
   `node --no-warnings tools/verify-port-output.mjs ../ports/java/out/port-output.json`, run from `library/`.

These checks were seen failing before being trusted. With the weak-key check neutralised in a copy of the port, the harness returns 70/91 and exit code 1 (measured on 22 December 2026: the 14 weak-key cases and the 7 composite keys with a weak Ed25519 half fail). With a falsified vector, the harness returns exit code 1. With an altered
output token, the reference implementation's cross-check returns exit code 1. With a falsified differential verdict, the harness
also returns exit code 1.

## Usage from Java

```java
import org.huaproof.*;

// Sign (device side)
Ed25519Identity device = Ed25519Identity.fromSeed("device-a", "installation", seed32); // or Ed25519Identity.generate(...)
String token = device.sign("telemetry", "control-room", body);                           // now, 300 000 ms, random nonce

// Verify (service side), with anti-replay receipts and a monotonic clock
Verifier verifier = new Verifier();
verifier.pin("device-a", "installation", device.publicKey(), true);
Verdict v = verifier.verify(token, new Expected("device-a", "installation", "telemetry", "control-room"),
    System.currentTimeMillis());
if (v.isAccepted()) { byte[] data = v.proof.body(); }  // otherwise v.status and v.reason give the exact reason
verifier.revoke("device-a");                            // its later proofs: refused/inactive_signer

// Persist the state (receipts, clock, pinned keys): atomic write into a private location
String saved = verifier.exportState();
Verifier restored = Verifier.importState(saved);

// Trust realm managed by a quorum of authorities
TrustRealm realm = new TrustRealm("conformance-realm",
    java.util.Arrays.asList(new TrustRealm.Authority("authority-a", rawA), new TrustRealm.Authority("authority-b", rawB)),
    2, 900_000, 1);
Verdict applied = realm.applySnapshot(snapshotTokens, now);     // trust_updated, trust_already_current, or a refusal
String cmd = controlService.signManaged("conformance-realm", "machine-17", "command", body, now, 300_000, null);
Verdict managed = realm.verifyManaged(cmd, new Expected("control-service", "service", "command", "machine-17"), now);

// Profile 2: ML-DSA-65
MlDsa65Identity pq = MlDsa65Identity.generate("pq-service", "service");
String pqToken = pq.sign("door-command", "lock-17", body);
MlDsa65.Pin pin = new MlDsa65.Pin("pq-service", "service", pq.publicKeySpki());
Verdict pv = MlDsa65.verify(pqToken, kid -> kid.equals(pin.kid) ? pin : null,
    new Expected("pq-service", "service", "door-command", "lock-17"), now);      // stateless, like verifyPQ
// with receipts and clock: verifier.pinMlDsa65(...), then verifier.verifyMlDsa65(...)
```

## Usage from Kotlin

The public API is plain Java: no checked exceptions, and single-method interfaces for key
lookups. It can therefore be used directly from Kotlin:

```kotlin
import org.huaproof.*

val verifier = Verifier()
verifier.pin("device-a", "installation", devicePublicKey, true)
val v = verifier.verify(token, Expected("device-a", "installation", "telemetry", "control-room"), System.currentTimeMillis())
when (v.status) {
    Verdict.ACCEPTED -> handle(v.proof.body())
    Verdict.REFUSED -> log("refused: ${v.reason}")
    else -> log("not established: ${v.reason}")
}
val pin = MlDsa65.Pin("pq-service", "service", spki)
val pv = MlDsa65.verify(pqToken, { kid -> if (kid == pin.kid) pin else null }, expected, now)
```

On Android, add `bcprov-jdk18on-1.87.jar` and `huaproof.jar` to the module's dependencies
(`implementation(files("libs/..."))`). Store state exports in the app's private storage, by
atomic replacement of a file. Never store a private seed in plaintext: keep it in a hardware vault,
or encrypt it with an Android Keystore key.

**Verification limit, stated plainly**: the Kotlin example and the Android integration have not been compiled or
run here. No Kotlin compiler and no Android device were available on the build machine.
Only the Java part has been proven: compilation to Java 11 bytecode and execution on JDK 17.

## Persistence: what you need to know

- `exportState()` contains no secret: public keys, receipts, clock and trust history. Private seeds
  only leave through `exportSeed()`, to be called only to store them in a vault.
- Restoring an old export **reopens the replay window**: a proof already consumed becomes acceptable again as long
  as it has not expired. This is the same requirement as for the SQLite database of the reference implementation (see
  `library/SECURITY.md`). Always write the latest state, atomically, to a private location.
- Import refuses any inconsistent state (unknown field, non-integer number, duplicate key, state of another realm) with
  an `IllegalArgumentException`.

## What is not covered (use the bridge)

The flows with rich state stay in the reference implementation. You reach them from Java or Kotlin through the bridge
`library/bin/bridge.mjs`:

- two-proof enrollment;
- WebAuthn presence;
- Android hardware attestation;
- recovery and recovery authorities (`recoveryAuthorities`);
- replacement of the authorities of a realm (`replaceTrustAuthorities`);
- the post-quantum switch-over of a realm (migration, plan, cutover, emergency suspension);
- artifacts and media;
- signing by an external provider (`signPacketWithProvider`, `signPQWithProvider`);
- encrypted private key files.

Difference in form with no effect on verdicts: the reference implementation keeps its state in SQLite. This port keeps it in memory,
with JSON export and import, as provided for by `ports/CONTRACT.md`. A `TrustRealm` object carries a single realm. A
managed verification therefore always targets this realm, and the reason `unknown_trust_realm` cannot occur.

Addition specific to the port, with no direct equivalent in the reference implementation: `Verifier.verifyMlDsa65` applies to profile 2 the
checks of `verifyPQ`, then the receipts and the clock, with the reason `verified`. A revoked ML-DSA-65 key is treated there
as absent (`not_established`/`unknown_signer`), as the reference implementation does when a key leaves its directory.

## Files

- `src/main/java/org/huaproof/`: the library (`Json`, `Codec`, `ProofV1`, `MlDsa65`, `Composite`, `Ed25519Identity`,
  `MlDsa65Identity`, `Verifier`, `TrustRealm`, `ReplayState`, `Expected`, `Proof`, `Verdict`).
- `src/test/java/org/huaproof/`: `TestRunner` (test harness), `ConformanceSuite` (the 91 cases),
  `Differential` (cases computed by the reference implementation), `PortOutput` (output for the cross-check).
- `tools/differential.mjs`: generator of the differential cases. It reads the reference implementation without modifying it.
- `lib/bcprov-jdk18on-1.87.jar`: Bouncy Castle, fingerprints above.
- `out/port-output.json`: latest output verified by the reference implementation.
