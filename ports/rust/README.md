**English** · [Français](README.fr.md)

# Native Rust implementation — `hua_proof`

This folder contains the Rust port of the library's **trust core**. The reference implementation remains the JavaScript library in the `library/` folder. This crate returns **the same verdicts, with the same reasons, in the same order of checks**. This is not a written promise: you can check it yourself with the tests described below.

## What the crate covers

| Function | What you get |
|---|---|
| Proof of origin, profile 1 (Ed25519) | `Ed25519Identity`: create an identity (from a 32-byte seed or at random) and sign `hua-proof-v1` packets. With the same seed and the same data (including the identifier `id`, the time `now` and the lifetime `ttl_ms`), the token is byte-for-byte identical to the one from the reference implementation. |
| Verification, profile 1 | `Verifier`: keeps the pinned keys (identifier, role, raw 32-byte key, active or not), the anti-replay receipts and the decision clock. |
| Proof of origin, profile 2 (ML-DSA-65) | `MlDsaIdentity` and `verify_pq`: sign and verify `hua-proof-v2` packets. Public key in 1,974-byte SPKI DER format, `kid` fingerprint = SHA-256 of that DER, 3,309-byte signature, pure mode with an empty context. |
| Proof of origin, profile 3 (ML-DSA-65 and Ed25519 together) | The RFC 10073 composite signature: one proof, two signatures over the same bytes, accepted only if both verify. `CompositeIdentity` (`generate`, `from_private_key`, `sign`), `CompositePin` and `verify_composite`. Public key: 1,984 bytes (ML-DSA-65 then Ed25519), `kid` = SHA-256 of those bytes, 3,373-byte signature, private key = the two 32-byte seeds. Checked against the official RFC 10073 test vector. Stateless, like `verifyHybridPinned`. |
| Replay and clock | An accepted proof is consumed only once per (subject, audience, identifier) until it expires; a second pass gives `refused`/`already_received`. The decision time never goes backwards: a rewind of at most 30 seconds is evaluated at the last observed time; beyond that, you receive an error (`Error::ClockMovedBackwards`), not a verdict. |
| Distributed trust | `TrustRealm`: applies states signed by a quorum of pinned authorities, with all the history rules of the reference implementation (subjects closed forever, removed keys, authority key never used as a workload, immutable role and issuer, rollback, fork, idempotence), then verifies "managed" packets against the current state. The realm shares its own receipts and its own clock between applying states and verifying packets, like the reference implementation's database. |
| Weak Ed25519 keys | Every Ed25519 key that comes in is checked: canonical encoding (y < p, no x = 0 with the sign bit), point on the curve, prime order and different from the identity point. With a weak key (for example the identity point), anyone could forge a valid signature on any message. A weak key is refused when pinned and as an authority (`Error`), and a trust state line that contains one gives `refused`/`invalid_trust_metadata`. A weak key coming from an old export stays loaded so as not to block the rest of the state, but it is never recognised: pin → `invalid_signature`, authority or line → ignored. You can test a key yourself with `is_strong_ed25519`. |
| Managed audience | `managed_audience(realm, audience)`: `managed-v1:` followed by the unpadded base64url SHA-256 of the JSON `[realm,audience]`. |
| Persistence | `export_state()` and `import_state()` on `Verifier` and `TrustRealm`: the whole state (keys, receipts, clock, trust history) as JSON. |

The three states of a verdict (`Status::Accepted`, `Status::Refused`, `Status::NotEstablished`) are never confused. The reason (`reason`) is exactly the string of the reference implementation.

A received token, even a hostile one, always gives a verdict and never crashes the program. Only a usage error on your part (invalid expected identifier, invalid time, clock moved back by more than 30 seconds, invalid imported state) returns an `Error`.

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
journal export at all returns an `Err`. The 31 cases of `library/vectors/journal-v1.json` are replayed by the tests of this port
and give the same answers as the reference implementation.

## Installation

You need Rust 1.85 or newer. The dependencies are pinned to an exact version, and the `Cargo.lock` file is provided:

| Crate | Version | Role |
|---|---|---|
| `ed25519-dalek` | 3.0.0 | Ed25519 (verification without cofactor and canonical `s`, like OpenSSL) |
| `curve25519-dalek` | 5.1.0 | weak-key check (decoding, point order) |
| `fips204` | 0.5.2 | ML-DSA-65 (FIPS 204), in pure Rust |
| `sha2` | 0.11.3 | SHA-256 |
| `getrandom` | 0.4.4 | system randomness (seeds, identifiers) |
| `serde`, `serde_json` | 1.0.230, 1.0.157 | state export and import |

In your `Cargo.toml`:

```toml
[dependencies]
hua_proof = { path = "/path/to/ports/rust" }
```

The crate is not published on crates.io yet. On Windows, if compilation fails because of paths that are too long, specify a short build folder, for example `set CARGO_TARGET_DIR=C:\hua-proof\target-rust`.

## Usage

```rust
use hua_proof::*;

// A device signs.
let door = Ed25519Identity::from_seed("door-17", "device", &seed)?;
let token = door.sign(&SignInput::new("open", "lock-17", b"open"))?;

// The verifier pins the key, then judges.
let mut verifier = Verifier::new();
verifier.add_pin("door-17", "device", door.public_key(), true)?;
let expected = Expected::new("door-17", "device", "open", "lock-17");
let verdict = verifier.verify(&token, &expected, now_ms())?;
if let Some(proof) = verdict.proof.filter(|_| verdict.status == Status::Accepted) {
    // proof.subject, proof.role, proof.purpose, proof.audience, proof.id, proof.body
}

// Save the state (in a private location, atomically).
let state = verifier.export_state()?;
let verifier = Verifier::import_state(&state)?;

// Distributed trust.
let policy = TrustPolicy::new(vec![Authority::new("authority-a", key_a), Authority::new("authority-b", key_b)], 2);
let mut realm = TrustRealm::new("my-realm", &policy)?;
let v = realm.apply_snapshot(&authority_tokens, now_ms())?;
let v = realm.verify_managed(&managed_token, &Expected::new("command-service", "service", "command", "machine-17"), None, now_ms())?;
```

`use hua_proof::*` also brings in the crate's own `Result<T>` (its error type is `hua_proof::Error`), which takes the place of the standard `Result` in that file. For a `Result` with another error type, write `std::result::Result<T, E>`, or import the names you need one by one.

One point to watch: restoring an **old** export reopens the replay window and erases the later history. This is the same requirement as for the SQLite database of the reference implementation (see `library/SECURITY.md`): always keep the latest state.

## Running the conformance test

From this folder (on Windows, set the short build folder first, as said above; the last command needs Node.js 24.24 or newer and the dependencies of the reference implementation: run `npm ci --ignore-scripts` once in the folder `library`):

```
cargo test
cargo run --example port_output
cd ../../library
node --no-warnings tools/verify-port-output.mjs ../ports/rust/out/port-output.json
```

- `cargo test` replays the **91 cases** of `library/vectors/conformance-v1.json`, produced by the reference implementation itself: 3 byte-for-byte identical signatures, 20 Ed25519 verifications with a single shared verifier, 3 managed audiences, 21 trust steps with a single realm, 6 ML-DSA-65 verifications, 17 profile 3 verifications, 7 composite keys whose Ed25519 half is weak, and for each of the 7 weak keys, 2 cases (pinning fails; a trust state that contains it receives the reference implementation's verdict). Every status and every reason must match.
- It also replays **761 hostile cases** (`tests/data/differential-v1.json`) judged by the reference implementation: randomly mutated tokens, escaped or duplicated headers, validly signed non-canonical JSON, invalid trust bodies signed by the whole quorum (including weak keys), altered managed packets. The generator is `tools/make-differential-vectors.mjs` (run it from this folder with Node.js to redo it).
- Finally, it checks that export then import keep the replay refusal, and that a clock rewind of 30,001 ms gives an error.
- `cargo run --example port_output` writes `out/port-output.json`; the reference implementation's tool then checks what the port signed.

## What is not covered

The flows with rich state stay in the reference implementation. You reach them from Rust through the **bridge** (`library/bin/bridge.mjs`):

- two-proof enrollment, WebAuthn presence, Android hardware attestation, recovery;
- post-quantum switch-over of a trust realm (migration plan, freezing of the old authorities): the `TrustRealm` of this crate does not handle migration;
- artifacts and media;
- SQLite storage: this crate keeps its state in memory and hands it to you as JSON.

Other differences to know:

- A `TrustRealm` corresponds to a single realm. For several realms, create several objects.
- The pinned keys of the `Verifier` have no issuer hierarchy: `revoke(id)` disables the keys of this identifier only. Also revoke, yourself, the identities it had issued.
- `verify_pq` returns an error if the expectation or the time is invalid, whereas the reference implementation does not check them at that point. This is a hardening: the verdicts on valid inputs are identical.
- ML-DSA-65 signing accepts an `id` set by you (the reference implementation always draws one at random). Without `id`, the behaviour is the same.

## For C, C++ and Swift

The crate uses no `unsafe` code and today only exposes a Rust interface. It may later expose a **C interface (C ABI)**, for example with `cbindgen`, to be called from C, C++ or Swift without going through Node.js.
