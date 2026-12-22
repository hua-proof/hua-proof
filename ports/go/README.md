**English** · [Français](README.fr.md)

# Native Go implementation of the trust core

This folder contains the Go port of the **trust core** of the reference library
(`library/`, in JavaScript). It returns exactly the same verdicts and the same reasons as the
reference implementation, in the same order of checks. This is not a promise: it is verified by
running the 91 cases of `library/vectors/conformance-v1.json`, then by the reference implementation itself,
which checks what this port signed (see below).

The contract common to all native implementations is described in `ports/CONTRACT.md`.

## What this port covers

| Function | What you get |
|---|---|
| Proof of origin, profile 1 (Ed25519) | Identity from a 32-byte seed or generated; deterministic `hua-proof-v1` signing (same seed and inputs, including `ID`, `Now` and `TTLMs`: token byte-for-byte identical to the one from the reference implementation); verification against pinned keys. |
| Proof of origin, profile 2 (ML-DSA-65) | Generated identity (or rebuilt from its FIPS 204 seed); `hua-proof-v2` signing and verification. Public key: 1,974-byte SPKI DER; `kid` fingerprint: SHA-256 of that DER; 3,309-byte signature, in pure mode, empty context. |
| Proof of origin, profile 3 (ML-DSA-65 and Ed25519 together) | The RFC 10073 composite signature: one proof, two signatures over the same bytes, accepted only if both verify. `NewCompositeIdentity` or `NewCompositeIdentityFromKey`, `SignComposite`, `NewCompositePin`, `VerifyComposite`. Public key: 1,984 bytes (ML-DSA-65 then Ed25519); `kid`: SHA-256 of those bytes; 3,373-byte signature; private key: the two 32-byte seeds. Checked against the official RFC 10073 test vector. Stateless, like `verifyHybridPinned`. |
| Replay and clock | The `Verifier` consumes each accepted proof only once per (subject, audience, identifier) until it expires. The decision time never goes backwards: a rewind of at most 30 seconds is evaluated at the last time seen; beyond that, you receive the error `ErrClockRewind`. |
| Distributed trust (profile 1) | The `TrustRealm` applies states signed by a quorum of pinned authorities, with all the history rules of the reference implementation (closed identities, removed keys, authority keys never used as a workload, immutable role and issuer, rollback, fork, idempotence), then verifies "managed" packets. Its receipts and its clock are shared between applying states and verifying packets, as in the reference implementation's database. |
| Managed audience | `ManagedAudience(realm, audience)`: `managed-v1:` followed by the SHA-256, in unpadded base64url, of the JSON `[realm,audience]`. |
| Persistence | `Export()` / `ImportVerifier()` and `Export()` / `ImportTrustRealm()`: the whole state (pins, receipts, clock, policy, trust state, history) as JSON. Import re-checks every field and re-reads the trust state from its signed body. |

**Weak Ed25519 keys refused.** Every Ed25519 public key must be a canonical encoding
(y < p, no x = 0 with the sign bit), a point on the curve and of prime order ([L]·A =
identity, A ≠ identity). Without this check, the "identity point" key would let anyone
forge a valid signature on any message. Pinning such a key or declaring it
as an authority returns an error. A signed trust state that contains one is refused
(`refused` / `invalid_trust_metadata`). A weak key inherited from an old export stays loaded
but is never recognised: an old pin gives `invalid_signature`, an old line or
authority is ignored (unknown signer).

The three states are never confused: `accepted`, `refused` (proven false) and
`not_established` (unknown). A usage error on your part (invalid expected identifier, time
that is negative or beyond 2^53-1, key of the wrong size, clock rewind of more than 30 seconds)
returns an `error`. A received token, even a hostile one, never causes a panic: it always gives
a verdict. All methods of the `Verifier` and of the `TrustRealm` are protected by a lock and
can be called from several goroutines.

## Traceability journal

The reference implementation keeps a journal of every verdict: one line per decision, each line chained to the
previous one by SHA-256, with checkpoints signed by the holder of the journal (see `library/JOURNAL.md`).
This port does not write a journal. It verifies one that the reference implementation exported:

- `VerifyJournalExport(exported, checkpoint, publicKey)` verifies an exported journal, alone or against a signed checkpoint and the
  Ed25519 public key of its holder, which you must obtain through an independent channel;
- `ReadCheckpoint(token)` reads a checkpoint strictly, without verifying its signature.

The answer takes one of three states that are never confused: `intact` (the journal matches the signed checkpoint),
`broken` (an alteration is proven, and the number of the first faulty line is given) and `not_evaluated` (nothing
trustworthy to compare with: no checkpoint, or a checkpoint whose signature is not valid). An input that is not a
journal export at all returns an `error`. The 31 cases of `library/vectors/journal-v1.json` are replayed by the tests of this port
and give the same answers as the reference implementation.

## Installation

You need Go 1.26.12 or newer (go.mod requires it: the earlier 1.26 releases lack security fixes of the standard library). The dependencies are
`github.com/cloudflare/circl` **v1.6.5** (the Go standard library does not provide ML-DSA),
which brings in `golang.org/x/sys` **v0.51.0**, and `filippo.io/edwards25519` **v1.2.0** (prime-order
check of Ed25519 keys). Both versions are frozen in `go.mod` and their
fingerprints in `go.sum`.

```sh
cd ports/go
go mod download
go test ./...
```

The module is called `github.com/hua-proof/hua-proof/ports/go` and the package `huaproof`. It is not published yet: no version of it is tagged in the public repository. From another
module, use it with a `replace` directive pointing to this folder: add these two lines to your `go.mod`, then run `go mod tidy`.

```
require github.com/hua-proof/hua-proof/ports/go v0.0.0

replace github.com/hua-proof/hua-proof/ports/go => /path/to/ports/go
```

## Usage example

```go
import huaproof "github.com/hua-proof/hua-proof/ports/go"

// Sender side: an identity from a 32-byte seed that you keep in a private place.
door, err := huaproof.NewIdentityFromSeed("atlas-synthetic", "service", seed)
token, err := huaproof.SignPacket(door, huaproof.SignOptions{
	Purpose: "door-command", Audience: "lock-17", Body: []byte("open:gate-2"),
})

// Verifier side: pin the public key, then verify.
v := huaproof.NewVerifier()
err = v.Pin("atlas-synthetic", "service", door.PublicKey(), true)
verdict, err := v.Verify(token, huaproof.Expected{
	Subject: "atlas-synthetic", Role: "service", Purpose: "door-command", Audience: "lock-17",
}, huaproof.NowMs())
if err != nil {
	// usage error, or clock moved back by more than 30 seconds: treat it as an outage
}
switch verdict.Status {
case "accepted": // verdict.Body holds the message; a second presentation gives already_received
case "refused": // verdict.Reason says why (malformed, invalid_signature, wrong_context…)
case "not_established": // unknown key: neither true nor false
}

// Backup: write this export atomically into a private location.
state, err := v.Export()
v2, err := huaproof.ImportVerifier(state)
```

Distributed trust:

```go
realm, err := huaproof.NewTrustRealm(huaproof.TrustPolicy{
	Realm: "conformance-realm", Threshold: 2,
	Authorities: []huaproof.Authority{{ID: "authority-a", PublicKey: keyA}, {ID: "authority-b", PublicKey: keyB}},
})
r, err := realm.ApplySnapshot(authorityTokens, huaproof.NowMs()) // trust_updated, trust_rollback…
r, err = realm.VerifyManaged(packet, huaproof.Expected{
	Subject: "control-service", Role: "service", Purpose: "command", Audience: "machine-17",
}, huaproof.NowMs()) // verified_with_fresh_trust, trust_state_missing_or_stale…
```

To sign a managed packet: `huaproof.SignManagedPacket(identity, realm, audience, options)`.

For profile 2: `huaproof.NewPQIdentity`, `huaproof.SignPQ`, `huaproof.NewPQPin(id, role, spkiBase64url)` and
`huaproof.VerifyPQ(token, pins, expected, now)`. As in the reference implementation, this verification
is stateless: it does not consume a receipt.

In `TrustPolicy`, a value left at zero takes the default value of the reference implementation: threshold 2,
minimum sequence 1, maximum age 900,000 ms. In `SignOptions`, absent `Now` and `TTLMs` default to
the current time and 300,000 ms; an empty `ID` gives a random 24-byte identifier.

## Running the conformance test

From `ports/go`:

```sh
go test ./...                 # replays the 91 cases, plus the tests below
go run ./cmd/port-output      # writes out/port-output.json
```

Then, from `library` (this step needs Node.js 24.24 or newer and the dependencies of the reference implementation: run `npm ci --ignore-scripts` once in the folder `library`):

```sh
node --no-warnings tools/verify-port-output.mjs ../ports/go/out/port-output.json
```

The reference implementation then checks that the three Ed25519 signatures are identical to its own, that it
accepts the ML-DSA-65 proof signed by a fresh key of the port (and refuses the same altered proof),
and that it accepts the managed packet signed by the port.

The Go tests also include:

- 96 edge cases (`testdata/differential.json`) whose expected verdicts are **computed by the
  reference implementation**: non-canonical JSON (spaces, `1.0`, exponents, escapes, non-ASCII characters,
  invalid UTF-8, unsafe integers), authority headers read by `JSON.parse` (null, duplicate
  keys, escaped key, byte order mark…) and malformed trust state bodies. To
  regenerate them: `node --no-warnings tools/make-differential.mjs`;
- preservation of the replay refusal and of the clock after export then import;
- the error on a clock rewind of 30,001 ms, and the verdict for a rewind of 30,000 ms;
- 4,000 hostile tokens obtained by mutation, which must all give a verdict without panicking;
- 64 goroutines presenting the same proof: a single acceptance.

## What is not covered (use the bridge)

The flows with rich state stay in the reference implementation. From Go, call them through the bridge
`library/bin/bridge.mjs`:

- two-proof enrollment, cascading revocation of issued identities, key rotation with
  history (the Go `Verifier` only knows active or inactive pins);
- creation and signing of trust states by the authorities (`createTrustDocument`,
  `makeTrustSnapshot`), replacement of authorities (`replaceTrustAuthorities`), backup
  authorities;
- post-quantum switch-over of trust realms (migration plans, emergency suspension):
  a Go `TrustRealm` never has a migration plan;
- WebAuthn presence, Android hardware attestation, recovery, artifacts and media;
- encryption of private keys at rest: the port gives you the seed (`Seed()`), it is up to you to
  store it in a suitable vault. Never write it to a log.

## Security of the exported state

The export contains no private key, but it carries the anti-replay memory and the trust
history. Store it in a private location, atomically. Restoring an old export
reopens the replay window and can make removed keys forgotten: this is the same requirement as
for the SQLite database of the reference implementation (see `library/SECURITY.md`).
