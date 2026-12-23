**English** · [Français](CHANGELOG.fr.md)

# Changelog

Every released version is listed here, the most recent first, with what changes for those who use the library. Version numbers follow semantic versioning: before 1.0.0, a new minor version may change the interface.

## 0.5.0-rc.2

Third release candidate. The code that signs and verifies is the one of 0.5.0-rc.1: what changes is how the packages are built and what the documents say.

- The npm package is built and sent by the public workflow `release.yml` of the repository, and carries a signed statement of the commit it was built from (provenance). `npm audit signatures` checks it.
- The C# library no longer carries the path of the folder it was built in.
- The README announces the four recipes of the guide for agents, and none of its links points outside the package.

## 0.5.0-rc.1

Second release candidate. Nothing changes in the format of the proofs, of the store or of the journal: both candidates read each other.

- A guide for AI agents and coding assistants, [AGENTS.md](AGENTS.md), shipped in the package: when to use the library and when not to, ten rules that are easy to get wrong, four complete recipes that the test suite runs, the default values and their bounds.
- Every exported function is described in the type declarations (`index.d.ts`, `browser.d.ts`).
- A value refused before any verification now says the rule: the body (bytes, from 1 to 65,536), an identifier, a lifetime (with the value received and the bounds), the SHA-256 of a file (base64url, 43 characters, not hexadecimal).
- The journal line of an accepted verdict carries the reason the caller receives (`verified_with_fresh_trust`, `artifact_bytes_match_trusted_publisher`, `device_signed_media_bytes`, and the reasons of the planned switch-over) instead of `verified`. A program that filtered accepted journal lines on the reason `verified` in managed mode must use the new words; `status` is unchanged.
- The example `linked-systems` reads the right journal line and prints `true`.
- The Rust port declares the version it really needs, Rust 1.88.
- The installation note says what npm answers on a Node.js older than 24.24, next to the command.

## 0.5.0-rc.0

First release candidate.

- Proof of origin signed with Ed25519 (profile 1), with post-quantum ML-DSA-65 (profile 2), or with both at once (profile 3: the RFC 10073 composite signature, accepted only if both signatures verify; in the reference, managed realms, presence, recovery, artifacts, media and the browser module included, and in the five native ports), with three verdict states: `accepted`, `refused`, `not_established`.
- Two-proof enrollment, quorum-based distributed trust, recovery of a lost device, planned switch-over from Ed25519 to ML-DSA-65 or to composite keys: no half of a composite key may serve twice in a realm, and no identity may return to a weaker profile.
- The local store moves to version 7 when this version first opens it (a new table remembers the halves of composite keys); older versions of the library then refuse to open it.
- Hardware attestation with four profiles: Android Keystore, TPM 2.0, Apple App Attest, FIDO2. Signing by an external component through a callback.
- Presence: local WebAuthn confirmation bound to the exact action and to the enrolled device.
- Signed manifests of artifacts and signed byte chains of media.
- Hash-chained traceability journal with signed checkpoints.
- Operator functions: health check, alerts before expiry, watch of the journal, every verdict reason explained.
- Universal bridge for any language, and native trust core in Python, Java, C#, Go and Rust.

What is not proven yet is listed at the end of [README.md](README.md).
