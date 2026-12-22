**English** · [Français](CHANGELOG.fr.md)

# Changelog

Every released version is listed here, the most recent first, with what changes for those who use the library. Version numbers follow semantic versioning: before 1.0.0, a new minor version may change the interface.

## 0.5.0-rc.0

First release candidate. It is not published on the npm registry yet.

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
