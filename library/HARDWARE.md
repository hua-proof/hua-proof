**English** · [Français](HARDWARE.fr.md)

# Hardware-bound identity — release candidate 0.5.0-rc.1

The library's core is universal: Ed25519 and ML-DSA-65 proofs, quorum trust, recovery and the post-quantum switch-over run on any system, in JavaScript and natively in Python, Java, C#, Go and Rust. This document covers the optional layer that proves **where a key lives**: in a secure component that cannot export it. Four attestation profiles exist, one per hardware family. Each is a strict path of its own; none ever falls back to another, nor to plain WebAuthn.

| Profile | Devices | Entry point | Result label | What it proves on every use |
| --- | --- | --- | --- | --- |
| Android Keystore | Android phones and tablets (TEE or StrongBox) | `createAndroidPresence` | `android-hardware-auth-per-use` | key in the TEE/StrongBox, strong biometric for this very operation, verified boot, expected app |
| TPM 2.0 | PCs, servers, Linux or Windows machines | `createTpmPresence` | `tpm-policy-per-use` | key created inside the TPM, non-exportable, usable only through the operator's policy (e.g. a PIN checked by the TPM, with lockout) |
| Apple App Attest | iPhone, iPad, Mac with Secure Enclave | `createAppleAttestPresence` | `apple-app-attest-per-use` | key in the Secure Enclave, genuine instance of the expected app, counter strictly increasing |
| FIDO2 attestation | security keys (USB, NFC, BLE), Windows Hello | `createPresence` with `attestation` | `webauthn-attested-user-verification` | credential from an authenticator model certified by a pinned manufacturer root, user verification |

## Rules shared by every profile

- **Chain to a pinned root.** The attestation certificates must chain to a root provisioned by the operator (at most eight, self-signed authorities). The chain is checked twice: by Node (issuer, signature, validity of every certificate at decision time, only the leaf may be a non-authority) and independently by OpenSSL in strict mode. A manufacturer that issues device certificates without Authority Key Identifier (Android Keystore, Apple App Attest and YubiKey security keys do) is handled for **the leaf only**: the authorities above it are still verified in strict mode on their own, and the library itself requires of every one of them, the pinned root included, what strict mode requires of an authority (authority flag, subject key identifier, key usage allowing certificate signing). For FIDO2 `packed` attestation only, such a leaf may be issued by the pinned root itself, with no authority in between, as genuine security keys are. Each tolerance is proven on a genuine sample of the manufacturer (`test/vectors-real`).
- **OpenSSL by its absolute path.** OpenSSL is never started by its bare name, which a planted executable in the current directory could answer. Each policy takes `opensslPath`, the absolute path of the executable; without it, the first `openssl` found in the absolute directories of `PATH` is used, the current directory excluded, and the policy refuses to be built if none is found. In production, set `opensslPath`. At most eight OpenSSL processes run at a time; further checks wait, and beyond 256 waiting checks an attestation is refused.
- **Fresh challenge.** Each registration is bound to a fresh server challenge derived from the session payload (account, device, device key, ticket); a registration also signs that payload with the attested key.
- **Fresh revocation status.** `getRevocationStatus()` must return a status at most one day fresh, still valid at decision time, that lists none of the chain's serials. `entries` is a plain object whose keys are the revoked serial numbers in **lowercase hexadecimal without leading zeros** (`"3ea"`, not `"03EA"` as OpenSSL prints it). A list in any other shape (capitals, a leading zero, a `Map`) would silently revoke nothing: the whole status is refused. A missing or stale status never yields a positive result. The status is checked again before every action.
- **Independent approval.** `authorizeRegistration` (hardware profiles) must confirm, from the integration's own enrollment decision, the account, device, key digest and ticket. Never `() => true` in production.
- **Bound to the enrolled device.** Every result also requires the proof of the already enrolled device identity (`deviceProof`), and the action bytes are bound to the ticket; a ticket is consumed once. The device proof is judged first: a submission without a valid one is refused before the response or the certificate chain is examined, so only an enrolled device can make the server spend that work. One account on one device keeps at most four pending tickets (a fifth replaces the oldest), so a single device cannot exhaust the capacity shared by all.
- **How long a key is trusted.** The whole chain is valid at registration. Afterwards: Android until the pinned root or the key's own certificate expires (remotely provisioned intermediates live a few weeks by design); Apple until Apple's authorities expire (the device certificate lives three days by design); TPM and FIDO2 until the earliest certificate of the chain expires. In every case the fresh revocation status is required.

## TPM 2.0

**Server.** `createTpmPresence(store, {rpID, origin, audience, tpm: {roots, authPolicy, manufacturers?, getRevocationStatus, authorizeRegistration}})`.

- `roots`: the attestation CA roots that certify AIKs (the operator's own CA, or a manufacturer or cloud attestation CA).
- `authPolicy`: the SHA-256 policy digest the key must carry, in hex. The reference policy is `PolicyAuthValue + PolicyCommandCode(TPM2_Sign)`: the key signs only with its PIN, checked by the TPM, whose dictionary-attack lockout limits guesses. `native/tpm/hua_proof_tpm.py policy` computes it on the TPM itself.
- `manufacturers`: optional allowed TPM vendors as in the AIK certificate (e.g. `id:414D4400`).

**What is checked.** AIK certificate (version 3, empty subject, critical TCG alternative name with manufacturer, model and version, AIK extended key usage, not a CA); AIK signature over `TPMS_ATTEST` (RSASSA-SHA256 with at least 2048 bits, or ECDSA P-256); `TPM_GENERATED` magic, `TPM_ST_ATTEST_CERTIFY`, `extraData` equal to the challenge; certified name equal to `SHA-256(pubArea)`; key P-256 with `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `sign`, and without `userWithAuth`, `noDA`, `restricted`, `decrypt`; `authPolicy` equal to the pinned digest. `adminWithPolicy` is neither required nor forbidden: certification needs the ADMIN role, and on a real TPM requiring it made certification impossible.

**Device.** `native/tpm/provision-aik.sh` creates the EK and the AIK and answers the attestation CA's credential challenge (only the TPM holding both keys recovers the secret). `native/tpm/hua_proof_tpm.py` (tpm2-pytss) creates the key, certifies it with `TPM2_Certify` over the challenge and signs each action through the policy session. The command-line `tpm2_certify` of tpm2-tools 5.7 cannot pass a challenge, hence the Python client.

**Real bench.** `npm run bench:tpm` runs the whole profile against a complete software TPM 2.0 (swtpm/libtpms) in Docker: credential activation, AIK certificate, registration, action signed with the right PIN accepted, wrong PIN refused by the TPM, replay refused, a key of the same TPM usable without the policy refused.

**What a TPM does not prove.** Who typed the PIN, or any biometric. Windows Hello's own TPM attestation goes through the FIDO2 profile (`tpm` format).

## Apple App Attest

**Server.** `createAppleAttestPresence(store, {rpID, origin, audience, apple: {roots, teamId, bundleId, environment?, getRevocationStatus, authorizeRegistration}})`.

- `roots`: Apple App Attestation Root CA, obtained from Apple (SHA-256 fingerprint `1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32`).
- `environment`: `production` by default; `development` keys are accepted only by a development policy.

**What is checked.** Format `apple-appattest`, CBOR decoded strictly (one item, canonical, nothing after it); chain to the pinned root; nonce extension equal to `SHA-256(authData ‖ SHA-256(payload))`; `keyId` equal to `SHA-256` of the public key point; App ID hash (`teamId.bundleId`); environment AAGUID; counter zero; credential id equal to `keyId`; COSE key equal to the certificate key; then an assertion over the payload. Every action is an assertion whose counter strictly increases.

**Device.** `native/apple/AppAttestIdentity.swift` (DeviceCheck, CryptoKit) returns exactly the expected response. It is **not compiled in this repository**: that needs a Mac with Xcode, and App Attest needs a real device (the Simulator is not supported).

**Proof on genuine data.** `test/real-attestation.test.mjs`, in the source repository, verifies a genuine Apple attestation (public sample): accepted only for its app, its challenge, its environment and while its chain was valid.

**What App Attest does not prove.** That a person was present, or any biometric. It proves a genuine instance of the expected app on genuine Apple hardware holds a non-exportable key.

## FIDO2 attestation (security keys, Windows Hello)

**Server.** `createPresence(store, {rpID, origin, audience, attestation: {roots, formats?, aaguids?, authenticatorAttachment?, getRevocationStatus}})`. Registration options then ask for `direct` attestation.

- `formats`: `packed` by default; `tpm` (Windows Hello) on request. `none`, self attestation, `fido-u2f`, `android-key`, `apple` and `android-safetynet` are refused by this profile.
- `aaguids`: optional list of allowed authenticator models.
- `authenticatorAttachment`: `platform` by default, `cross-platform` for roaming security keys.

**What is checked.** The WebAuthn ceremony and the attestation signature by the WebAuthn library; then by this library: format allowed, a certificate chain present (no self attestation) that ends at a pinned root (Node and OpenSSL), AAGUID allowed, fresh revocation status at registration and before every action, credential bound to one device and not backed up, user verified. A credential registered without attestation never satisfies a verifier that requires it.

## Physical acceptance tests before publication

These tests are not marked as passed. They need the devices named below.

| Profile | Equipment | Test | Expected |
| --- | --- | --- | --- |
| Android | two phones, one with StrongBox, app signed with an allowed certificate | the table of HARDWARE-ANDROID.md | as described there |
| TPM 2.0 | a Linux machine with a hardware TPM (`/dev/tpmrm0`) and an attestation CA | `provision-aik.sh`, then `hua_proof_tpm.py register` and `sign` with `HUA_PROOF_TPM_TCTI=device:/dev/tpmrm0` | same verdicts as the software TPM bench; lockout after repeated wrong PINs |
| Apple | a Mac with Xcode, an iPhone, the app's team ID and bundle ID | `AppAttestIdentity.register` then `sign` | accepted under the production policy; refused under another bundle ID; counter grows |
| FIDO2 | a security key with full attestation and its manufacturer root | registration with `authenticatorAttachment: 'cross-platform'` | accepted with its AAGUID; refused when its root is not pinned |
| Windows Hello | a Windows PC with TPM and Microsoft's TPM attestation roots | registration with `formats: ['tpm']`, platform attachment | accepted; refused under `formats: ['packed']` |
