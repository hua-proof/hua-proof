**English** · [Français](HARDWARE-ANDROID.fr.md)

# Hardware-bound proof (Android) — release candidate 0.5.0-rc.2

WebAuthn presence binds an account, a logical installation key and a local verification; it does not prove that the key is stored in hardware. `createAndroidPresence` is a strict and separate path that establishes it. The existing WebAuthn methods do not show the Android hardware level. There is no automatic fallback. This document details the Android profile; the TPM 2.0, Apple App Attest and FIDO2 profiles, and the rules shared by all four, are in HARDWARE.md.

## Guarantees checked on the server

- A P-256 signing key created by Android Keystore (TEE or StrongBox depending on the policy), with a strong biometric for every operation and no reusable authentication window. The attestation extension must also show a verified boot, a locked bootloader, a minimum Android patch level, and the expected application name and certificate digest.
- The X.509 chain must end at an attestation root provisioned by the operator. The server checks every signature, then the path with OpenSSL in strict mode. Android Keystore issues the key certificate without Authority Key Identifier: this is tolerated for that certificate only, and the authorities above it are still verified in strict mode on their own. The server refuses an injected, unpinned, expired or revoked chain. An expired or unavailable revocation list never allows a positive proof. The cache is used only within its freshness window.
- How long the key is trusted: the whole chain is valid at registration; afterwards the key stays valid until the pinned root or its own certificate expires. Remotely provisioned intermediates live only a few weeks by design: making the key expire with them would lose every phone within weeks. The fresh revocation status is still required before every action.
- The attestation is bound to a fresh challenge; the request must also be signed with the attested key, and possession of the already enrolled installation identity must be proven. An independent approval, provided by the integration, is mandatory at registration. A registration must not be authorised from a mere password, nor from the sole key of the device being replaced.
- An operation is bound to the identity, the installation, the exact action, the challenge, the audience and the hardware policy. The server consumes the request once only and checks the installation state again within the SQLite transaction. With a managed trust space, a revocation takes effect once the signed update is received, not instantly for every verifier.
- The result establishes an operation made with a key on the enrolled device and a local authentication. It proves neither the truth of a media item, nor civil identity, nor that the person saw and confirmed the exact text on a protected screen. The API does not prevent a takeover of the system. No biometric template is transmitted.

## Integration

Server prerequisites: Node 24.24+, OpenSSL 3 with a controlled executable path (option `opensslPath` of the policy, see HARDWARE.md), protected persistent SQLite, X.509 and a trusted clock. On Android: SDK 30+, permission `android.permission.USE_BIOMETRIC`, strong biometric authentication configured. The profile requires one key per installation, created locally, not imported. The Kotlin module `native/android/HardwareIdentity.kt` covers key generation and signing; it is not an application. It has not been compiled yet: compiling requires accepting the Android SDK licence, which only the owner can do. `native/android/build-kotlin.ps1` chains that acceptance (interactive), the installation of the Android 35 platform and the compilation. This profile does not accept external FIDO keys, iOS providers or emulators as proof; iOS has its own profile (Apple App Attest, see HARDWARE.md).

1. Provision out of band the allowed root certificates (official Android roots, never extracted without validating the received chain), the application identity and the policies. This candidate rejects expired certificates everywhere: no exception regime for old roots. Test the rotation and renewal of attestations before any production.
2. Call `createAndroidPresence` with an audience and a policy of the integration's own. For Google, `getRevocationStatus: createGoogleAndroidRevocationSource()` queries the official endpoint over HTTPS. The third-party endpoint is queried from the server; no serial number and no user data is sent to the revocation endpoint.
3. Protect the registration and verification methods with authenticated, rate-limited application routes. `authorizeRegistration` must validate an independent, short-lived approval for the account, the device, its key and the exact challenge, never `true` by default. The server chooses the account and the action; the client does not choose them on behalf of a third party. Any recovery must involve an independent authority or an already recognised device.
4. `beginRegistration` returns, on one side, `attestationChallenge`, to pass as is (base64url-decoded) to the Keystore, and on the other side `hardwarePayload`, to sign. The client returns `response: {certificates, signature}` plus the usual `deviceProof`. Handle a failed registration before creating a new alias. The server returns `credentialId`; keep only the identifiers needed, not the whole chain in the logs.
5. `beginVerification` takes a byte array of canonical intent (recipient, action type, session identifier and channel binding in the case of a call). The client shows the intent, asks for a local biometric with `BiometricPrompt.CryptoObject`, signs the `hardwarePayload`, then submits `{credentialId, signature}` and the new installation proof. Show the hardware badge only for `verification === 'android-hardware-auth-per-use'`. No badge from a software key or from a plain `createPresence` answer.

## Blocking physical acceptance test before publication

These tests are not marked as passed. In a private test bench, on two compatible Android devices, at least one of them with StrongBox, with the application signed by an allowed certificate:

| Test | Expected |
| --- | --- |
| Clean install, then an action on A | Consistent attestation, and a first success only after local authentication |
| Session started on A, request submitted by B | No hardware badge on B before an independent enrollment |
| Request on A without a successful biometric, even with the screen unlocked | No valid signature, and a refusal on the server |
| Cancelling, or enrolling a new biometric | No success with the operation in progress; check the invalidation and the replacement enrollment |
| Restoring a backup on B | The old hardware key does not follow; the server does not validate B as A |
| Device replaced and revoked after synchronisation | A loses the badge; B gets it only after an independent approval |
| Revocation list unavailable after expiry | No hardware badge |
| TEE device, then a strict StrongBox policy | Accepted under a TEE policy if the rest is valid; refused under a StrongBox policy |
| Server without a trust update | No success once the state has expired; measure the convergence delay |

The software tests run the real cryptography with **synthetic** fixture certificates and a test clock and configuration; a genuine Android Keystore chain from a Pixel phone is also verified (`test/real-attestation.test.mjs`, in the source repository). They do not attest the behaviour of a phone, of its backup or of a biometric. The Kotlin module is compiled against the Android 35 platform and read by a security analysis in a public workflow (`kotlin-reading.yml`, in the source repository). The Android threshold, the compatibility between models and the Kotlin module on a phone still need acceptance testing. The protection of an enterprise issuer key by an HSM and the hardware confirmation of the exact text remain separate profiles to build and validate.

Sources: [Android Key Attestation](https://developer.android.com/privacy-and-security/security-key-attestation), [AOSP schema](https://source.android.com/docs/security/features/keystore/attestation), [Android Keystore](https://developer.android.com/privacy-and-security/keystore).
