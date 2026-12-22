**English** · [Français](API.fr.md)

# Reference — every function the library exports

One line for each name exported by `hua-proof` (server, Node.js) and by `hua-proof/browser` (browser), with the guide that explains it. The exact parameters and return types are in `index.d.ts` and `browser.d.ts`, which your editor shows while you type. A test checks that no exported name is missing from this page.

Every verification returns a verdict with one of three states: `accepted`, `refused`, `not_established`. A name ending in `WithProvider` does the same work as the name without it, but the signature is made by an external component (HSM, secure element) through a function you give: the private key never enters the library.

## Identities, keys and storage

| Name | What it does |
| --- | --- |
| `createIdentity` | Creates an Ed25519 key pair for an identifier and a role. |
| `roles` | The four roles: `service`, `installation`, `device`, `agent`. |
| `IdentityStore` | The store that holds who is recognised, the receipts against replay, the clock and the journal. In memory without a path; on disk with a file inside a private folder. See README, "Storage and clock". |
| `createPrivateDirectory` | Creates a folder that only the current account can reach, on every platform. |
| `rawPublicKey` | The 32 raw bytes of an Ed25519 public key, to send it to the other side. Refuses a weak key. |
| `toPublicKey` | The reverse: a public key object from its 32 raw bytes. Refuses a weak key. |
| `keyFingerprint` | The fingerprint (`kid`) that identifies a public key inside proofs. |
| `exportEncryptedKey` | A private key (Ed25519, or the two keys of a profile 3 identity) as an encrypted text file protected by a passphrase of at least 16 bytes. |
| `importEncryptedKey` | Reads an Ed25519 key file written by `exportEncryptedKey`. |
| `createHybridIdentity` | Creates a profile 3 identity for an identifier and a role: an ML-DSA-65 key pair and an Ed25519 key pair, used together. See AGILITY.md, "Profile 3". |
| `exportHybridPublicKey` | The 1,984-byte composite public key (ML-DSA-65, then Ed25519) in base64url, to send it to the other side. |
| `importHybridPublicKey` | The reverse: a composite public key from its base64url text. Refuses a wrong length or a weak Ed25519 half. |
| `hybridFingerprint` | The fingerprint (`kid`) of a composite public key: the SHA-256 of its 1,984 bytes. |
| `importEncryptedHybridKey` | Reads a profile 3 key file written by `exportEncryptedKey`. |

## Proof of origin

| Name | What it does |
| --- | --- |
| `signPacket` | Signs a message for one purpose and one recipient. See README, section 1. |
| `signPacketWithProvider` | The same, signed by an external component. |
| `signHybridPacket` | Signs a message with both keys of a profile 3 identity (RFC 10073 composite signature). A proof is accepted only if both signatures verify. |
| `signHybridPacketWithProvider` | The same, each key kept in an external component (one signs with ML-DSA-65, the other with Ed25519); both results are verified before use. |
| `verifyPacket` | Verifies a proof against the store and the context you expect; accepts it once only. Accepted: the verdict also carries `subject`, `role`, `purpose`, `audience`, `id`, `body`. |

## Enrollment

| Name | What it does |
| --- | --- |
| `approveEnrollment` | An already recognised service approves a candidate's identifier, role and public key. See README, section 2. |
| `proveEnrollment` | The candidate proves it holds its key by signing that exact approval. |
| `enrollFromProofs` | Checks both proofs and enrolls the candidate in one transaction. Accepted: the verdict also carries `identity`. |

## Distributed trust

Explained in [TRUST-MANAGED.md](TRUST-MANAGED.md).

| Name | What it does |
| --- | --- |
| `configureTrustRealm` | Declares a trust domain on a receiver: its authorities and how many must sign. |
| `replaceTrustAuthorities` | Replaces the authorities of a domain; an administrative operation. |
| `createTrustDocument` | Prepares the "who is recognised" state to be signed. |
| `signTrustDocument` | One authority signs that state. |
| `signTrustDocumentWithProvider` | The same, signed by an external component. |
| `makeTrustSnapshot` | Shortcut: prepares the state and has every given authority sign it. |
| `applyTrustSnapshot` | A receiver applies a state signed by enough authorities. Accepted: the verdict also carries `sequence`, `expiresAt`. |
| `refreshTrustFromSource` | Fetches the signed state over HTTPS, then applies it. Accepted: the verdict also carries `sequence`, `expiresAt`. |
| `signManagedPacket` | Signs a message inside a trust domain. |
| `signManagedPacketWithProvider` | The same, signed by an external component. |
| `verifyManagedPacket` | Verifies a message against the current state of the domain. Accepted: the verdict also carries `subject`, `role`, `purpose`, `audience`, `id`, `body`. |

## Recovery of a lost device

Explained in [TRUST-MANAGED.md](TRUST-MANAGED.md).

| Name | What it does |
| --- | --- |
| `createRecoveryProposal` | Proposes to replace the key of a lost device by a new one. Accepted: the verdict also carries `proposal`. |
| `approveManagedRecovery` | One recovery authority approves the proposal. |
| `managedRecoveryChallenge` | What the new device must sign to prove it holds the new key. |
| `proveManagedRecovery` | The new device signs that challenge. |
| `prepareManagedRecoveryTransition` | Checks everything and prepares the new state to be signed. Accepted: the verdict also carries `document`, `recoveryEvidenceDigest`. |
| `completeManagedRecovery` | Checks everything again and applies the replacement in one transaction. Accepted: the verdict also carries `sequence`, `tokens`, `recoveryEvidenceDigest`. |

## Artifacts and media

Explained in [TRUST-MANAGED.md](TRUST-MANAGED.md).

| Name | What it does |
| --- | --- |
| `signArtifactManifest` | Signs the fingerprint of a firmware or an application, with its name and version. |
| `verifyArtifactManifest` | Verifies that the bytes received are the ones its publisher signed. Accepted: the verdict also carries `artifactId`, `version`, `sha256`. |
| `signMediaCommitment` | A device signs one piece of a media stream, chained to the previous one. |
| `verifyMediaCommitment` | Verifies one piece and its place in the chain. Accepted: the verdict also carries `session`, `sequence`, `digest`. |

## Presence of a person

Explained in README, section 4, and in [HARDWARE.md](HARDWARE.md).

| Name | What it does |
| --- | --- |
| `createPresence` | WebAuthn confirmation of a person for one exact action; with the `attestation` option, the FIDO2 hardware profile. |
| `signDeviceBinding` | The device proof that goes with a confirmation, signed with the device's own key. |
| `createAndroidPresence` | The same confirmation with a key held by the Android secure chip. See [HARDWARE-ANDROID.md](HARDWARE-ANDROID.md). |
| `createGoogleAndroidRevocationSource` | The source that fetches Google's list of revoked Android attestation certificates, to give to the Android policy. |
| `createTpmPresence` | The same confirmation with a key held by a TPM 2.0. |
| `createAppleAttestPresence` | The same confirmation with a key held by an Apple Secure Enclave (App Attest). |
| `androidPolicy` | Turns an Android policy into the common form accepted by `createHardwarePresence`. |
| `tpmPolicy` | The same for a TPM 2.0 policy. |
| `appleAttestPolicy` | The same for an Apple App Attest policy. |
| `createHardwarePresence` | The confirmation built from one of those three common forms; `createAndroidPresence`, `createTpmPresence` and `createAppleAttestPresence` do the same in one call. |

## Post-quantum switch-over

Explained in [AGILITY.md](AGILITY.md). Here "migration" means the planned move of a trust domain from Ed25519 to ML-DSA-65.

| Name | What it does |
| --- | --- |
| `createMigrationIdentity` | Creates an ML-DSA-65 key pair for an identifier and a role. |
| `exportMigrationPublicKey` | An ML-DSA-65 public key as text, to send it to the other side. |
| `importMigrationPublicKey` | The reverse; refuses any non-canonical encoding. |
| `preprovisionMigrationAuthorities` | Pins the future ML-DSA-65 authorities on a receiver, before any plan. |
| `createProfileMigration` | Prepares the switch-over plan: every identity with its new key, and the date. Accepted: the verdict also carries `document`, `cutover`. |
| `approveLegacyProfileMigration` | A current (Ed25519) authority approves the plan. |
| `approveLegacyProfileMigrationWithProvider` | The same, signed by an external component. |
| `approveNewProfileMigration` | A future (ML-DSA-65) authority approves the plan. |
| `approveNewProfileMigrationWithProvider` | The same, signed by an external component. |
| `proveProfileMigration` | An identity proves it holds its new key. |
| `proveProfileMigrationWithProvider` | The same, signed by an external component. |
| `commitProfileMigration` | A receiver checks all approvals and proofs and commits the plan. Accepted: the verdict also carries `cutover`, `sequence`. |
| `replaceMigratedAuthorities` | Replaces the ML-DSA-65 authorities after the switch-over; an administrative operation. |
| `createNewProfileTrustDocument` | Prepares the "who is recognised" state after the switch-over. |
| `signNewProfileTrustDocument` | One new authority (ML-DSA-65 or composite) signs that state. |
| `signNewProfileTrustDocumentWithProvider` | The same, signed by an external component. |
| `applyNewProfileTrustDocument` | A receiver applies that signed state. Accepted: the verdict also carries `sequence`. |
| `refreshNewProfileTrustFromSource` | Fetches that signed state over HTTPS, then applies it. Accepted: the verdict also carries `sequence`. |
| `signMigratedPacket` | Signs a message with the new key inside the domain: ML-DSA-65 (profile 2) or composite (profile 3), as the key decides. |
| `signMigratedPacketWithProvider` | The same, signed by an external component. |
| `verifyAgilePacket` | Verifies a message with the profile that the plan and the time require, never the one the sender announces. Accepted: the verdict also carries `subject`, `role`, `purpose`, `audience`, `id`, `body`. |
| `signMigratedDeviceBinding` | The device proof of a confirmation, signed with the new key. |
| `signMigratedDeviceBindingWithProvider` | The same, signed by an external component. |
| `createMigrationSuspension` | Prepares the emergency stop of a committed switch-over. Accepted: the verdict also carries `document`. |
| `approveMigrationSuspension` | One authority approves the emergency stop. |
| `applyMigrationSuspension` | A receiver applies the emergency stop. |
| `createMigratedRecoveryProposal` | After the switch-over: proposes to replace the key of a lost device. Accepted: the verdict also carries `proposal`. |
| `approveMigratedRecovery` | One recovery authority approves the proposal. |
| `approveMigratedRecoveryWithProvider` | The same, signed by an external component. |
| `proveMigratedRecovery` | The new device proves it holds the new key. |
| `proveMigratedRecoveryWithProvider` | The same, signed by an external component. |
| `prepareMigratedRecoveryTransition` | Checks everything and prepares the new state to be signed. Accepted: the verdict also carries `document`, `recoveryEvidenceDigest`. |
| `completeMigratedRecovery` | Checks everything again and applies the replacement in one transaction. Accepted: the verdict also carries `sequence`, `recoveryEvidenceDigest`. |

## Traceability journal

Explained in [JOURNAL.md](JOURNAL.md).

| Name | What it does |
| --- | --- |
| `journalOf` | The journal of a store, for a caller that cannot read a property (the bridge). From JavaScript, `store.journal` is the same object. |
| `verifyJournalExport` | Verifies an exported journal, alone or against a signed checkpoint: intact, broken or not evaluated. |
| `readCheckpoint` | Reads a signed checkpoint, without verifying its signature. |

## For the operator

Explained in [OPERATIONS.md](OPERATIONS.md).

| Name | What it does |
| --- | --- |
| `checkHealth` | Says whether an installation is sound. It only reads. |
| `HEALTH_REASONS` | The reasons that only the health check gives. |
| `upcomingExpirations` | What stops working inside a delay (30 days by default), soonest first. |
| `EXPIRATION_REASONS` | The reasons that only the expiry alerts give. |
| `watchJournal` | Reads the journal and tells the signs of an attack. It signals, it never blocks. |
| `WATCH_REASONS` | The reasons that only the watch gives. |
| `checkConfiguration` | Says whether the settings are fit for production. It only reads. |
| `assertConfiguration` | The same control as a gate at start-up: it throws when a setting is to correct. |
| `CONFIGURATION_REASONS` | The reasons that only the configuration control gives. |
| `ALLOWABLE_REASONS` | The findings of the configuration control that an operator may accept on purpose. |
| `explainReason` | What a verdict reason means and what to do, in English or French. |
| `REASONS` | Every reason a verdict of the library can carry. |

## Browser module

Imported from `hua-proof/browser`. Explained in README, sections 2 and 4.

| Name | What it does |
| --- | --- |
| `openBrowserIdentityVault` | Opens the vault that keeps the browser's keys (IndexedDB); `create` makes an identity whose private keys cannot be exported (with `profile:3`, two keys: ML-DSA-65 and Ed25519), `get` finds it again. |
| `createBrowserIdentity` | Creates such an identity without keeping it: it is lost when the page closes. |
| `browserPublicKey` | The public key of a browser identity as text, to send it to the server. |
| `signBrowserPacket` | Signs a message in the browser. |
| `signBrowserManagedPacket` | Signs a message inside a trust domain, in the browser. |
| `proveBrowserEnrollment` | The candidate's proof of enrollment, in the browser. |
| `startBrowserRegistration` | Asks the device to create a WebAuthn credential. |
| `startBrowserVerification` | Asks the device to confirm an action with WebAuthn. |
| `signBrowserDeviceBinding` | The device proof that goes with a confirmation, in the browser. |
| `proveBrowserManagedRecovery` | The new device's proof during a recovery, in the browser. |
