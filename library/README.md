**English** · [Français](README.fr.md)

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo/hua-proof-logo-dark.svg">
    <img src="assets/logo/hua-proof-logo.svg" alt="HUA Proof" width="340">
  </picture>
</p>

# HUA Proof — verifiable identity library — release candidate 0.5.0-rc.2

A library for **any system that must know who it is talking to**. Two linked systems verify each other: a control centre and a machine, a server and a phone, an application and a sensor, a service and an agent. Each keeps its own key, preferably inside a physical object: the secure chip of an Android phone, a computer's TPM, an Apple device's Secure Enclave, a FIDO2 security key, a hardware security module (HSM). Neither takes a message at its word. Each checks who signed it, for whom, for what purpose and when, against the configuration it holds itself.

It is a library, not a service: nothing to start, no account, no central server. It does not depend on any other product. It was created by Richard Kaboré and is licensed under the Apache License 2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)): anyone may use it, including commercially.

## What the library guarantees

Every verification returns one of **three states**, which never blend:

- `accepted`: proven. The right key, approved, signed exactly these bytes for this context, within the allowed window, once.
- `refused`: proven false. Wrong signature, wrong recipient, replay, old state, and so on.
- `not_established`: unknown. A signer never approved, a stale trust state, and so on. The unknown is never presented as a success or as a falsehood.

The building blocks, all tested:

| Block | What it brings |
| --- | --- |
| Proof of origin | Packet signed with Ed25519 (profile 1), with post-quantum ML-DSA-65 (profile 2), or with both at once (profile 3, RFC 10073 composite signature: accepted only if both signatures verify), bound to subject, role, purpose, recipient and time; accepted once only. |
| Enrollment | A new device gets in only with two proofs: the approval of an already recognised service and the proof that it holds its key. |
| Distributed trust | Authorities publish the "who is recognised" state by quorum (at least two independent signatures); revocation, permanent closure, refusal of rollbacks. |
| Linked systems | Commands, acknowledgements and firmware signed and verified in both directions, against the current trust state. |
| Physical objects | Hardware attestation with four profiles: Android Keystore, TPM 2.0, Apple App Attest, FIDO2 (security keys, Windows Hello). Signing by an external component (HSM, secure element) through a callback, without the private key ever entering the library. |
| Presence | Local WebAuthn confirmation bound to the exact action and to the enrolled device. |
| Recovery | Replacement of a lost device by a separate recovery quorum, with proof of possession of the new key; the old key never takes part. Available before and after the post-quantum switch-over. |
| Post-quantum switch-over | Planned move from Ed25519 to ML-DSA-65 without changing identities, with no way back to the old profile, and with an emergency stop. |
| Provenance | Signed manifests of artifacts (firmware, application) and signed byte chains of media from a device. |
| Traceability | A hash-chained journal of every verdict: who spoke to whom, for what, when, with which result, without ever storing the content. Signed checkpoints let a third party verify it, with three states: intact, broken, not evaluated. |

## Install in your project

What you need: Node.js 24.24 or newer. Nothing else: the database (SQLite) is the one built into Node.js.

Install it from the npm registry:

```bash
npm install hua-proof
```

Five things to know before the first run:

- **ES modules only.** Your files use `import` (set `"type": "module"` in your `package.json`, or name them `.mjs`). From a CommonJS file, `require('hua-proof')` fails; write `await import('hua-proof')` instead.
- **A warning at start-up may appear.** Node.js 24.24.0 prints none. Another version may print `ExperimentalWarning: SQLite is an experimental feature`: it still gives that label to the built-in SQLite. Nothing is wrong; `node --no-warnings` hides it.
- **An older Node.js is refused.** With Node.js older than 24.24, `npm install hua-proof` stops with `No matching version found for hua-proof@*` (`ETARGET`): while every published version is a release candidate, npm finds none that it may install on that Node.js. Asked for by its exact version, the package installs with a warning (`EBADENGINE`); the library then refuses to load and says which version it needs, instead of working by halves. Update Node.js first.
- **TypeScript.** The types come with the package (`index.d.ts`, `browser.d.ts`). Your project also needs the Node.js types: `npm install --save-dev @types/node`, and `"types": ["node"]` in the `compilerOptions` of your `tsconfig.json` (recent versions of TypeScript no longer load them by themselves).
- **Browser.** With a bundler, import `hua-proof/browser`. Without one, serve the file `node_modules/hua-proof/src/browser.mjs` as it is: it imports nothing.

To check the installation, copy the example of section 1 below into a file and run it: it prints `move:station-3`. Four complete examples come with the package:

```bash
node node_modules/hua-proof/examples/getting-started.mjs    # enrollment and a verified message
node node_modules/hua-proof/examples/tampering.mjs          # a damaged, a replayed and a forged command, each with its verdict
node node_modules/hua-proof/examples/linked-systems.mjs     # control centre and machine: command, ack, firmware, revocation
node node_modules/hua-proof/examples/migration.mjs          # switch-over from Ed25519 to ML-DSA-65
```

## Work from the source repository

To run the tests or change the library, in the folder `library` of the source repository:

```bash
npm ci --ignore-scripts
npm test                          # every test, including document parity and the Python bridge client
npm run check:types
npm run check:advisories          # asks the public OSV database about every pinned dependency, ports included
npm run check:updates             # every pinned dependency, the oldest Node.js accepted and the Go version must be the newest published
npm run check:mutation            # every hardware, journal and composite-key check is disabled in turn and must make a test fail
npm run check:browser             # the browser module in a real browser, profiles 1 and 3: open the address it prints
npm run bench:tpm                 # the TPM 2.0 profile against a real software TPM (needs Docker)
npm run example                   # getting started: enrollment and a verified message
npm run example:linked-systems    # control centre and machine: command, ack, firmware, revocation
npm run example:migration         # switch-over from Ed25519 to ML-DSA-65
```

The exact results of this version, with the number of tests, are in [verification-results.md](verification-results.md). To produce that report again, run `node tools/make-verification-results.mjs`. It also runs three independent readers written in Python (`tools/verify-*.py`), which need Python 3.11 or newer with the package `cryptography` 51.0.1 (the versions pinned in `../ports/python/requirements.txt`): set the environment variable `HUA_PROOF_PYTHON` to the path of that interpreter when the default `python` does not have it. The TPM bench needs Docker.

## Six languages, and all the others through the bridge

The library must be usable from any system. It therefore exists in three forms, each proven by a test that runs, not by a promise:

1. **Complete reference in JavaScript/TypeScript** (this folder): every block above, typed (`index.d.ts`).
2. **Native core in Python, Java, C#, Go and Rust** (folder `ports` of the source repository, each with its own installation guide): Ed25519, ML-DSA-65 and two-signature (profile 3) proofs, replay, clock, quorum-based distributed trust, refusal of weak keys. Each port replays the 91 cases of `vectors/conformance-v1.json`, whose verdicts were produced by the reference. The reference then verifies what the port signed (`npm run conformance`). The common contract is in [ports/CONTRACT.md](https://github.com/hua-proof/hua-proof/blob/main/ports/CONTRACT.md), in the source repository.
3. **Universal bridge** (`bin/bridge.mjs`, command `hua-proof-bridge`): any language that can start a process and exchange JSON lines reaches **the whole** library, including hardware attestation, presence, recovery and the switch-over. Private keys never leave the bridge process. See [BRIDGE.md](BRIDGE.md); a ready-to-use Python client is in the folder `ports/bridge/python` of the source repository.

## 1. Verify the origin of a message

The sending system creates its key pair and keeps the private half. The receiving system registers the public key **through a channel independent** of the message, then checks the subject, role, purpose and recipient it expects itself:

```js
import { IdentityStore, createIdentity, signPacket, verifyPacket } from 'hua-proof';
const sender = createIdentity({ id: 'control-centre', role: 'service' });
const receiver = new IdentityStore();      // in memory; see "Storage" to persist
receiver.enroll({ id: sender.id, role: sender.role, publicKey: sender.publicKey });
const delivery = { purpose: 'command', audience: 'machine-17' };
const token = signPacket(sender, { ...delivery, body: Buffer.from('move:station-3') });
const verdict = verifyPacket(receiver, token, { ...delivery, subject: sender.id, role: 'service' });
if (verdict.status === 'accepted') console.log(verdict.body.toString('utf8'));
receiver.close();
```

No prior challenge is needed: the receipt is kept until expiry and a proof is accepted once only. A valid signature is **not** an authorisation: the system decides itself whether to act. The proof does not encrypt the message.

## 2. Enroll a distinct identity

Each service, installation, device or agent creates its own key: `createIdentity` under Node; `openBrowserIdentityVault().create()` in a browser (a non-exportable Ed25519 key in IndexedDB, or with `{profile:3}` two non-exportable keys, ML-DSA-65 and Ed25519, where the WebCrypto of the browser implements ML-DSA-65; non-exportable does not mean hardware-backed). Enrollment goes either through a trusted administrator or through two proofs:

1. an already approved service (provisioned with `allowEnrollment: true`) signs the candidate's identifier, role and public key with `approveEnrollment`;
2. the candidate proves it holds its key by signing the digest of that exact approval (`proveEnrollment` or `proveBrowserEnrollment`);
3. `enrollFromProofs` checks both and consumes them in the same transaction as the enrollment.

Each role is partitioned: an application key never signs as a service. `store.rotate` and `store.revoke` are **administrative** operations, never public entry points; revoking an issuer also revokes the identities it enrolled.

## 3. Link two systems through distributed trust

For several receivers, use the **managed mode** ([TRUST-MANAGED.md](TRUST-MANAGED.md)): at least two independent authorities sign the "who is recognised" state; each system applies it with `applyTrustSnapshot` (or fetches it over HTTPS with `refreshTrustFromSource`), then verifies with `verifyManagedPacket`. Removing a machine from the state makes every system refuse it as soon as it receives the next state. The example `examples/linked-systems.mjs` shows the whole flow: a command from the centre verified by the machine, an acknowledgement bound to the command digest and signed inside the machine's component, firmware verified, revocation by quorum.

## 4. Confirm a person for one precise action

`createPresence(store,{rpID,origin,audience})` on the server, and the functions of the browser module on the device. The host authenticates the account, authorises the device and builds the action bytes itself.

- **Registration**: `beginRegistration({account,device})`; the browser calls `startBrowserRegistration(req.options)` and `signBrowserDeviceBinding(identity,req)`; the host finishes with `finishRegistration`. A credential declared as synchronisable is refused by this device-bound profile.
- **Confirmation**: `beginVerification({account,device,action})`, then `startBrowserVerification` and a new device proof; the host finishes with `finishVerification`, passing the original action bytes again. Carry out the action only after `accepted`, idempotently.

Without confirmation, the interface says **"presence not verified"**, never "deepfake". WebAuthn may use a face, a fingerprint or a PIN: this profile does not claim to know which. The library neither captures nor compares any face or voice.

## 5. Anchor the identity in a physical object

Four attestation profiles prove that a key lives in a secure component that cannot export it. Each is a strict path of its own, with no fallback. See [HARDWARE.md](HARDWARE.md).

- **Android**: `createAndroidPresence`, a key in the TEE or StrongBox, a strong biometric for every operation, verified boot, the expected application. See [HARDWARE-ANDROID.md](HARDWARE-ANDROID.md).
- **TPM 2.0** (PCs, servers): `createTpmPresence`, a key created inside the TPM, usable only through the operator's policy (for example a PIN checked by the TPM, with lockout).
- **Apple App Attest** (iPhone, iPad, Mac): `createAppleAttestPresence`, a key in the Secure Enclave, a genuine instance of the expected application, a counter that strictly increases.
- **FIDO2** (security keys, Windows Hello): `createPresence` with the `attestation` option, an authenticator model certified by a pinned manufacturer root.
- **External component** (HSM, secure element, card): the `…WithProvider` variants receive the bytes to sign and keep only the verified signature; the private key stays in the object.

## Storage and clock

`new IdentityStore()` works in memory. To persist, pass a file inside a **private folder**. The library refuses a folder that other accounts can reach: under Unix, the current owner and no rights for group or others; under Windows, an access list limited to the user, the system and the administrators. It refuses to persist on a platform where it cannot check this. `createPrivateDirectory(path)` creates such a folder on every platform:

```js
import { IdentityStore, createPrivateDirectory } from 'hua-proof';
import { join } from 'node:path';
const folder = createPrivateDirectory(join(process.cwd(), 'private-data'));
const store = new IdentityStore(join(folder, 'identities.sqlite'));   // kept on disk from now on
console.log('stored in', folder);
store.close();
```

The decision time never goes back: a step back of at most 30 seconds is evaluated at the last time seen; a larger one is an error.

## Documents

- [AGENTS.md](AGENTS.md): the page to read first for an AI agent or a coding assistant: when to use the library, the rules that are easy to get wrong, four complete recipes.
- [API.md](API.md): every exported function in one line, with the guide that explains it.
- [SECURITY.md](SECURITY.md): guarantees, trust boundaries, operating checklist.
- [FORMAT.md](FORMAT.md): exact format of the proofs, for an independent implementation.
- [TRUST-MANAGED.md](TRUST-MANAGED.md): distributed trust, recovery, artifacts and media.
- [AGILITY.md](AGILITY.md): post-quantum switch-over, recovery and distribution after the switch-over.
- [HARDWARE.md](HARDWARE.md): the four hardware attestation profiles and their physical acceptance tests.
- [HARDWARE-ANDROID.md](HARDWARE-ANDROID.md): the Android profile in detail and its acceptance test on phones.
- [BRIDGE.md](BRIDGE.md): universal bridge for any language.
- [DEPLOYMENT-GATES.md](DEPLOYMENT-GATES.md): conditions before going to production.
- [JOURNAL.md](JOURNAL.md): traceability journal, its three states, its limits and its exact format.
- [OPERATIONS.md](OPERATIONS.md): health check of an installation, alerts before expiry, watch of the journal, start-up control, and every verdict reason explained with what to do.
- [verification-results.md](verification-results.md): verification results of this version.
- [ports/CONTRACT.md](https://github.com/hua-proof/hua-proof/blob/main/ports/CONTRACT.md), in the source repository: common contract of the native implementations.

## What is not proven yet

The tests run the real cryptography. The hardware profiles are also checked on genuine data: a real software TPM 2.0 (`npm run bench:tpm`), a genuine Apple App Attest attestation and a genuine Android Keystore chain from a Pixel phone. Still to be done, because each needs equipment that this machine does not have:

- the acceptance test on two Android phones (one with StrongBox, with the application's signing certificate), with the Kotlin module in a real application: here it is only compiled against the Android 35 platform, by a public workflow of the repository;
- the compilation of the Swift module and its test on an iPhone;
- a hardware TPM, a FIDO2 security key and a Windows Hello PC.

The browser module has been checked in two real browsers (`npm run check:browser`). Chromium 156: profiles 1 and 3. Firefox 162: profile 1; profile 3 is refused with "this WebCrypto does not implement ML-DSA-65", because Firefox 162 has no ML-DSA-65 in its WebCrypto, and the module never falls back to a key that could be exported. Safari needs an Apple device and has not been tried. Profile 3 needs a WebCrypto that implements ML-DSA-65.

An independent security review and any certification (NIST, FIDO, banking, regulatory) remain to be done. See [HARDWARE.md](HARDWARE.md) and [DEPLOYMENT-GATES.md](DEPLOYMENT-GATES.md).
