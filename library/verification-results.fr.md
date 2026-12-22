[English](verification-results.md) · **Français**

# Vérifications de la version candidate 0.5.0-rc.0

Rapport produit par `node tools/make-verification-results.mjs` : chaque section est la sortie réelle de la commande indiquée. Les essais de chaque port natif se lancent dans son dossier (voir son README) ; la dernière section vérifie leurs sorties avec la référence.

Essais de la bibliothèque : 272 lancés, 272 réussis, 0 en échec, 0 sautés (un essai sauté n'est pas évalué, jamais réussi).

**Toutes les commandes ont réussi.**

## Versions

Commande : `node --version` — code de sortie 0

```
v24.24.0
```

## Python

Commande : `$HUA_PROOF_PYTHON --version` — code de sortie 0

```
Python 3.14.3
```

## Essais de la bibliothèque (dont le client Python du pont et la parité des documents)

Commande : `node --test test/*.test.mjs` — code de sortie 0

```
✔ planned migration preserves identity, imposes a hard cutoff and refuses downgrade (116.4593ms)
✔ both quorums must be known and distinct, and every replacement proves possession (108.9416ms)
✔ quorum cannot change subject roles, issuers or directory bytes during planned migration (61.0946ms)
✔ a plan tied to a past legacy trust state cannot silently overwrite a newer edition (30.8837ms)
✔ new authorities alone renew and revoke after cutoff; expired trust fails closed (115.6435ms)
✔ persisted migration survives reopen; an out-of-band floor rejects a restored older configuration (7404.5895ms)
✔ signed emergency suspension closes both paths and cannot be lifted with a trust refresh (43.9438ms)
✔ post-cutoff administrative authority rotation raises the sequence floor without legacy fallback (94.0491ms)
✔ artifact and media commitments continue under the new profile without legacy fallback (61.4356ms)
✔ detached signed directory supports all 256 active identities within the pilot limit (18993.9477ms)
✔ an emergency stop cannot be defeated by delivering it before its plan or after its expiry (56.8525ms)
✔ the old authorities can stop a plan that has not arrived yet, and late, but never after the switch-over (26.2501ms)
✔ the history of the first profile still binds the second (25.076ms)
✔ migration roots that could never work are refused, and wrong roots can be replaced before any plan (17.2578ms)
✔ a malformed document gets a verdict, never an exception (3.547ms)
✔ a document is judged on its signatures before its directory is decoded (19.5351ms)
✔ the health check follows a switch-over: planned, in force, stopped, and a stop that waits for its plan (25.2063ms)
✔ a realm can switch to composite keys: two signatures per proof, a floor of 3, artifacts and media included (49.8647ms)
✔ no half of a composite key may serve twice in a realm (RFC 10073, section 9.3) (76.8799ms)
✔ Android path: attestation plus possession, issue one action, reject replay (560.1268ms)
✔ Android policy rejects unknown CA, wrong challenge, no local auth and weak or modified devices (6029.815ms)
✔ revoked cert or stale revocation status prevents a new action (562.5003ms)
✔ registered hardware rejects wrong action, signed request from another session, and wrong device key (575.9122ms)
✔ no downgrade to WebAuthn, and signed fleet revocation invalidates an outstanding hardware proof (570.76ms)
✔ hardware alone cannot enroll a new device without independent integration approval (464.0706ms)
✔ revocation source uses bounded freshness, normalizes serials and never falls back to stale data (31.9513ms)
✔ Android: the key description belongs to the device key alone, on P-256, once (769.2856ms)
✔ Android policy configuration refuses every malformed setting (107.5441ms)
✔ Android: a real-world leaf without key identifier enrolls; the key outlives a short intermediate, not its own certificate (467.2417ms)
✔ App Attest path: attested Secure Enclave key, possession at enrollment, counter strictly increasing (393.8091ms)
✔ App Attest policy rejects every altered attestation (2448.7183ms)
✔ App Attest: development keys only under a development policy; revocation, staleness, approval, no downgrade (720.3029ms)
✔ App Attest readers and configuration hold on their own (16.9655ms)
✔ App Attest rules refuse with their own label before any library error (204.0024ms)
✔ any language can enroll, sign, verify and refuse a replay through the bridge (692.1057ms)
✔ the traceability journal is reachable from any language through the bridge (637.9452ms)
✔ the bridge never hands out a private key in clear and refuses anything outside the library (1454.8517ms)
✔ a key kept by the host (HSM, secure element, other language) signs through a callback (1175.6962ms)
(node:35724) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ a reference is called only as itself: an extra key or an inherited method opens nothing (897.533ms)
(node:35724) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ no request can end the bridge: hostile names, a refused callback, a line beyond the bound (1959.6798ms)
✔ when the host goes away in the middle of a callback, the bridge answers and leaves (940.0027ms)
✔ an error answer says what failed without naming a folder of this machine (897.9365ms)
✔ the Python client drives the bridge with no warning (3323.3902ms)
✔ the health check and the explained reasons are reachable from any language through the bridge (580.2274ms)
✔ the alerts before expiry and the start-up control are reachable from any language through the bridge (517.7311ms)
✔ the watch of the journal is reachable from any language through the bridge (501.9424ms)
✔ a realm switches to composite keys from any language through the bridge (540.4845ms)
✔ the real-browser check prints what the page sends quoted, so a page cannot forge a passing line (837.5445ms)
✔ non-extractable browser key survives reopening IndexedDB and independently verifies in Node (129.0592ms)
✔ browser helpers convert descriptors and serialize registration and assertion responses (1.4116ms)
✔ a browser identity can hold a composite key: two non-extractable keys, two signatures, verified in Node (86.947ms)
✔ an identity removed from the directory does not come back with one signature after it held two (202.0213ms)
✔ an identity removed from the directory is not recovered onto one signature after it held two (137.7814ms)
✔ a key retired before the store recorded halves is still refused as a half of a composite key (8009.9842ms)
✔ enrollment by proofs: a key whose half is already known is refused with a verdict, and the refusal is in the journal (23.3574ms)
✔ local store: an identity that holds a composite key is not rotated back to one signature (21.1359ms)
✔ every document has its French twin and every French document its English original (3.3348ms)
✔ twins share headings, tables and code examples, and link to each other on their first line (14.8156ms)
✔ code examples are in English in every document (5.5413ms)
✔ every link of every document leads to a file that exists (25.2328ms)
✔ a document shipped in the package cites only shipped files, or says the file is in the source repository (27.8167ms)
✔ every file that a guide tells the reader to open inside the installed package is shipped (15.8814ms)
✔ the shipped examples import the library by its package name, so they run wherever it is installed (1.218ms)
✔ the guide says the package is not published exactly as long as it is marked private (0.6469ms)
✔ the installation section says what a first user trips on (0.4117ms)
✔ the reference page has one line for every exported name, and no line for a name that is not exported (490.1585ms)
✔ the reference page names what an accepted verdict carries, for every function whose verdict carries something (2.9424ms)
✔ a port guide that runs the reference implementation says to install its dependencies first (2.4732ms)
✔ every image of every document exists, and an image of a shipped document is shipped (19.2243ms)
✔ the logo is the same picture in every home page, in both languages, with a variant for dark screens (1.484ms)
✔ a damaged proof is never accepted and never makes the verifier throw (3994.1052ms)
✔ damaged enrollment proofs never enroll anyone and never make the store throw (2856.4146ms)
✔ a damaged journal export is never reported intact against its checkpoint (569.0086ms)
✔ pinned roots: a list of one to eight distinct self-signed authorities, nothing else (40.2074ms)
✔ revocation status: required source, fresh, bounded, serial not listed, evidence not expired (1.7799ms)
✔ chain: bounded, no duplicates, known root, only the leaf may be a non-authority, all valid now and in order (271.8591ms)
✔ the independent OpenSSL check refuses alone what the Node checks accept (111.9512ms)
✔ leaf without key identifier: only the leaf is spared strict mode, never the authorities, never a lone leaf (241.2998ms)
✔ leaf issued by the pinned root itself: accepted only when asked for, and the root is still held to strict mode (188.5543ms)
✔ OpenSSL is started by an absolute path, never found in the current directory (5.5616ms)
✔ a revocation list in a shape that would revoke nothing is refused whole (0.5575ms)
✔ OpenSSL processes are bounded: a burst waits its turn, and beyond the waiting line it is refused (7036.1118ms)
✔ a new store in memory: nothing wrong, but nothing proven either (8.6852ms)
✔ a sound installation is said healthy only when every point is proven (9770.1663ms)
✔ each point is seen failing: clock, journal, budget, storage (10707.1192ms)
✔ a journal that is switched off is said so, and has no budget to report (2.0932ms)
✔ each trust domain has its own point: fresh, then expired (11.1986ms)
✔ OpenSSL is checked only on request, and every wrong answer is told apart (102.3355ms)
✔ every reason of the health check has its two sentences in both languages; wrong options are refused (363.3943ms)
✔ two receiving processes synchronize a revocation over real loopback HTTPS (10545.693ms)
✔ RFC 10073: the extract is the one written by the extraction tool (1.5279ms)
✔ RFC 10073: both official signatures verify through the library, each only under its own context (9.3698ms)
✔ RFC 10073: the composite private key gives the composite public key, and signs what the public key verifies (4.5067ms)
✔ a profile-3 proof is accepted once, with its body, and refused when replayed (14.7146ms)
✔ either signature altered, removed, swapped or taken from profile 1: the proof is refused (42.9242ms)
✔ the pinned key decides the profile: no downgrade to one signature, no profile-3 proof for an Ed25519 key (12.8183ms)
✔ the signatures are bound to this profile by the RFC 10073 context: a composite signature for another use is refused (15.0169ms)
✔ identity, context and time are checked as for profile 1 (38.4427ms)
✔ before a switch-over, managed realms, presence and recovery read profile 1 alone (9.0775ms)
✔ a composite key is read strictly: wrong length, non-canonical text, weak Ed25519 half (10.0711ms)
✔ every refusal of the composite module names its own cause (5.1598ms)
✔ external signers: both results are verified before a proof leaves the library (31.3546ms)
✔ a composite private key is saved encrypted (RFC 10073 form: seed then Ed25519 key) and read back (3173.7646ms)
✔ no key reuse (RFC 10073, 9.3): a key or a half already known to the store is refused, in every direction (21.0156ms)
✔ an Ed25519 identity moves to profile 3 by rotation: its old key stops, its new proofs carry two signatures (12.8899ms)
✔ enrollment by proofs works with composite keys on either side (52.3375ms)
✔ the journal records profile 3 and its export still verifies (15.9514ms)
✔ unsolicited alert verifies with a pre-approved company key (17.673ms)
✔ imitated issuer using a new key stays unestablished (6.1519ms)
✔ a changed message is refused and does not consume the original (5.252ms)
✔ the right signer cannot replay across audiences or purposes (9.3446ms)
✔ expired, future, malformed and oversized proofs fail closed (10.6612ms)
✔ forged algorithm label and noncanonical headers are refused (2.9485ms)
✔ accept maximum payload exactly and refuse one byte more (7.1555ms)
✔ two installations and an agent enroll as distinct identities (27.1404ms)
✔ a service endorsement alone cannot enroll; proof is bound to the exact endorsement (9.4158ms)
✔ a device cannot approve enrollment as a service or sign a bank notice (6.1019ms)
✔ administrative rotation preserves role and ID, retires old key, and revocation blocks signing (8.2ms)
✔ rotation failure preserves the key; database rejects cross-identity key reuse (3.3282ms)
✔ receipt survives restart and is shared between independent database connections (9304.9808ms)
✔ a small backward clock step never makes an expired proof valid again (9.8578ms)
✔ encrypted private-key round trip with wrong passphrase refused (2462.4048ms)
✔ the encrypted PEM of earlier releases is still read, and no other PEM reaches the decoder (5.4052ms)
✔ revoking the service cascades to identities enrolled by that service only (5.4344ms)
✔ two simultaneous Node processes cannot accept the same notification (3642.5202ms)
✔ a trusted notice-only service is not an enrollment authority by default (5.3413ms)
✔ file-backed store requires private regular state and does not mutate unrelated SQLite databases (2394.8162ms)
✔ a directory another account can reach is refused on every platform, and so is an unverifiable platform (3371.7415ms)
✔ weak, noncanonical or mixed-order Ed25519 public keys are refused before they can be pinned (10.372ms)
✔ an accepted exchange leaves the same proof digest on both sides, and never its content (20.7221ms)
✔ refusals and unknown signers are journaled with their reason (13.9881ms)
✔ unreadable input is counted per hour and never becomes a line (4.9963ms)
✔ enrollment journals the endorsement and the proof of possession (9.6126ms)
✔ a managed proof is journaled with the audience exactly as signed (21.2322ms)
✔ a document signed by a quorum leaves one line per signature, with the verdict of the whole document (56.2619ms)
✔ no verdict without a line, no line without a verdict (6397.7579ms)
✔ the journal can be switched off without changing any verdict (4.1108ms)
✔ three states: not evaluated without a checkpoint, intact with one, broken when altered (9.5272ms)
✔ every kind of alteration is named, with the line where it shows (11.3407ms)
✔ a checkpoint that cannot be trusted evaluates nothing (23.3801ms)
✔ lines are removed only up to a checkpoint, which becomes the new start (15.1115ms)
✔ a store created before the journal existed gains one when reopened (7394.9621ms)
✔ alterations made directly in the database are seen by the store itself (2103.6891ms)
✔ two processes writing at the same time produce one single chain (3947.4134ms)
✔ a process killed while writing leaves a chain that still verifies (3713.3717ms)
✔ the published journal vectors still get the verdicts recorded for the native ports (10.4996ms)
✔ input that is not a complete, strictly formed proof never becomes a line (2.2455ms)
✔ refusals have an hourly budget: beyond it they are counted, and accepted proofs are always written (3.8266ms)
✔ a journal exported in slices is verified as one journal (4.8536ms)
✔ reading or verifying the journal does not wait for the write lock (1672.4946ms)
✔ a store whose clock ran ahead can be repaired without reopening the door to replays (5.4231ms)
✔ a new-profile key is read by its length: ML-DSA-65 (profile 2) or composite (profile 3), nothing in between (9.5381ms)
✔ a token that is not a compact proof is refused before any reading (8.8516ms)
✔ the NIST ACVP extract is the one written by the extraction tool, with every kept case (6.5554ms)
✔ ML-DSA-65 key generation: every NIST seed gives exactly the NIST public key (50.3241ms)
✔ ML-DSA-65 verification: every NIST case gets the answer NIST expects, through the key admission of the library (17.9726ms)
✔ ML-DSA-65 signing: every NIST signature verifies under the key derived from the NIST private key, and only with its context (115.3416ms)
✔ with nothing to examine, the alerts say so instead of saying that all is well (7.8887ms)
✔ pinned roots: the one that ended and the one that ends inside the delay are told, soonest first (29.1905ms)
✔ attested device keys: only the active ones that carry evidence, soonest first, and a cut list says it was cut (5.5334ms)
✔ the alerts speak both languages, name no folder, and refuse wrong options (22.2533ms)
✔ start-up control: a store in memory is refused for production, and opens only when allowed by name (12.8846ms)
✔ start-up control: a store on a file, with its journal and an identity, is fit; the journal off is not (9079.7308ms)
✔ start-up control: pinned roots and OpenSSL are judged when a hardware profile is announced (3940.0461ms)
✔ start-up control: both languages, no folder named, wrong options refused, reasons never mixed with verdict reasons (323.725ms)
✔ the npm card names the repository, its folder, the home page and the place for reports (3.2653ms)
✔ the Rust, C# and Go cards name the same repository (2.4961ms)
✔ each port guide says the port is not published exactly as long as its package card is locked (2.1865ms)
✔ the Rust, Python and C# cards carry the version of the library and what a registry page needs (1.3331ms)
✔ every target of the C# port is a .NET release still supported by Microsoft (3.2444ms)
✔ full WebAuthn registration and session confirmation with independent device proof (82.5689ms)
✔ face, voice or call material sent without a device proof is not verified (269.6056ms)
✔ real credential still needs a proof from the correct enrolled installation (58.611ms)
✔ device proof from one session cannot be reused in a different session (46.1518ms)
✔ action and account are locked to the active ticket (19.7862ms)
✔ presence without user verification or with wrong origin/RP ID is refused (142.4807ms)
✔ registration rejects sync-eligible credential flags by policy (74.6075ms)
✔ expired verification cannot be completed (63.4934ms)
✔ counter reuse rejected, distinct higher counter accepted (359.0683ms)
✔ parallel completion accepts a ticket only once (38.7722ms)
✔ revoking the local credential invalidates an already-issued challenge (22.1834ms)
✔ rotating device key does not silently migrate local credential (19.8924ms)
✔ cannot enroll an agent directly as a user-verifying authenticator (10.655ms)
✔ reusing a registered installation for a different account requires separate enrollment (36.4895ms)
✔ registration proof is bound to the enrolled device and does not silently transfer (17.3668ms)
✔ registration snapshots the account and installation before awaiting WebAuthn options (66.7627ms)
✔ verification snapshots the proof selected for one action before asynchronous checks (149.538ms)
✔ a valid WebAuthn assertion cannot complete after signed revocation reaches the verifier (98.9494ms)
✔ physical identity is not assumed: after profile migration the same account re-enrolls a fresh WebAuthn credential (315.1146ms)
✔ one account on one device cannot exhaust the pending challenges of everybody else (106.6401ms)
✔ the device proof is judged before the response is examined (71.931ms)
✔ after a switch-over to composite keys a device proves its presence with two signatures, and a floor of 3 refuses the others (394.1717ms)
✔ in a local store a composite device proves its presence, and a floor of 3 refuses an Ed25519 device (153.8626ms)
✔ a clean tree passes (3251.6489ms)
✔ every kind of private trace is refused (17544.5341ms)
✔ the copy of this tool inside the checked tree is not reported, an altered copy is (1748.9149ms)
✔ a declared contact address is accepted, a missing licence file is not (1647.0053ms)
✔ no source file holds a guard neutralised by an interrupted mutation check (834.9746ms)
✔ the mutation tool fails when it finds no guard, and reads a guard name literally (1013.9887ms)
✔ a package declared never published keeps its private mark, and only that one (2277.9383ms)
✔ the README shows exactly the JavaScript examples that are run here (1.1366ms)
✔ the JavaScript example of the README runs and prints the verified message (994.9364ms)
✔ the storage example of the README creates its private folder and keeps the database on disk (7478.5731ms)
✔ the shipped tampering example gives one verdict per attempt: refused, accepted, refused, not established (456.0289ms)
✔ a genuine Apple App Attest attestation is accepted only for its app, its challenge, its environment and its time (1889.4842ms)
✔ a genuine Android Keystore chain (Pixel 8a): leaf without key identifier, strict authorities, readable key description (434.8488ms)
✔ genuine YubiKey registrations (packed): a leaf without key identifier issued by the pinned root itself (896.6874ms)
✔ every reason the library can give is explained, and nothing else is (7.708ms)
✔ each explanation says what happened and what to do, in both languages, for the operator only (51.3644ms)
✔ a real verdict is explained as it comes; an unknown or hostile reason is answered, never echoed (14.506ms)
✔ after the ML-DSA cutover a lost machine is recovered by a distinct quorum and the lost key stops working (122.6801ms)
✔ one recovery approver, a publication authority or the recovery quorum alone never completes a recovery (138.3744ms)
✔ recovery authorities must be distinct from publication authorities, and are required (76.3163ms)
✔ a closed subject is never recoverable; a removed but known one is, without its old key (147.1367ms)
✔ a proposal made stale by a concurrent trust state, or proven by the lost key, is refused (80.4712ms)
✔ after the cutover a receiver refreshes the ML-DSA trust state over real loopback HTTPS (3820.12ms)
✔ a lost machine is recovered onto a composite key and keeps profile 3 from then on (83.5379ms)
✔ a replacement key that reuses a half of a known key is refused (RFC 10073, section 9.3) (39.6296ms)
✔ the minimum Node.js checked at load is the one the package and the guide announce (3.0263ms)
✔ an older Node.js is refused with a sentence that names both versions (0.8155ms)
✔ the minimum itself and every newer Node.js load (0.2727ms)
✔ a version that cannot be read is refused, never taken for a recent one (0.2676ms)
✔ on an older Node.js, importing the library or starting the bridge stops with that sentence (1211.6033ms)
✔ the check runs before anything else when the library is imported (0.4452ms)
✔ every PowerShell script is pure ASCII or starts with a UTF-8 byte order mark (21.2708ms)
✔ every text file of the project is strict UTF-8 (117.0365ms)
✔ no script starts with an interpreter line ending in a carriage return (163.6035ms)
✔ the repository tells Git never to convert line endings (0.9668ms)
✔ a value placed in a bench shell command is refused unless it is one plain word of its alphabet (1.4135ms)
✔ the TPM bench passes every value it writes into a shell command through that check (2.6538ms)
✔ TPM path: certified non-exportable key, one action per signature, no replay, both AIK algorithms (666.4145ms)
✔ TPM policy rejects every weakened key, foreign chain, wrong challenge and malformed AIK certificate (4389.7512ms)
✔ TPM: revoked AIK or stale status stops further actions; registration needs independent approval; no WebAuthn downgrade (346.5788ms)
✔ TPM policy configuration refuses an empty or missing authorization policy (4.6593ms)
✔ TPM structure readers refuse truncation, trailing bytes and oversized values on their own (47.354ms)
✔ AIK certificate rules hold on their own: one critical TCG name, single attributes, never a CA (30.4555ms)
✔ TPM configuration refuses a missing approval step or a malformed manufacturer list (6.038ms)
✔ fresh quorum permits signed notification and independent receivers honor revocation (59.5124ms)
✔ missing or expired trust does not fall back to an approved local key (7.2928ms)
✔ fewer signatures, duplicate signers and outsider signatures cannot advance trust (11.2518ms)
✔ forks at an accepted sequence fail, identical snapshots are idempotent (15.1964ms)
✔ snapshot freshness, floor, and realm binding are all enforced (16.0013ms)
✔ revoked or reassigned public keys cannot be silently restored (26.8679ms)
✔ service removal requires issuer-dependent identities to be removed from snapshot (0.628ms)
✔ persisted sequence floor and tombstones survive restart (4824.8738ms)
✔ emergency authority replacement requires known local configuration and higher floor (13.5851ms)
✔ recovery uses separate approvals and replacement-key possession; second receiver sees the rotation (35.0798ms)
✔ confirmed artifact bytes and exact version must match an authorized publisher (11.9091ms)
✔ managed WebAuthn enrollment cannot use a stale local identity as a fallback (14.6188ms)
✔ externally held authority keys sign separately and misconfigured providers are refused (5.0861ms)
✔ configured HTTPS source transports a signed snapshot without deciding who is trusted (42.9921ms)
✔ media commitment checks exact bytes, ordering context and device, not human authenticity (16.2695ms)
✔ lost key can first be suspended; a closed identity cannot be recovered (32.6061ms)
✔ browser non-exportable installation key participates in managed packet and recovery (50.7651ms)
✔ authority replacement does not promote workload keys or demote previous trust anchors (15.02ms)
✔ the Node verifier matches the cross-language origin-v1 vector sequence (14.998ms)
✔ the JavaScript verifier matches the Python distributed trust fixture (21.2037ms)
✔ a quiet journal shows no sign; a journal switched off is not called quiet (143.0505ms)
✔ proofs not accepted in the name of one identity are told at the threshold, not below, and only for that identity (91.7266ms)
✔ the window is exact on both sides: its first instant is inside, one millisecond earlier is outside, the future is outside (28.1079ms)
✔ a proof presented again and again is told as a replay; the first reception and other refusals are not counted as replays (23.201ms)
✔ a reason that means something was altered or contradicted is told at its first line (20.3712ms)
✔ the budget of refusals is told when nearly used up, then used up; what was not written keeps the whole from being called healthy (62.1391ms)
✔ the watch speaks both languages, names no folder, refuses wrong options, and its reasons are its own (49.3672ms)
✔ FIDO2 attestation: security key chained to the pinned root enrolls and confirms one action (320.0691ms)
✔ FIDO2 attestation refuses none, self attestation, foreign roots, unlisted models and forged signatures (348.8612ms)
✔ FIDO2 attestation: revoked batch, stale status or expired chain stop the next action; no credential crosses policies (166.2536ms)
✔ FIDO2 attestation configuration refuses unsupported formats, malformed models and mixing with hardware profiles (18.7813ms)
✔ FIDO2 attestation rules on the verifier output refuse with their own label (87.0009ms)
✔ FIDO2 attestation in 'tpm' format (Windows Hello): accepted only when configured and chained to the pinned root (658.1806ms)
✔ Ed25519: every Wycheproof vector gets the answer it must, and no weak public key is admitted (255.0804ms)
✔ ML-DSA-65: every Wycheproof verification vector gets the answer it must (103.8438ms)
ℹ tests 272
ℹ suites 0
ℹ pass 272
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 31494.0373
```

## Typage

Commande : `node node_modules/typescript/bin/tsc --noEmit -p tsconfig.json` — code de sortie 0

```

```

## Vérification par mutation : chaque contrôle matériel, du journal et des clés composites vu en échec

Commande : `node --run check:mutation` — code de sortie 0

```
src/hardware-common.mjs — 16 guards, 0 never seen failing
src/android-attestation.mjs — 14 guards, 0 never seen failing
src/tpm-attestation.mjs — 33 guards, 0 never seen failing
src/apple-attestation.mjs — 24 guards, 0 never seen failing
src/webauthn-attestation.mjs — 8 guards, 0 never seen failing
src/journal.mjs — 12 guards, 0 never seen failing
src/hybrid.mjs — 5 guards, 0 never seen failing
src/new-profile.mjs — 2 guards, 0 never seen failing
```

## Banc TPM 2.0 réel (swtpm/libtpms dans Docker)

Commande : `node --no-warnings tools/tpm-bench.mjs` — code de sortie 0

```
OK    credential activation: only the TPM holding the EK and the AIK recovers the secret
OK    registration: key created and certified by the TPM, accepted by the library — {"status":"accepted","reason":"hardware_credential_enrolled","credentialId":"E-A7uZwlDL5_F90Z5bmAOBxkySKapYvZArcOVDujQFA","securityLevel":"tpm"}
OK    action signed by the TPM with the right PIN: accepted — {"status":"accepted","reason":"hardware_user_verified","account":"bench","device":"bench-pc","actionDigest":"fG7U3sUVvxGNmI5T6Ufd0UAW4syXvmtN6KXQTyP1HzQ","verification":"tpm-policy-per-use","securityLevel":"tpm","verifiedAt":1797945603751}
OK    wrong PIN: the TPM refuses to sign
OK    replay of the same signature: refused — challenge_unknown_expired_or_changed
OK    key of the same TPM usable without the policy (userWithAuth): refused — hardware_evidence_failed
TPM bench: all steps passed
```

## Exemple : premiers pas

Commande : `node --no-warnings examples/getting-started.mjs` — code de sortie 0

```
Enrollment of installation-a                   accepted enrolled
Enrollment of installation-b                   accepted enrolled
unknown key copying the service name           not_established unknown_signer
message addressed to another installation      refused wrong_context
message from the service                       accepted verified
the same message replayed                      refused already_received
```

## Exemple : deux systèmes liés

Commande : `node --no-warnings examples/linked-systems.mjs` — code de sortie 0

```
Machine: command from the centre                           accepted verified_with_fresh_trust
Machine: the same command replayed                         refused already_received
Machine: same name, other key                              not_established unknown_signer
Centre: ack signed inside the machine component            accepted verified_with_fresh_trust
  ack bound to the command: true
Machine: announced firmware                                accepted artifact_bytes_match_trusted_publisher
Machine: modified firmware                                 refused artifact_identity_or_digest_mismatch
Centre: machine removed by the quorum                      not_established unknown_signer
Journal: the command is the same proof on both sides: false
  machine journal 1 quorum-document fictitious-workshop distributed-trust-snapshot-v1 accepted trust_updated
  machine journal 2 quorum-document fictitious-workshop distributed-trust-snapshot-v1 accepted trust_updated
  machine journal 3 managed control-centre command accepted verified
  machine journal 4 managed control-centre command refused already_received
  machine journal 5 managed control-centre command not_established unknown_signer
  machine journal 6 artifact control-centre release-artifact-v1 accepted verified
  machine journal 7 artifact control-centre release-artifact-v1 refused artifact_identity_or_digest_mismatch
  machine journal 8 quorum-document fictitious-workshop distributed-trust-snapshot-v1 accepted trust_updated
  machine journal 9 quorum-document fictitious-workshop distributed-trust-snapshot-v1 accepted trust_updated
Journal of the centre, verified without its store: intact through line 7
```

## Exemple : bascule post-quantique

Commande : `node --no-warnings examples/migration.mjs` — code de sortie 0

```
Switch-over prepared: migration_scheduled
Before, Ed25519 profile: verified_with_fresh_trust
After, old profile: unsupported_profile_or_malformed
After, same identity with ML-DSA-65: control-centre
```

## Vérification Python indépendante : origine v1

Commande : `$HUA_PROOF_PYTHON -I tools/verify-vectors.py` — code de sortie 0

```
OK: not_established unknown_signer
OK: refused invalid_signature
OK: refused wrong_context
OK: accepted verified
OK: refused already_received
OK: refused outside_validity_window
6 origin-v1 vectors verified independently.
```

## Vérification Python indépendante : confiance distribuée

Commande : `$HUA_PROOF_PYTHON -I tools/verify-trust-vectors.py` — code de sortie 0

```
OK: accepted
OK: quorum_missing
OK: accepted
OK: trust_rollback
OK: retired_key
5 distributed-trust checkpoints verified independently.
```

## Vérification Python indépendante : bascule vers ML-DSA-65 et vers des clés composites

Commande : `$HUA_PROOF_PYTHON -I tools/verify-agility-vectors.py` — code de sortie 0

```
OK: agility-mldsa65.json 1 accepted
OK: agility-mldsa65.json 1 refused
OK: agility-mldsa65.json new refused
OK: agility-mldsa65.json 2 accepted
OK: agility-composite.json 1 accepted
OK: agility-composite.json 1 refused
OK: agility-composite.json new refused
OK: agility-composite.json new refused
OK: agility-composite.json new refused
OK: agility-composite.json 3 accepted
Cross-language: legacy/new quorums, unchanged identity, key possession and cutoff verified, for ML-DSA-65 and for composite keys (both signatures required).
```

## Implémentations natives vérifiées par la référence

Commande : `node --no-warnings tools/verify-port-output.mjs ../ports/python/out/port-output.json ../ports/java/out/port-output.json ../ports/csharp/out/port-output.json ../ports/go/out/port-output.json ../ports/rust/out/port-output.json` — code de sortie 0

```
--- python
OK   the port reports 91 of 91 cases passed
OK   Ed25519 signature identical to the reference (case 1)
OK   Ed25519 signature identical to the reference (case 2)
OK   Ed25519 signature identical to the reference (case 3)
OK   ML-DSA-65 proof signed by the port verified by the reference
OK   the same proof, tampered with, is refused
OK   profile-3 proof (two signatures) signed by the port verified by the reference
OK   the same proof, its post-quantum half altered, is refused
OK   the same proof, its classical half altered, is refused
OK   managed packet signed by the port verified by the reference
--- java
OK   the port reports 91 of 91 cases passed
OK   Ed25519 signature identical to the reference (case 1)
OK   Ed25519 signature identical to the reference (case 2)
OK   Ed25519 signature identical to the reference (case 3)
OK   ML-DSA-65 proof signed by the port verified by the reference
OK   the same proof, tampered with, is refused
OK   profile-3 proof (two signatures) signed by the port verified by the reference
OK   the same proof, its post-quantum half altered, is refused
OK   the same proof, its classical half altered, is refused
OK   managed packet signed by the port verified by the reference
--- csharp
OK   the port reports 91 of 91 cases passed
OK   Ed25519 signature identical to the reference (case 1)
OK   Ed25519 signature identical to the reference (case 2)
OK   Ed25519 signature identical to the reference (case 3)
OK   ML-DSA-65 proof signed by the port verified by the reference
OK   the same proof, tampered with, is refused
OK   profile-3 proof (two signatures) signed by the port verified by the reference
OK   the same proof, its post-quantum half altered, is refused
OK   the same proof, its classical half altered, is refused
OK   managed packet signed by the port verified by the reference
--- go
OK   the port reports 91 of 91 cases passed
OK   Ed25519 signature identical to the reference (case 1)
OK   Ed25519 signature identical to the reference (case 2)
OK   Ed25519 signature identical to the reference (case 3)
OK   ML-DSA-65 proof signed by the port verified by the reference
OK   the same proof, tampered with, is refused
OK   profile-3 proof (two signatures) signed by the port verified by the reference
OK   the same proof, its post-quantum half altered, is refused
OK   the same proof, its classical half altered, is refused
OK   managed packet signed by the port verified by the reference
--- rust
OK   the port reports 91 of 91 cases passed
OK   Ed25519 signature identical to the reference (case 1)
OK   Ed25519 signature identical to the reference (case 2)
OK   Ed25519 signature identical to the reference (case 3)
OK   ML-DSA-65 proof signed by the port verified by the reference
OK   the same proof, tampered with, is refused
OK   profile-3 proof (two signatures) signed by the port verified by the reference
OK   the same proof, its post-quantum half altered, is refused
OK   the same proof, its classical half altered, is refused
OK   managed packet signed by the port verified by the reference
All cross-checks passed.
```
