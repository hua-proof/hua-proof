[English](verification-results.md) · **Français**

# Vérifications de la version candidate 0.5.0-rc.0

Rapport produit par `node tools/make-verification-results.mjs` : chaque section est la sortie réelle de la commande indiquée. Les essais de chaque port natif se lancent dans son dossier (voir son README) ; la dernière section vérifie leurs sorties avec la référence.

Essais de la bibliothèque : 273 lancés, 273 réussis, 0 en échec, 0 sautés (un essai sauté n'est pas évalué, jamais réussi).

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
✔ planned migration preserves identity, imposes a hard cutoff and refuses downgrade (105.8392ms)
✔ both quorums must be known and distinct, and every replacement proves possession (99.9954ms)
✔ quorum cannot change subject roles, issuers or directory bytes during planned migration (74.6655ms)
✔ a plan tied to a past legacy trust state cannot silently overwrite a newer edition (23.5155ms)
✔ new authorities alone renew and revoke after cutoff; expired trust fails closed (149.396ms)
✔ persisted migration survives reopen; an out-of-band floor rejects a restored older configuration (7372.4013ms)
✔ signed emergency suspension closes both paths and cannot be lifted with a trust refresh (39.177ms)
✔ post-cutoff administrative authority rotation raises the sequence floor without legacy fallback (87.2129ms)
✔ artifact and media commitments continue under the new profile without legacy fallback (45.4311ms)
✔ detached signed directory supports all 256 active identities within the pilot limit (19624.5329ms)
✔ an emergency stop cannot be defeated by delivering it before its plan or after its expiry (64.407ms)
✔ the old authorities can stop a plan that has not arrived yet, and late, but never after the switch-over (31.7006ms)
✔ the history of the first profile still binds the second (29.5508ms)
✔ migration roots that could never work are refused, and wrong roots can be replaced before any plan (17.8955ms)
✔ a malformed document gets a verdict, never an exception (4.9803ms)
✔ a document is judged on its signatures before its directory is decoded (18.6652ms)
✔ the health check follows a switch-over: planned, in force, stopped, and a stop that waits for its plan (57.9645ms)
✔ a realm can switch to composite keys: two signatures per proof, a floor of 3, artifacts and media included (55.9196ms)
✔ no half of a composite key may serve twice in a realm (RFC 10073, section 9.3) (58.5278ms)
✔ Android path: attestation plus possession, issue one action, reject replay (421.8558ms)
✔ Android policy rejects unknown CA, wrong challenge, no local auth and weak or modified devices (6167.9697ms)
✔ revoked cert or stale revocation status prevents a new action (641.115ms)
✔ registered hardware rejects wrong action, signed request from another session, and wrong device key (478.6275ms)
✔ no downgrade to WebAuthn, and signed fleet revocation invalidates an outstanding hardware proof (430.2152ms)
✔ hardware alone cannot enroll a new device without independent integration approval (419.395ms)
✔ revocation source uses bounded freshness, normalizes serials and never falls back to stale data (31.7788ms)
✔ Android: the key description belongs to the device key alone, on P-256, once (741.2046ms)
✔ Android policy configuration refuses every malformed setting (140.243ms)
✔ Android: a real-world leaf without key identifier enrolls; the key outlives a short intermediate, not its own certificate (410.4725ms)
✔ App Attest path: attested Secure Enclave key, possession at enrollment, counter strictly increasing (231.0952ms)
✔ App Attest policy rejects every altered attestation (2440.6533ms)
✔ App Attest: development keys only under a development policy; revocation, staleness, approval, no downgrade (1180.9674ms)
✔ App Attest readers and configuration hold on their own (16.6119ms)
✔ App Attest rules refuse with their own label before any library error (481.7378ms)
✔ any language can enroll, sign, verify and refuse a replay through the bridge (1263.3612ms)
✔ the traceability journal is reachable from any language through the bridge (1256.3297ms)
✔ the bridge never hands out a private key in clear and refuses anything outside the library (1892.602ms)
✔ a key kept by the host (HSM, secure element, other language) signs through a callback (1301.754ms)
(node:20656) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ a reference is called only as itself: an extra key or an inherited method opens nothing (1606.9379ms)
(node:20656) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ no request can end the bridge: hostile names, a refused callback, a line beyond the bound (1878.5974ms)
✔ when the host goes away in the middle of a callback, the bridge answers and leaves (890.3917ms)
✔ an error answer says what failed without naming a folder of this machine (971.34ms)
✔ the Python client drives the bridge with no warning (3524.4907ms)
✔ the health check and the explained reasons are reachable from any language through the bridge (613.3661ms)
✔ the alerts before expiry and the start-up control are reachable from any language through the bridge (532.2448ms)
✔ the watch of the journal is reachable from any language through the bridge (570.4935ms)
✔ a realm switches to composite keys from any language through the bridge (482.8874ms)
✔ the real-browser check prints what the page sends quoted, so a page cannot forge a passing line (1308.3049ms)
✔ non-extractable browser key survives reopening IndexedDB and independently verifies in Node (117.1693ms)
✔ browser helpers convert descriptors and serialize registration and assertion responses (1.807ms)
✔ a browser identity can hold a composite key: two non-extractable keys, two signatures, verified in Node (219.534ms)
✔ an identity removed from the directory does not come back with one signature after it held two (254.1805ms)
✔ an identity removed from the directory is not recovered onto one signature after it held two (130.6229ms)
✔ a key retired before the store recorded halves is still refused as a half of a composite key (7807.3872ms)
✔ enrollment by proofs: a key whose half is already known is refused with a verdict, and the refusal is in the journal (20.5853ms)
✔ local store: an identity that holds a composite key is not rotated back to one signature (23.0281ms)
✔ every document has its French twin and every French document its English original (23.2979ms)
✔ twins share headings, tables and code examples, and link to each other on their first line (72.9138ms)
✔ code examples are in English in every document (20.3887ms)
✔ every link of every document leads to a file that exists (108.2452ms)
✔ a document shipped in the package cites only shipped files, or says the file is in the source repository (107.6083ms)
✔ every file that a guide tells the reader to open inside the installed package is shipped (19.398ms)
✔ the shipped examples import the library by its package name, so they run wherever it is installed (3.1295ms)
✔ the guide says the package is not published exactly as long as it is marked private (4.0178ms)
✔ the installation section says what a first user trips on (0.994ms)
✔ the reference page has one line for every exported name, and no line for a name that is not exported (785.981ms)
✔ the reference page names what an accepted verdict carries, for every function whose verdict carries something (15.6714ms)
✔ a port guide that runs the reference implementation says to install its dependencies first (7.429ms)
✔ every image of every document exists, and an image of a shipped document is shipped (26.4163ms)
✔ the logo is the same picture in every home page, in both languages, with a variant for dark screens (2.7689ms)
✔ a damaged proof is never accepted and never makes the verifier throw (4060.8759ms)
✔ damaged enrollment proofs never enroll anyone and never make the store throw (3191.898ms)
✔ a damaged journal export is never reported intact against its checkpoint (495.1389ms)
✔ pinned roots: a list of one to eight distinct self-signed authorities, nothing else (65.5624ms)
✔ revocation status: required source, fresh, bounded, serial not listed, evidence not expired (1.1864ms)
✔ chain: bounded, no duplicates, known root, only the leaf may be a non-authority, all valid now and in order (280.4392ms)
✔ the independent OpenSSL check refuses alone what the Node checks accept (93.6137ms)
✔ leaf without key identifier: only the leaf is spared strict mode, never the authorities, never a lone leaf (299.3029ms)
✔ leaf issued by the pinned root itself: accepted only when asked for, and the root is still held to strict mode (200.5711ms)
✔ OpenSSL is started by an absolute path, never found in the current directory (16.403ms)
✔ a revocation list in a shape that would revoke nothing is refused whole (0.6861ms)
✔ OpenSSL processes are bounded: a burst waits its turn, and beyond the waiting line it is refused (6832.9877ms)
✔ a new store in memory: nothing wrong, but nothing proven either (10.0889ms)
✔ a sound installation is said healthy only when every point is proven (10953.7178ms)
✔ each point is seen failing: clock, journal, budget, storage (11420.9365ms)
✔ a journal that is switched off is said so, and has no budget to report (1.6058ms)
✔ each trust domain has its own point: fresh, then expired (12.4207ms)
✔ OpenSSL is checked only on request, and every wrong answer is told apart (65.5323ms)
✔ every reason of the health check has its two sentences in both languages; wrong options are refused (213.2106ms)
✔ two receiving processes synchronize a revocation over real loopback HTTPS (10409.8904ms)
✔ RFC 10073: the extract is the one written by the extraction tool (1.5634ms)
✔ RFC 10073: both official signatures verify through the library, each only under its own context (11.0706ms)
✔ RFC 10073: the composite private key gives the composite public key, and signs what the public key verifies (7.0753ms)
✔ a profile-3 proof is accepted once, with its body, and refused when replayed (19.3046ms)
✔ either signature altered, removed, swapped or taken from profile 1: the proof is refused (47.7741ms)
✔ the pinned key decides the profile: no downgrade to one signature, no profile-3 proof for an Ed25519 key (17.0671ms)
✔ the signatures are bound to this profile by the RFC 10073 context: a composite signature for another use is refused (12.4269ms)
✔ identity, context and time are checked as for profile 1 (30.8484ms)
✔ before a switch-over, managed realms, presence and recovery read profile 1 alone (24.7176ms)
✔ a composite key is read strictly: wrong length, non-canonical text, weak Ed25519 half (9.8102ms)
✔ every refusal of the composite module names its own cause (5.2357ms)
✔ external signers: both results are verified before a proof leaves the library (28.3994ms)
✔ a composite private key is saved encrypted (RFC 10073 form: seed then Ed25519 key) and read back (3478.0873ms)
✔ no key reuse (RFC 10073, 9.3): a key or a half already known to the store is refused, in every direction (16.0229ms)
✔ an Ed25519 identity moves to profile 3 by rotation: its old key stops, its new proofs carry two signatures (15.1217ms)
✔ enrollment by proofs works with composite keys on either side (59.2226ms)
✔ the journal records profile 3 and its export still verifies (22.0739ms)
✔ unsolicited alert verifies with a pre-approved company key (22.6965ms)
✔ imitated issuer using a new key stays unestablished (7.616ms)
✔ a changed message is refused and does not consume the original (6.5279ms)
✔ the right signer cannot replay across audiences or purposes (7.3076ms)
✔ expired, future, malformed and oversized proofs fail closed (6.7518ms)
✔ forged algorithm label and noncanonical headers are refused (5.7925ms)
✔ accept maximum payload exactly and refuse one byte more (11.6457ms)
✔ two installations and an agent enroll as distinct identities (33.2385ms)
✔ a service endorsement alone cannot enroll; proof is bound to the exact endorsement (23.2352ms)
✔ a device cannot approve enrollment as a service or sign a bank notice (7.5468ms)
✔ administrative rotation preserves role and ID, retires old key, and revocation blocks signing (12.5507ms)
✔ rotation failure preserves the key; database rejects cross-identity key reuse (4.218ms)
✔ receipt survives restart and is shared between independent database connections (8649.5144ms)
✔ a small backward clock step never makes an expired proof valid again (5.4002ms)
✔ encrypted private-key round trip with wrong passphrase refused (2737.7355ms)
✔ the encrypted PEM of earlier releases is still read, and no other PEM reaches the decoder (5.6035ms)
✔ revoking the service cascades to identities enrolled by that service only (9.522ms)
✔ two simultaneous Node processes cannot accept the same notification (4653.8512ms)
✔ a trusted notice-only service is not an enrollment authority by default (2.8928ms)
✔ file-backed store requires private regular state and does not mutate unrelated SQLite databases (2404.4886ms)
✔ a directory another account can reach is refused on every platform, and so is an unverifiable platform (3560.7617ms)
✔ weak, noncanonical or mixed-order Ed25519 public keys are refused before they can be pinned (7.3217ms)
✔ an accepted exchange leaves the same proof digest on both sides, and never its content (38.0397ms)
✔ refusals and unknown signers are journaled with their reason (22.5112ms)
✔ unreadable input is counted per hour and never becomes a line (5.3185ms)
✔ enrollment journals the endorsement and the proof of possession (20.1153ms)
✔ a managed proof is journaled with the audience exactly as signed (22.9947ms)
✔ a document signed by a quorum leaves one line per signature, with the verdict of the whole document (88.8911ms)
✔ no verdict without a line, no line without a verdict (6074.9477ms)
✔ the journal can be switched off without changing any verdict (4.3409ms)
✔ three states: not evaluated without a checkpoint, intact with one, broken when altered (9.9889ms)
✔ every kind of alteration is named, with the line where it shows (12.1274ms)
✔ a checkpoint that cannot be trusted evaluates nothing (12.5678ms)
✔ lines are removed only up to a checkpoint, which becomes the new start (13.7615ms)
✔ a store created before the journal existed gains one when reopened (8040.0968ms)
✔ alterations made directly in the database are seen by the store itself (2330.6993ms)
✔ two processes writing at the same time produce one single chain (4384.0795ms)
✔ a process killed while writing leaves a chain that still verifies (3545.1496ms)
✔ the published journal vectors still get the verdicts recorded for the native ports (10.2773ms)
✔ input that is not a complete, strictly formed proof never becomes a line (2.3863ms)
✔ refusals have an hourly budget: beyond it they are counted, and accepted proofs are always written (3.7164ms)
✔ a journal exported in slices is verified as one journal (5.7528ms)
✔ reading or verifying the journal does not wait for the write lock (1655.1391ms)
✔ a store whose clock ran ahead can be repaired without reopening the door to replays (5.5284ms)
✔ a new-profile key is read by its length: ML-DSA-65 (profile 2) or composite (profile 3), nothing in between (24.3918ms)
✔ a token that is not a compact proof is refused before any reading (11.4002ms)
✔ the NIST ACVP extract is the one written by the extraction tool, with every kept case (3.7505ms)
✔ ML-DSA-65 key generation: every NIST seed gives exactly the NIST public key (15.3163ms)
✔ ML-DSA-65 verification: every NIST case gets the answer NIST expects, through the key admission of the library (10.0432ms)
✔ ML-DSA-65 signing: every NIST signature verifies under the key derived from the NIST private key, and only with its context (147.818ms)
✔ with nothing to examine, the alerts say so instead of saying that all is well (5.9179ms)
✔ pinned roots: the one that ended and the one that ends inside the delay are told, soonest first (26.7961ms)
✔ attested device keys: only the active ones that carry evidence, soonest first, and a cut list says it was cut (6.724ms)
✔ the alerts speak both languages, name no folder, and refuse wrong options (26.2399ms)
✔ start-up control: a store in memory is refused for production, and opens only when allowed by name (74.6194ms)
✔ start-up control: a store on a file, with its journal and an identity, is fit; the journal off is not (8629.2883ms)
✔ start-up control: pinned roots and OpenSSL are judged when a hardware profile is announced (4607.3511ms)
✔ start-up control: both languages, no folder named, wrong options refused, reasons never mixed with verdict reasons (303.7715ms)
✔ the npm card names the repository, its folder, the home page and the place for reports (2.276ms)
✔ the Rust, C# and Go cards name the same repository (1.7547ms)
✔ each port guide says the port is not published exactly as long as its package card is locked (2.6902ms)
✔ the Rust, Python and C# cards carry the version of the library and what a registry page needs (1.4193ms)
✔ the guides shown by PyPI and NuGet contain no link to a neighbouring file (0.8182ms)
✔ every target of the C# port is a .NET release still supported by Microsoft (3.7017ms)
✔ full WebAuthn registration and session confirmation with independent device proof (121.4361ms)
✔ face, voice or call material sent without a device proof is not verified (136.2376ms)
✔ real credential still needs a proof from the correct enrolled installation (99.9099ms)
✔ device proof from one session cannot be reused in a different session (45.99ms)
✔ action and account are locked to the active ticket (26.7074ms)
✔ presence without user verification or with wrong origin/RP ID is refused (139.3762ms)
✔ registration rejects sync-eligible credential flags by policy (65.4195ms)
✔ expired verification cannot be completed (17.668ms)
✔ counter reuse rejected, distinct higher counter accepted (23.0633ms)
✔ parallel completion accepts a ticket only once (80.4987ms)
✔ revoking the local credential invalidates an already-issued challenge (53.8273ms)
✔ rotating device key does not silently migrate local credential (52.6081ms)
✔ cannot enroll an agent directly as a user-verifying authenticator (56.8782ms)
✔ reusing a registered installation for a different account requires separate enrollment (100.3594ms)
✔ registration proof is bound to the enrolled device and does not silently transfer (32.4748ms)
✔ registration snapshots the account and installation before awaiting WebAuthn options (86.0162ms)
✔ verification snapshots the proof selected for one action before asynchronous checks (104.8986ms)
✔ a valid WebAuthn assertion cannot complete after signed revocation reaches the verifier (248.6026ms)
✔ physical identity is not assumed: after profile migration the same account re-enrolls a fresh WebAuthn credential (357.5411ms)
✔ one account on one device cannot exhaust the pending challenges of everybody else (66.5092ms)
✔ the device proof is judged before the response is examined (76.4955ms)
✔ after a switch-over to composite keys a device proves its presence with two signatures, and a floor of 3 refuses the others (278.9892ms)
✔ in a local store a composite device proves its presence, and a floor of 3 refuses an Ed25519 device (222.0977ms)
✔ a clean tree passes (6864.2979ms)
✔ every kind of private trace is refused (18038.5227ms)
✔ the copy of this tool inside the checked tree is not reported, an altered copy is (1667.5155ms)
✔ a declared contact address is accepted, a missing licence file is not (1851.7547ms)
✔ no source file holds a guard neutralised by an interrupted mutation check (946.2241ms)
✔ the mutation tool fails when it finds no guard, and reads a guard name literally (1165.2192ms)
✔ a package declared never published keeps its private mark, and only that one (2551.676ms)
✔ the README shows exactly the JavaScript examples that are run here (1.3931ms)
✔ the JavaScript example of the README runs and prints the verified message (1397.5146ms)
✔ the storage example of the README creates its private folder and keeps the database on disk (7835.3737ms)
✔ the shipped tampering example gives one verdict per attempt: refused, accepted, refused, not established (615.3213ms)
✔ a genuine Apple App Attest attestation is accepted only for its app, its challenge, its environment and its time (1867.1717ms)
✔ a genuine Android Keystore chain (Pixel 8a): leaf without key identifier, strict authorities, readable key description (309.2519ms)
✔ genuine YubiKey registrations (packed): a leaf without key identifier issued by the pinned root itself (663.7348ms)
✔ every reason the library can give is explained, and nothing else is (9.7313ms)
✔ each explanation says what happened and what to do, in both languages, for the operator only (3.6477ms)
✔ a real verdict is explained as it comes; an unknown or hostile reason is answered, never echoed (53.8594ms)
✔ after the ML-DSA cutover a lost machine is recovered by a distinct quorum and the lost key stops working (142.2247ms)
✔ one recovery approver, a publication authority or the recovery quorum alone never completes a recovery (150.4554ms)
✔ recovery authorities must be distinct from publication authorities, and are required (116.9172ms)
✔ a closed subject is never recoverable; a removed but known one is, without its old key (186.1959ms)
✔ a proposal made stale by a concurrent trust state, or proven by the lost key, is refused (79.0871ms)
✔ after the cutover a receiver refreshes the ML-DSA trust state over real loopback HTTPS (4416.4271ms)
✔ a lost machine is recovered onto a composite key and keeps profile 3 from then on (94.7436ms)
✔ a replacement key that reuses a half of a known key is refused (RFC 10073, section 9.3) (44.3322ms)
✔ the minimum Node.js checked at load is the one the package and the guide announce (2.4165ms)
✔ an older Node.js is refused with a sentence that names both versions (0.7133ms)
✔ the minimum itself and every newer Node.js load (0.2137ms)
✔ a version that cannot be read is refused, never taken for a recent one (0.1823ms)
✔ on an older Node.js, importing the library or starting the bridge stops with that sentence (1246.8439ms)
✔ the check runs before anything else when the library is imported (0.4641ms)
✔ every PowerShell script is pure ASCII or starts with a UTF-8 byte order mark (48.2629ms)
✔ every text file of the project is strict UTF-8 (137.2402ms)
✔ no script starts with an interpreter line ending in a carriage return (94.8542ms)
✔ the repository tells Git never to convert line endings (1.1907ms)
✔ a value placed in a bench shell command is refused unless it is one plain word of its alphabet (1.6162ms)
✔ the TPM bench passes every value it writes into a shell command through that check (0.8224ms)
✔ TPM path: certified non-exportable key, one action per signature, no replay, both AIK algorithms (721.555ms)
✔ TPM policy rejects every weakened key, foreign chain, wrong challenge and malformed AIK certificate (5182.7425ms)
✔ TPM: revoked AIK or stale status stops further actions; registration needs independent approval; no WebAuthn downgrade (217.3538ms)
✔ TPM policy configuration refuses an empty or missing authorization policy (4.7206ms)
✔ TPM structure readers refuse truncation, trailing bytes and oversized values on their own (32.0448ms)
✔ AIK certificate rules hold on their own: one critical TCG name, single attributes, never a CA (27.2462ms)
✔ TPM configuration refuses a missing approval step or a malformed manufacturer list (5.4103ms)
✔ fresh quorum permits signed notification and independent receivers honor revocation (76.5955ms)
✔ missing or expired trust does not fall back to an approved local key (7.4463ms)
✔ fewer signatures, duplicate signers and outsider signatures cannot advance trust (16.5888ms)
✔ forks at an accepted sequence fail, identical snapshots are idempotent (18.5747ms)
✔ snapshot freshness, floor, and realm binding are all enforced (21.9136ms)
✔ revoked or reassigned public keys cannot be silently restored (24.1697ms)
✔ service removal requires issuer-dependent identities to be removed from snapshot (0.5186ms)
✔ persisted sequence floor and tombstones survive restart (5470.9158ms)
✔ emergency authority replacement requires known local configuration and higher floor (15.613ms)
✔ recovery uses separate approvals and replacement-key possession; second receiver sees the rotation (32.9116ms)
✔ confirmed artifact bytes and exact version must match an authorized publisher (9.5483ms)
✔ managed WebAuthn enrollment cannot use a stale local identity as a fallback (16.2981ms)
✔ externally held authority keys sign separately and misconfigured providers are refused (6.0737ms)
✔ configured HTTPS source transports a signed snapshot without deciding who is trusted (31.4687ms)
✔ media commitment checks exact bytes, ordering context and device, not human authenticity (12.2833ms)
✔ lost key can first be suspended; a closed identity cannot be recovered (24.6911ms)
✔ browser non-exportable installation key participates in managed packet and recovery (30.5722ms)
✔ authority replacement does not promote workload keys or demote previous trust anchors (11.5052ms)
✔ the Node verifier matches the cross-language origin-v1 vector sequence (55.5145ms)
✔ the JavaScript verifier matches the Python distributed trust fixture (43.6336ms)
✔ a quiet journal shows no sign; a journal switched off is not called quiet (150.7362ms)
✔ proofs not accepted in the name of one identity are told at the threshold, not below, and only for that identity (98.827ms)
✔ the window is exact on both sides: its first instant is inside, one millisecond earlier is outside, the future is outside (35.0132ms)
✔ a proof presented again and again is told as a replay; the first reception and other refusals are not counted as replays (17.2087ms)
✔ a reason that means something was altered or contradicted is told at its first line (42.2172ms)
✔ the budget of refusals is told when nearly used up, then used up; what was not written keeps the whole from being called healthy (80.5362ms)
✔ the watch speaks both languages, names no folder, refuses wrong options, and its reasons are its own (112.1332ms)
✔ FIDO2 attestation: security key chained to the pinned root enrolls and confirms one action (481.7896ms)
✔ FIDO2 attestation refuses none, self attestation, foreign roots, unlisted models and forged signatures (451.3683ms)
✔ FIDO2 attestation: revoked batch, stale status or expired chain stop the next action; no credential crosses policies (181.9734ms)
✔ FIDO2 attestation configuration refuses unsupported formats, malformed models and mixing with hardware profiles (18.9427ms)
✔ FIDO2 attestation rules on the verifier output refuse with their own label (75.2391ms)
✔ FIDO2 attestation in 'tpm' format (Windows Hello): accepted only when configured and chained to the pinned root (805.3237ms)
✔ Ed25519: every Wycheproof vector gets the answer it must, and no weak public key is admitted (344.4815ms)
✔ ML-DSA-65: every Wycheproof verification vector gets the answer it must (111.3651ms)
ℹ tests 273
ℹ suites 0
ℹ pass 273
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 37541.7611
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
OK    registration: key created and certified by the TPM, accepted by the library — {"status":"accepted","reason":"hardware_credential_enrolled","credentialId":"J-AHr3oeKopSrJIDvtNAESGR5aMGreH2K45Ob4S9PvM","securityLevel":"tpm"}
OK    action signed by the TPM with the right PIN: accepted — {"status":"accepted","reason":"hardware_user_verified","account":"bench","device":"bench-pc","actionDigest":"fG7U3sUVvxGNmI5T6Ufd0UAW4syXvmtN6KXQTyP1HzQ","verification":"tpm-policy-per-use","securityLevel":"tpm","verifiedAt":1797951890914}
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
