[English](verification-results.md) · **Français**

# Vérifications de la version candidate 0.5.0-rc.0

Rapport produit par `node tools/make-verification-results.mjs` : chaque section est la sortie réelle de la commande indiquée. Les essais de chaque port natif se lancent dans son dossier (voir son README) ; la dernière section vérifie leurs sorties avec la référence.

Essais de la bibliothèque : 269 lancés, 269 réussis, 0 en échec, 0 sautés (un essai sauté n'est pas évalué, jamais réussi).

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
✔ planned migration preserves identity, imposes a hard cutoff and refuses downgrade (123.6486ms)
✔ both quorums must be known and distinct, and every replacement proves possession (132.157ms)
✔ quorum cannot change subject roles, issuers or directory bytes during planned migration (83.6769ms)
✔ a plan tied to a past legacy trust state cannot silently overwrite a newer edition (24.9452ms)
✔ new authorities alone renew and revoke after cutoff; expired trust fails closed (85.5931ms)
✔ persisted migration survives reopen; an out-of-band floor rejects a restored older configuration (7520.9733ms)
✔ signed emergency suspension closes both paths and cannot be lifted with a trust refresh (46.6334ms)
✔ post-cutoff administrative authority rotation raises the sequence floor without legacy fallback (92.8569ms)
✔ artifact and media commitments continue under the new profile without legacy fallback (34.2598ms)
✔ detached signed directory supports all 256 active identities within the pilot limit (17837.2357ms)
✔ an emergency stop cannot be defeated by delivering it before its plan or after its expiry (58.946ms)
✔ the old authorities can stop a plan that has not arrived yet, and late, but never after the switch-over (27.3983ms)
✔ the history of the first profile still binds the second (28.1837ms)
✔ migration roots that could never work are refused, and wrong roots can be replaced before any plan (16.0864ms)
✔ a malformed document gets a verdict, never an exception (3.3953ms)
✔ a document is judged on its signatures before its directory is decoded (15.8658ms)
✔ the health check follows a switch-over: planned, in force, stopped, and a stop that waits for its plan (37.7404ms)
✔ a realm can switch to composite keys: two signatures per proof, a floor of 3, artifacts and media included (52.1529ms)
✔ no half of a composite key may serve twice in a realm (RFC 10073, section 9.3) (64.9347ms)
✔ Android path: attestation plus possession, issue one action, reject replay (477.3308ms)
✔ Android policy rejects unknown CA, wrong challenge, no local auth and weak or modified devices (4965.7114ms)
✔ revoked cert or stale revocation status prevents a new action (635.1784ms)
✔ registered hardware rejects wrong action, signed request from another session, and wrong device key (733.4636ms)
✔ no downgrade to WebAuthn, and signed fleet revocation invalidates an outstanding hardware proof (545.8606ms)
✔ hardware alone cannot enroll a new device without independent integration approval (599.5252ms)
✔ revocation source uses bounded freshness, normalizes serials and never falls back to stale data (31.6129ms)
✔ Android: the key description belongs to the device key alone, on P-256, once (749.8643ms)
✔ Android policy configuration refuses every malformed setting (94.6166ms)
✔ Android: a real-world leaf without key identifier enrolls; the key outlives a short intermediate, not its own certificate (330.3729ms)
✔ App Attest path: attested Secure Enclave key, possession at enrollment, counter strictly increasing (185.2025ms)
✔ App Attest policy rejects every altered attestation (1928.1979ms)
✔ App Attest: development keys only under a development policy; revocation, staleness, approval, no downgrade (529.2725ms)
✔ App Attest readers and configuration hold on their own (20.1429ms)
✔ App Attest rules refuse with their own label before any library error (370.3683ms)
✔ any language can enroll, sign, verify and refuse a replay through the bridge (748.7773ms)
✔ the traceability journal is reachable from any language through the bridge (787.9237ms)
✔ the bridge never hands out a private key in clear and refuses anything outside the library (1156.7715ms)
✔ a key kept by the host (HSM, secure element, other language) signs through a callback (862.0435ms)
(node:51968) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ a reference is called only as itself: an extra key or an inherited method opens nothing (1119.7005ms)
(node:51968) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ no request can end the bridge: hostile names, a refused callback, a line beyond the bound (1927.9379ms)
✔ when the host goes away in the middle of a callback, the bridge answers and leaves (1056.9554ms)
✔ an error answer says what failed without naming a folder of this machine (977.4853ms)
✔ the Python client drives the bridge with no warning (3344.9877ms)
✔ the health check and the explained reasons are reachable from any language through the bridge (452.9688ms)
✔ the alerts before expiry and the start-up control are reachable from any language through the bridge (428.7495ms)
✔ the watch of the journal is reachable from any language through the bridge (494.3839ms)
✔ a realm switches to composite keys from any language through the bridge (505.2667ms)
✔ the real-browser check prints what the page sends quoted, so a page cannot forge a passing line (922.1777ms)
✔ non-extractable browser key survives reopening IndexedDB and independently verifies in Node (78.6724ms)
✔ browser helpers convert descriptors and serialize registration and assertion responses (1.5856ms)
✔ a browser identity can hold a composite key: two non-extractable keys, two signatures, verified in Node (198.9491ms)
✔ an identity removed from the directory does not come back with one signature after it held two (185.9537ms)
✔ an identity removed from the directory is not recovered onto one signature after it held two (121.0022ms)
✔ a key retired before the store recorded halves is still refused as a half of a composite key (7192.354ms)
✔ enrollment by proofs: a key whose half is already known is refused with a verdict, and the refusal is in the journal (27.3783ms)
✔ local store: an identity that holds a composite key is not rotated back to one signature (20.0891ms)
✔ every document has its French twin and every French document its English original (3.287ms)
✔ twins share headings, tables and code examples, and link to each other on their first line (22.3803ms)
✔ code examples are in English in every document (7.0479ms)
✔ every link of every document leads to a file that exists (50.6298ms)
✔ a document shipped in the package cites only shipped files, or says the file is in the source repository (22.7085ms)
✔ every file that a guide tells the reader to open inside the installed package is shipped (11.4471ms)
✔ the shipped examples import the library by its package name, so they run wherever it is installed (3.567ms)
✔ the guide says the package is not published exactly as long as it is marked private (1.6276ms)
✔ the installation section says what a first user trips on (0.5712ms)
✔ the reference page has one line for every exported name, and no line for a name that is not exported (529.7771ms)
✔ the reference page names what an accepted verdict carries, for every function whose verdict carries something (6.4431ms)
✔ a port guide that runs the reference implementation says to install its dependencies first (2.8119ms)
✔ every image of every document exists, and an image of a shipped document is shipped (9.8869ms)
✔ the logo is the same picture in every home page, in both languages, with a variant for dark screens (1.4582ms)
✔ a damaged proof is never accepted and never makes the verifier throw (3791.7174ms)
✔ damaged enrollment proofs never enroll anyone and never make the store throw (3164.8387ms)
✔ a damaged journal export is never reported intact against its checkpoint (770.3758ms)
✔ pinned roots: a list of one to eight distinct self-signed authorities, nothing else (59.6201ms)
✔ revocation status: required source, fresh, bounded, serial not listed, evidence not expired (0.772ms)
✔ chain: bounded, no duplicates, known root, only the leaf may be a non-authority, all valid now and in order (230.7114ms)
✔ the independent OpenSSL check refuses alone what the Node checks accept (75.9792ms)
✔ leaf without key identifier: only the leaf is spared strict mode, never the authorities, never a lone leaf (271.5944ms)
✔ leaf issued by the pinned root itself: accepted only when asked for, and the root is still held to strict mode (191.5542ms)
✔ OpenSSL is started by an absolute path, never found in the current directory (6.5503ms)
✔ a revocation list in a shape that would revoke nothing is refused whole (2.3209ms)
✔ OpenSSL processes are bounded: a burst waits its turn, and beyond the waiting line it is refused (6534.528ms)
✔ a new store in memory: nothing wrong, but nothing proven either (11.7321ms)
✔ a sound installation is said healthy only when every point is proven (10087.3225ms)
✔ each point is seen failing: clock, journal, budget, storage (10127.3994ms)
✔ a journal that is switched off is said so, and has no budget to report (2.1031ms)
✔ each trust domain has its own point: fresh, then expired (12.4577ms)
✔ OpenSSL is checked only on request, and every wrong answer is told apart (65.8795ms)
✔ every reason of the health check has its two sentences in both languages; wrong options are refused (184.2868ms)
✔ two receiving processes synchronize a revocation over real loopback HTTPS (10157.9789ms)
✔ RFC 10073: the extract is the one written by the extraction tool (1.6392ms)
✔ RFC 10073: both official signatures verify through the library, each only under its own context (23.6975ms)
✔ RFC 10073: the composite private key gives the composite public key, and signs what the public key verifies (4.9349ms)
✔ a profile-3 proof is accepted once, with its body, and refused when replayed (16.3078ms)
✔ either signature altered, removed, swapped or taken from profile 1: the proof is refused (43.8661ms)
✔ the pinned key decides the profile: no downgrade to one signature, no profile-3 proof for an Ed25519 key (18.882ms)
✔ the signatures are bound to this profile by the RFC 10073 context: a composite signature for another use is refused (17.4917ms)
✔ identity, context and time are checked as for profile 1 (28.4343ms)
✔ before a switch-over, managed realms, presence and recovery read profile 1 alone (8.2096ms)
✔ a composite key is read strictly: wrong length, non-canonical text, weak Ed25519 half (4.8787ms)
✔ every refusal of the composite module names its own cause (6.0261ms)
✔ external signers: both results are verified before a proof leaves the library (24.7395ms)
✔ a composite private key is saved encrypted (RFC 10073 form: seed then Ed25519 key) and read back (2932.3968ms)
✔ no key reuse (RFC 10073, 9.3): a key or a half already known to the store is refused, in every direction (16.6158ms)
✔ an Ed25519 identity moves to profile 3 by rotation: its old key stops, its new proofs carry two signatures (15.8452ms)
✔ enrollment by proofs works with composite keys on either side (94.8952ms)
✔ the journal records profile 3 and its export still verifies (18.2147ms)
✔ unsolicited alert verifies with a pre-approved company key (25.7128ms)
✔ imitated issuer using a new key stays unestablished (9.9299ms)
✔ a changed message is refused and does not consume the original (6.3046ms)
✔ the right signer cannot replay across audiences or purposes (6.3195ms)
✔ expired, future, malformed and oversized proofs fail closed (17.5425ms)
✔ forged algorithm label and noncanonical headers are refused (4.8497ms)
✔ accept maximum payload exactly and refuse one byte more (8.154ms)
✔ two installations and an agent enroll as distinct identities (31.1836ms)
✔ a service endorsement alone cannot enroll; proof is bound to the exact endorsement (10.3791ms)
✔ a device cannot approve enrollment as a service or sign a bank notice (7.0778ms)
✔ administrative rotation preserves role and ID, retires old key, and revocation blocks signing (27.0872ms)
✔ rotation failure preserves the key; database rejects cross-identity key reuse (3.9331ms)
✔ receipt survives restart and is shared between independent database connections (8379.4148ms)
✔ a small backward clock step never makes an expired proof valid again (5.5598ms)
✔ encrypted private-key round trip with wrong passphrase refused (2395.7576ms)
✔ the encrypted PEM of earlier releases is still read, and no other PEM reaches the decoder (5.8027ms)
✔ revoking the service cascades to identities enrolled by that service only (6.33ms)
✔ two simultaneous Node processes cannot accept the same notification (3651.9609ms)
✔ a trusted notice-only service is not an enrollment authority by default (2.9102ms)
✔ file-backed store requires private regular state and does not mutate unrelated SQLite databases (2483.2314ms)
✔ a directory another account can reach is refused on every platform, and so is an unverifiable platform (3011.7478ms)
✔ weak, noncanonical or mixed-order Ed25519 public keys are refused before they can be pinned (7.1439ms)
✔ an accepted exchange leaves the same proof digest on both sides, and never its content (18.6872ms)
✔ refusals and unknown signers are journaled with their reason (12.132ms)
✔ unreadable input is counted per hour and never becomes a line (5.2898ms)
✔ enrollment journals the endorsement and the proof of possession (9.5403ms)
✔ a managed proof is journaled with the audience exactly as signed (16.5385ms)
✔ a document signed by a quorum leaves one line per signature, with the verdict of the whole document (50.6016ms)
✔ no verdict without a line, no line without a verdict (5992.4963ms)
✔ the journal can be switched off without changing any verdict (3.2597ms)
✔ three states: not evaluated without a checkpoint, intact with one, broken when altered (10.6916ms)
✔ every kind of alteration is named, with the line where it shows (13.6957ms)
✔ a checkpoint that cannot be trusted evaluates nothing (11.4111ms)
✔ lines are removed only up to a checkpoint, which becomes the new start (16.268ms)
✔ a store created before the journal existed gains one when reopened (7269.1138ms)
✔ alterations made directly in the database are seen by the store itself (1947.9366ms)
✔ two processes writing at the same time produce one single chain (4039.1992ms)
✔ a process killed while writing leaves a chain that still verifies (3263.7779ms)
✔ the published journal vectors still get the verdicts recorded for the native ports (9.9351ms)
✔ input that is not a complete, strictly formed proof never becomes a line (2.2388ms)
✔ refusals have an hourly budget: beyond it they are counted, and accepted proofs are always written (4.835ms)
✔ a journal exported in slices is verified as one journal (5.046ms)
✔ reading or verifying the journal does not wait for the write lock (1604.4027ms)
✔ a store whose clock ran ahead can be repaired without reopening the door to replays (4.9642ms)
✔ a new-profile key is read by its length: ML-DSA-65 (profile 2) or composite (profile 3), nothing in between (10.7756ms)
✔ a token that is not a compact proof is refused before any reading (8.8417ms)
✔ the NIST ACVP extract is the one written by the extraction tool, with every kept case (5.8144ms)
✔ ML-DSA-65 key generation: every NIST seed gives exactly the NIST public key (18.2682ms)
✔ ML-DSA-65 verification: every NIST case gets the answer NIST expects, through the key admission of the library (9.278ms)
✔ ML-DSA-65 signing: every NIST signature verifies under the key derived from the NIST private key, and only with its context (112.053ms)
✔ with nothing to examine, the alerts say so instead of saying that all is well (9.2384ms)
✔ pinned roots: the one that ended and the one that ends inside the delay are told, soonest first (68.8281ms)
✔ attested device keys: only the active ones that carry evidence, soonest first, and a cut list says it was cut (12.6468ms)
✔ the alerts speak both languages, name no folder, and refuse wrong options (120.6322ms)
✔ start-up control: a store in memory is refused for production, and opens only when allowed by name (27.8149ms)
✔ start-up control: a store on a file, with its journal and an identity, is fit; the journal off is not (8975.1787ms)
✔ start-up control: pinned roots and OpenSSL are judged when a hardware profile is announced (3266.2589ms)
✔ start-up control: both languages, no folder named, wrong options refused, reasons never mixed with verdict reasons (263.0259ms)
✔ the npm card names the repository, its folder, the home page and the place for reports (2.6917ms)
✔ the Rust, C# and Go cards name the same repository (4.263ms)
✔ every target of the C# port is a .NET release still supported by Microsoft (7.7578ms)
✔ full WebAuthn registration and session confirmation with independent device proof (78.4297ms)
✔ face, voice or call material sent without a device proof is not verified (22.329ms)
✔ real credential still needs a proof from the correct enrolled installation (20.8326ms)
✔ device proof from one session cannot be reused in a different session (16.4845ms)
✔ action and account are locked to the active ticket (113.1368ms)
✔ presence without user verification or with wrong origin/RP ID is refused (136.5409ms)
✔ registration rejects sync-eligible credential flags by policy (88.7456ms)
✔ expired verification cannot be completed (15.3597ms)
✔ counter reuse rejected, distinct higher counter accepted (210.2484ms)
✔ parallel completion accepts a ticket only once (64.5355ms)
✔ revoking the local credential invalidates an already-issued challenge (62.6007ms)
✔ rotating device key does not silently migrate local credential (22.3065ms)
✔ cannot enroll an agent directly as a user-verifying authenticator (12.1138ms)
✔ reusing a registered installation for a different account requires separate enrollment (37.997ms)
✔ registration proof is bound to the enrolled device and does not silently transfer (33.6714ms)
✔ registration snapshots the account and installation before awaiting WebAuthn options (29.4846ms)
✔ verification snapshots the proof selected for one action before asynchronous checks (18.269ms)
✔ a valid WebAuthn assertion cannot complete after signed revocation reaches the verifier (66.705ms)
✔ physical identity is not assumed: after profile migration the same account re-enrolls a fresh WebAuthn credential (133.9132ms)
✔ one account on one device cannot exhaust the pending challenges of everybody else (81.0471ms)
✔ the device proof is judged before the response is examined (69.3853ms)
✔ after a switch-over to composite keys a device proves its presence with two signatures, and a floor of 3 refuses the others (225.7536ms)
✔ in a local store a composite device proves its presence, and a floor of 3 refuses an Ed25519 device (168.9152ms)
✔ a clean tree passes (3274.8206ms)
✔ every kind of private trace is refused (17039.8722ms)
✔ the copy of this tool inside the checked tree is not reported, an altered copy is (1629.226ms)
✔ a declared contact address is accepted, a missing licence file is not (1584.0097ms)
✔ no source file holds a guard neutralised by an interrupted mutation check (747.1365ms)
✔ the mutation tool fails when it finds no guard, and reads a guard name literally (1139.7523ms)
✔ a package declared never published keeps its private mark, and only that one (2353.4651ms)
✔ the README shows exactly the JavaScript examples that are run here (0.9262ms)
✔ the JavaScript example of the README runs and prints the verified message (1282.765ms)
✔ the storage example of the README creates its private folder and keeps the database on disk (7605.1769ms)
✔ a genuine Apple App Attest attestation is accepted only for its app, its challenge, its environment and its time (1790.9643ms)
✔ a genuine Android Keystore chain (Pixel 8a): leaf without key identifier, strict authorities, readable key description (459.1831ms)
✔ genuine YubiKey registrations (packed): a leaf without key identifier issued by the pinned root itself (809.1093ms)
✔ every reason the library can give is explained, and nothing else is (8.4142ms)
✔ each explanation says what happened and what to do, in both languages, for the operator only (2.7106ms)
✔ a real verdict is explained as it comes; an unknown or hostile reason is answered, never echoed (18.3013ms)
✔ after the ML-DSA cutover a lost machine is recovered by a distinct quorum and the lost key stops working (250.2104ms)
✔ one recovery approver, a publication authority or the recovery quorum alone never completes a recovery (191.9915ms)
✔ recovery authorities must be distinct from publication authorities, and are required (176.8308ms)
✔ a closed subject is never recoverable; a removed but known one is, without its old key (230.0913ms)
✔ a proposal made stale by a concurrent trust state, or proven by the lost key, is refused (144.9796ms)
✔ after the cutover a receiver refreshes the ML-DSA trust state over real loopback HTTPS (3801.7395ms)
✔ a lost machine is recovered onto a composite key and keeps profile 3 from then on (98.2701ms)
✔ a replacement key that reuses a half of a known key is refused (RFC 10073, section 9.3) (49.719ms)
✔ the minimum Node.js checked at load is the one the package and the guide announce (5.9072ms)
✔ an older Node.js is refused with a sentence that names both versions (1.0856ms)
✔ the minimum itself and every newer Node.js load (0.8926ms)
✔ a version that cannot be read is refused, never taken for a recent one (0.28ms)
✔ on an older Node.js, importing the library or starting the bridge stops with that sentence (1221.7117ms)
✔ the check runs before anything else when the library is imported (0.4102ms)
✔ every PowerShell script is pure ASCII or starts with a UTF-8 byte order mark (21.9574ms)
✔ every text file of the project is strict UTF-8 (92.2281ms)
✔ no script starts with an interpreter line ending in a carriage return (70.3579ms)
✔ the repository tells Git never to convert line endings (2.5726ms)
✔ a value placed in a bench shell command is refused unless it is one plain word of its alphabet (10.9459ms)
✔ the TPM bench passes every value it writes into a shell command through that check (1.7161ms)
✔ TPM path: certified non-exportable key, one action per signature, no replay, both AIK algorithms (661.7291ms)
✔ TPM policy rejects every weakened key, foreign chain, wrong challenge and malformed AIK certificate (4156.7961ms)
✔ TPM: revoked AIK or stale status stops further actions; registration needs independent approval; no WebAuthn downgrade (324.8067ms)
✔ TPM policy configuration refuses an empty or missing authorization policy (4.7043ms)
✔ TPM structure readers refuse truncation, trailing bytes and oversized values on their own (51.8364ms)
✔ AIK certificate rules hold on their own: one critical TCG name, single attributes, never a CA (29.0879ms)
✔ TPM configuration refuses a missing approval step or a malformed manufacturer list (4.8416ms)
✔ fresh quorum permits signed notification and independent receivers honor revocation (117.3455ms)
✔ missing or expired trust does not fall back to an approved local key (15.3224ms)
✔ fewer signatures, duplicate signers and outsider signatures cannot advance trust (14.6057ms)
✔ forks at an accepted sequence fail, identical snapshots are idempotent (18.7507ms)
✔ snapshot freshness, floor, and realm binding are all enforced (19.9418ms)
✔ revoked or reassigned public keys cannot be silently restored (16.4249ms)
✔ service removal requires issuer-dependent identities to be removed from snapshot (1.1622ms)
✔ persisted sequence floor and tombstones survive restart (4217.9035ms)
✔ emergency authority replacement requires known local configuration and higher floor (15.6345ms)
✔ recovery uses separate approvals and replacement-key possession; second receiver sees the rotation (35.179ms)
✔ confirmed artifact bytes and exact version must match an authorized publisher (9.0896ms)
✔ managed WebAuthn enrollment cannot use a stale local identity as a fallback (14.6773ms)
✔ externally held authority keys sign separately and misconfigured providers are refused (5.606ms)
✔ configured HTTPS source transports a signed snapshot without deciding who is trusted (30.7779ms)
✔ media commitment checks exact bytes, ordering context and device, not human authenticity (11.335ms)
✔ lost key can first be suspended; a closed identity cannot be recovered (22.6794ms)
✔ browser non-exportable installation key participates in managed packet and recovery (28.9673ms)
✔ authority replacement does not promote workload keys or demote previous trust anchors (9.6803ms)
✔ the Node verifier matches the cross-language origin-v1 vector sequence (28.2895ms)
✔ the JavaScript verifier matches the Python distributed trust fixture (29.9116ms)
✔ a quiet journal shows no sign; a journal switched off is not called quiet (166.4647ms)
✔ proofs not accepted in the name of one identity are told at the threshold, not below, and only for that identity (177.2636ms)
✔ the window is exact on both sides: its first instant is inside, one millisecond earlier is outside, the future is outside (15.2527ms)
✔ a proof presented again and again is told as a replay; the first reception and other refusals are not counted as replays (61.496ms)
✔ a reason that means something was altered or contradicted is told at its first line (41.344ms)
✔ the budget of refusals is told when nearly used up, then used up; what was not written keeps the whole from being called healthy (61.6191ms)
✔ the watch speaks both languages, names no folder, refuses wrong options, and its reasons are its own (131.7604ms)
✔ FIDO2 attestation: security key chained to the pinned root enrolls and confirms one action (339.1619ms)
✔ FIDO2 attestation refuses none, self attestation, foreign roots, unlisted models and forged signatures (337.5686ms)
✔ FIDO2 attestation: revoked batch, stale status or expired chain stop the next action; no credential crosses policies (153.3983ms)
✔ FIDO2 attestation configuration refuses unsupported formats, malformed models and mixing with hardware profiles (18.5271ms)
✔ FIDO2 attestation rules on the verifier output refuse with their own label (94.7123ms)
✔ FIDO2 attestation in 'tpm' format (Windows Hello): accepted only when configured and chained to the pinned root (592.3754ms)
✔ Ed25519: every Wycheproof vector gets the answer it must, and no weak public key is admitted (275.2744ms)
✔ ML-DSA-65: every Wycheproof verification vector gets the answer it must (110.988ms)
ℹ tests 269
ℹ suites 0
ℹ pass 269
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 30572.2869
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
OK    registration: key created and certified by the TPM, accepted by the library — {"status":"accepted","reason":"hardware_credential_enrolled","credentialId":"GvQlSqlpLtHHe-Yjo9KEAqJt4Jk1XvWlUbUjshTO_8I","securityLevel":"tpm"}
OK    action signed by the TPM with the right PIN: accepted — {"status":"accepted","reason":"hardware_user_verified","account":"bench","device":"bench-pc","actionDigest":"fG7U3sUVvxGNmI5T6Ufd0UAW4syXvmtN6KXQTyP1HzQ","verification":"tpm-policy-per-use","securityLevel":"tpm","verifiedAt":1797942441067}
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
