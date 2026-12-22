[English](verification-results.md) · **Français**

# Vérifications de la version candidate 0.5.0-rc.0

Rapport produit par `node tools/make-verification-results.mjs` : chaque section est la sortie réelle de la commande indiquée. Les essais de chaque port natif se lancent dans son dossier (voir son README) ; la dernière section vérifie leurs sorties avec la référence.

Essais de la bibliothèque : 277 lancés, 277 réussis, 0 en échec, 0 sautés (un essai sauté n'est pas évalué, jamais réussi).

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
✔ planned migration preserves identity, imposes a hard cutoff and refuses downgrade (160.1458ms)
✔ both quorums must be known and distinct, and every replacement proves possession (66.0362ms)
✔ quorum cannot change subject roles, issuers or directory bytes during planned migration (71.2059ms)
✔ a plan tied to a past legacy trust state cannot silently overwrite a newer edition (27.6231ms)
✔ new authorities alone renew and revoke after cutoff; expired trust fails closed (95.2633ms)
✔ persisted migration survives reopen; an out-of-band floor rejects a restored older configuration (7237.6557ms)
✔ signed emergency suspension closes both paths and cannot be lifted with a trust refresh (41.1106ms)
✔ post-cutoff administrative authority rotation raises the sequence floor without legacy fallback (79.1491ms)
✔ artifact and media commitments continue under the new profile without legacy fallback (42.3645ms)
✔ detached signed directory supports all 256 active identities within the pilot limit (19476.3762ms)
✔ an emergency stop cannot be defeated by delivering it before its plan or after its expiry (81.0106ms)
✔ the old authorities can stop a plan that has not arrived yet, and late, but never after the switch-over (36.6126ms)
✔ the history of the first profile still binds the second (29.8706ms)
✔ migration roots that could never work are refused, and wrong roots can be replaced before any plan (16.4423ms)
✔ a malformed document gets a verdict, never an exception (3.8778ms)
✔ a document is judged on its signatures before its directory is decoded (19.6407ms)
✔ the health check follows a switch-over: planned, in force, stopped, and a stop that waits for its plan (31.0383ms)
✔ a realm can switch to composite keys: two signatures per proof, a floor of 3, artifacts and media included (56.6528ms)
✔ no half of a composite key may serve twice in a realm (RFC 10073, section 9.3) (71.4069ms)
✔ Android path: attestation plus possession, issue one action, reject replay (609.4395ms)
✔ Android policy rejects unknown CA, wrong challenge, no local auth and weak or modified devices (5666.8709ms)
✔ revoked cert or stale revocation status prevents a new action (583.5713ms)
✔ registered hardware rejects wrong action, signed request from another session, and wrong device key (887.0721ms)
✔ no downgrade to WebAuthn, and signed fleet revocation invalidates an outstanding hardware proof (591.4604ms)
✔ hardware alone cannot enroll a new device without independent integration approval (400.6955ms)
✔ revocation source uses bounded freshness, normalizes serials and never falls back to stale data (29.1482ms)
✔ Android: the key description belongs to the device key alone, on P-256, once (793.6738ms)
✔ Android policy configuration refuses every malformed setting (74.8652ms)
✔ Android: a real-world leaf without key identifier enrolls; the key outlives a short intermediate, not its own certificate (303.51ms)
✔ App Attest path: attested Secure Enclave key, possession at enrollment, counter strictly increasing (281.7662ms)
✔ App Attest policy rejects every altered attestation (2292.0918ms)
✔ App Attest: development keys only under a development policy; revocation, staleness, approval, no downgrade (843.909ms)
✔ App Attest readers and configuration hold on their own (19.1271ms)
✔ App Attest rules refuse with their own label before any library error (473.6921ms)
✔ any language can enroll, sign, verify and refuse a replay through the bridge (676.3101ms)
✔ the traceability journal is reachable from any language through the bridge (1037.1972ms)
✔ the bridge never hands out a private key in clear and refuses anything outside the library (1624.5818ms)
✔ a key kept by the host (HSM, secure element, other language) signs through a callback (1312.9459ms)
(node:52848) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ a reference is called only as itself: an extra key or an inherited method opens nothing (990.0134ms)
(node:52848) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ no request can end the bridge: hostile names, a refused callback, a line beyond the bound (2352.9965ms)
✔ when the host goes away in the middle of a callback, the bridge answers and leaves (861.6741ms)
✔ an error answer says what failed without naming a folder of this machine (712.8757ms)
✔ the Python client drives the bridge with no warning (3230.701ms)
✔ the health check and the explained reasons are reachable from any language through the bridge (572.6697ms)
✔ the alerts before expiry and the start-up control are reachable from any language through the bridge (518.4718ms)
✔ the watch of the journal is reachable from any language through the bridge (492.9245ms)
✔ a realm switches to composite keys from any language through the bridge (681.6536ms)
✔ the real-browser check prints what the page sends quoted, so a page cannot forge a passing line (778.4274ms)
✔ non-extractable browser key survives reopening IndexedDB and independently verifies in Node (67.2685ms)
✔ browser helpers convert descriptors and serialize registration and assertion responses (1.4379ms)
✔ a browser identity can hold a composite key: two non-extractable keys, two signatures, verified in Node (297.5696ms)
✔ an identity removed from the directory does not come back with one signature after it held two (290.9098ms)
✔ an identity removed from the directory is not recovered onto one signature after it held two (108.7565ms)
✔ a key retired before the store recorded halves is still refused as a half of a composite key (7406.2533ms)
✔ enrollment by proofs: a key whose half is already known is refused with a verdict, and the refusal is in the journal (17.4582ms)
✔ local store: an identity that holds a composite key is not rotated back to one signature (21.9644ms)
✔ every document has its French twin and every French document its English original (3.1526ms)
✔ twins share headings, tables and code examples, and link to each other on their first line (15.5806ms)
✔ code examples are in English in every document (7.3971ms)
✔ every link of every document leads to a file that exists (25.6257ms)
✔ a document shipped in the package cites only shipped files, or says the file is in the source repository (21.7924ms)
✔ every file that a guide tells the reader to open inside the installed package is shipped (9.2663ms)
✔ the shipped examples import the library by its package name, so they run wherever it is installed (1.2092ms)
✔ the guide says the package is not published exactly as long as it is marked private (1.343ms)
✔ the installation section says what a first user trips on (0.4298ms)
✔ the reference page has one line for every exported name, and no line for a name that is not exported (496.5387ms)
✔ the reference page names what an accepted verdict carries, for every function whose verdict carries something (3.0134ms)
✔ a port guide that runs the reference implementation says to install its dependencies first (6.2407ms)
✔ every image of every document exists, and an image of a shipped document is shipped (22.4749ms)
✔ the logo is the same picture in every home page, in both languages, with a variant for dark screens (2.3939ms)
✔ a damaged proof is never accepted and never makes the verifier throw (3968.9293ms)
✔ damaged enrollment proofs never enroll anyone and never make the store throw (3263.0983ms)
✔ a damaged journal export is never reported intact against its checkpoint (570.4947ms)
✔ pinned roots: a list of one to eight distinct self-signed authorities, nothing else (35.6969ms)
✔ revocation status: required source, fresh, bounded, serial not listed, evidence not expired (0.601ms)
✔ chain: bounded, no duplicates, known root, only the leaf may be a non-authority, all valid now and in order (280.8928ms)
✔ the independent OpenSSL check refuses alone what the Node checks accept (127.4316ms)
✔ leaf without key identifier: only the leaf is spared strict mode, never the authorities, never a lone leaf (302.4202ms)
✔ leaf issued by the pinned root itself: accepted only when asked for, and the root is still held to strict mode (245.5521ms)
✔ OpenSSL is started by an absolute path, never found in the current directory (5.914ms)
✔ a revocation list in a shape that would revoke nothing is refused whole (0.6353ms)
✔ OpenSSL processes are bounded: a burst waits its turn, and beyond the waiting line it is refused (7185.0123ms)
✔ a new store in memory: nothing wrong, but nothing proven either (7.2665ms)
✔ a sound installation is said healthy only when every point is proven (9571.2762ms)
✔ each point is seen failing: clock, journal, budget, storage (11646.5144ms)
✔ a journal that is switched off is said so, and has no budget to report (1.7735ms)
✔ each trust domain has its own point: fresh, then expired (10.7968ms)
✔ OpenSSL is checked only on request, and every wrong answer is told apart (61.801ms)
✔ every reason of the health check has its two sentences in both languages; wrong options are refused (198.6885ms)
✔ two receiving processes synchronize a revocation over real loopback HTTPS (9105.8487ms)
✔ RFC 10073: the extract is the one written by the extraction tool (1.6989ms)
✔ RFC 10073: both official signatures verify through the library, each only under its own context (11.2919ms)
✔ RFC 10073: the composite private key gives the composite public key, and signs what the public key verifies (5.3887ms)
✔ a profile-3 proof is accepted once, with its body, and refused when replayed (18.0366ms)
✔ either signature altered, removed, swapped or taken from profile 1: the proof is refused (30.0625ms)
✔ the pinned key decides the profile: no downgrade to one signature, no profile-3 proof for an Ed25519 key (14.3453ms)
✔ the signatures are bound to this profile by the RFC 10073 context: a composite signature for another use is refused (11.0996ms)
✔ identity, context and time are checked as for profile 1 (20.7468ms)
✔ before a switch-over, managed realms, presence and recovery read profile 1 alone (12.4969ms)
✔ a composite key is read strictly: wrong length, non-canonical text, weak Ed25519 half (6.7025ms)
✔ every refusal of the composite module names its own cause (4.3664ms)
✔ external signers: both results are verified before a proof leaves the library (28.4171ms)
✔ a composite private key is saved encrypted (RFC 10073 form: seed then Ed25519 key) and read back (3267.4623ms)
✔ no key reuse (RFC 10073, 9.3): a key or a half already known to the store is refused, in every direction (19.6632ms)
✔ an Ed25519 identity moves to profile 3 by rotation: its old key stops, its new proofs carry two signatures (34.9108ms)
✔ enrollment by proofs works with composite keys on either side (146.9084ms)
✔ the journal records profile 3 and its export still verifies (16.5141ms)
✔ unsolicited alert verifies with a pre-approved company key (18.7132ms)
✔ imitated issuer using a new key stays unestablished (8.1456ms)
✔ a changed message is refused and does not consume the original (4.957ms)
✔ the right signer cannot replay across audiences or purposes (6.2616ms)
✔ expired, future, malformed and oversized proofs fail closed (19.9926ms)
✔ forged algorithm label and noncanonical headers are refused (2.6628ms)
✔ accept maximum payload exactly and refuse one byte more (8.9601ms)
✔ two installations and an agent enroll as distinct identities (18.8026ms)
✔ a service endorsement alone cannot enroll; proof is bound to the exact endorsement (15.7353ms)
✔ a device cannot approve enrollment as a service or sign a bank notice (5.8046ms)
✔ administrative rotation preserves role and ID, retires old key, and revocation blocks signing (17.0943ms)
✔ rotation failure preserves the key; database rejects cross-identity key reuse (5.248ms)
✔ receipt survives restart and is shared between independent database connections (7636.2125ms)
✔ a small backward clock step never makes an expired proof valid again (5.797ms)
✔ encrypted private-key round trip with wrong passphrase refused (2601.7789ms)
✔ the encrypted PEM of earlier releases is still read, and no other PEM reaches the decoder (5.4374ms)
✔ revoking the service cascades to identities enrolled by that service only (5.3899ms)
✔ two simultaneous Node processes cannot accept the same notification (4901.3561ms)
✔ a trusted notice-only service is not an enrollment authority by default (3.4434ms)
✔ file-backed store requires private regular state and does not mutate unrelated SQLite databases (2344.079ms)
✔ a directory another account can reach is refused on every platform, and so is an unverifiable platform (3304.3705ms)
✔ weak, noncanonical or mixed-order Ed25519 public keys are refused before they can be pinned (7.4421ms)
✔ an accepted exchange leaves the same proof digest on both sides, and never its content (17.7192ms)
✔ refusals and unknown signers are journaled with their reason (11.9153ms)
✔ unreadable input is counted per hour and never becomes a line (4.1168ms)
✔ enrollment journals the endorsement and the proof of possession (17.2843ms)
✔ a managed proof is journaled with the audience exactly as signed (20.1964ms)
✔ a document signed by a quorum leaves one line per signature, with the verdict of the whole document (55.9969ms)
✔ no verdict without a line, no line without a verdict (6144.6176ms)
✔ the journal can be switched off without changing any verdict (3.5794ms)
✔ three states: not evaluated without a checkpoint, intact with one, broken when altered (10.4056ms)
✔ every kind of alteration is named, with the line where it shows (12.0771ms)
✔ a checkpoint that cannot be trusted evaluates nothing (11.4887ms)
✔ lines are removed only up to a checkpoint, which becomes the new start (13.2634ms)
✔ a store created before the journal existed gains one when reopened (8060.4244ms)
✔ alterations made directly in the database are seen by the store itself (2055.0048ms)
✔ two processes writing at the same time produce one single chain (4171.7572ms)
✔ a process killed while writing leaves a chain that still verifies (3259.1108ms)
✔ the published journal vectors still get the verdicts recorded for the native ports (8.5328ms)
✔ input that is not a complete, strictly formed proof never becomes a line (3.4676ms)
✔ refusals have an hourly budget: beyond it they are counted, and accepted proofs are always written (4.0748ms)
✔ a journal exported in slices is verified as one journal (4.3944ms)
✔ reading or verifying the journal does not wait for the write lock (1833.2342ms)
✔ a store whose clock ran ahead can be repaired without reopening the door to replays (4.3629ms)
✔ a new-profile key is read by its length: ML-DSA-65 (profile 2) or composite (profile 3), nothing in between (10.6588ms)
✔ a token that is not a compact proof is refused before any reading (14.6874ms)
✔ the NIST ACVP extract is the one written by the extraction tool, with every kept case (3.7243ms)
✔ ML-DSA-65 key generation: every NIST seed gives exactly the NIST public key (21.1337ms)
✔ ML-DSA-65 verification: every NIST case gets the answer NIST expects, through the key admission of the library (11.9668ms)
✔ ML-DSA-65 signing: every NIST signature verifies under the key derived from the NIST private key, and only with its context (152.1691ms)
✔ with nothing to examine, the alerts say so instead of saying that all is well (11.0174ms)
✔ pinned roots: the one that ended and the one that ends inside the delay are told, soonest first (64.8449ms)
✔ attested device keys: only the active ones that carry evidence, soonest first, and a cut list says it was cut (6.0461ms)
✔ the alerts speak both languages, name no folder, and refuse wrong options (17.8001ms)
✔ start-up control: a store in memory is refused for production, and opens only when allowed by name (24.5526ms)
✔ start-up control: a store on a file, with its journal and an identity, is fit; the journal off is not (8130.3714ms)
✔ start-up control: pinned roots and OpenSSL are judged when a hardware profile is announced (4568.7523ms)
✔ start-up control: both languages, no folder named, wrong options refused, reasons never mixed with verdict reasons (473.5689ms)
✔ the npm card names the repository, its folder, the home page and the place for reports (2.4992ms)
✔ the Rust, C# and Go cards name the same repository (6.9262ms)
✔ each port guide says the port is not published exactly as long as its package card is locked (3.8722ms)
✔ the Rust, Python and C# cards carry the version of the library and what a registry page needs (1.3987ms)
✔ the guides shown by PyPI and NuGet contain no link to a neighbouring file (0.8685ms)
✔ every target of the C# port is a .NET release still supported by Microsoft (9.7052ms)
✔ full WebAuthn registration and session confirmation with independent device proof (154.0526ms)
✔ face, voice or call material sent without a device proof is not verified (42.2782ms)
✔ real credential still needs a proof from the correct enrolled installation (14.835ms)
✔ device proof from one session cannot be reused in a different session (26.1048ms)
✔ action and account are locked to the active ticket (19.1867ms)
✔ presence without user verification or with wrong origin/RP ID is refused (73.2149ms)
✔ registration rejects sync-eligible credential flags by policy (18.715ms)
✔ expired verification cannot be completed (15.2445ms)
✔ counter reuse rejected, distinct higher counter accepted (37.2609ms)
✔ parallel completion accepts a ticket only once (39.2046ms)
✔ revoking the local credential invalidates an already-issued challenge (39.599ms)
✔ rotating device key does not silently migrate local credential (102.2554ms)
✔ cannot enroll an agent directly as a user-verifying authenticator (12.9437ms)
✔ reusing a registered installation for a different account requires separate enrollment (35.8966ms)
✔ registration proof is bound to the enrolled device and does not silently transfer (26.4937ms)
✔ registration snapshots the account and installation before awaiting WebAuthn options (15.0485ms)
✔ verification snapshots the proof selected for one action before asynchronous checks (128.9487ms)
✔ a valid WebAuthn assertion cannot complete after signed revocation reaches the verifier (29.3125ms)
✔ physical identity is not assumed: after profile migration the same account re-enrolls a fresh WebAuthn credential (188.0038ms)
✔ one account on one device cannot exhaust the pending challenges of everybody else (132.313ms)
✔ the device proof is judged before the response is examined (15.9168ms)
✔ after a switch-over to composite keys a device proves its presence with two signatures, and a floor of 3 refuses the others (213.8619ms)
✔ in a local store a composite device proves its presence, and a floor of 3 refuses an Ed25519 device (339.5808ms)
✔ a clean tree passes (6562.8365ms)
✔ every kind of private trace is refused (18036.5621ms)
✔ the copy of this tool inside the checked tree is not reported, an altered copy is (1725.4703ms)
✔ a declared contact address is accepted, a missing licence file is not (2017.3918ms)
✔ no source file holds a guard neutralised by an interrupted mutation check (970.9632ms)
✔ the mutation tool fails when it finds no guard, and reads a guard name literally (1246.5547ms)
✔ a package declared never published keeps its private mark, and only that one (2490.9361ms)
✔ the README shows exactly the JavaScript examples that are run here (1.6073ms)
✔ the JavaScript example of the README runs and prints the verified message (1081.8933ms)
✔ the storage example of the README creates its private folder and keeps the database on disk (7963.5624ms)
✔ the shipped tampering example gives one verdict per attempt: refused, accepted, refused, not established (597.4999ms)
✔ a genuine Apple App Attest attestation is accepted only for its app, its challenge, its environment and its time (1803.2872ms)
✔ a genuine Android Keystore chain (Pixel 8a): leaf without key identifier, strict authorities, readable key description (467.0899ms)
✔ genuine YubiKey registrations (packed): a leaf without key identifier issued by the pinned root itself (1101.9125ms)
✔ every reason the library can give is explained, and nothing else is (47.9611ms)
✔ each explanation says what happened and what to do, in both languages, for the operator only (2.4013ms)
✔ a real verdict is explained as it comes; an unknown or hostile reason is answered, never echoed (16.5044ms)
✔ after the ML-DSA cutover a lost machine is recovered by a distinct quorum and the lost key stops working (175.9884ms)
✔ one recovery approver, a publication authority or the recovery quorum alone never completes a recovery (122.7973ms)
✔ recovery authorities must be distinct from publication authorities, and are required (90.4916ms)
✔ a closed subject is never recoverable; a removed but known one is, without its old key (190.5817ms)
✔ a proposal made stale by a concurrent trust state, or proven by the lost key, is refused (78.3782ms)
✔ after the cutover a receiver refreshes the ML-DSA trust state over real loopback HTTPS (3514.6322ms)
✔ a lost machine is recovered onto a composite key and keeps profile 3 from then on (102.2438ms)
✔ a replacement key that reuses a half of a known key is refused (RFC 10073, section 9.3) (50.516ms)
✔ the linked-systems example compares the command with its own journal line, and they are the same proof (6974.4505ms)
✔ the Rust version announced is the one written in Cargo.toml, in both languages (1.0248ms)
✔ no pinned Rust dependency needs a newer Rust than the one announced (1944.461ms)
✔ the installation note says what npm really answers on an older Node.js, next to the command (1.0784ms)
✔ the minimum Node.js checked at load is the one the package and the guide announce (5.1798ms)
✔ an older Node.js is refused with a sentence that names both versions (0.7192ms)
✔ the minimum itself and every newer Node.js load (0.2588ms)
✔ a version that cannot be read is refused, never taken for a recent one (0.3033ms)
✔ on an older Node.js, importing the library or starting the bridge stops with that sentence (1183.2562ms)
✔ the check runs before anything else when the library is imported (0.4809ms)
✔ every PowerShell script is pure ASCII or starts with a UTF-8 byte order mark (28.3038ms)
✔ every text file of the project is strict UTF-8 (88.3172ms)
✔ no script starts with an interpreter line ending in a carriage return (87.979ms)
✔ the repository tells Git never to convert line endings (0.8506ms)
✔ a value placed in a bench shell command is refused unless it is one plain word of its alphabet (1.6457ms)
✔ the TPM bench passes every value it writes into a shell command through that check (1.7888ms)
✔ TPM path: certified non-exportable key, one action per signature, no replay, both AIK algorithms (660.5877ms)
✔ TPM policy rejects every weakened key, foreign chain, wrong challenge and malformed AIK certificate (5021.8724ms)
✔ TPM: revoked AIK or stale status stops further actions; registration needs independent approval; no WebAuthn downgrade (386.3003ms)
✔ TPM policy configuration refuses an empty or missing authorization policy (5.0517ms)
✔ TPM structure readers refuse truncation, trailing bytes and oversized values on their own (62.7347ms)
✔ AIK certificate rules hold on their own: one critical TCG name, single attributes, never a CA (35.7938ms)
✔ TPM configuration refuses a missing approval step or a malformed manufacturer list (5.937ms)
✔ fresh quorum permits signed notification and independent receivers honor revocation (79.9532ms)
✔ missing or expired trust does not fall back to an approved local key (7.7285ms)
✔ fewer signatures, duplicate signers and outsider signatures cannot advance trust (16.0658ms)
✔ forks at an accepted sequence fail, identical snapshots are idempotent (10.5132ms)
✔ snapshot freshness, floor, and realm binding are all enforced (14.4434ms)
✔ revoked or reassigned public keys cannot be silently restored (28.6856ms)
✔ service removal requires issuer-dependent identities to be removed from snapshot (0.8225ms)
✔ persisted sequence floor and tombstones survive restart (4955.658ms)
✔ emergency authority replacement requires known local configuration and higher floor (14.9626ms)
✔ recovery uses separate approvals and replacement-key possession; second receiver sees the rotation (36.1301ms)
✔ confirmed artifact bytes and exact version must match an authorized publisher (9.3681ms)
✔ managed WebAuthn enrollment cannot use a stale local identity as a fallback (15.5409ms)
✔ externally held authority keys sign separately and misconfigured providers are refused (5.9158ms)
✔ configured HTTPS source transports a signed snapshot without deciding who is trusted (35.5745ms)
✔ media commitment checks exact bytes, ordering context and device, not human authenticity (12.236ms)
✔ lost key can first be suspended; a closed identity cannot be recovered (27.1327ms)
✔ browser non-exportable installation key participates in managed packet and recovery (51.4931ms)
✔ authority replacement does not promote workload keys or demote previous trust anchors (16.6654ms)
✔ the Node verifier matches the cross-language origin-v1 vector sequence (18.0976ms)
✔ the JavaScript verifier matches the Python distributed trust fixture (23.0031ms)
✔ a quiet journal shows no sign; a journal switched off is not called quiet (195.1347ms)
✔ proofs not accepted in the name of one identity are told at the threshold, not below, and only for that identity (90.3983ms)
✔ the window is exact on both sides: its first instant is inside, one millisecond earlier is outside, the future is outside (26.2175ms)
✔ a proof presented again and again is told as a replay; the first reception and other refusals are not counted as replays (18.3657ms)
✔ a reason that means something was altered or contradicted is told at its first line (50.597ms)
✔ the budget of refusals is told when nearly used up, then used up; what was not written keeps the whole from being called healthy (57.266ms)
✔ the watch speaks both languages, names no folder, refuses wrong options, and its reasons are its own (70.1231ms)
✔ FIDO2 attestation: security key chained to the pinned root enrolls and confirms one action (177.2165ms)
✔ FIDO2 attestation refuses none, self attestation, foreign roots, unlisted models and forged signatures (393.8329ms)
✔ FIDO2 attestation: revoked batch, stale status or expired chain stop the next action; no credential crosses policies (176.7971ms)
✔ FIDO2 attestation configuration refuses unsupported formats, malformed models and mixing with hardware profiles (18.2373ms)
✔ FIDO2 attestation rules on the verifier output refuse with their own label (106.0379ms)
✔ FIDO2 attestation in 'tpm' format (Windows Hello): accepted only when configured and chained to the pinned root (653.5405ms)
✔ Ed25519: every Wycheproof vector gets the answer it must, and no weak public key is admitted (382.9766ms)
✔ ML-DSA-65: every Wycheproof verification vector gets the answer it must (104.7813ms)
ℹ tests 277
ℹ suites 0
ℹ pass 277
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 36232.5473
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
OK    registration: key created and certified by the TPM, accepted by the library — {"status":"accepted","reason":"hardware_credential_enrolled","credentialId":"Wa_zafYuxulZq3aG7QvDuS3pswR9CkECs6Yn8aS1Yvo","securityLevel":"tpm"}
OK    action signed by the TPM with the right PIN: accepted — {"status":"accepted","reason":"hardware_user_verified","account":"bench","device":"bench-pc","actionDigest":"fG7U3sUVvxGNmI5T6Ufd0UAW4syXvmtN6KXQTyP1HzQ","verification":"tpm-policy-per-use","securityLevel":"tpm","verifiedAt":1797960942220}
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
Journal: the command is the same proof on both sides: true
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
