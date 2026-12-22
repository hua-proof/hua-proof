[English](verification-results.md) · **Français**

# Vérifications de la version candidate 0.5.0-rc.1

Rapport produit par `node tools/make-verification-results.mjs` : chaque section est la sortie réelle de la commande indiquée. Les essais de chaque port natif se lancent dans son dossier (voir son README) ; la dernière section vérifie leurs sorties avec la référence.

Essais de la bibliothèque : 286 lancés, 286 réussis, 0 en échec, 0 sautés (un essai sauté n'est pas évalué, jamais réussi).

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
✔ in managed mode the journal line carries the reason the verdict gave (33.9608ms)
✔ a trust lifetime out of range is refused with the value and the range (29.1721ms)
✔ no function records one accepted reason in the journal and answers with another (3.0317ms)
✔ the first mistakes of a newcomer are refused with the rule, not with a bare word (3.9189ms)
✔ the guide for agents is shipped, in both languages, and the home guides lead to it (1.0703ms)
✔ the four recipes of the guide for agents run as written and print what their comments promise (14581.1657ms)
✔ the guide for agents says what the two agents had to guess (0.6018ms)
✔ every exported function of the type declarations has a comment (5.0828ms)
✔ a digest given in hexadecimal is refused with the name of the field and the form expected (0.7929ms)
✔ planned migration preserves identity, imposes a hard cutoff and refuses downgrade (116.0145ms)
✔ both quorums must be known and distinct, and every replacement proves possession (97.8489ms)
✔ quorum cannot change subject roles, issuers or directory bytes during planned migration (218.7563ms)
✔ a plan tied to a past legacy trust state cannot silently overwrite a newer edition (27.6348ms)
✔ new authorities alone renew and revoke after cutoff; expired trust fails closed (109.6409ms)
✔ persisted migration survives reopen; an out-of-band floor rejects a restored older configuration (7535.8594ms)
✔ signed emergency suspension closes both paths and cannot be lifted with a trust refresh (58.9654ms)
✔ post-cutoff administrative authority rotation raises the sequence floor without legacy fallback (61.0449ms)
✔ artifact and media commitments continue under the new profile without legacy fallback (59.9118ms)
✔ detached signed directory supports all 256 active identities within the pilot limit (23809.7995ms)
✔ an emergency stop cannot be defeated by delivering it before its plan or after its expiry (65.8747ms)
✔ the old authorities can stop a plan that has not arrived yet, and late, but never after the switch-over (27.6292ms)
✔ the history of the first profile still binds the second (26.466ms)
✔ migration roots that could never work are refused, and wrong roots can be replaced before any plan (19.4337ms)
✔ a malformed document gets a verdict, never an exception (3.8122ms)
✔ a document is judged on its signatures before its directory is decoded (21.0634ms)
✔ the health check follows a switch-over: planned, in force, stopped, and a stop that waits for its plan (32.0277ms)
✔ a realm can switch to composite keys: two signatures per proof, a floor of 3, artifacts and media included (57.3587ms)
✔ no half of a composite key may serve twice in a realm (RFC 10073, section 9.3) (96.8382ms)
✔ Android path: attestation plus possession, issue one action, reject replay (792.3244ms)
✔ Android policy rejects unknown CA, wrong challenge, no local auth and weak or modified devices (6252.3388ms)
✔ revoked cert or stale revocation status prevents a new action (576.8613ms)
✔ registered hardware rejects wrong action, signed request from another session, and wrong device key (384.3693ms)
✔ no downgrade to WebAuthn, and signed fleet revocation invalidates an outstanding hardware proof (550.3808ms)
✔ hardware alone cannot enroll a new device without independent integration approval (472.9294ms)
✔ revocation source uses bounded freshness, normalizes serials and never falls back to stale data (57.6476ms)
✔ Android: the key description belongs to the device key alone, on P-256, once (829.9535ms)
✔ Android policy configuration refuses every malformed setting (137.1062ms)
✔ Android: a real-world leaf without key identifier enrolls; the key outlives a short intermediate, not its own certificate (519.1266ms)
✔ App Attest path: attested Secure Enclave key, possession at enrollment, counter strictly increasing (328.1951ms)
✔ App Attest policy rejects every altered attestation (3419.8393ms)
✔ App Attest: development keys only under a development policy; revocation, staleness, approval, no downgrade (1036.0919ms)
✔ App Attest readers and configuration hold on their own (72.54ms)
✔ App Attest rules refuse with their own label before any library error (293.7373ms)
✔ any language can enroll, sign, verify and refuse a replay through the bridge (977.9534ms)
✔ the traceability journal is reachable from any language through the bridge (1278.6655ms)
✔ the bridge never hands out a private key in clear and refuses anything outside the library (1828.0315ms)
✔ a key kept by the host (HSM, secure element, other language) signs through a callback (1597.3421ms)
(node:13008) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ a reference is called only as itself: an extra key or an inherited method opens nothing (1439.7799ms)
(node:13008) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ no request can end the bridge: hostile names, a refused callback, a line beyond the bound (2076.1733ms)
✔ when the host goes away in the middle of a callback, the bridge answers and leaves (806.4736ms)
✔ an error answer says what failed without naming a folder of this machine (799.6656ms)
✔ the Python client drives the bridge with no warning (3688.8014ms)
✔ the health check and the explained reasons are reachable from any language through the bridge (846.9028ms)
✔ the alerts before expiry and the start-up control are reachable from any language through the bridge (595.003ms)
✔ the watch of the journal is reachable from any language through the bridge (541.2128ms)
✔ a realm switches to composite keys from any language through the bridge (623.2172ms)
✔ the real-browser check prints what the page sends quoted, so a page cannot forge a passing line (1420.2381ms)
✔ non-extractable browser key survives reopening IndexedDB and independently verifies in Node (144.6164ms)
✔ browser helpers convert descriptors and serialize registration and assertion responses (1.8612ms)
✔ a browser identity can hold a composite key: two non-extractable keys, two signatures, verified in Node (385.6088ms)
✔ an identity removed from the directory does not come back with one signature after it held two (240.7215ms)
✔ an identity removed from the directory is not recovered onto one signature after it held two (198.8259ms)
✔ a key retired before the store recorded halves is still refused as a half of a composite key (8250.8061ms)
✔ enrollment by proofs: a key whose half is already known is refused with a verdict, and the refusal is in the journal (32.6568ms)
✔ local store: an identity that holds a composite key is not rotated back to one signature (25.5999ms)
✔ every document has its French twin and every French document its English original (5.0785ms)
✔ twins share headings, tables and code examples, and link to each other on their first line (37.4682ms)
✔ code examples are in English in every document (8.117ms)
✔ every link of every document leads to a file that exists (43.9918ms)
✔ a document shipped in the package cites only shipped files, or says the file is in the source repository (75.9252ms)
✔ every file that a guide tells the reader to open inside the installed package is shipped (28.2137ms)
✔ the shipped examples import the library by its package name, so they run wherever it is installed (2.2794ms)
✔ the guide says the package is not published exactly as long as it is marked private (1.3626ms)
✔ the installation section says what a first user trips on (0.3902ms)
✔ the reference page has one line for every exported name, and no line for a name that is not exported (696.0934ms)
✔ the reference page names what an accepted verdict carries, for every function whose verdict carries something (2.962ms)
✔ a port guide that runs the reference implementation says to install its dependencies first (3.7355ms)
✔ every image of every document exists, and an image of a shipped document is shipped (68.1046ms)
✔ the logo is the same picture in every home page, in both languages, with a variant for dark screens (1.5682ms)
✔ a damaged proof is never accepted and never makes the verifier throw (5011.5445ms)
✔ damaged enrollment proofs never enroll anyone and never make the store throw (3309.8985ms)
✔ a damaged journal export is never reported intact against its checkpoint (623.3156ms)
✔ pinned roots: a list of one to eight distinct self-signed authorities, nothing else (61.7547ms)
✔ revocation status: required source, fresh, bounded, serial not listed, evidence not expired (0.9103ms)
✔ chain: bounded, no duplicates, known root, only the leaf may be a non-authority, all valid now and in order (223.5139ms)
✔ the independent OpenSSL check refuses alone what the Node checks accept (126.9423ms)
✔ leaf without key identifier: only the leaf is spared strict mode, never the authorities, never a lone leaf (443.3173ms)
✔ leaf issued by the pinned root itself: accepted only when asked for, and the root is still held to strict mode (477.9224ms)
✔ OpenSSL is started by an absolute path, never found in the current directory (27.4533ms)
✔ a revocation list in a shape that would revoke nothing is refused whole (7.6788ms)
✔ OpenSSL processes are bounded: a burst waits its turn, and beyond the waiting line it is refused (5726.2631ms)
✔ a new store in memory: nothing wrong, but nothing proven either (63.2831ms)
✔ a sound installation is said healthy only when every point is proven (10556.6138ms)
✔ each point is seen failing: clock, journal, budget, storage (14188.8912ms)
✔ a journal that is switched off is said so, and has no budget to report (2.2476ms)
✔ each trust domain has its own point: fresh, then expired (14.6157ms)
✔ OpenSSL is checked only on request, and every wrong answer is told apart (92.1288ms)
✔ every reason of the health check has its two sentences in both languages; wrong options are refused (217.0771ms)
✔ two receiving processes synchronize a revocation over real loopback HTTPS (10642.0806ms)
✔ RFC 10073: the extract is the one written by the extraction tool (2.2958ms)
✔ RFC 10073: both official signatures verify through the library, each only under its own context (36.2408ms)
✔ RFC 10073: the composite private key gives the composite public key, and signs what the public key verifies (5.1566ms)
✔ a profile-3 proof is accepted once, with its body, and refused when replayed (30.6938ms)
✔ either signature altered, removed, swapped or taken from profile 1: the proof is refused (41.589ms)
✔ the pinned key decides the profile: no downgrade to one signature, no profile-3 proof for an Ed25519 key (60.0065ms)
✔ the signatures are bound to this profile by the RFC 10073 context: a composite signature for another use is refused (21.3596ms)
✔ identity, context and time are checked as for profile 1 (53.9143ms)
✔ before a switch-over, managed realms, presence and recovery read profile 1 alone (11.3148ms)
✔ a composite key is read strictly: wrong length, non-canonical text, weak Ed25519 half (22.8498ms)
✔ every refusal of the composite module names its own cause (5.0285ms)
✔ external signers: both results are verified before a proof leaves the library (31.6877ms)
✔ a composite private key is saved encrypted (RFC 10073 form: seed then Ed25519 key) and read back (3961.813ms)
✔ no key reuse (RFC 10073, 9.3): a key or a half already known to the store is refused, in every direction (49.3146ms)
✔ an Ed25519 identity moves to profile 3 by rotation: its old key stops, its new proofs carry two signatures (23.1707ms)
✔ enrollment by proofs works with composite keys on either side (124.6665ms)
✔ the journal records profile 3 and its export still verifies (27.3864ms)
✔ unsolicited alert verifies with a pre-approved company key (13.8918ms)
✔ imitated issuer using a new key stays unestablished (34.9139ms)
✔ a changed message is refused and does not consume the original (11.0577ms)
✔ the right signer cannot replay across audiences or purposes (14.0881ms)
✔ expired, future, malformed and oversized proofs fail closed (36.0908ms)
✔ forged algorithm label and noncanonical headers are refused (3.5193ms)
✔ accept maximum payload exactly and refuse one byte more (9.864ms)
✔ two installations and an agent enroll as distinct identities (29.7461ms)
✔ a service endorsement alone cannot enroll; proof is bound to the exact endorsement (12.2001ms)
✔ a device cannot approve enrollment as a service or sign a bank notice (11.1511ms)
✔ administrative rotation preserves role and ID, retires old key, and revocation blocks signing (10.1673ms)
✔ rotation failure preserves the key; database rejects cross-identity key reuse (7.7695ms)
✔ receipt survives restart and is shared between independent database connections (8575.6369ms)
✔ a small backward clock step never makes an expired proof valid again (5.5421ms)
✔ encrypted private-key round trip with wrong passphrase refused (2796.4962ms)
✔ the encrypted PEM of earlier releases is still read, and no other PEM reaches the decoder (5.3324ms)
✔ revoking the service cascades to identities enrolled by that service only (8.4573ms)
✔ two simultaneous Node processes cannot accept the same notification (6012.8789ms)
✔ a trusted notice-only service is not an enrollment authority by default (6.7997ms)
✔ file-backed store requires private regular state and does not mutate unrelated SQLite databases (2984.8897ms)
✔ a directory another account can reach is refused on every platform, and so is an unverifiable platform (4162.6418ms)
✔ weak, noncanonical or mixed-order Ed25519 public keys are refused before they can be pinned (7.259ms)
✔ an accepted exchange leaves the same proof digest on both sides, and never its content (36.542ms)
✔ refusals and unknown signers are journaled with their reason (18.9182ms)
✔ unreadable input is counted per hour and never becomes a line (9.9499ms)
✔ enrollment journals the endorsement and the proof of possession (20.0085ms)
✔ a managed proof is journaled with the audience exactly as signed (18.209ms)
✔ a document signed by a quorum leaves one line per signature, with the verdict of the whole document (79.9742ms)
✔ no verdict without a line, no line without a verdict (6461.8223ms)
✔ the journal can be switched off without changing any verdict (4.0075ms)
✔ three states: not evaluated without a checkpoint, intact with one, broken when altered (17.399ms)
✔ every kind of alteration is named, with the line where it shows (31.8489ms)
✔ a checkpoint that cannot be trusted evaluates nothing (15.4014ms)
✔ lines are removed only up to a checkpoint, which becomes the new start (20.5ms)
✔ a store created before the journal existed gains one when reopened (7896.4254ms)
✔ alterations made directly in the database are seen by the store itself (3103.8863ms)
✔ two processes writing at the same time produce one single chain (5430.7078ms)
✔ a process killed while writing leaves a chain that still verifies (3620.1544ms)
✔ the published journal vectors still get the verdicts recorded for the native ports (14.1132ms)
✔ input that is not a complete, strictly formed proof never becomes a line (3.857ms)
✔ refusals have an hourly budget: beyond it they are counted, and accepted proofs are always written (6.0263ms)
✔ a journal exported in slices is verified as one journal (7.5011ms)
✔ reading or verifying the journal does not wait for the write lock (2345.6441ms)
✔ a store whose clock ran ahead can be repaired without reopening the door to replays (6.0392ms)
✔ a new-profile key is read by its length: ML-DSA-65 (profile 2) or composite (profile 3), nothing in between (22.4007ms)
✔ a token that is not a compact proof is refused before any reading (24.8833ms)
✔ the NIST ACVP extract is the one written by the extraction tool, with every kept case (10.8391ms)
✔ ML-DSA-65 key generation: every NIST seed gives exactly the NIST public key (34.421ms)
✔ ML-DSA-65 verification: every NIST case gets the answer NIST expects, through the key admission of the library (10.1661ms)
✔ ML-DSA-65 signing: every NIST signature verifies under the key derived from the NIST private key, and only with its context (119.9801ms)
✔ with nothing to examine, the alerts say so instead of saying that all is well (9.0221ms)
✔ pinned roots: the one that ended and the one that ends inside the delay are told, soonest first (109.5592ms)
✔ attested device keys: only the active ones that carry evidence, soonest first, and a cut list says it was cut (5.2238ms)
✔ the alerts speak both languages, name no folder, and refuse wrong options (131.3391ms)
✔ start-up control: a store in memory is refused for production, and opens only when allowed by name (12.5649ms)
✔ start-up control: a store on a file, with its journal and an identity, is fit; the journal off is not (8057.6126ms)
✔ start-up control: pinned roots and OpenSSL are judged when a hardware profile is announced (4341.657ms)
✔ start-up control: both languages, no folder named, wrong options refused, reasons never mixed with verdict reasons (459.8319ms)
✔ the npm card names the repository, its folder, the home page and the place for reports (1.8374ms)
✔ the Rust, C# and Go cards name the same repository (32.5255ms)
✔ each port guide says the port is not published exactly as long as its package card is locked (15.2331ms)
✔ the Rust, Python and C# cards carry the version of the library and what a registry page needs (2.3859ms)
✔ the guides shown by PyPI and NuGet contain no link to a neighbouring file (1.2274ms)
✔ every target of the C# port is a .NET release still supported by Microsoft (12.5033ms)
✔ full WebAuthn registration and session confirmation with independent device proof (204.4741ms)
✔ face, voice or call material sent without a device proof is not verified (128.5041ms)
✔ real credential still needs a proof from the correct enrolled installation (26.7646ms)
✔ device proof from one session cannot be reused in a different session (44.8781ms)
✔ action and account are locked to the active ticket (106.3241ms)
✔ presence without user verification or with wrong origin/RP ID is refused (133.3544ms)
✔ registration rejects sync-eligible credential flags by policy (28.2637ms)
✔ expired verification cannot be completed (44.9134ms)
✔ counter reuse rejected, distinct higher counter accepted (238.1641ms)
✔ parallel completion accepts a ticket only once (48.333ms)
✔ revoking the local credential invalidates an already-issued challenge (26.4455ms)
✔ rotating device key does not silently migrate local credential (22.9044ms)
✔ cannot enroll an agent directly as a user-verifying authenticator (26.4848ms)
✔ reusing a registered installation for a different account requires separate enrollment (21.8985ms)
✔ registration proof is bound to the enrolled device and does not silently transfer (49.3211ms)
✔ registration snapshots the account and installation before awaiting WebAuthn options (41.8054ms)
✔ verification snapshots the proof selected for one action before asynchronous checks (116.362ms)
✔ a valid WebAuthn assertion cannot complete after signed revocation reaches the verifier (168.6536ms)
✔ physical identity is not assumed: after profile migration the same account re-enrolls a fresh WebAuthn credential (299.83ms)
✔ one account on one device cannot exhaust the pending challenges of everybody else (98.4005ms)
✔ the device proof is judged before the response is examined (45.0789ms)
✔ after a switch-over to composite keys a device proves its presence with two signatures, and a floor of 3 refuses the others (229.7516ms)
✔ in a local store a composite device proves its presence, and a floor of 3 refuses an Ed25519 device (66.3034ms)
✔ a clean tree passes (5332.5214ms)
✔ every kind of private trace is refused (21378.7192ms)
✔ the copy of this tool inside the checked tree is not reported, an altered copy is (1584.2405ms)
✔ a declared contact address is accepted, a missing licence file is not (1565.6044ms)
✔ no source file holds a guard neutralised by an interrupted mutation check (779.2601ms)
✔ the mutation tool fails when it finds no guard, and reads a guard name literally (1174.6042ms)
✔ a package declared never published keeps its private mark, and only that one (2551.2601ms)
✔ the README shows exactly the JavaScript examples that are run here (1.1562ms)
✔ the JavaScript example of the README runs and prints the verified message (1090.4189ms)
✔ the storage example of the README creates its private folder and keeps the database on disk (7403.8936ms)
✔ the shipped tampering example gives one verdict per attempt: refused, accepted, refused, not established (618.2782ms)
✔ a genuine Apple App Attest attestation is accepted only for its app, its challenge, its environment and its time (1395.4982ms)
✔ a genuine Android Keystore chain (Pixel 8a): leaf without key identifier, strict authorities, readable key description (340.7861ms)
✔ genuine YubiKey registrations (packed): a leaf without key identifier issued by the pinned root itself (908.2963ms)
✔ every reason the library can give is explained, and nothing else is (12.42ms)
✔ each explanation says what happened and what to do, in both languages, for the operator only (2.3038ms)
✔ a real verdict is explained as it comes; an unknown or hostile reason is answered, never echoed (23.8664ms)
✔ after the ML-DSA cutover a lost machine is recovered by a distinct quorum and the lost key stops working (256.2772ms)
✔ one recovery approver, a publication authority or the recovery quorum alone never completes a recovery (185.2032ms)
✔ recovery authorities must be distinct from publication authorities, and are required (99.4365ms)
✔ a closed subject is never recoverable; a removed but known one is, without its old key (179.7837ms)
✔ a proposal made stale by a concurrent trust state, or proven by the lost key, is refused (103.149ms)
✔ after the cutover a receiver refreshes the ML-DSA trust state over real loopback HTTPS (3674.1523ms)
✔ a lost machine is recovered onto a composite key and keeps profile 3 from then on (116.0089ms)
✔ a replacement key that reuses a half of a known key is refused (RFC 10073, section 9.3) (80.3553ms)
✔ the linked-systems example compares the command with its own journal line, and they are the same proof (7330.9496ms)
✔ the Rust version announced is the one written in Cargo.toml, in both languages (1.016ms)
✔ no pinned Rust dependency needs a newer Rust than the one announced (2009.4443ms)
✔ the installation note says what npm really answers on an older Node.js, next to the command (1.3148ms)
✔ the minimum Node.js checked at load is the one the package and the guide announce (13.531ms)
✔ an older Node.js is refused with a sentence that names both versions (1.4115ms)
✔ the minimum itself and every newer Node.js load (0.287ms)
✔ a version that cannot be read is refused, never taken for a recent one (0.2789ms)
✔ on an older Node.js, importing the library or starting the bridge stops with that sentence (1269.191ms)
✔ the check runs before anything else when the library is imported (0.4686ms)
✔ every PowerShell script is pure ASCII or starts with a UTF-8 byte order mark (22.6792ms)
✔ every text file of the project is strict UTF-8 (92.8081ms)
✔ no script starts with an interpreter line ending in a carriage return (120.381ms)
✔ the repository tells Git never to convert line endings (0.9068ms)
✔ a value placed in a bench shell command is refused unless it is one plain word of its alphabet (1.5453ms)
✔ the TPM bench passes every value it writes into a shell command through that check (1.8716ms)
✔ TPM path: certified non-exportable key, one action per signature, no replay, both AIK algorithms (587.0043ms)
✔ TPM policy rejects every weakened key, foreign chain, wrong challenge and malformed AIK certificate (6082.4384ms)
✔ TPM: revoked AIK or stale status stops further actions; registration needs independent approval; no WebAuthn downgrade (354.7912ms)
✔ TPM policy configuration refuses an empty or missing authorization policy (4.941ms)
✔ TPM structure readers refuse truncation, trailing bytes and oversized values on their own (101.8384ms)
✔ AIK certificate rules hold on their own: one critical TCG name, single attributes, never a CA (20.9844ms)
✔ TPM configuration refuses a missing approval step or a malformed manufacturer list (4.5558ms)
✔ fresh quorum permits signed notification and independent receivers honor revocation (71.8879ms)
✔ missing or expired trust does not fall back to an approved local key (7.6249ms)
✔ fewer signatures, duplicate signers and outsider signatures cannot advance trust (14.8999ms)
✔ forks at an accepted sequence fail, identical snapshots are idempotent (11.9975ms)
✔ snapshot freshness, floor, and realm binding are all enforced (31.9703ms)
✔ revoked or reassigned public keys cannot be silently restored (13.9699ms)
✔ service removal requires issuer-dependent identities to be removed from snapshot (0.7856ms)
✔ persisted sequence floor and tombstones survive restart (5124.112ms)
✔ emergency authority replacement requires known local configuration and higher floor (18.6176ms)
✔ recovery uses separate approvals and replacement-key possession; second receiver sees the rotation (44.5092ms)
✔ confirmed artifact bytes and exact version must match an authorized publisher (11.1507ms)
✔ managed WebAuthn enrollment cannot use a stale local identity as a fallback (34.4803ms)
✔ externally held authority keys sign separately and misconfigured providers are refused (5.7723ms)
✔ configured HTTPS source transports a signed snapshot without deciding who is trusted (88.4588ms)
✔ media commitment checks exact bytes, ordering context and device, not human authenticity (38.1083ms)
✔ lost key can first be suspended; a closed identity cannot be recovered (83.9513ms)
✔ browser non-exportable installation key participates in managed packet and recovery (91.7838ms)
✔ authority replacement does not promote workload keys or demote previous trust anchors (40.1224ms)
✔ the Node verifier matches the cross-language origin-v1 vector sequence (18.9073ms)
✔ the JavaScript verifier matches the Python distributed trust fixture (51.4414ms)
✔ a quiet journal shows no sign; a journal switched off is not called quiet (164.5524ms)
✔ proofs not accepted in the name of one identity are told at the threshold, not below, and only for that identity (103.707ms)
✔ the window is exact on both sides: its first instant is inside, one millisecond earlier is outside, the future is outside (13.6643ms)
✔ a proof presented again and again is told as a replay; the first reception and other refusals are not counted as replays (16.2261ms)
✔ a reason that means something was altered or contradicted is told at its first line (19.109ms)
✔ the budget of refusals is told when nearly used up, then used up; what was not written keeps the whole from being called healthy (73.5148ms)
✔ the watch speaks both languages, names no folder, refuses wrong options, and its reasons are its own (71.7912ms)
✔ FIDO2 attestation: security key chained to the pinned root enrolls and confirms one action (193.0807ms)
✔ FIDO2 attestation refuses none, self attestation, foreign roots, unlisted models and forged signatures (492.7003ms)
✔ FIDO2 attestation: revoked batch, stale status or expired chain stop the next action; no credential crosses policies (393.0114ms)
✔ FIDO2 attestation configuration refuses unsupported formats, malformed models and mixing with hardware profiles (19.8826ms)
✔ FIDO2 attestation rules on the verifier output refuse with their own label (130.1723ms)
✔ FIDO2 attestation in 'tpm' format (Windows Hello): accepted only when configured and chained to the pinned root (654.7606ms)
✔ Ed25519: every Wycheproof vector gets the answer it must, and no weak public key is admitted (332.7287ms)
✔ ML-DSA-65: every Wycheproof verification vector gets the answer it must (90.0254ms)
ℹ tests 286
ℹ suites 0
ℹ pass 286
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 41664.8989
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
OK    registration: key created and certified by the TPM, accepted by the library — {"status":"accepted","reason":"hardware_credential_enrolled","credentialId":"M4ATE3uWadfo54-6qci_cvPJ8qq5MlY6p16f9bAGEr8","securityLevel":"tpm"}
OK    action signed by the TPM with the right PIN: accepted — {"status":"accepted","reason":"hardware_user_verified","account":"bench","device":"bench-pc","actionDigest":"fG7U3sUVvxGNmI5T6Ufd0UAW4syXvmtN6KXQTyP1HzQ","verification":"tpm-policy-per-use","securityLevel":"tpm","verifiedAt":1797965487967}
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
  machine journal 3 managed control-centre command accepted verified_with_fresh_trust
  machine journal 4 managed control-centre command refused already_received
  machine journal 5 managed control-centre command not_established unknown_signer
  machine journal 6 artifact control-centre release-artifact-v1 accepted artifact_bytes_match_trusted_publisher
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
