[English](verification-results.md) · **Français**

# Vérifications de la version candidate 0.5.0-rc.2

Rapport produit par `node tools/make-verification-results.mjs` : chaque section est la sortie réelle de la commande indiquée. Les essais de chaque port natif se lancent dans son dossier (voir son README) ; la dernière section vérifie leurs sorties avec la référence.

Essais de la bibliothèque : 293 lancés, 293 réussis, 0 en échec, 0 sautés (un essai sauté n'est pas évalué, jamais réussi).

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
✔ in managed mode the journal line carries the reason the verdict gave (135.5816ms)
✔ a trust lifetime out of range is refused with the value and the range (63.7904ms)
✔ no function records one accepted reason in the journal and answers with another (15.8117ms)
✔ the first mistakes of a newcomer are refused with the rule, not with a bare word (28.2636ms)
✔ the guide for agents is shipped, in both languages, and the home guides lead to it (10.7304ms)
✔ the four recipes of the guide for agents run as written and print what their comments promise (65558.0799ms)
✔ the guide for agents says what the two agents had to guess (0.5554ms)
✔ every exported function of the type declarations has a comment (30.7169ms)
✔ a digest given in hexadecimal is refused with the name of the field and the form expected (0.7775ms)
✔ the README announces the number of recipes the guide for agents really holds (16.071ms)
✔ no link of a shipped document points outside the package (56.8961ms)
✔ planned migration preserves identity, imposes a hard cutoff and refuses downgrade (418.9495ms)
✔ both quorums must be known and distinct, and every replacement proves possession (355.8671ms)
✔ quorum cannot change subject roles, issuers or directory bytes during planned migration (354.0551ms)
✔ a plan tied to a past legacy trust state cannot silently overwrite a newer edition (134.3184ms)
✔ new authorities alone renew and revoke after cutoff; expired trust fails closed (415.8861ms)
✔ persisted migration survives reopen; an out-of-band floor rejects a restored older configuration (40868.9327ms)
✔ signed emergency suspension closes both paths and cannot be lifted with a trust refresh (167.5605ms)
✔ post-cutoff administrative authority rotation raises the sequence floor without legacy fallback (250.3052ms)
✔ artifact and media commitments continue under the new profile without legacy fallback (215.1194ms)
✔ detached signed directory supports all 256 active identities within the pilot limit (79446.6054ms)
✔ an emergency stop cannot be defeated by delivering it before its plan or after its expiry (317.6589ms)
✔ the old authorities can stop a plan that has not arrived yet, and late, but never after the switch-over (186.4025ms)
✔ the history of the first profile still binds the second (153.0941ms)
✔ migration roots that could never work are refused, and wrong roots can be replaced before any plan (98.5547ms)
✔ a malformed document gets a verdict, never an exception (18.0125ms)
✔ a document is judged on its signatures before its directory is decoded (101.9768ms)
✔ the health check follows a switch-over: planned, in force, stopped, and a stop that waits for its plan (142.3858ms)
✔ a realm can switch to composite keys: two signatures per proof, a floor of 3, artifacts and media included (409.2451ms)
✔ no half of a composite key may serve twice in a realm (RFC 10073, section 9.3) (417.0371ms)
✔ Android path: attestation plus possession, issue one action, reject replay (1165.0681ms)
✔ Android policy rejects unknown CA, wrong challenge, no local auth and weak or modified devices (9725.0207ms)
✔ revoked cert or stale revocation status prevents a new action (840.9869ms)
✔ registered hardware rejects wrong action, signed request from another session, and wrong device key (972.2641ms)
✔ no downgrade to WebAuthn, and signed fleet revocation invalidates an outstanding hardware proof (1082.7328ms)
✔ hardware alone cannot enroll a new device without independent integration approval (683.5484ms)
✔ revocation source uses bounded freshness, normalizes serials and never falls back to stale data (177.2206ms)
✔ Android: the key description belongs to the device key alone, on P-256, once (1488.7605ms)
✔ Android policy configuration refuses every malformed setting (139.2417ms)
✔ Android: a real-world leaf without key identifier enrolls; the key outlives a short intermediate, not its own certificate (654.9922ms)
✔ App Attest path: attested Secure Enclave key, possession at enrollment, counter strictly increasing (737.7558ms)
✔ App Attest policy rejects every altered attestation (5209.2254ms)
✔ App Attest: development keys only under a development policy; revocation, staleness, approval, no downgrade (2361.7516ms)
✔ App Attest readers and configuration hold on their own (243.9349ms)
✔ App Attest rules refuse with their own label before any library error (319.1198ms)
✔ any language can enroll, sign, verify and refuse a replay through the bridge (2616.8662ms)
✔ the traceability journal is reachable from any language through the bridge (2490.9816ms)
✔ the bridge never hands out a private key in clear and refuses anything outside the library (7071.2676ms)
✔ a key kept by the host (HSM, secure element, other language) signs through a callback (2333.9409ms)
(node:19404) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ a reference is called only as itself: an extra key or an inherited method opens nothing (2535.902ms)
(node:19404) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ no request can end the bridge: hostile names, a refused callback, a line beyond the bound (3559.5571ms)
✔ when the host goes away in the middle of a callback, the bridge answers and leaves (3089.497ms)
✔ an error answer says what failed without naming a folder of this machine (3044.9197ms)
✔ the Python client drives the bridge with no warning (14855.207ms)
✔ the health check and the explained reasons are reachable from any language through the bridge (3266.1216ms)
✔ the alerts before expiry and the start-up control are reachable from any language through the bridge (2289.4633ms)
✔ the watch of the journal is reachable from any language through the bridge (3311.6711ms)
✔ a realm switches to composite keys from any language through the bridge (5465.5258ms)
✔ the real-browser check prints what the page sends quoted, so a page cannot forge a passing line (3051.3076ms)
✔ non-extractable browser key survives reopening IndexedDB and independently verifies in Node (263.4566ms)
✔ browser helpers convert descriptors and serialize registration and assertion responses (13.7295ms)
✔ a browser identity can hold a composite key: two non-extractable keys, two signatures, verified in Node (479.1744ms)
✔ an identity removed from the directory does not come back with one signature after it held two (816.3535ms)
✔ an identity removed from the directory is not recovered onto one signature after it held two (540.9353ms)
✔ a key retired before the store recorded halves is still refused as a half of a composite key (49818.6486ms)
✔ enrollment by proofs: a key whose half is already known is refused with a verdict, and the refusal is in the journal (20.0199ms)
✔ local store: an identity that holds a composite key is not rotated back to one signature (21.1337ms)
✔ every document has its French twin and every French document its English original (3.1864ms)
✔ twins share headings, tables and code examples, and link to each other on their first line (99.971ms)
✔ code examples are in English in every document (45.9842ms)
✔ every link of every document leads to a file that exists (110.1703ms)
✔ a document shipped in the package cites only shipped files, or says the file is in the source repository (97.8818ms)
✔ every file that a guide tells the reader to open inside the installed package is shipped (60.0354ms)
✔ the shipped examples import the library by its package name, so they run wherever it is installed (2.4025ms)
✔ the guide says the package is not published exactly as long as it is marked private (20.6656ms)
✔ the installation section says what a first user trips on (0.5499ms)
✔ the reference page has one line for every exported name, and no line for a name that is not exported (1897.5028ms)
✔ the reference page names what an accepted verdict carries, for every function whose verdict carries something (14.3078ms)
✔ a port guide that runs the reference implementation says to install its dependencies first (12.2166ms)
✔ every image of every document exists, and an image of a shipped document is shipped (60.5883ms)
✔ the logo is the same picture in every home page, in both languages, with a variant for dark screens (9.2546ms)
✔ a damaged proof is never accepted and never makes the verifier throw (18252.5432ms)
✔ damaged enrollment proofs never enroll anyone and never make the store throw (13859.622ms)
✔ a damaged journal export is never reported intact against its checkpoint (1930.1593ms)
✔ pinned roots: a list of one to eight distinct self-signed authorities, nothing else (108.4217ms)
✔ revocation status: required source, fresh, bounded, serial not listed, evidence not expired (0.5253ms)
✔ chain: bounded, no duplicates, known root, only the leaf may be a non-authority, all valid now and in order (787.3427ms)
✔ the independent OpenSSL check refuses alone what the Node checks accept (320.0669ms)
✔ leaf without key identifier: only the leaf is spared strict mode, never the authorities, never a lone leaf (949.4479ms)
✔ leaf issued by the pinned root itself: accepted only when asked for, and the root is still held to strict mode (551.7192ms)
✔ OpenSSL is started by an absolute path, never found in the current directory (20.5076ms)
✔ a revocation list in a shape that would revoke nothing is refused whole (2.1369ms)
✔ OpenSSL processes are bounded: a burst waits its turn, and beyond the waiting line it is refused (8308.4027ms)
✔ a new store in memory: nothing wrong, but nothing proven either (36.2054ms)
✔ a sound installation is said healthy only when every point is proven (62816.333ms)
✔ each point is seen failing: clock, journal, budget, storage (84148.3795ms)
✔ a journal that is switched off is said so, and has no budget to report (3.0612ms)
✔ each trust domain has its own point: fresh, then expired (58.5292ms)
✔ OpenSSL is checked only on request, and every wrong answer is told apart (201.4963ms)
✔ every reason of the health check has its two sentences in both languages; wrong options are refused (595.0451ms)
✔ two receiving processes synchronize a revocation over real loopback HTTPS (56358.1413ms)
✔ RFC 10073: the extract is the one written by the extraction tool (9.1557ms)
✔ RFC 10073: both official signatures verify through the library, each only under its own context (50.066ms)
✔ RFC 10073: the composite private key gives the composite public key, and signs what the public key verifies (14.1239ms)
✔ a profile-3 proof is accepted once, with its body, and refused when replayed (90.1516ms)
✔ either signature altered, removed, swapped or taken from profile 1: the proof is refused (153.3568ms)
✔ the pinned key decides the profile: no downgrade to one signature, no profile-3 proof for an Ed25519 key (89.6147ms)
✔ the signatures are bound to this profile by the RFC 10073 context: a composite signature for another use is refused (33.6808ms)
✔ identity, context and time are checked as for profile 1 (283.4406ms)
✔ before a switch-over, managed realms, presence and recovery read profile 1 alone (23.2149ms)
✔ a composite key is read strictly: wrong length, non-canonical text, weak Ed25519 half (4.8374ms)
✔ every refusal of the composite module names its own cause (21.3015ms)
✔ external signers: both results are verified before a proof leaves the library (93.1752ms)
✔ a composite private key is saved encrypted (RFC 10073 form: seed then Ed25519 key) and read back (6214.1124ms)
✔ no key reuse (RFC 10073, 9.3): a key or a half already known to the store is refused, in every direction (17.3749ms)
✔ an Ed25519 identity moves to profile 3 by rotation: its old key stops, its new proofs carry two signatures (14.0098ms)
✔ enrollment by proofs works with composite keys on either side (464.5409ms)
✔ the journal records profile 3 and its export still verifies (157.545ms)
✔ unsolicited alert verifies with a pre-approved company key (62.0204ms)
✔ imitated issuer using a new key stays unestablished (33.4344ms)
✔ a changed message is refused and does not consume the original (27.3006ms)
✔ the right signer cannot replay across audiences or purposes (41.3479ms)
✔ expired, future, malformed and oversized proofs fail closed (29.5737ms)
✔ forged algorithm label and noncanonical headers are refused (13.8391ms)
✔ accept maximum payload exactly and refuse one byte more (37.9067ms)
✔ two installations and an agent enroll as distinct identities (90.4869ms)
✔ a service endorsement alone cannot enroll; proof is bound to the exact endorsement (46.0602ms)
✔ a device cannot approve enrollment as a service or sign a bank notice (29.0641ms)
✔ administrative rotation preserves role and ID, retires old key, and revocation blocks signing (52.534ms)
✔ rotation failure preserves the key; database rejects cross-identity key reuse (14.6674ms)
✔ receipt survives restart and is shared between independent database connections (64867.8376ms)
✔ a small backward clock step never makes an expired proof valid again (20.5468ms)
✔ encrypted private-key round trip with wrong passphrase refused (4004.6802ms)
✔ the encrypted PEM of earlier releases is still read, and no other PEM reaches the decoder (39.5459ms)
✔ revoking the service cascades to identities enrolled by that service only (26.9356ms)
✔ two simultaneous Node processes cannot accept the same notification (33950.0245ms)
✔ a trusted notice-only service is not an enrollment authority by default (50.042ms)
✔ file-backed store requires private regular state and does not mutate unrelated SQLite databases (21698.3036ms)
✔ a directory another account can reach is refused on every platform, and so is an unverifiable platform (24241.1361ms)
✔ weak, noncanonical or mixed-order Ed25519 public keys are refused before they can be pinned (31.8033ms)
✔ an accepted exchange leaves the same proof digest on both sides, and never its content (102.7446ms)
✔ refusals and unknown signers are journaled with their reason (89.0222ms)
✔ unreadable input is counted per hour and never becomes a line (22.5117ms)
✔ enrollment journals the endorsement and the proof of possession (68.5211ms)
✔ a managed proof is journaled with the audience exactly as signed (141.0698ms)
✔ a document signed by a quorum leaves one line per signature, with the verdict of the whole document (457.3752ms)
✔ no verdict without a line, no line without a verdict (31905.9377ms)
✔ the journal can be switched off without changing any verdict (3.5514ms)
✔ three states: not evaluated without a checkpoint, intact with one, broken when altered (9.6184ms)
✔ every kind of alteration is named, with the line where it shows (12.4367ms)
✔ a checkpoint that cannot be trusted evaluates nothing (165.964ms)
✔ lines are removed only up to a checkpoint, which becomes the new start (20.1597ms)
✔ a store created before the journal existed gains one when reopened (54087.9855ms)
✔ alterations made directly in the database are seen by the store itself (19855.8423ms)
✔ two processes writing at the same time produce one single chain (26774.4624ms)
✔ a process killed while writing leaves a chain that still verifies (20874.9864ms)
✔ the published journal vectors still get the verdicts recorded for the native ports (21.0524ms)
✔ input that is not a complete, strictly formed proof never becomes a line (7.0052ms)
✔ refusals have an hourly budget: beyond it they are counted, and accepted proofs are always written (8.3625ms)
✔ a journal exported in slices is verified as one journal (13.0213ms)
✔ reading or verifying the journal does not wait for the write lock (10712.2837ms)
✔ a store whose clock ran ahead can be repaired without reopening the door to replays (21.6441ms)
✔ a new-profile key is read by its length: ML-DSA-65 (profile 2) or composite (profile 3), nothing in between (86.8193ms)
✔ a token that is not a compact proof is refused before any reading (50.8639ms)
✔ the NIST ACVP extract is the one written by the extraction tool, with every kept case (40.9952ms)
✔ ML-DSA-65 key generation: every NIST seed gives exactly the NIST public key (156.1961ms)
✔ ML-DSA-65 verification: every NIST case gets the answer NIST expects, through the key admission of the library (124.3342ms)
✔ ML-DSA-65 signing: every NIST signature verifies under the key derived from the NIST private key, and only with its context (1165.4796ms)
✔ with nothing to examine, the alerts say so instead of saying that all is well (64.0245ms)
✔ pinned roots: the one that ended and the one that ends inside the delay are told, soonest first (295.5709ms)
✔ attested device keys: only the active ones that carry evidence, soonest first, and a cut list says it was cut (49.8069ms)
✔ the alerts speak both languages, name no folder, and refuse wrong options (162.3862ms)
✔ start-up control: a store in memory is refused for production, and opens only when allowed by name (98.3426ms)
✔ start-up control: a store on a file, with its journal and an identity, is fit; the journal off is not (52457.2675ms)
✔ start-up control: pinned roots and OpenSSL are judged when a hardware profile is announced (29315.6738ms)
✔ start-up control: both languages, no folder named, wrong options refused, reasons never mixed with verdict reasons (2949.8826ms)
✔ the npm card names the repository, its folder, the home page and the place for reports (32.6566ms)
✔ the Rust, C# and Go cards name the same repository (16.5261ms)
✔ each port guide says the port is not published exactly as long as its package card is locked (17.8387ms)
✔ the Rust, Python and C# cards carry the version of the library and what a registry page needs (31.1882ms)
✔ the guides shown by PyPI and NuGet contain no link to a neighbouring file (0.7359ms)
✔ every target of the C# port is a .NET release still supported by Microsoft (47.8782ms)
✔ full WebAuthn registration and session confirmation with independent device proof (282.2684ms)
✔ face, voice or call material sent without a device proof is not verified (148.8218ms)
✔ real credential still needs a proof from the correct enrolled installation (91.8364ms)
✔ device proof from one session cannot be reused in a different session (92.8586ms)
✔ action and account are locked to the active ticket (107.8014ms)
✔ presence without user verification or with wrong origin/RP ID is refused (158.6387ms)
✔ registration rejects sync-eligible credential flags by policy (105.4581ms)
✔ expired verification cannot be completed (107.0407ms)
✔ counter reuse rejected, distinct higher counter accepted (228.0048ms)
✔ parallel completion accepts a ticket only once (136.7451ms)
✔ revoking the local credential invalidates an already-issued challenge (109.6731ms)
✔ rotating device key does not silently migrate local credential (147.2281ms)
✔ cannot enroll an agent directly as a user-verifying authenticator (77.4541ms)
✔ reusing a registered installation for a different account requires separate enrollment (75.9914ms)
✔ registration proof is bound to the enrolled device and does not silently transfer (94.2136ms)
✔ registration snapshots the account and installation before awaiting WebAuthn options (75.3053ms)
✔ verification snapshots the proof selected for one action before asynchronous checks (127.9771ms)
✔ a valid WebAuthn assertion cannot complete after signed revocation reaches the verifier (176.4537ms)
✔ physical identity is not assumed: after profile migration the same account re-enrolls a fresh WebAuthn credential (494.2122ms)
✔ one account on one device cannot exhaust the pending challenges of everybody else (271.1984ms)
✔ the device proof is judged before the response is examined (85.9176ms)
✔ after a switch-over to composite keys a device proves its presence with two signatures, and a floor of 3 refuses the others (611.684ms)
✔ in a local store a composite device proves its presence, and a floor of 3 refuses an Ed25519 device (218.1811ms)
✔ a clean tree passes (35653.0081ms)
✔ every kind of private trace is refused (136577.5997ms)
✔ a workstation path inside a binary file or a package is refused (40756.4206ms)
✔ the copy of this tool inside the checked tree is not reported, an altered copy is (4382.7074ms)
✔ a declared contact address is accepted, a missing licence file is not (4549.7764ms)
✔ the npm command of the gate reads the tracked files, not the installed dependencies (0.3236ms)
✔ no source file holds a guard neutralised by an interrupted mutation check (2227.6398ms)
✔ the mutation tool fails when it finds no guard, and reads a guard name literally (2518.3156ms)
✔ a package declared never published keeps its private mark, and only that one (7104.0104ms)
✔ the README shows exactly the JavaScript examples that are run here (1.0571ms)
✔ the JavaScript example of the README runs and prints the verified message (2631.0787ms)
✔ the storage example of the README creates its private folder and keeps the database on disk (55851.9508ms)
✔ the shipped tampering example gives one verdict per attempt: refused, accepted, refused, not established (1945.3714ms)
✔ a genuine Apple App Attest attestation is accepted only for its app, its challenge, its environment and its time (2598.9808ms)
✔ a genuine Android Keystore chain (Pixel 8a): leaf without key identifier, strict authorities, readable key description (763.9436ms)
✔ genuine YubiKey registrations (packed): a leaf without key identifier issued by the pinned root itself (1315.4589ms)
✔ every reason the library can give is explained, and nothing else is (51.3233ms)
✔ each explanation says what happened and what to do, in both languages, for the operator only (12.9081ms)
✔ a real verdict is explained as it comes; an unknown or hostile reason is answered, never echoed (75.7729ms)
✔ after the ML-DSA cutover a lost machine is recovered by a distinct quorum and the lost key stops working (860.0911ms)
✔ one recovery approver, a publication authority or the recovery quorum alone never completes a recovery (856.0313ms)
✔ recovery authorities must be distinct from publication authorities, and are required (767.8957ms)
✔ a closed subject is never recoverable; a removed but known one is, without its old key (1051.1085ms)
✔ a proposal made stale by a concurrent trust state, or proven by the lost key, is refused (488.3883ms)
✔ after the cutover a receiver refreshes the ML-DSA trust state over real loopback HTTPS (24386.7275ms)
✔ a lost machine is recovered onto a composite key and keeps profile 3 from then on (355.3631ms)
✔ a replacement key that reuses a half of a known key is refused (RFC 10073, section 9.3) (288.5862ms)
✔ the release workflow holds its rules (22.8898ms)
✔ each rule refuses a bent copy of the release workflow (15.6386ms)
✔ every workflow pins its actions to a commit (12.2325ms)
✔ the linked-systems example compares the command with its own journal line, and they are the same proof (54315.3204ms)
✔ the Rust version announced is the one written in Cargo.toml, in both languages (1.0189ms)
✔ no pinned Rust dependency needs a newer Rust than the one announced (1686.568ms)
✔ the installation note says what npm really answers on an older Node.js, next to the command (1.4499ms)
✔ the minimum Node.js checked at load is the one the package and the guide announce (11.8846ms)
✔ an older Node.js is refused with a sentence that names both versions (0.7262ms)
✔ the minimum itself and every newer Node.js load (0.2149ms)
✔ a version that cannot be read is refused, never taken for a recent one (0.2007ms)
✔ on an older Node.js, importing the library or starting the bridge stops with that sentence (3403.5696ms)
✔ the check runs before anything else when the library is imported (0.3826ms)
✔ every PowerShell script is pure ASCII or starts with a UTF-8 byte order mark (132.2368ms)
✔ every text file of the project is strict UTF-8 (427.0325ms)
✔ no script starts with an interpreter line ending in a carriage return (508.3524ms)
✔ the repository tells Git never to convert line endings (14.2755ms)
✔ a value placed in a bench shell command is refused unless it is one plain word of its alphabet (15.7899ms)
✔ the TPM bench passes every value it writes into a shell command through that check (16.4392ms)
✔ TPM path: certified non-exportable key, one action per signature, no replay, both AIK algorithms (3780.5249ms)
✔ TPM policy rejects every weakened key, foreign chain, wrong challenge and malformed AIK certificate (34667.0651ms)
✔ TPM: revoked AIK or stale status stops further actions; registration needs independent approval; no WebAuthn downgrade (1267.9321ms)
✔ TPM policy configuration refuses an empty or missing authorization policy (22.9551ms)
✔ TPM structure readers refuse truncation, trailing bytes and oversized values on their own (298.8716ms)
✔ AIK certificate rules hold on their own: one critical TCG name, single attributes, never a CA (30.2526ms)
✔ TPM configuration refuses a missing approval step or a malformed manufacturer list (5.1992ms)
✔ fresh quorum permits signed notification and independent receivers honor revocation (321.148ms)
✔ missing or expired trust does not fall back to an approved local key (6.0168ms)
✔ fewer signatures, duplicate signers and outsider signatures cannot advance trust (166.9673ms)
✔ forks at an accepted sequence fail, identical snapshots are idempotent (10.3104ms)
✔ snapshot freshness, floor, and realm binding are all enforced (13.6655ms)
✔ revoked or reassigned public keys cannot be silently restored (152.5016ms)
✔ service removal requires issuer-dependent identities to be removed from snapshot (0.5444ms)
✔ persisted sequence floor and tombstones survive restart (44681.8023ms)
✔ emergency authority replacement requires known local configuration and higher floor (14.9148ms)
✔ recovery uses separate approvals and replacement-key possession; second receiver sees the rotation (30.2706ms)
✔ confirmed artifact bytes and exact version must match an authorized publisher (10.3589ms)
✔ managed WebAuthn enrollment cannot use a stale local identity as a fallback (72.359ms)
✔ externally held authority keys sign separately and misconfigured providers are refused (5.2447ms)
✔ configured HTTPS source transports a signed snapshot without deciding who is trusted (78.6901ms)
✔ media commitment checks exact bytes, ordering context and device, not human authenticity (13.6666ms)
✔ lost key can first be suspended; a closed identity cannot be recovered (85.5228ms)
✔ browser non-exportable installation key participates in managed packet and recovery (146.4691ms)
✔ authority replacement does not promote workload keys or demote previous trust anchors (68.8982ms)
✔ the Node verifier matches the cross-language origin-v1 vector sequence (17.6016ms)
✔ the JavaScript verifier matches the Python distributed trust fixture (174.8659ms)
✔ a quiet journal shows no sign; a journal switched off is not called quiet (455.4827ms)
✔ proofs not accepted in the name of one identity are told at the threshold, not below, and only for that identity (253.9451ms)
✔ the window is exact on both sides: its first instant is inside, one millisecond earlier is outside, the future is outside (81.047ms)
✔ a proof presented again and again is told as a replay; the first reception and other refusals are not counted as replays (16.1149ms)
✔ a reason that means something was altered or contradicted is told at its first line (103.5839ms)
✔ the budget of refusals is told when nearly used up, then used up; what was not written keeps the whole from being called healthy (122.4672ms)
✔ the watch speaks both languages, names no folder, refuses wrong options, and its reasons are its own (143.8776ms)
✔ FIDO2 attestation: security key chained to the pinned root enrolls and confirms one action (689.6097ms)
✔ FIDO2 attestation refuses none, self attestation, foreign roots, unlisted models and forged signatures (2292.2273ms)
✔ FIDO2 attestation: revoked batch, stale status or expired chain stop the next action; no credential crosses policies (2230.818ms)
✔ FIDO2 attestation configuration refuses unsupported formats, malformed models and mixing with hardware profiles (21.9195ms)
✔ FIDO2 attestation rules on the verifier output refuse with their own label (1245.1655ms)
✔ FIDO2 attestation in 'tpm' format (Windows Hello): accepted only when configured and chained to the pinned root (2986.8007ms)
✔ Ed25519: every Wycheproof vector gets the answer it must, and no weak public key is admitted (1469.0647ms)
✔ ML-DSA-65: every Wycheproof verification vector gets the answer it must (696.644ms)
ℹ tests 293
ℹ suites 0
ℹ pass 293
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 247215.6828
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
OK    registration: key created and certified by the TPM, accepted by the library — {"status":"accepted","reason":"hardware_credential_enrolled","credentialId":"YOOhoburOt0p2OEJW9xN7FpH8ydvWNrXn6l54RD5jL8","securityLevel":"tpm"}
OK    action signed by the TPM with the right PIN: accepted — {"status":"accepted","reason":"hardware_user_verified","account":"bench","device":"bench-pc","actionDigest":"fG7U3sUVvxGNmI5T6Ufd0UAW4syXvmtN6KXQTyP1HzQ","verification":"tpm-policy-per-use","securityLevel":"tpm","verifiedAt":1798019410618}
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
