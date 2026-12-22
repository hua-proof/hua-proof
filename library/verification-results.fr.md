[English](verification-results.md) · **Français**

# Vérifications de la version candidate 0.5.0-rc.1

Rapport produit par `node tools/make-verification-results.mjs` : chaque section est la sortie réelle de la commande indiquée. Les essais de chaque port natif se lancent dans son dossier (voir son README) ; la dernière section vérifie leurs sorties avec la référence.

Essais de la bibliothèque : 288 lancés, 288 réussis, 0 en échec, 0 sautés (un essai sauté n'est pas évalué, jamais réussi).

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
✔ in managed mode the journal line carries the reason the verdict gave (38.3485ms)
✔ a trust lifetime out of range is refused with the value and the range (58.6279ms)
✔ no function records one accepted reason in the journal and answers with another (3.6017ms)
✔ the first mistakes of a newcomer are refused with the rule, not with a bare word (16.4722ms)
✔ the guide for agents is shipped, in both languages, and the home guides lead to it (2.4284ms)
✔ the four recipes of the guide for agents run as written and print what their comments promise (16058.0117ms)
✔ the guide for agents says what the two agents had to guess (0.5449ms)
✔ every exported function of the type declarations has a comment (4.5655ms)
✔ a digest given in hexadecimal is refused with the name of the field and the form expected (0.7796ms)
✔ the README announces the number of recipes the guide for agents really holds (2.1354ms)
✔ no link of a shipped document points outside the package (6.723ms)
✔ planned migration preserves identity, imposes a hard cutoff and refuses downgrade (198.1999ms)
✔ both quorums must be known and distinct, and every replacement proves possession (170.2328ms)
✔ quorum cannot change subject roles, issuers or directory bytes during planned migration (89.1784ms)
✔ a plan tied to a past legacy trust state cannot silently overwrite a newer edition (31.4045ms)
✔ new authorities alone renew and revoke after cutoff; expired trust fails closed (123.328ms)
✔ persisted migration survives reopen; an out-of-band floor rejects a restored older configuration (8575.2513ms)
✔ signed emergency suspension closes both paths and cannot be lifted with a trust refresh (41.4818ms)
✔ post-cutoff administrative authority rotation raises the sequence floor without legacy fallback (64.8882ms)
✔ artifact and media commitments continue under the new profile without legacy fallback (45.673ms)
✔ detached signed directory supports all 256 active identities within the pilot limit (25464.3597ms)
✔ an emergency stop cannot be defeated by delivering it before its plan or after its expiry (78.0412ms)
✔ the old authorities can stop a plan that has not arrived yet, and late, but never after the switch-over (37.202ms)
✔ the history of the first profile still binds the second (31.0823ms)
✔ migration roots that could never work are refused, and wrong roots can be replaced before any plan (16.7394ms)
✔ a malformed document gets a verdict, never an exception (3.4078ms)
✔ a document is judged on its signatures before its directory is decoded (19.2385ms)
✔ the health check follows a switch-over: planned, in force, stopped, and a stop that waits for its plan (31.5365ms)
✔ a realm can switch to composite keys: two signatures per proof, a floor of 3, artifacts and media included (55.8451ms)
✔ no half of a composite key may serve twice in a realm (RFC 10073, section 9.3) (78.4877ms)
✔ Android path: attestation plus possession, issue one action, reject replay (680.2275ms)
✔ Android policy rejects unknown CA, wrong challenge, no local auth and weak or modified devices (6433.81ms)
✔ revoked cert or stale revocation status prevents a new action (550.6639ms)
✔ registered hardware rejects wrong action, signed request from another session, and wrong device key (390.3516ms)
✔ no downgrade to WebAuthn, and signed fleet revocation invalidates an outstanding hardware proof (639.8338ms)
✔ hardware alone cannot enroll a new device without independent integration approval (489.8689ms)
✔ revocation source uses bounded freshness, normalizes serials and never falls back to stale data (30.81ms)
✔ Android: the key description belongs to the device key alone, on P-256, once (701.9282ms)
✔ Android policy configuration refuses every malformed setting (113.4574ms)
✔ Android: a real-world leaf without key identifier enrolls; the key outlives a short intermediate, not its own certificate (534.2789ms)
✔ App Attest path: attested Secure Enclave key, possession at enrollment, counter strictly increasing (357.2071ms)
✔ App Attest policy rejects every altered attestation (2904.3925ms)
✔ App Attest: development keys only under a development policy; revocation, staleness, approval, no downgrade (1294.1676ms)
✔ App Attest readers and configuration hold on their own (41.6963ms)
✔ App Attest rules refuse with their own label before any library error (377.3357ms)
✔ any language can enroll, sign, verify and refuse a replay through the bridge (962.335ms)
✔ the traceability journal is reachable from any language through the bridge (1201.5526ms)
✔ the bridge never hands out a private key in clear and refuses anything outside the library (2368.0389ms)
✔ a key kept by the host (HSM, secure element, other language) signs through a callback (1325.2214ms)
(node:45944) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ a reference is called only as itself: an extra key or an inherited method opens nothing (1419.7985ms)
(node:45944) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ no request can end the bridge: hostile names, a refused callback, a line beyond the bound (2169.0815ms)
✔ when the host goes away in the middle of a callback, the bridge answers and leaves (1047.7517ms)
✔ an error answer says what failed without naming a folder of this machine (979.994ms)
✔ the Python client drives the bridge with no warning (3898.8613ms)
✔ the health check and the explained reasons are reachable from any language through the bridge (586.1528ms)
✔ the alerts before expiry and the start-up control are reachable from any language through the bridge (697.9974ms)
✔ the watch of the journal is reachable from any language through the bridge (737.7978ms)
✔ a realm switches to composite keys from any language through the bridge (836.491ms)
✔ the real-browser check prints what the page sends quoted, so a page cannot forge a passing line (1330.243ms)
✔ non-extractable browser key survives reopening IndexedDB and independently verifies in Node (169.7279ms)
✔ browser helpers convert descriptors and serialize registration and assertion responses (1.5862ms)
✔ a browser identity can hold a composite key: two non-extractable keys, two signatures, verified in Node (312.1934ms)
✔ an identity removed from the directory does not come back with one signature after it held two (324.4628ms)
✔ an identity removed from the directory is not recovered onto one signature after it held two (203.5641ms)
✔ a key retired before the store recorded halves is still refused as a half of a composite key (7882.6235ms)
✔ enrollment by proofs: a key whose half is already known is refused with a verdict, and the refusal is in the journal (24.76ms)
✔ local store: an identity that holds a composite key is not rotated back to one signature (26.8244ms)
✔ every document has its French twin and every French document its English original (8.7327ms)
✔ twins share headings, tables and code examples, and link to each other on their first line (35.5131ms)
✔ code examples are in English in every document (8.1257ms)
✔ every link of every document leads to a file that exists (42.6667ms)
✔ a document shipped in the package cites only shipped files, or says the file is in the source repository (56.8731ms)
✔ every file that a guide tells the reader to open inside the installed package is shipped (29.1291ms)
✔ the shipped examples import the library by its package name, so they run wherever it is installed (4.1216ms)
✔ the guide says the package is not published exactly as long as it is marked private (1.9009ms)
✔ the installation section says what a first user trips on (0.7192ms)
✔ the reference page has one line for every exported name, and no line for a name that is not exported (763.6064ms)
✔ the reference page names what an accepted verdict carries, for every function whose verdict carries something (24.2076ms)
✔ a port guide that runs the reference implementation says to install its dependencies first (13.489ms)
✔ every image of every document exists, and an image of a shipped document is shipped (10.9342ms)
✔ the logo is the same picture in every home page, in both languages, with a variant for dark screens (2.3338ms)
✔ a damaged proof is never accepted and never makes the verifier throw (4903.2048ms)
✔ damaged enrollment proofs never enroll anyone and never make the store throw (3416.152ms)
✔ a damaged journal export is never reported intact against its checkpoint (547.9033ms)
✔ pinned roots: a list of one to eight distinct self-signed authorities, nothing else (70.7624ms)
✔ revocation status: required source, fresh, bounded, serial not listed, evidence not expired (0.7144ms)
✔ chain: bounded, no duplicates, known root, only the leaf may be a non-authority, all valid now and in order (257.7225ms)
✔ the independent OpenSSL check refuses alone what the Node checks accept (206.1555ms)
✔ leaf without key identifier: only the leaf is spared strict mode, never the authorities, never a lone leaf (409.2925ms)
✔ leaf issued by the pinned root itself: accepted only when asked for, and the root is still held to strict mode (459.2792ms)
✔ OpenSSL is started by an absolute path, never found in the current directory (15.991ms)
✔ a revocation list in a shape that would revoke nothing is refused whole (11.1428ms)
✔ OpenSSL processes are bounded: a burst waits its turn, and beyond the waiting line it is refused (6841.3563ms)
✔ a new store in memory: nothing wrong, but nothing proven either (18.3943ms)
✔ a sound installation is said healthy only when every point is proven (11454.1213ms)
✔ each point is seen failing: clock, journal, budget, storage (15196.0472ms)
✔ a journal that is switched off is said so, and has no budget to report (2.831ms)
✔ each trust domain has its own point: fresh, then expired (15.9736ms)
✔ OpenSSL is checked only on request, and every wrong answer is told apart (97.1707ms)
✔ every reason of the health check has its two sentences in both languages; wrong options are refused (279.0567ms)
✔ two receiving processes synchronize a revocation over real loopback HTTPS (11245.9608ms)
✔ RFC 10073: the extract is the one written by the extraction tool (2.3606ms)
✔ RFC 10073: both official signatures verify through the library, each only under its own context (15.6029ms)
✔ RFC 10073: the composite private key gives the composite public key, and signs what the public key verifies (6.6048ms)
✔ a profile-3 proof is accepted once, with its body, and refused when replayed (47.638ms)
✔ either signature altered, removed, swapped or taken from profile 1: the proof is refused (43.8463ms)
✔ the pinned key decides the profile: no downgrade to one signature, no profile-3 proof for an Ed25519 key (19.3675ms)
✔ the signatures are bound to this profile by the RFC 10073 context: a composite signature for another use is refused (14.928ms)
✔ identity, context and time are checked as for profile 1 (55.0768ms)
✔ before a switch-over, managed realms, presence and recovery read profile 1 alone (36.2113ms)
✔ a composite key is read strictly: wrong length, non-canonical text, weak Ed25519 half (10.8735ms)
✔ every refusal of the composite module names its own cause (6.3169ms)
✔ external signers: both results are verified before a proof leaves the library (28.7464ms)
✔ a composite private key is saved encrypted (RFC 10073 form: seed then Ed25519 key) and read back (3856.2796ms)
✔ no key reuse (RFC 10073, 9.3): a key or a half already known to the store is refused, in every direction (21.074ms)
✔ an Ed25519 identity moves to profile 3 by rotation: its old key stops, its new proofs carry two signatures (65.9268ms)
✔ enrollment by proofs works with composite keys on either side (67.0791ms)
✔ the journal records profile 3 and its export still verifies (22.4989ms)
✔ unsolicited alert verifies with a pre-approved company key (32.5088ms)
✔ imitated issuer using a new key stays unestablished (18.1274ms)
✔ a changed message is refused and does not consume the original (7.1531ms)
✔ the right signer cannot replay across audiences or purposes (8.3886ms)
✔ expired, future, malformed and oversized proofs fail closed (7.2255ms)
✔ forged algorithm label and noncanonical headers are refused (2.9031ms)
✔ accept maximum payload exactly and refuse one byte more (7.078ms)
✔ two installations and an agent enroll as distinct identities (40.8653ms)
✔ a service endorsement alone cannot enroll; proof is bound to the exact endorsement (24.6781ms)
✔ a device cannot approve enrollment as a service or sign a bank notice (8.3816ms)
✔ administrative rotation preserves role and ID, retires old key, and revocation blocks signing (19.6564ms)
✔ rotation failure preserves the key; database rejects cross-identity key reuse (5.022ms)
✔ receipt survives restart and is shared between independent database connections (9312.8393ms)
✔ a small backward clock step never makes an expired proof valid again (6.0654ms)
✔ encrypted private-key round trip with wrong passphrase refused (2722.9485ms)
✔ the encrypted PEM of earlier releases is still read, and no other PEM reaches the decoder (10.0475ms)
✔ revoking the service cascades to identities enrolled by that service only (9.2951ms)
✔ two simultaneous Node processes cannot accept the same notification (5664.7542ms)
✔ a trusted notice-only service is not an enrollment authority by default (5.7247ms)
✔ file-backed store requires private regular state and does not mutate unrelated SQLite databases (3606.2199ms)
✔ a directory another account can reach is refused on every platform, and so is an unverifiable platform (4706.7907ms)
✔ weak, noncanonical or mixed-order Ed25519 public keys are refused before they can be pinned (11.767ms)
✔ an accepted exchange leaves the same proof digest on both sides, and never its content (23.9767ms)
✔ refusals and unknown signers are journaled with their reason (15.7736ms)
✔ unreadable input is counted per hour and never becomes a line (4.5948ms)
✔ enrollment journals the endorsement and the proof of possession (23.2652ms)
✔ a managed proof is journaled with the audience exactly as signed (31.6199ms)
✔ a document signed by a quorum leaves one line per signature, with the verdict of the whole document (91.6684ms)
✔ no verdict without a line, no line without a verdict (6042.8283ms)
✔ the journal can be switched off without changing any verdict (3.9695ms)
✔ three states: not evaluated without a checkpoint, intact with one, broken when altered (11.9535ms)
✔ every kind of alteration is named, with the line where it shows (12.8229ms)
✔ a checkpoint that cannot be trusted evaluates nothing (11.6904ms)
✔ lines are removed only up to a checkpoint, which becomes the new start (15.6716ms)
✔ a store created before the journal existed gains one when reopened (9097.7665ms)
✔ alterations made directly in the database are seen by the store itself (3056.6648ms)
✔ two processes writing at the same time produce one single chain (6215.7672ms)
✔ a process killed while writing leaves a chain that still verifies (4722.7204ms)
✔ the published journal vectors still get the verdicts recorded for the native ports (16.4677ms)
✔ input that is not a complete, strictly formed proof never becomes a line (6.3785ms)
✔ refusals have an hourly budget: beyond it they are counted, and accepted proofs are always written (9.2148ms)
✔ a journal exported in slices is verified as one journal (15.0238ms)
✔ reading or verifying the journal does not wait for the write lock (2302.8494ms)
✔ a store whose clock ran ahead can be repaired without reopening the door to replays (4.8091ms)
✔ a new-profile key is read by its length: ML-DSA-65 (profile 2) or composite (profile 3), nothing in between (14.444ms)
✔ a token that is not a compact proof is refused before any reading (10.1222ms)
✔ the NIST ACVP extract is the one written by the extraction tool, with every kept case (30.7536ms)
✔ ML-DSA-65 key generation: every NIST seed gives exactly the NIST public key (95.5438ms)
✔ ML-DSA-65 verification: every NIST case gets the answer NIST expects, through the key admission of the library (14.3289ms)
✔ ML-DSA-65 signing: every NIST signature verifies under the key derived from the NIST private key, and only with its context (168.4406ms)
✔ with nothing to examine, the alerts say so instead of saying that all is well (7.6316ms)
✔ pinned roots: the one that ended and the one that ends inside the delay are told, soonest first (109.9663ms)
✔ attested device keys: only the active ones that carry evidence, soonest first, and a cut list says it was cut (10.9259ms)
✔ the alerts speak both languages, name no folder, and refuse wrong options (28.8251ms)
✔ start-up control: a store in memory is refused for production, and opens only when allowed by name (17.0689ms)
✔ start-up control: a store on a file, with its journal and an identity, is fit; the journal off is not (9446.9175ms)
✔ start-up control: pinned roots and OpenSSL are judged when a hardware profile is announced (4492.8953ms)
✔ start-up control: both languages, no folder named, wrong options refused, reasons never mixed with verdict reasons (602.9327ms)
✔ the npm card names the repository, its folder, the home page and the place for reports (2.0193ms)
✔ the Rust, C# and Go cards name the same repository (3.3189ms)
✔ each port guide says the port is not published exactly as long as its package card is locked (2.2092ms)
✔ the Rust, Python and C# cards carry the version of the library and what a registry page needs (1.3517ms)
✔ the guides shown by PyPI and NuGet contain no link to a neighbouring file (1.5326ms)
✔ every target of the C# port is a .NET release still supported by Microsoft (4.8751ms)
✔ full WebAuthn registration and session confirmation with independent device proof (244.5979ms)
✔ face, voice or call material sent without a device proof is not verified (210.0382ms)
✔ real credential still needs a proof from the correct enrolled installation (75.7953ms)
✔ device proof from one session cannot be reused in a different session (103.8706ms)
✔ action and account are locked to the active ticket (27.3336ms)
✔ presence without user verification or with wrong origin/RP ID is refused (172.944ms)
✔ registration rejects sync-eligible credential flags by policy (19.4356ms)
✔ expired verification cannot be completed (59.7687ms)
✔ counter reuse rejected, distinct higher counter accepted (49.5875ms)
✔ parallel completion accepts a ticket only once (94.8379ms)
✔ revoking the local credential invalidates an already-issued challenge (79.4333ms)
✔ rotating device key does not silently migrate local credential (16.7954ms)
✔ cannot enroll an agent directly as a user-verifying authenticator (12.0041ms)
✔ reusing a registered installation for a different account requires separate enrollment (125.8832ms)
✔ registration proof is bound to the enrolled device and does not silently transfer (20.7649ms)
✔ registration snapshots the account and installation before awaiting WebAuthn options (133.6845ms)
✔ verification snapshots the proof selected for one action before asynchronous checks (116.7568ms)
✔ a valid WebAuthn assertion cannot complete after signed revocation reaches the verifier (35.47ms)
✔ physical identity is not assumed: after profile migration the same account re-enrolls a fresh WebAuthn credential (254.3892ms)
✔ one account on one device cannot exhaust the pending challenges of everybody else (39.2432ms)
✔ the device proof is judged before the response is examined (108.3558ms)
✔ after a switch-over to composite keys a device proves its presence with two signatures, and a floor of 3 refuses the others (231.2261ms)
✔ in a local store a composite device proves its presence, and a floor of 3 refuses an Ed25519 device (183.8468ms)
✔ a clean tree passes (6230.5781ms)
✔ every kind of private trace is refused (22725.8334ms)
✔ the copy of this tool inside the checked tree is not reported, an altered copy is (1662.9396ms)
✔ a declared contact address is accepted, a missing licence file is not (1697.5851ms)
✔ no source file holds a guard neutralised by an interrupted mutation check (756.1513ms)
✔ the mutation tool fails when it finds no guard, and reads a guard name literally (997.3545ms)
✔ a package declared never published keeps its private mark, and only that one (2458.6062ms)
✔ the README shows exactly the JavaScript examples that are run here (1.1973ms)
✔ the JavaScript example of the README runs and prints the verified message (1067.0321ms)
✔ the storage example of the README creates its private folder and keeps the database on disk (8849.3666ms)
✔ the shipped tampering example gives one verdict per attempt: refused, accepted, refused, not established (601.9577ms)
✔ a genuine Apple App Attest attestation is accepted only for its app, its challenge, its environment and its time (1692.8493ms)
✔ a genuine Android Keystore chain (Pixel 8a): leaf without key identifier, strict authorities, readable key description (393.6296ms)
✔ genuine YubiKey registrations (packed): a leaf without key identifier issued by the pinned root itself (1044.2029ms)
✔ every reason the library can give is explained, and nothing else is (12.9528ms)
✔ each explanation says what happened and what to do, in both languages, for the operator only (4.6723ms)
✔ a real verdict is explained as it comes; an unknown or hostile reason is answered, never echoed (25.3331ms)
✔ after the ML-DSA cutover a lost machine is recovered by a distinct quorum and the lost key stops working (172.1831ms)
✔ one recovery approver, a publication authority or the recovery quorum alone never completes a recovery (169.564ms)
✔ recovery authorities must be distinct from publication authorities, and are required (144.6974ms)
✔ a closed subject is never recoverable; a removed but known one is, without its old key (202.3452ms)
✔ a proposal made stale by a concurrent trust state, or proven by the lost key, is refused (105.9783ms)
✔ after the cutover a receiver refreshes the ML-DSA trust state over real loopback HTTPS (4180.4076ms)
✔ a lost machine is recovered onto a composite key and keeps profile 3 from then on (86.7628ms)
✔ a replacement key that reuses a half of a known key is refused (RFC 10073, section 9.3) (55.0147ms)
✔ the linked-systems example compares the command with its own journal line, and they are the same proof (7890.2945ms)
✔ the Rust version announced is the one written in Cargo.toml, in both languages (1.7938ms)
✔ no pinned Rust dependency needs a newer Rust than the one announced (2215.4909ms)
✔ the installation note says what npm really answers on an older Node.js, next to the command (1.7949ms)
✔ the minimum Node.js checked at load is the one the package and the guide announce (4.7207ms)
✔ an older Node.js is refused with a sentence that names both versions (1.0811ms)
✔ the minimum itself and every newer Node.js load (0.2875ms)
✔ a version that cannot be read is refused, never taken for a recent one (0.4429ms)
✔ on an older Node.js, importing the library or starting the bridge stops with that sentence (1315.918ms)
✔ the check runs before anything else when the library is imported (0.5288ms)
✔ every PowerShell script is pure ASCII or starts with a UTF-8 byte order mark (22.0261ms)
✔ every text file of the project is strict UTF-8 (108.4053ms)
✔ no script starts with an interpreter line ending in a carriage return (73.5973ms)
✔ the repository tells Git never to convert line endings (1.0083ms)
✔ a value placed in a bench shell command is refused unless it is one plain word of its alphabet (1.955ms)
✔ the TPM bench passes every value it writes into a shell command through that check (2.6503ms)
✔ TPM path: certified non-exportable key, one action per signature, no replay, both AIK algorithms (828.0706ms)
✔ TPM policy rejects every weakened key, foreign chain, wrong challenge and malformed AIK certificate (5143.3225ms)
✔ TPM: revoked AIK or stale status stops further actions; registration needs independent approval; no WebAuthn downgrade (399.9722ms)
✔ TPM policy configuration refuses an empty or missing authorization policy (6.9043ms)
✔ TPM structure readers refuse truncation, trailing bytes and oversized values on their own (41.6615ms)
✔ AIK certificate rules hold on their own: one critical TCG name, single attributes, never a CA (31.7812ms)
✔ TPM configuration refuses a missing approval step or a malformed manufacturer list (5.938ms)
✔ fresh quorum permits signed notification and independent receivers honor revocation (73.5583ms)
✔ missing or expired trust does not fall back to an approved local key (13.0221ms)
✔ fewer signatures, duplicate signers and outsider signatures cannot advance trust (13.2605ms)
✔ forks at an accepted sequence fail, identical snapshots are idempotent (10.1776ms)
✔ snapshot freshness, floor, and realm binding are all enforced (37.3244ms)
✔ revoked or reassigned public keys cannot be silently restored (18.2328ms)
✔ service removal requires issuer-dependent identities to be removed from snapshot (2.4214ms)
✔ persisted sequence floor and tombstones survive restart (5734.1321ms)
✔ emergency authority replacement requires known local configuration and higher floor (15.5927ms)
✔ recovery uses separate approvals and replacement-key possession; second receiver sees the rotation (37.3276ms)
✔ confirmed artifact bytes and exact version must match an authorized publisher (10.7906ms)
✔ managed WebAuthn enrollment cannot use a stale local identity as a fallback (42.7873ms)
✔ externally held authority keys sign separately and misconfigured providers are refused (6.8202ms)
✔ configured HTTPS source transports a signed snapshot without deciding who is trusted (41.0788ms)
✔ media commitment checks exact bytes, ordering context and device, not human authenticity (12.8188ms)
✔ lost key can first be suspended; a closed identity cannot be recovered (41.7505ms)
✔ browser non-exportable installation key participates in managed packet and recovery (49.6087ms)
✔ authority replacement does not promote workload keys or demote previous trust anchors (16.9707ms)
✔ the Node verifier matches the cross-language origin-v1 vector sequence (45.3588ms)
✔ the JavaScript verifier matches the Python distributed trust fixture (23.6591ms)
✔ a quiet journal shows no sign; a journal switched off is not called quiet (147.0082ms)
✔ proofs not accepted in the name of one identity are told at the threshold, not below, and only for that identity (121.6407ms)
✔ the window is exact on both sides: its first instant is inside, one millisecond earlier is outside, the future is outside (19.2613ms)
✔ a proof presented again and again is told as a replay; the first reception and other refusals are not counted as replays (16.6255ms)
✔ a reason that means something was altered or contradicted is told at its first line (21.2919ms)
✔ the budget of refusals is told when nearly used up, then used up; what was not written keeps the whole from being called healthy (78.9705ms)
✔ the watch speaks both languages, names no folder, refuses wrong options, and its reasons are its own (53.3325ms)
✔ FIDO2 attestation: security key chained to the pinned root enrolls and confirms one action (392.6895ms)
✔ FIDO2 attestation refuses none, self attestation, foreign roots, unlisted models and forged signatures (578.2304ms)
✔ FIDO2 attestation: revoked batch, stale status or expired chain stop the next action; no credential crosses policies (249.3181ms)
✔ FIDO2 attestation configuration refuses unsupported formats, malformed models and mixing with hardware profiles (22.5896ms)
✔ FIDO2 attestation rules on the verifier output refuse with their own label (123.5257ms)
✔ FIDO2 attestation in 'tpm' format (Windows Hello): accepted only when configured and chained to the pinned root (698.3099ms)
✔ Ed25519: every Wycheproof vector gets the answer it must, and no weak public key is admitted (341.6384ms)
✔ ML-DSA-65: every Wycheproof verification vector gets the answer it must (86.952ms)
ℹ tests 288
ℹ suites 0
ℹ pass 288
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 43554.8465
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
OK    registration: key created and certified by the TPM, accepted by the library — {"status":"accepted","reason":"hardware_credential_enrolled","credentialId":"ajNgfCV9Q8NSHxrU76jiKXM_d1oGVR1evKRqZOnUVG8","securityLevel":"tpm"}
OK    action signed by the TPM with the right PIN: accepted — {"status":"accepted","reason":"hardware_user_verified","account":"bench","device":"bench-pc","actionDigest":"fG7U3sUVvxGNmI5T6Ufd0UAW4syXvmtN6KXQTyP1HzQ","verification":"tpm-policy-per-use","securityLevel":"tpm","verifiedAt":1797969693188}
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
