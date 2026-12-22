[English](verification-results.md) · **Français**

# Vérifications de la version candidate 0.5.0-rc.0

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
✔ in managed mode the journal line carries the reason the verdict gave (46.6541ms)
✔ a trust lifetime out of range is refused with the value and the range (15.6998ms)
✔ no function records one accepted reason in the journal and answers with another (3.7074ms)
✔ the first mistakes of a newcomer are refused with the rule, not with a bare word (4.0779ms)
✔ the guide for agents is shipped, in both languages, and the home guides lead to it (1.2228ms)
✔ the four recipes of the guide for agents run as written and print what their comments promise (12884.0977ms)
✔ the guide for agents says what the two agents had to guess (0.7496ms)
✔ every exported function of the type declarations has a comment (5.5173ms)
✔ a digest given in hexadecimal is refused with the name of the field and the form expected (0.6822ms)
✔ planned migration preserves identity, imposes a hard cutoff and refuses downgrade (157.0101ms)
✔ both quorums must be known and distinct, and every replacement proves possession (89.3855ms)
✔ quorum cannot change subject roles, issuers or directory bytes during planned migration (101.6169ms)
✔ a plan tied to a past legacy trust state cannot silently overwrite a newer edition (40.2295ms)
✔ new authorities alone renew and revoke after cutoff; expired trust fails closed (125.5067ms)
✔ persisted migration survives reopen; an out-of-band floor rejects a restored older configuration (7832.0783ms)
✔ signed emergency suspension closes both paths and cannot be lifted with a trust refresh (53.9542ms)
✔ post-cutoff administrative authority rotation raises the sequence floor without legacy fallback (64.2475ms)
✔ artifact and media commitments continue under the new profile without legacy fallback (60.3012ms)
✔ detached signed directory supports all 256 active identities within the pilot limit (20851.3067ms)
✔ an emergency stop cannot be defeated by delivering it before its plan or after its expiry (74.5856ms)
✔ the old authorities can stop a plan that has not arrived yet, and late, but never after the switch-over (36.6655ms)
✔ the history of the first profile still binds the second (43.0851ms)
✔ migration roots that could never work are refused, and wrong roots can be replaced before any plan (18.4495ms)
✔ a malformed document gets a verdict, never an exception (3.3565ms)
✔ a document is judged on its signatures before its directory is decoded (16.2852ms)
✔ the health check follows a switch-over: planned, in force, stopped, and a stop that waits for its plan (32.6613ms)
✔ a realm can switch to composite keys: two signatures per proof, a floor of 3, artifacts and media included (51.3877ms)
✔ no half of a composite key may serve twice in a realm (RFC 10073, section 9.3) (93.5275ms)
✔ Android path: attestation plus possession, issue one action, reject replay (477.082ms)
✔ Android policy rejects unknown CA, wrong challenge, no local auth and weak or modified devices (6367.5285ms)
✔ revoked cert or stale revocation status prevents a new action (481.5815ms)
✔ registered hardware rejects wrong action, signed request from another session, and wrong device key (423.1214ms)
✔ no downgrade to WebAuthn, and signed fleet revocation invalidates an outstanding hardware proof (464.4328ms)
✔ hardware alone cannot enroll a new device without independent integration approval (378.5282ms)
✔ revocation source uses bounded freshness, normalizes serials and never falls back to stale data (41.9345ms)
✔ Android: the key description belongs to the device key alone, on P-256, once (642.3241ms)
✔ Android policy configuration refuses every malformed setting (62.5518ms)
✔ Android: a real-world leaf without key identifier enrolls; the key outlives a short intermediate, not its own certificate (369.826ms)
✔ App Attest path: attested Secure Enclave key, possession at enrollment, counter strictly increasing (249.8221ms)
✔ App Attest policy rejects every altered attestation (2316.4599ms)
✔ App Attest: development keys only under a development policy; revocation, staleness, approval, no downgrade (1519.1846ms)
✔ App Attest readers and configuration hold on their own (19.0858ms)
✔ App Attest rules refuse with their own label before any library error (329.5681ms)
✔ any language can enroll, sign, verify and refuse a replay through the bridge (811.0662ms)
✔ the traceability journal is reachable from any language through the bridge (995.0092ms)
✔ the bridge never hands out a private key in clear and refuses anything outside the library (1753.9591ms)
✔ a key kept by the host (HSM, secure element, other language) signs through a callback (1400.065ms)
(node:23308) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ a reference is called only as itself: an extra key or an inherited method opens nothing (1529.191ms)
(node:23308) MaxListenersExceededWarning: Possible EventEmitter memory leak detected. 11 exit listeners added to [ChildProcess]. MaxListeners is 10. Use emitter.setMaxListeners() to increase limit
✔ no request can end the bridge: hostile names, a refused callback, a line beyond the bound (1648.8552ms)
✔ when the host goes away in the middle of a callback, the bridge answers and leaves (877.4617ms)
✔ an error answer says what failed without naming a folder of this machine (700.5906ms)
✔ the Python client drives the bridge with no warning (3792.0141ms)
✔ the health check and the explained reasons are reachable from any language through the bridge (684.6645ms)
✔ the alerts before expiry and the start-up control are reachable from any language through the bridge (582.6063ms)
✔ the watch of the journal is reachable from any language through the bridge (600.9778ms)
✔ a realm switches to composite keys from any language through the bridge (566.1258ms)
✔ the real-browser check prints what the page sends quoted, so a page cannot forge a passing line (1073.5606ms)
✔ non-extractable browser key survives reopening IndexedDB and independently verifies in Node (114.059ms)
✔ browser helpers convert descriptors and serialize registration and assertion responses (1.2392ms)
✔ a browser identity can hold a composite key: two non-extractable keys, two signatures, verified in Node (221.2631ms)
✔ an identity removed from the directory does not come back with one signature after it held two (250.8746ms)
✔ an identity removed from the directory is not recovered onto one signature after it held two (218.2275ms)
✔ a key retired before the store recorded halves is still refused as a half of a composite key (7803.8768ms)
✔ enrollment by proofs: a key whose half is already known is refused with a verdict, and the refusal is in the journal (24.3562ms)
✔ local store: an identity that holds a composite key is not rotated back to one signature (37.7515ms)
✔ every document has its French twin and every French document its English original (3.5842ms)
✔ twins share headings, tables and code examples, and link to each other on their first line (16.1558ms)
✔ code examples are in English in every document (10.9016ms)
✔ every link of every document leads to a file that exists (46.708ms)
✔ a document shipped in the package cites only shipped files, or says the file is in the source repository (52.1853ms)
✔ every file that a guide tells the reader to open inside the installed package is shipped (19.0249ms)
✔ the shipped examples import the library by its package name, so they run wherever it is installed (2.3687ms)
✔ the guide says the package is not published exactly as long as it is marked private (5.8746ms)
✔ the installation section says what a first user trips on (0.4669ms)
✔ the reference page has one line for every exported name, and no line for a name that is not exported (615.1182ms)
✔ the reference page names what an accepted verdict carries, for every function whose verdict carries something (9.0743ms)
✔ a port guide that runs the reference implementation says to install its dependencies first (5.6098ms)
✔ every image of every document exists, and an image of a shipped document is shipped (36.3032ms)
✔ the logo is the same picture in every home page, in both languages, with a variant for dark screens (4.6717ms)
✔ a damaged proof is never accepted and never makes the verifier throw (4969.5605ms)
✔ damaged enrollment proofs never enroll anyone and never make the store throw (3536.6123ms)
✔ a damaged journal export is never reported intact against its checkpoint (618.2737ms)
✔ pinned roots: a list of one to eight distinct self-signed authorities, nothing else (44.4632ms)
✔ revocation status: required source, fresh, bounded, serial not listed, evidence not expired (1.3561ms)
✔ chain: bounded, no duplicates, known root, only the leaf may be a non-authority, all valid now and in order (238.6001ms)
✔ the independent OpenSSL check refuses alone what the Node checks accept (108.6417ms)
✔ leaf without key identifier: only the leaf is spared strict mode, never the authorities, never a lone leaf (373.7542ms)
✔ leaf issued by the pinned root itself: accepted only when asked for, and the root is still held to strict mode (210.4212ms)
✔ OpenSSL is started by an absolute path, never found in the current directory (23.1996ms)
✔ a revocation list in a shape that would revoke nothing is refused whole (2.7682ms)
✔ OpenSSL processes are bounded: a burst waits its turn, and beyond the waiting line it is refused (5536.7389ms)
✔ a new store in memory: nothing wrong, but nothing proven either (9.4355ms)
✔ a sound installation is said healthy only when every point is proven (10000.1546ms)
✔ each point is seen failing: clock, journal, budget, storage (11587.5164ms)
✔ a journal that is switched off is said so, and has no budget to report (2.7192ms)
✔ each trust domain has its own point: fresh, then expired (15.6207ms)
✔ OpenSSL is checked only on request, and every wrong answer is told apart (81.1853ms)
✔ every reason of the health check has its two sentences in both languages; wrong options are refused (205.2688ms)
✔ two receiving processes synchronize a revocation over real loopback HTTPS (9904.4114ms)
✔ RFC 10073: the extract is the one written by the extraction tool (3.7232ms)
✔ RFC 10073: both official signatures verify through the library, each only under its own context (15.7607ms)
✔ RFC 10073: the composite private key gives the composite public key, and signs what the public key verifies (8.4951ms)
✔ a profile-3 proof is accepted once, with its body, and refused when replayed (35.7843ms)
✔ either signature altered, removed, swapped or taken from profile 1: the proof is refused (36.1558ms)
✔ the pinned key decides the profile: no downgrade to one signature, no profile-3 proof for an Ed25519 key (27.4704ms)
✔ the signatures are bound to this profile by the RFC 10073 context: a composite signature for another use is refused (48.0229ms)
✔ identity, context and time are checked as for profile 1 (29.8684ms)
✔ before a switch-over, managed realms, presence and recovery read profile 1 alone (10.8175ms)
✔ a composite key is read strictly: wrong length, non-canonical text, weak Ed25519 half (26.9952ms)
✔ every refusal of the composite module names its own cause (5.6966ms)
✔ external signers: both results are verified before a proof leaves the library (33.8214ms)
✔ a composite private key is saved encrypted (RFC 10073 form: seed then Ed25519 key) and read back (4105.4789ms)
✔ no key reuse (RFC 10073, 9.3): a key or a half already known to the store is refused, in every direction (19.9469ms)
✔ an Ed25519 identity moves to profile 3 by rotation: its old key stops, its new proofs carry two signatures (19.3109ms)
✔ enrollment by proofs works with composite keys on either side (106.2387ms)
✔ the journal records profile 3 and its export still verifies (61.3184ms)
✔ unsolicited alert verifies with a pre-approved company key (41.6993ms)
✔ imitated issuer using a new key stays unestablished (28.8981ms)
✔ a changed message is refused and does not consume the original (38.876ms)
✔ the right signer cannot replay across audiences or purposes (10.4372ms)
✔ expired, future, malformed and oversized proofs fail closed (8.351ms)
✔ forged algorithm label and noncanonical headers are refused (6.0428ms)
✔ accept maximum payload exactly and refuse one byte more (13.667ms)
✔ two installations and an agent enroll as distinct identities (36.1212ms)
✔ a service endorsement alone cannot enroll; proof is bound to the exact endorsement (11.852ms)
✔ a device cannot approve enrollment as a service or sign a bank notice (9.7376ms)
✔ administrative rotation preserves role and ID, retires old key, and revocation blocks signing (10.4139ms)
✔ rotation failure preserves the key; database rejects cross-identity key reuse (5.8366ms)
✔ receipt survives restart and is shared between independent database connections (8734.3682ms)
✔ a small backward clock step never makes an expired proof valid again (7.9905ms)
✔ encrypted private-key round trip with wrong passphrase refused (2986.1804ms)
✔ the encrypted PEM of earlier releases is still read, and no other PEM reaches the decoder (8.5577ms)
✔ revoking the service cascades to identities enrolled by that service only (23.8588ms)
✔ two simultaneous Node processes cannot accept the same notification (4265.8391ms)
✔ a trusted notice-only service is not an enrollment authority by default (4.1533ms)
✔ file-backed store requires private regular state and does not mutate unrelated SQLite databases (2462.768ms)
✔ a directory another account can reach is refused on every platform, and so is an unverifiable platform (3183.15ms)
✔ weak, noncanonical or mixed-order Ed25519 public keys are refused before they can be pinned (8.5516ms)
✔ an accepted exchange leaves the same proof digest on both sides, and never its content (37.9232ms)
✔ refusals and unknown signers are journaled with their reason (35.0385ms)
✔ unreadable input is counted per hour and never becomes a line (16.7725ms)
✔ enrollment journals the endorsement and the proof of possession (32.1073ms)
✔ a managed proof is journaled with the audience exactly as signed (31.2101ms)
✔ a document signed by a quorum leaves one line per signature, with the verdict of the whole document (118.0161ms)
✔ no verdict without a line, no line without a verdict (6244.6575ms)
✔ the journal can be switched off without changing any verdict (4.4306ms)
✔ three states: not evaluated without a checkpoint, intact with one, broken when altered (32.0418ms)
✔ every kind of alteration is named, with the line where it shows (12.5327ms)
✔ a checkpoint that cannot be trusted evaluates nothing (18.0019ms)
✔ lines are removed only up to a checkpoint, which becomes the new start (26.0224ms)
✔ a store created before the journal existed gains one when reopened (7341.1273ms)
✔ alterations made directly in the database are seen by the store itself (2190.4644ms)
✔ two processes writing at the same time produce one single chain (4190.4756ms)
✔ a process killed while writing leaves a chain that still verifies (3443.6974ms)
✔ the published journal vectors still get the verdicts recorded for the native ports (14.4762ms)
✔ input that is not a complete, strictly formed proof never becomes a line (2.6769ms)
✔ refusals have an hourly budget: beyond it they are counted, and accepted proofs are always written (3.71ms)
✔ a journal exported in slices is verified as one journal (6.7412ms)
✔ reading or verifying the journal does not wait for the write lock (1738.2289ms)
✔ a store whose clock ran ahead can be repaired without reopening the door to replays (5.9031ms)
✔ a new-profile key is read by its length: ML-DSA-65 (profile 2) or composite (profile 3), nothing in between (23.155ms)
✔ a token that is not a compact proof is refused before any reading (13.5509ms)
✔ the NIST ACVP extract is the one written by the extraction tool, with every kept case (9.6072ms)
✔ ML-DSA-65 key generation: every NIST seed gives exactly the NIST public key (27.6166ms)
✔ ML-DSA-65 verification: every NIST case gets the answer NIST expects, through the key admission of the library (30.2798ms)
✔ ML-DSA-65 signing: every NIST signature verifies under the key derived from the NIST private key, and only with its context (135.4599ms)
✔ with nothing to examine, the alerts say so instead of saying that all is well (11.043ms)
✔ pinned roots: the one that ended and the one that ends inside the delay are told, soonest first (169.775ms)
✔ attested device keys: only the active ones that carry evidence, soonest first, and a cut list says it was cut (67.9358ms)
✔ the alerts speak both languages, name no folder, and refuse wrong options (28.7223ms)
✔ start-up control: a store in memory is refused for production, and opens only when allowed by name (11.2544ms)
✔ start-up control: a store on a file, with its journal and an identity, is fit; the journal off is not (7998.8878ms)
✔ start-up control: pinned roots and OpenSSL are judged when a hardware profile is announced (4058.0574ms)
✔ start-up control: both languages, no folder named, wrong options refused, reasons never mixed with verdict reasons (282.8348ms)
✔ the npm card names the repository, its folder, the home page and the place for reports (7.1203ms)
✔ the Rust, C# and Go cards name the same repository (2.8115ms)
✔ each port guide says the port is not published exactly as long as its package card is locked (2.2478ms)
✔ the Rust, Python and C# cards carry the version of the library and what a registry page needs (1.4081ms)
✔ the guides shown by PyPI and NuGet contain no link to a neighbouring file (0.6864ms)
✔ every target of the C# port is a .NET release still supported by Microsoft (24.3415ms)
✔ full WebAuthn registration and session confirmation with independent device proof (327.8954ms)
✔ face, voice or call material sent without a device proof is not verified (95.7052ms)
✔ real credential still needs a proof from the correct enrolled installation (45.5688ms)
✔ device proof from one session cannot be reused in a different session (72.3123ms)
✔ action and account are locked to the active ticket (70.3783ms)
✔ presence without user verification or with wrong origin/RP ID is refused (105.4757ms)
✔ registration rejects sync-eligible credential flags by policy (33.0172ms)
✔ expired verification cannot be completed (83.7164ms)
✔ counter reuse rejected, distinct higher counter accepted (195.7081ms)
✔ parallel completion accepts a ticket only once (40.7923ms)
✔ revoking the local credential invalidates an already-issued challenge (23.9091ms)
✔ rotating device key does not silently migrate local credential (77.4849ms)
✔ cannot enroll an agent directly as a user-verifying authenticator (12.4895ms)
✔ reusing a registered installation for a different account requires separate enrollment (53.8776ms)
✔ registration proof is bound to the enrolled device and does not silently transfer (41.3787ms)
✔ registration snapshots the account and installation before awaiting WebAuthn options (38.5365ms)
✔ verification snapshots the proof selected for one action before asynchronous checks (135.5679ms)
✔ a valid WebAuthn assertion cannot complete after signed revocation reaches the verifier (118.7937ms)
✔ physical identity is not assumed: after profile migration the same account re-enrolls a fresh WebAuthn credential (285.46ms)
✔ one account on one device cannot exhaust the pending challenges of everybody else (82.4034ms)
✔ the device proof is judged before the response is examined (30.9746ms)
✔ after a switch-over to composite keys a device proves its presence with two signatures, and a floor of 3 refuses the others (140.0129ms)
✔ in a local store a composite device proves its presence, and a floor of 3 refuses an Ed25519 device (43.1562ms)
✔ a clean tree passes (4432.449ms)
✔ every kind of private trace is refused (17810.5665ms)
✔ the copy of this tool inside the checked tree is not reported, an altered copy is (1653.5378ms)
✔ a declared contact address is accepted, a missing licence file is not (1708.3302ms)
✔ no source file holds a guard neutralised by an interrupted mutation check (788.0172ms)
✔ the mutation tool fails when it finds no guard, and reads a guard name literally (1093.4524ms)
✔ a package declared never published keeps its private mark, and only that one (2395.3801ms)
✔ the README shows exactly the JavaScript examples that are run here (0.848ms)
✔ the JavaScript example of the README runs and prints the verified message (802.5096ms)
✔ the storage example of the README creates its private folder and keeps the database on disk (7147.3593ms)
✔ the shipped tampering example gives one verdict per attempt: refused, accepted, refused, not established (617.8105ms)
✔ a genuine Apple App Attest attestation is accepted only for its app, its challenge, its environment and its time (1346.3425ms)
✔ a genuine Android Keystore chain (Pixel 8a): leaf without key identifier, strict authorities, readable key description (317.0254ms)
✔ genuine YubiKey registrations (packed): a leaf without key identifier issued by the pinned root itself (739.5867ms)
✔ every reason the library can give is explained, and nothing else is (23.4066ms)
✔ each explanation says what happened and what to do, in both languages, for the operator only (3.531ms)
✔ a real verdict is explained as it comes; an unknown or hostile reason is answered, never echoed (28.7739ms)
✔ after the ML-DSA cutover a lost machine is recovered by a distinct quorum and the lost key stops working (172.0684ms)
✔ one recovery approver, a publication authority or the recovery quorum alone never completes a recovery (218.1732ms)
✔ recovery authorities must be distinct from publication authorities, and are required (122.4208ms)
✔ a closed subject is never recoverable; a removed but known one is, without its old key (168.2233ms)
✔ a proposal made stale by a concurrent trust state, or proven by the lost key, is refused (71.2097ms)
✔ after the cutover a receiver refreshes the ML-DSA trust state over real loopback HTTPS (3749.6261ms)
✔ a lost machine is recovered onto a composite key and keeps profile 3 from then on (138.8934ms)
✔ a replacement key that reuses a half of a known key is refused (RFC 10073, section 9.3) (67.8013ms)
✔ the linked-systems example compares the command with its own journal line, and they are the same proof (6717.6096ms)
✔ the Rust version announced is the one written in Cargo.toml, in both languages (0.9921ms)
✔ no pinned Rust dependency needs a newer Rust than the one announced (2076.0156ms)
✔ the installation note says what npm really answers on an older Node.js, next to the command (1.368ms)
✔ the minimum Node.js checked at load is the one the package and the guide announce (5.4274ms)
✔ an older Node.js is refused with a sentence that names both versions (5.867ms)
✔ the minimum itself and every newer Node.js load (0.3837ms)
✔ a version that cannot be read is refused, never taken for a recent one (0.3117ms)
✔ on an older Node.js, importing the library or starting the bridge stops with that sentence (970.5138ms)
✔ the check runs before anything else when the library is imported (0.5861ms)
✔ every PowerShell script is pure ASCII or starts with a UTF-8 byte order mark (40.4004ms)
✔ every text file of the project is strict UTF-8 (100.6309ms)
✔ no script starts with an interpreter line ending in a carriage return (68.2909ms)
✔ the repository tells Git never to convert line endings (5.7897ms)
✔ a value placed in a bench shell command is refused unless it is one plain word of its alphabet (1.6338ms)
✔ the TPM bench passes every value it writes into a shell command through that check (1.7413ms)
✔ TPM path: certified non-exportable key, one action per signature, no replay, both AIK algorithms (684.3667ms)
✔ TPM policy rejects every weakened key, foreign chain, wrong challenge and malformed AIK certificate (4538.7825ms)
✔ TPM: revoked AIK or stale status stops further actions; registration needs independent approval; no WebAuthn downgrade (332.4311ms)
✔ TPM policy configuration refuses an empty or missing authorization policy (5.0018ms)
✔ TPM structure readers refuse truncation, trailing bytes and oversized values on their own (66.1512ms)
✔ AIK certificate rules hold on their own: one critical TCG name, single attributes, never a CA (20.9941ms)
✔ TPM configuration refuses a missing approval step or a malformed manufacturer list (4.5893ms)
✔ fresh quorum permits signed notification and independent receivers honor revocation (75.0016ms)
✔ missing or expired trust does not fall back to an approved local key (7.5383ms)
✔ fewer signatures, duplicate signers and outsider signatures cannot advance trust (20.5362ms)
✔ forks at an accepted sequence fail, identical snapshots are idempotent (11.3358ms)
✔ snapshot freshness, floor, and realm binding are all enforced (32.9638ms)
✔ revoked or reassigned public keys cannot be silently restored (24.2999ms)
✔ service removal requires issuer-dependent identities to be removed from snapshot (0.5897ms)
✔ persisted sequence floor and tombstones survive restart (4636.8583ms)
✔ emergency authority replacement requires known local configuration and higher floor (16.2205ms)
✔ recovery uses separate approvals and replacement-key possession; second receiver sees the rotation (35.9413ms)
✔ confirmed artifact bytes and exact version must match an authorized publisher (11.5537ms)
✔ managed WebAuthn enrollment cannot use a stale local identity as a fallback (17.4422ms)
✔ externally held authority keys sign separately and misconfigured providers are refused (5.4705ms)
✔ configured HTTPS source transports a signed snapshot without deciding who is trusted (29.2853ms)
✔ media commitment checks exact bytes, ordering context and device, not human authenticity (13.2269ms)
✔ lost key can first be suspended; a closed identity cannot be recovered (27.5036ms)
✔ browser non-exportable installation key participates in managed packet and recovery (34.907ms)
✔ authority replacement does not promote workload keys or demote previous trust anchors (11.5157ms)
✔ the Node verifier matches the cross-language origin-v1 vector sequence (16.2173ms)
✔ the JavaScript verifier matches the Python distributed trust fixture (26.975ms)
✔ a quiet journal shows no sign; a journal switched off is not called quiet (191.9146ms)
✔ proofs not accepted in the name of one identity are told at the threshold, not below, and only for that identity (190.7196ms)
✔ the window is exact on both sides: its first instant is inside, one millisecond earlier is outside, the future is outside (19.2699ms)
✔ a proof presented again and again is told as a replay; the first reception and other refusals are not counted as replays (33.2064ms)
✔ a reason that means something was altered or contradicted is told at its first line (26.6448ms)
✔ the budget of refusals is told when nearly used up, then used up; what was not written keeps the whole from being called healthy (90.8577ms)
✔ the watch speaks both languages, names no folder, refuses wrong options, and its reasons are its own (53.7277ms)
✔ FIDO2 attestation: security key chained to the pinned root enrolls and confirms one action (272.8753ms)
✔ FIDO2 attestation refuses none, self attestation, foreign roots, unlisted models and forged signatures (399.177ms)
✔ FIDO2 attestation: revoked batch, stale status or expired chain stop the next action; no credential crosses policies (281.5477ms)
✔ FIDO2 attestation configuration refuses unsupported formats, malformed models and mixing with hardware profiles (27.2707ms)
✔ FIDO2 attestation rules on the verifier output refuse with their own label (90.9282ms)
✔ FIDO2 attestation in 'tpm' format (Windows Hello): accepted only when configured and chained to the pinned root (837.308ms)
✔ Ed25519: every Wycheproof vector gets the answer it must, and no weak public key is admitted (321.5041ms)
✔ ML-DSA-65: every Wycheproof verification vector gets the answer it must (98.4399ms)
ℹ tests 286
ℹ suites 0
ℹ pass 286
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 36578.8404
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
OK    registration: key created and certified by the TPM, accepted by the library — {"status":"accepted","reason":"hardware_credential_enrolled","credentialId":"H3z-79OTFt7wY2Y-LSVE9JuB2KZeg_Y9UZXe7Ws8Vog","securityLevel":"tpm"}
OK    action signed by the TPM with the right PIN: accepted — {"status":"accepted","reason":"hardware_user_verified","account":"bench","device":"bench-pc","actionDigest":"fG7U3sUVvxGNmI5T6Ufd0UAW4syXvmtN6KXQTyP1HzQ","verification":"tpm-policy-per-use","securityLevel":"tpm","verifiedAt":1797963059551}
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
