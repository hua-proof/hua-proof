**English** · [Français](DEPLOYMENT-GATES.fr.md)

# Validation gates before production

**Current state: release candidate 0.5.0-rc.1, usable for isolated trials; no production validation and no certification.**

1. **Real environment chosen.** Run from a real application on an authorised computer and phone. Check the operating system and browser versions, WebAuthn registration, behaviour offline and after reinstallation. Check that the service key comes through an authenticated channel independent of the message. The current tests give no proof about Face ID, a real Android phone or a hardware key.
2. **Revocation in operation.** Measure the real distribution delay; test the loss of the server, skewed clocks, an old state and the restoration of backups. The library cannot detect on its own the rollback of its whole database and of its bootstrap anchor at once. For risky operations, provide a separate trust point with the minimum approved version, and refuse the action when that point cannot be checked. Receivers may take different delays to observe the same revocation.
3. **Authorities and recovery.** Put signers and approvers under distinct control (independent of the application), run a loss, rotation and revocation drill, protect the local store and decide where the responsibility for updates lies. A compromised publication quorum can sign a wrong state; the library alone does not set up a transparency log between organisations.
4. **Interface and authorisation.** Show explicitly the item the user confirms; a correct action digest does not prove that the interface showed that item. Apply the decision in the real authorisation system. Distinguish service proof, device proof, unverified presence and signed content. A presence or provenance proof must not be called "certified anti-deepfake".
5. **Distribution.** Verify an application through a manifest published by the expected publisher, establish the trust channel, and have security and the reporting terms reviewed by an independent third party. Check dependency maintenance, signatures and reproducibility on the target platforms before a general release. A SHA-256 manifest shipped inside an archive only detects file corruption; on its own, it does not authenticate the author of the archive.
6. **Native implementations and bridge.** The Python, Java, C#, Go and Rust ports replay the 91 conformance cases and are verified by the reference (`npm run conformance`); every port must be run again after any regeneration of the vectors. The bridge must never be exposed to a network (see BRIDGE.md).
7. **Hardware profiles on real devices.** Each hardware profile in use must pass its physical acceptance test, described in HARDWARE.md: two Android phones, one of them with StrongBox; a hardware TPM; an iPhone with the Swift module compiled; a FIDO2 security key; a Windows Hello PC. Pin only the roots obtained from the manufacturer, and run `npm run check:mutation` and `npm run bench:tpm` on the exact code to be deployed.

The tests already carried out cover:

- the simulated session binding;
- distributed revocation between two local HTTPS processes, before and after the post-quantum switch-over;
- rotation and recovery (profiles 1, 2 and 3);
- the browser module in real browsers (`npm run check:browser`): Chromium 156, profiles 1 and 3; Firefox 162, profile 1, and profile 3 refused because its WebCrypto has no ML-DSA-65;
- the refusal of an old state and of weak keys;
- artifact integrity and byte provenance;
- the four hardware profiles with synthetic certificates, every check seen failing by mutation;
- the TPM 2.0 profile against a real software TPM;
- a genuine Apple attestation and a genuine Android Keystore chain.

They do not validate: a native installation, a real Android phone or iPhone, a hardware TPM, a FIDO2 key, the compilation of the Kotlin and Swift modules, a non-simulated biometric device, an anti-voice-cloning mechanism, or regulated environments.
