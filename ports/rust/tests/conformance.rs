//! Integration tests: the 91 reference cases, state export/import, and the clock rules.

use hua_proof::conformance;
use hua_proof::*;

const T: u64 = 1_800_000_000_000;

fn vectors() -> String {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../library/vectors/conformance-v1.json");
    std::fs::read_to_string(path).expect("conformance-v1.json must be readable")
}

#[test]
fn replays_all_91_reference_cases() {
    let report = conformance::run(&vectors()).expect("vector file usable");
    for c in &report.cases {
        println!("{} {:<22} {:<60} expected {:<55} got {}", if c.passed { "OK   " } else { "FAIL " }, c.section, c.label, c.expected, c.got);
    }
    let count = |s: &str| report.cases.iter().filter(|c| c.section == s).count();
    assert_eq!(count("ed25519.signing"), 3);
    assert_eq!(count("ed25519.verification"), 20);
    assert_eq!(count("managedAudience"), 3);
    assert_eq!(count("trust.steps"), 21);
    assert_eq!(count("mldsa65.verification"), 6);
    assert_eq!(count("weakKeys.pinning"), 7);
    assert_eq!(count("weakKeys.trust"), 7);
    println!("conformance: {} passed, {} failed", report.passed(), report.failed());
    assert_eq!(report.cases.len(), 91);
    assert_eq!(report.failed(), 0, "every status and reason must match the reference");
}

/// The comparison really fails when a verdict differs (a check that cannot fail proves nothing).
#[test]
fn replay_detects_a_tampered_expectation() {
    let text = vectors().replacen("\"reason\": \"already_received\"", "\"reason\": \"verified\"", 1);
    let report = conformance::run(&text).expect("vector file usable");
    assert_eq!(report.failed(), 1);
}

fn issuer() -> Ed25519Identity {
    Ed25519Identity::from_seed("atlas-synthetic", "service", &[7u8; 32]).unwrap()
}

fn ctx() -> Expected {
    Expected::new("atlas-synthetic", "service", "door-command", "lock-17")
}

#[test]
fn export_import_preserves_replay_refusal() {
    let id = issuer();
    let mut v = Verifier::new();
    v.add_pin(&id.id, &id.role, id.public_key(), true).unwrap();
    let token = id.sign(&SignInput::new("door-command", "lock-17", b"open").at(T).ttl(60_000)).unwrap();
    let first = v.verify(&token, &ctx(), T).unwrap();
    assert_eq!((first.status, first.reason), (Status::Accepted, "verified"));
    let saved = v.export_state().unwrap();
    let mut restored = Verifier::import_state(&saved).unwrap();
    let again = restored.verify(&token, &ctx(), T + 1).unwrap();
    assert_eq!((again.status, again.reason), (Status::Refused, "already_received"));
    // A fresh verifier with the same pin would accept it: the refusal comes from the imported receipt.
    let mut fresh = Verifier::new();
    fresh.add_pin(&id.id, &id.role, id.public_key(), true).unwrap();
    assert_eq!(fresh.verify(&token, &ctx(), T + 1).unwrap().reason, "verified");
    // The imported clock is kept too: a rewind beyond 30 s from the exported time is still an error.
    assert!(matches!(restored.verify(&token, &ctx(), T - 30_001), Err(Error::ClockMovedBackwards { .. })));
    // Corrupted state is refused.
    assert!(Verifier::import_state(&saved.replace("\"active\":true", "\"active\":1")).is_err());
    assert!(Verifier::import_state("{}").is_err());
}

#[test]
fn clock_rewind_rules() {
    let id = issuer();
    let mut v = Verifier::new();
    v.add_pin(&id.id, &id.role, id.public_key(), true).unwrap();
    let token = id.sign(&SignInput::new("door-command", "lock-17", b"open").at(T).ttl(1_000)).unwrap();
    // Advance the clock past expiry with an unrelated malformed token: still a verdict.
    assert_eq!(v.verify("x.y.z", &ctx(), T + 1_000).unwrap().reason, "malformed");
    // 30 000 ms back is evaluated at the last seen time (T+1000): expired.
    let r = v.verify(&token, &ctx(), T + 1_000 - 30_000).unwrap();
    assert_eq!((r.status, r.reason), (Status::Refused, "outside_validity_window"));
    // 30 001 ms back is an error, not a verdict, and changes nothing.
    let e = v.verify(&token, &ctx(), T + 1_000 - 30_001).unwrap_err();
    assert_eq!(e, Error::ClockMovedBackwards { seen: T + 1_000, now: T + 1_000 - 30_001 });
    // Integrator misuse is an error as well.
    assert!(v.verify(&token, &Expected::new("bad id", "service", "p", "a"), T).is_err());
    assert!(v.verify(&token, &ctx(), 1 << 53).is_err());
}

fn realm_with_snapshot() -> (TrustRealm, Ed25519Identity) {
    let a = Ed25519Identity::from_seed("authority-a", "service", &[0x11; 32]).unwrap();
    let b = Ed25519Identity::from_seed("authority-b", "service", &[0x12; 32]).unwrap();
    let bank = Ed25519Identity::from_seed("control-service", "service", &[0x21; 32]).unwrap();
    let policy = TrustPolicy::new(vec![Authority::new(&a.id, a.public_key()), Authority::new(&b.id, b.public_key())], 2);
    let mut realm = TrustRealm::new("conformance-realm", &policy).unwrap();
    let entries = [TrustEntry { id: bank.id.clone(), role: "service".into(), public_key: bank.public_key(), issuer: None }];
    let doc = create_trust_document("conformance-realm", 1, &entries, &[], T, 300_000).unwrap();
    let tokens = [sign_trust_document(&a, &doc).unwrap(), sign_trust_document(&b, &doc).unwrap()];
    let r = realm.apply_snapshot(&tokens, T + 100).unwrap();
    assert_eq!((r.status, r.reason, r.sequence), (Status::Accepted, "trust_updated", Some(1)));
    (realm, bank)
}

#[test]
fn trust_realm_export_import_and_clock() {
    let (mut realm, bank) = realm_with_snapshot();
    let token = bank
        .sign(&SignInput::new("command", &managed_audience("conformance-realm", "machine-17").unwrap(), b"start").at(T + 100))
        .unwrap();
    let expected = Expected::new("control-service", "service", "command", "machine-17");
    let ok = realm.verify_managed(&token, &expected, None, T + 100).unwrap();
    assert_eq!((ok.status, ok.reason), (Status::Accepted, "verified_with_fresh_trust"));
    assert_eq!(ok.proof.as_ref().unwrap().audience, "machine-17");
    let saved = realm.export_state().unwrap();
    let mut restored = TrustRealm::import_state(&saved).unwrap();
    assert_eq!(restored.config_digest(), realm.config_digest());
    let again = restored.verify_managed(&token, &expected, None, T + 101).unwrap();
    assert_eq!((again.status, again.reason), (Status::Refused, "already_received"));
    assert!(matches!(restored.verify_managed(&token, &expected, None, T + 101 - 30_001), Err(Error::ClockMovedBackwards { .. })));
    assert!(matches!(restored.apply_snapshot(&["x"], T + 101 - 30_001), Err(Error::ClockMovedBackwards { .. })));
    // A higher sequence floor than the snapshot makes trust stale, never a fallback.
    let stale = restored.verify_managed(&token, &expected, Some(2), T + 102).unwrap();
    assert_eq!((stale.status, stale.reason), (Status::NotEstablished, "trust_state_missing_or_stale"));
    assert!(TrustRealm::import_state(&saved.replace("\"threshold\":2", "\"threshold\":3")).is_err());
}

#[test]
fn hostile_inputs_give_verdicts_not_panics() {
    let (mut realm, _) = realm_with_snapshot();
    let mut v = Verifier::new();
    let id = issuer();
    v.add_pin(&id.id, &id.role, id.public_key(), true).unwrap();
    let hostile = [
        "", ".", "..", "...", "a.b.c", "€.€.€", "eyJ9.eyJ9.eyJ9", "bnVsbA.bnVsbA.AA", // "null"
        "W1tbW1tbW1tbW1tbW1tbW1tbW1td.e30.AA",
    ];
    for t in hostile {
        assert_eq!(v.verify(t, &ctx(), T).unwrap().reason, "malformed");
        let m = realm.apply_snapshot(&[t, t], T + 100).unwrap();
        assert_ne!(m.status, Status::Accepted);
    }
    // A header that is JSON null is a malformed authority proof; a header without kid is unapproved.
    let null_header = format!("{}.x.y", base64url::encode(b"null"));
    assert_eq!(realm.apply_snapshot(&[null_header.as_str(), "a"], T + 100).unwrap().reason, "malformed_authority_proof");
    let no_kid = format!("{}.x.y", base64url::encode(b"{\"alg\":1}"));
    assert_eq!(realm.apply_snapshot(&[no_kid.as_str(), "a"], T + 100).unwrap().reason, "unapproved_authority");
    // Too few tokens.
    assert_eq!(realm.apply_snapshot(&["a"], T + 100).unwrap().reason, "insufficient_authority_signatures");
    // Very deep nesting in a payload is refused without overflowing the stack.
    let deep = format!("{}{}", "[".repeat(60_000), "]".repeat(60_000));
    let token = format!("{}.{}.{}", id.sign(&SignInput::new("p", "a", b"x").at(T)).unwrap().split('.').next().unwrap(), base64url::encode(deep.as_bytes()), "A".repeat(86));
    assert_eq!(v.verify(&token, &ctx(), T).unwrap().reason, "malformed");
    // Huge non-ASCII token (JavaScript length counts UTF-16 units).
    let big = "é".repeat(200_000);
    assert_eq!(v.verify(&big, &ctx(), T).unwrap().reason, "malformed");
}

#[test]
fn mldsa65_sign_and_verify_round_trip() {
    let pq = MlDsaIdentity::generate("port-pq", "service").unwrap();
    assert_eq!(pq.public_key().spki().len(), 1974);
    assert_eq!(&pq.public_key().spki()[..22], &SPKI_PREFIX);
    let token = pq.sign(&SignInput::new("door-command", "lock-17", b"open").at(T).ttl(60_000)).unwrap();
    let pin = PqPin { id: pq.id.clone(), role: pq.role.clone(), public_key: pq.public_key().clone() };
    let kid = pin.public_key.kid();
    let expected = Expected::new("port-pq", "service", "door-command", "lock-17");
    let ok = verify_pq(&token, |k| (k == kid).then_some(&pin), &expected, T).unwrap();
    assert_eq!((ok.status, ok.reason), (Status::Accepted, "verified"));
    let sig_b64 = token.rsplit('.').next().unwrap();
    assert_eq!(base64url::decode(sig_b64, 1, 4000).unwrap().len(), 3309);
    let tampered = format!("{}{}", &token[..token.len() - 4], if token.ends_with("AAAA") { "BBBB" } else { "AAAA" });
    assert_ne!(verify_pq(&tampered, |k| (k == kid).then_some(&pin), &expected, T).unwrap().status, Status::Accepted);
    // Private key round trip.
    let again = MlDsaIdentity::from_private_key("port-pq", "service", &pq.private_key_bytes()).unwrap();
    assert_eq!(again.kid(), pq.kid());
}

const WEAK: [&str; 7] = [
    "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // identity point
    "7P_______________________________________38", // order 2
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // order 4
    "7f_______________________________________38", // y = p
    "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIA", // x = 0 with sign bit
    "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", // not on the curve
    "ZbR3qAsVXp7Dnq-yTLK0FQy5roXxziHDIismS9_iYvQ", // genuine key plus a torsion point
];

fn raw(text: &str) -> [u8; 32] {
    base64url::decode(text, 32, 32).unwrap().try_into().unwrap()
}

#[test]
fn weak_keys_are_refused_everywhere() {
    for w in WEAK {
        let k = raw(w);
        assert!(!is_strong_ed25519(&k), "{w}");
        assert!(Verifier::new().add_pin("weak", "device", k, true).is_err());
        assert!(TrustRealm::new("r", &TrustPolicy::new(vec![Authority::new("a", issuer().public_key()), Authority::new("weak", k)], 1)).is_err());
        let e = [TrustEntry { id: "weak".into(), role: "device".into(), public_key: k, issuer: None }];
        assert!(create_trust_document("r", 1, &e, &[], T, 300_000).is_err());
    }
    // Genuine keys stay accepted.
    for seed in 0..=255u8 {
        assert!(is_strong_ed25519(&Ed25519Identity::from_seed("k", "device", &[seed; 32]).unwrap().public_key()));
    }
}

/// With the identity point as key, R = B and s = 1 verify on any message under plain cofactorless
/// verification (what OpenSSL did). The port never accepts it, even from an older imported state.
#[test]
fn identity_point_forgery_is_never_accepted() {
    use ed25519_dalek::Verifier as _;
    let weak = raw(WEAK[0]);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(curve25519_dalek::constants::ED25519_BASEPOINT_COMPRESSED.as_bytes());
    sig[32] = 1;
    let kid = digest(&weak);
    let header = format!("{{\"alg\":\"Ed25519\",\"typ\":\"hua-proof-v1\",\"kid\":\"{kid}\"}}");
    let payload = format!(
        "[1,\"weak\",\"device\",\"door-command\",\"lock-17\",\"{}\",{T},{},\"{}\"]",
        base64url::encode(&[5u8; 24]),
        T + 60_000,
        base64url::encode(b"open")
    );
    let signed = format!("{}.{}", base64url::encode(header.as_bytes()), base64url::encode(payload.as_bytes()));
    // The danger is real: plain verification accepts this forgery.
    let plain = ed25519_dalek::VerifyingKey::from_bytes(&weak).unwrap();
    assert!(plain.verify(signed.as_bytes(), &ed25519_dalek::Signature::from_bytes(&sig)).is_ok());
    let token = format!("{signed}.{}", base64url::encode(&sig));
    // An older state holding this pin still imports, but the pin never verifies anything.
    let old = format!(
        "{{\"format\":\"hua-proof-verifier-v1\",\"pins\":[{{\"id\":\"weak\",\"role\":\"device\",\"publicKey\":\"{}\",\"active\":true}}],\"replay\":{{\"clockSeen\":null,\"receipts\":[]}}}}",
        WEAK[0]
    );
    let mut v = Verifier::import_state(&old).unwrap();
    let r = v.verify(&token, &Expected::new("weak", "device", "door-command", "lock-17"), T).unwrap();
    assert_eq!((r.status, r.reason), (Status::Refused, "invalid_signature"));
}

#[test]
fn weak_authority_from_an_older_state_is_never_recognized() {
    let (realm, _) = realm_with_snapshot();
    let saved = realm.export_state().unwrap();
    let a = Ed25519Identity::from_seed("authority-a", "service", &[0x11; 32]).unwrap();
    let old_key = base64url::encode(&a.public_key());
    // Swap authority-a's key for the identity point, as an older release could have stored it.
    let tampered = saved.replace(&old_key, WEAK[0]);
    let mut imported = TrustRealm::import_state(&tampered).unwrap();
    let bank = Ed25519Identity::from_seed("control-service", "service", &[0x21; 32]).unwrap();
    let entries = [TrustEntry { id: bank.id.clone(), role: "service".into(), public_key: bank.public_key(), issuer: None }];
    let doc = create_trust_document("conformance-realm", 2, &entries, &[], T + 10, 300_000).unwrap();
    let b = Ed25519Identity::from_seed("authority-b", "service", &[0x12; 32]).unwrap();
    let tokens = [sign_trust_document(&a, &doc).unwrap(), sign_trust_document(&b, &doc).unwrap()];
    let r = imported.apply_snapshot(&tokens, T + 200).unwrap();
    assert_eq!((r.status, r.reason), (Status::Refused, "unapproved_authority"));
}
