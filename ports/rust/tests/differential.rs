//! Hostile and edge cases judged by the JavaScript reference (tests/data/differential-v1.json, made by
//! tools/make-differential-vectors.mjs). Each case runs on fresh state, like the generator.

use hua_proof::*;
use serde_json::Value as J;

const T: u64 = 1_800_000_000_000;

fn data() -> J {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/differential-v1.json")).expect("differential vectors");
    serde_json::from_str(&text).expect("json")
}

fn key(seed: u8, id: &str, role: &str) -> Ed25519Identity {
    Ed25519Identity::from_seed(id, role, &[seed; 32]).unwrap()
}

fn verdict_text(v: &Verdict) -> String {
    format!("{}/{}", v.status.as_str(), v.reason)
}

fn want(c: &J) -> String {
    format!("{}/{}", c["status"].as_str().unwrap(), c["reason"].as_str().unwrap())
}

fn realm() -> TrustRealm {
    let a = key(0x11, "authority-a", "service");
    let b = key(0x12, "authority-b", "service");
    TrustRealm::new("conformance-realm", &TrustPolicy::new(vec![Authority::new(&a.id, a.public_key()), Authority::new(&b.id, b.public_key())], 2)).unwrap()
}

#[test]
fn same_verdicts_as_the_reference_on_hostile_inputs() {
    let d = data();
    let mut failures = Vec::new();
    let mut total = 0;

    let issuer = key(7, "atlas-synthetic", "service");
    let retired = key(10, "old-device", "device");
    let ctx = Expected::new("atlas-synthetic", "service", "door-command", "lock-17");
    for c in d["verification"].as_array().unwrap() {
        let mut v = Verifier::new();
        v.add_pin(&issuer.id, &issuer.role, issuer.public_key(), true).unwrap();
        v.add_pin(&retired.id, &retired.role, retired.public_key(), false).unwrap();
        let got = verdict_text(&v.verify(c["token"].as_str().unwrap(), &ctx, T).unwrap());
        total += 1;
        if got != want(c) {
            failures.push(format!("v1 {}: expected {} got {got}", c["token"], want(c)));
        }
    }

    for c in d["trust"].as_array().unwrap() {
        let tokens: Vec<&str> = c["tokens"].as_array().unwrap().iter().map(|t| t.as_str().unwrap()).collect();
        let got = verdict_text(&realm().apply_snapshot(&tokens, T + 100).unwrap());
        total += 1;
        if got != want(c) {
            failures.push(format!("trust {:?}: expected {} got {got}", tokens.iter().map(|t| &t[..t.len().min(60)]).collect::<Vec<_>>(), want(c)));
        }
    }

    let bank = key(0x21, "control-service", "service");
    let phone = key(0x22, "machine-17", "installation");
    let a = key(0x11, "authority-a", "service");
    let b = key(0x12, "authority-b", "service");
    let entries = [
        TrustEntry { id: bank.id.clone(), role: "service".into(), public_key: bank.public_key(), issuer: None },
        TrustEntry { id: phone.id.clone(), role: "installation".into(), public_key: phone.public_key(), issuer: Some(bank.id.clone()) },
    ];
    let doc = create_trust_document("conformance-realm", 1, &entries, &[], T, 300_000).unwrap();
    let base = [sign_trust_document(&a, &doc).unwrap(), sign_trust_document(&b, &doc).unwrap()];
    let mexp = Expected::new("control-service", "service", "command", "machine-17");
    for c in d["managed"].as_array().unwrap() {
        let mut r = realm();
        assert_eq!(r.apply_snapshot(&base, T + 100).unwrap().reason, "trust_updated");
        let got = verdict_text(&r.verify_managed(c["token"].as_str().unwrap(), &mexp, c["minSequence"].as_u64(), c["now"].as_u64().unwrap()).unwrap());
        total += 1;
        if got != want(c) {
            failures.push(format!("managed {}: expected {} got {got}", c["token"], want(c)));
        }
    }

    println!("differential: {total} cases, {} mismatches", failures.len());
    for f in &failures {
        println!("MISMATCH {f}");
    }
    assert!(total >= 700);
    assert!(failures.is_empty());
}
