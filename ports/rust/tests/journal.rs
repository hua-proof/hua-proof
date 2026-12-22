//! The traceability journal exported by the reference is verified here with the same three states.

use hua_proof::{base64url, read_checkpoint, verify_journal_export, JournalState};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../library/vectors/journal-v1.json");
    serde_json::from_str(&std::fs::read_to_string(path).expect("journal-v1.json must be readable")).expect("valid JSON")
}

fn described(state: &JournalState) -> Value {
    match state {
        JournalState::Intact { entries, head, sealed_through, signer } => serde_json::json!({"status":"intact","reason":"matches_checkpoint",
            "entries":entries,"head":head,"sealedThrough":sealed_through,"signer":signer}),
        JournalState::Broken { reason, seq } => serde_json::json!({"status":"broken","reason":reason,"seq":seq}),
        JournalState::NotEvaluated { reason, entries, head } => serde_json::json!({"status":"not_evaluated","reason":reason,"entries":entries,"head":head}),
    }
}

#[test]
fn every_reference_case_gets_the_same_verdict() {
    let v = vectors();
    let cases = v["cases"].as_array().expect("cases");
    assert!(cases.len() >= 31);
    let mut seen = std::collections::BTreeSet::new();
    for c in cases {
        let key: Option<[u8; 32]> = c["publicKey"].as_str().map(|k| base64url::decode(k, 32, 32).expect("key").try_into().expect("32 bytes"));
        let got = verify_journal_export(&c["export"].to_string(), c["checkpoint"].as_str(), key.as_ref()).expect("a journal export");
        assert_eq!(described(&got), c["expected"], "{}", c["name"]);
        seen.insert(format!("{} {}", c["expected"]["status"].as_str().unwrap(), c["expected"]["reason"].as_str().unwrap()));
    }
    for state in [
        "intact matches_checkpoint",
        "not_evaluated no_checkpoint",
        "not_evaluated checkpoint_signature_invalid",
        "not_evaluated checkpoint_before_retained_history",
        "broken line_altered",
        "broken sequence_gap",
        "broken chain_link_mismatch",
        "broken time_reversed",
        "broken line_malformed",
        "broken head_mismatch",
        "broken genesis_mismatch",
        "broken checkpoint_mismatch",
        "broken truncated_after_checkpoint",
        "broken checkpoint_for_another_journal",
    ] {
        assert!(seen.contains(state), "state never seen: {state}");
    }
}

#[test]
fn invalid_exports_are_errors() {
    let v = vectors();
    let invalid = v["invalid"].as_array().expect("invalid");
    assert!(invalid.len() >= 5);
    for c in invalid {
        assert!(verify_journal_export(&c["export"].to_string(), None, None).is_err(), "{}", c["name"]);
    }
    assert!(verify_journal_export("{", None, None).is_err());
}

#[test]
fn checkpoint_is_read_strictly() {
    let v = vectors();
    let token = v["checkpoint"]["token"].as_str().expect("token");
    let f = &v["checkpoint"]["fields"];
    let seen = read_checkpoint(token).expect("canonical checkpoint");
    assert_eq!(serde_json::json!({"id":seen.id,"seq":seen.seq,"hash":seen.hash,"at":seen.at,"signer":seen.signer,"kid":seen.kid}), *f);
    let parts: Vec<&str> = token.split('.').collect();
    for bad in [String::new(), "a.b".into(), format!("{token}A"), token[1..].to_string(), format!("{token}.x"),
        format!("{}.{}.{}", parts[0], base64url::encode(b"[1]"), parts[2])] {
        assert!(read_checkpoint(&bad).is_none(), "accepted {bad}");
    }
}
