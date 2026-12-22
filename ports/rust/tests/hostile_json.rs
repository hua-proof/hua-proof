//! Untrusted JSON must end in an error, never in a crash. An earlier version of the JSON dependency let a crafted
//! input bypass its nesting limit and overflow the stack (RUSTSEC-2026-0650): this test aborts the process on it.

use hua_proof::{verify_journal_export, TrustRealm, Verifier};

fn nested(layers: usize) -> String {
    let mut text = "1".to_string();
    for _ in 0..layers {
        let inner = format!("{}{text}{}", "[".repeat(120), "]".repeat(120)).replace('\\', "\\u005c").replace('"', "\\u0022");
        text = format!(r#"{{"$serde_json::private::RawValue":"{inner}"}}"#);
    }
    text
}

#[test]
fn deeply_nested_input_is_refused_without_overflowing_the_stack() {
    // A small stack on purpose: the test must not depend on how much stack the test runner happens to give.
    let worker = std::thread::Builder::new().stack_size(512 * 1024).spawn(|| {
        for layers in [2, 400] {
            let hostile = nested(layers);
            assert!(verify_journal_export(&hostile, None, None).is_err(), "journal export, {layers} layers");
            assert!(Verifier::import_state(&hostile).is_err(), "verifier state, {layers} layers");
            assert!(TrustRealm::import_state(&hostile).is_err(), "trust realm state, {layers} layers");
        }
        let plain = format!("{}1{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(verify_journal_export(&plain, None, None).is_err());
    });
    assert!(worker.expect("thread").join().is_ok());
}
