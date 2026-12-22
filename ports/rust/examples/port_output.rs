//! Writes ports/rust/out/port-output.json in the format of ports/CONTRACT.md, for
//! `node library/tools/verify-port-output.mjs`. Run: cargo run --example port_output

use std::process::ExitCode;

use hua_proof::conformance;
use hua_proof::*;
use serde_json::json;

const T: u64 = 1_800_000_000_000;

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> std::result::Result<bool, Box<dyn std::error::Error>> {
    let root = env!("CARGO_MANIFEST_DIR");
    let vectors_text = std::fs::read_to_string(format!("{root}/../../library/vectors/conformance-v1.json"))?;
    let report = conformance::run(&vectors_text)?;
    for c in report.cases.iter().filter(|c| !c.passed) {
        eprintln!("FAIL {} {}: expected {} got {}", c.section, c.label, c.expected, c.got);
    }

    // ML-DSA-65 proof from a fresh port key.
    let pq = MlDsaIdentity::generate("port-pq", "service")?;
    let pq_expected = Expected::new("port-pq", "service", "door-command", "lock-17");
    let pq_token = pq.sign(&SignInput::new("door-command", "lock-17", b"open").at(T).ttl(60_000))?;
    let pin = PqPin { id: pq.id.clone(), role: pq.role.clone(), public_key: pq.public_key().clone() };
    let kid = pin.public_key.kid();
    let self_check = verify_pq(&pq_token, |k| (k == kid).then_some(&pin), &pq_expected, T)?;

    // Profile-3 proof (one proof, two signatures) from a fresh port key.
    let both = CompositeIdentity::generate("port-composite", "service")?;
    let c_expected = Expected::new("port-composite", "service", "door-command", "lock-17");
    let c_token = both.sign(&SignInput::new("door-command", "lock-17", b"open").at(T).ttl(60_000))?;
    let c_pin = CompositePin { id: both.id.clone(), role: both.role.clone(), public_key: both.public_key().clone() };
    let c_kid = c_pin.public_key.kid();
    let c_check = verify_composite(&c_token, |k| (k == c_kid).then_some(&c_pin), &c_expected, T)?;

    // Managed packet signed by the seeded control-service identity of the vectors.
    let vectors: serde_json::Value = serde_json::from_str(&vectors_text)?;
    let seed_text = vectors["trust"]["identities"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["id"] == "control-service"))
        .and_then(|x| x["seed"].as_str())
        .ok_or("control-service seed missing")?;
    let seed: [u8; 32] = base64url::decode(seed_text, 32, 32).ok_or("bad seed")?.try_into().map_err(|_| "bad seed")?;
    let service = Ed25519Identity::from_seed("control-service", "service", &seed)?;
    let managed_now = T + 100;
    let managed_token =
        service.sign(&SignInput::new("command", &managed_audience("conformance-realm", "machine-17")?, b"start from the Rust port").at(managed_now))?;

    let out = json!({
        "language": "rust",
        "conformance": {"passed": report.passed(), "failed": report.failed()},
        "ed25519": {"signing": report.signing_tokens},
        "mldsa65": {
            "id": pq.id, "role": pq.role, "publicKey": pq.public_key().to_base64url(), "token": pq_token,
            "expected": {"subject": "port-pq", "role": "service", "purpose": "door-command", "audience": "lock-17"},
            "now": T
        },
        "composite": {
            "id": both.id, "role": both.role, "publicKey": both.public_key().to_base64url(), "token": c_token,
            "expected": {"subject": "port-composite", "role": "service", "purpose": "door-command", "audience": "lock-17"},
            "now": T
        },
        "managed": {
            "token": managed_token,
            "expected": {"subject": "control-service", "role": "service", "purpose": "command", "audience": "machine-17"},
            "now": managed_now
        }
    });
    std::fs::create_dir_all(format!("{root}/out"))?;
    let path = format!("{root}/out/port-output.json");
    std::fs::write(&path, serde_json::to_string_pretty(&out)? + "\n")?;
    println!("conformance: {} passed, {} failed", report.passed(), report.failed());
    println!("ML-DSA-65 self-check: {}/{}", self_check.status, self_check.reason);
    println!("profile-3 self-check: {}/{}", c_check.status, c_check.reason);
    println!("written: {path}");
    Ok(report.failed() == 0 && report.cases.len() == 91 && self_check.is_accepted() && c_check.is_accepted())
}
