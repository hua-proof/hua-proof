//! Replays `library/vectors/conformance-v1.json` (91 cases produced by the reference itself).
//! Used by the integration test and by the `port_output` example.

use serde_json::Value as J;

use crate::{
    b64, managed_audience, verify_composite, verify_pq, Authority, CompositePin, CompositePublicKey, Ed25519Identity, Error, Expected, MlDsaPublicKey, PqPin, Result,
    SignInput, TrustPolicy, TrustRealm,
    Verdict, Verifier,
};

/// Outcome of one replayed case.
#[derive(Debug, Clone)]
pub struct CaseResult {
    pub section: &'static str,
    pub label: String,
    pub expected: String,
    pub got: String,
    pub passed: bool,
}

/// Outcome of the whole replay.
#[derive(Debug, Clone, Default)]
pub struct Report {
    pub cases: Vec<CaseResult>,
    /// The three deterministic Ed25519 tokens produced by this port.
    pub signing_tokens: Vec<String>,
}

impl Report {
    pub fn passed(&self) -> usize {
        self.cases.iter().filter(|c| c.passed).count()
    }
    pub fn failed(&self) -> usize {
        self.cases.len() - self.passed()
    }
}

fn bad(what: &str) -> Error {
    Error::State(format!("vector file: {what}"))
}

fn s<'a>(v: &'a J, key: &str) -> Result<&'a str> {
    v.get(key).and_then(J::as_str).ok_or_else(|| bad(key))
}

fn u(v: &J, key: &str) -> Result<u64> {
    v.get(key).and_then(J::as_u64).ok_or_else(|| bad(key))
}

fn arr<'a>(v: &'a J, key: &str) -> Result<&'a Vec<J>> {
    v.get(key).and_then(J::as_array).ok_or_else(|| bad(key))
}

fn key32(text: &str) -> Result<[u8; 32]> {
    let raw = b64::canonical(text, 32, 32).ok_or_else(|| bad("32-byte key"))?;
    let mut k = [0u8; 32];
    k.copy_from_slice(&raw);
    Ok(k)
}

fn expected_of(v: &J) -> Result<Expected> {
    Ok(Expected::new(s(v, "subject")?, s(v, "role")?, s(v, "purpose")?, s(v, "audience")?))
}

fn record(report: &mut Report, section: &'static str, case: &J, verdict: &Verdict) -> Result<()> {
    let want = format!("{}/{}", s(case, "status")?, s(case, "reason")?);
    let got = format!("{}/{}", verdict.status.as_str(), verdict.reason);
    report.cases.push(CaseResult { section, label: s(case, "label")?.to_string(), passed: want == got, expected: want, got });
    Ok(())
}

/// Replays every case in order. Returns an `Err` only if the vector file itself is unusable.
pub fn run(vectors_json: &str) -> Result<Report> {
    let v: J = serde_json::from_str(vectors_json).map_err(|e| bad(&e.to_string()))?;
    let mut report = Report::default();
    let ed = v.get("ed25519").ok_or_else(|| bad("ed25519"))?;
    let ids = arr(ed, "identities")?;
    if ids.len() != 4 {
        return Err(bad("expected 4 Ed25519 identities"));
    }

    // 1. Deterministic signing: signer = first of (issuer, device-a) with that id.
    let pinned = &ids[..3];
    for case in arr(ed, "signing")? {
        let signer_id = s(case, "signer")?;
        let who = ids[..2].iter().find(|x| x.get("id").and_then(J::as_str) == Some(signer_id)).ok_or_else(|| bad("signer"))?;
        let identity = Ed25519Identity::from_seed(s(who, "id")?, s(who, "role")?, &key32(s(who, "seed")?)?)?;
        let input = case.get("input").ok_or_else(|| bad("input"))?;
        let body = b64::canonical(s(input, "body")?, 1, 65_536).ok_or_else(|| bad("body"))?;
        let token = identity.sign(&SignInput {
            purpose: s(input, "purpose")?.into(),
            audience: s(input, "audience")?.into(),
            body,
            now: Some(u(input, "now")?),
            ttl_ms: Some(u(input, "ttlMs")?),
            id: Some(s(input, "id")?.into()),
        })?;
        let want = s(case, "token")?;
        report.cases.push(CaseResult {
            section: "ed25519.signing",
            label: format!("{signer_id} {}", s(input, "purpose")?),
            expected: want.chars().take(24).collect(),
            got: token.chars().take(24).collect(),
            passed: token == want,
        });
        report.signing_tokens.push(token);
    }

    // 2. Verification with one shared verifier; the 4th identity (stranger) is never pinned.
    let revoked: Vec<&str> = arr(ed, "revoked")?.iter().filter_map(J::as_str).collect();
    let mut verifier = Verifier::new();
    for p in pinned {
        let id = s(p, "id")?;
        let kid = verifier.add_pin(id, s(p, "role")?, key32(s(p, "publicKey")?)?, !revoked.contains(&id))?;
        if kid != s(p, "kid")? {
            return Err(bad("pinned kid differs"));
        }
    }
    for case in arr(ed, "verification")? {
        let verdict = verifier.verify(s(case, "token")?, &expected_of(case.get("expected").ok_or_else(|| bad("expected"))?)?, u(case, "now")?)?;
        record(&mut report, "ed25519.verification", case, &verdict)?;
    }

    // 3. Managed audience.
    for case in v.get("managedAudience").and_then(J::as_array).ok_or_else(|| bad("managedAudience"))? {
        let got = managed_audience(s(case, "realm")?, s(case, "audience")?)?;
        let want = s(case, "value")?;
        report.cases.push(CaseResult {
            section: "managedAudience",
            label: format!("{} / {}", s(case, "realm")?, s(case, "audience")?),
            expected: want.into(),
            passed: got == want,
            got,
        });
    }

    // 4. Distributed trust: one realm, steps in order.
    let trust = v.get("trust").ok_or_else(|| bad("trust"))?;
    let policy = trust.get("policy").ok_or_else(|| bad("policy"))?;
    let authorities = arr(policy, "authorities")?
        .iter()
        .map(|a| Ok(Authority::new(s(a, "id")?, key32(s(a, "publicKey")?)?)))
        .collect::<Result<Vec<_>>>()?;
    let mut tp = TrustPolicy::new(authorities, u(policy, "threshold")?);
    tp.max_age_ms = u(policy, "maxAgeMs")?;
    tp.min_sequence = u(policy, "minSequence")?;
    let mut realm = TrustRealm::new(s(trust, "realm")?, &tp)?;
    for step in arr(trust, "steps")? {
        let now = u(step, "now")?;
        let verdict = match s(step, "kind")? {
            "apply" => {
                let tokens: Vec<&str> = arr(step, "tokens")?.iter().map(|t| t.as_str().ok_or_else(|| bad("token"))).collect::<Result<_>>()?;
                realm.apply_snapshot(&tokens, now)?
            }
            "packet" => realm.verify_managed(s(step, "token")?, &expected_of(step.get("expected").ok_or_else(|| bad("expected"))?)?, None, now)?,
            _ => return Err(bad("step kind")),
        };
        record(&mut report, "trust.steps", step, &verdict)?;
    }

    // 5. ML-DSA-65: stateless verification against the one pin.
    let ml = v.get("mldsa65").ok_or_else(|| bad("mldsa65"))?;
    let pins = arr(ml, "pins")?;
    let pin0 = pins.first().ok_or_else(|| bad("pin"))?;
    let pin = PqPin { id: s(pin0, "id")?.into(), role: s(pin0, "role")?.into(), public_key: MlDsaPublicKey::from_base64url(s(pin0, "publicKey")?)? };
    if pin.public_key.kid() != s(pin0, "kid")? {
        return Err(bad("ML-DSA-65 kid differs"));
    }
    let kid = pin.public_key.kid();
    for case in arr(ml, "verification")? {
        let verdict = verify_pq(
            s(case, "token")?,
            |k| (k == kid).then_some(&pin),
            &expected_of(case.get("expected").ok_or_else(|| bad("expected"))?)?,
            u(case, "now")?,
        )?;
        record(&mut report, "mldsa65.verification", case, &verdict)?;
    }

    // 6. Weak Ed25519 keys: pinning must fail, and a quorum-signed snapshot listing the key, applied to
    // a fresh realm, must give exactly the reference verdict. Two cases per key.
    if let Some(weak) = v.get("weakKeys") {
        for case in weak.as_array().ok_or_else(|| bad("weakKeys"))? {
            let label = s(case, "label")?;
            let raw = key32(s(case, "publicKey")?)?;
            if s(case, "pinning")? != "error" {
                return Err(bad("weakKeys.pinning"));
            }
            let pinned = Verifier::new().add_pin("weak-machine", "installation", raw, true);
            report.cases.push(CaseResult {
                section: "weakKeys.pinning",
                label: label.into(),
                expected: "error".into(),
                got: if pinned.is_err() { "error".into() } else { "pinned".into() },
                passed: pinned.is_err(),
            });
            let t = case.get("trust").ok_or_else(|| bad("weakKeys.trust"))?;
            let tokens: Vec<&str> = arr(t, "tokens")?.iter().map(|x| x.as_str().ok_or_else(|| bad("token"))).collect::<Result<_>>()?;
            let verdict = TrustRealm::new(s(trust, "realm")?, &tp)?.apply_snapshot(&tokens, u(t, "now")?)?;
            let want = format!("{}/{}", s(t, "status")?, s(t, "reason")?);
            let got = format!("{}/{}", verdict.status.as_str(), verdict.reason);
            report.cases.push(CaseResult { section: "weakKeys.trust", label: label.into(), passed: want == got, expected: want, got });
        }
    }

    // 7. Profile 3 (RFC 10073 composite ML-DSA-65 + Ed25519), stateless, then composite keys with a weak
    // Ed25519 half, which must never be pinned. The section is required: a vector file without it is refused.
    let composite = v.get("composite").ok_or_else(|| bad("composite"))?;
    let cpin0 = arr(composite, "pins")?.first().ok_or_else(|| bad("composite pin"))?;
    let cpin = CompositePin { id: s(cpin0, "id")?.into(), role: s(cpin0, "role")?.into(), public_key: CompositePublicKey::from_base64url(s(cpin0, "publicKey")?)? };
    if cpin.public_key.kid() != s(cpin0, "kid")? {
        return Err(bad("composite kid differs"));
    }
    let ckid = cpin.public_key.kid();
    for case in arr(composite, "verification")? {
        let verdict = verify_composite(
            s(case, "token")?,
            |k| (k == ckid).then_some(&cpin),
            &expected_of(case.get("expected").ok_or_else(|| bad("expected"))?)?,
            u(case, "now")?,
        )?;
        record(&mut report, "composite.verification", case, &verdict)?;
    }
    for case in arr(composite, "weakKeys")? {
        if s(case, "pinning")? != "error" {
            return Err(bad("composite.weakKeys.pinning"));
        }
        let pinned = CompositePublicKey::from_base64url(s(case, "publicKey")?);
        report.cases.push(CaseResult {
            section: "composite.weakKeys",
            label: s(case, "label")?.into(),
            expected: "error".into(),
            got: if pinned.is_err() { "error".into() } else { "pinned".into() },
            passed: pinned.is_err(),
        });
    }
    Ok(report)
}
