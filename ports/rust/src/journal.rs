//! Verification of an exported traceability journal and of its signed checkpoint (reference: `library/JOURNAL.md`).
//! The port verifies a journal produced by the reference; it does not write one.

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::b64;
use crate::error::{invalid, Result};
use crate::proof::{digest, ed25519_verify, is_identifier, is_role};

const JOURNAL: &str = "hua-proof-journal-v1";
const CHECKPOINT: &str = "hua-proof-checkpoint-v1";
const MAX_EXPORT: usize = 1_000_000;
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;
const KINDS: [&str; 10] =
    ["packet", "managed", "agile", "media", "artifact", "enrollment-endorsement", "enrollment-possession", "device-binding", "quorum-document", "proof"];
const STATUS: [&str; 4] = ["accepted", "refused", "not_established", "issued"];

/// One of three states: intact (matches the signed checkpoint), broken (alteration proven, with its line) or
/// not evaluated (nothing trustworthy to compare with).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalState {
    Intact { entries: u64, head: u64, sealed_through: u64, signer: String },
    Broken { reason: &'static str, seq: u64 },
    NotEvaluated { reason: &'static str, entries: u64, head: u64 },
}

/// A signed statement of the journal holder about the end of the journal at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub id: String,
    pub seq: u64,
    pub hash: String,
    pub at: u64,
    pub signer: String,
    pub kid: String,
    signed: Vec<u8>,
    signature: Vec<u8>,
}

struct Line {
    seq: u64,
    at: u64,
    profile: u64,
    text: [String; 12],
}
const TEXT: [&str; 12] = ["direction", "kind", "subject", "role", "purpose", "audience", "kid", "status", "reason", "proof", "prev", "hash"];

fn sha(text: &str) -> String {
    b64::encode(&Sha256::digest(text.as_bytes()))
}
fn word(s: &str, min: usize, max: usize, extra: &[u8]) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
}
fn is_hash(s: &str) -> bool {
    word(s, 43, 43, b"_-")
}
fn is_journal_id(s: &str) -> bool {
    word(s, 32, 32, b"_-")
}
fn is_reason(s: &str) -> bool {
    (1..=96).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}
/// A JSON number that is a non-negative safe integer, like `Number.isSafeInteger(x) && x >= 0`.
fn natural(v: Option<&Value>) -> Option<u64> {
    let f = v?.as_f64()?;
    if matches!(v?, Value::Number(_)) && f.is_finite() && f.fract() == 0.0 && (0.0..=MAX_SAFE_INTEGER).contains(&f) {
        Some(f as u64)
    } else {
        None
    }
}
fn text<'a>(v: Option<&'a Value>, ok: impl Fn(&str) -> bool) -> Option<&'a str> {
    v?.as_str().filter(|s| ok(s))
}
fn genesis(id: &str) -> String {
    sha(&format!("[\"{JOURNAL}\",\"genesis\",\"{id}\"]"))
}

impl Line {
    fn get(&self, name: &str) -> &str {
        &self.text[TEXT.iter().position(|n| *n == name).expect("known field")]
    }
    fn read(v: &Value) -> Option<Line> {
        let m = v.as_object()?;
        let (seq, at, profile) = (natural(m.get("seq"))?, natural(m.get("at"))?, natural(m.get("profile"))?);
        let mut fields: [String; 12] = Default::default();
        for (i, name) in TEXT.iter().enumerate() {
            let ok: fn(&str) -> bool = match *name {
                "direction" => |s| s == "received" || s == "issued",
                "kind" => |s| KINDS.contains(&s),
                "subject" | "purpose" | "audience" => is_identifier,
                "role" => is_role,
                "status" => |s| STATUS.contains(&s),
                "reason" => is_reason,
                _ => is_hash,
            };
            fields[i] = text(m.get(*name), ok)?.to_string();
        }
        let line = Line { seq, at, profile, text: fields };
        ((1..=3).contains(&profile) && (line.get("status") == "issued") == (line.get("direction") == "issued")).then_some(line)
    }
    /// The hash covers every field, the format label and the hash of the previous line. Every string has been
    /// checked against a pattern made of characters that JSON never escapes.
    fn line_hash(&self) -> String {
        let q = |name: &str| format!("\"{}\"", self.get(name));
        sha(&format!(
            "[\"{JOURNAL}\",{},{},{},{},{},{},{},{},{},{},{},{},{},{}]",
            self.seq,
            self.at,
            q("direction"),
            q("kind"),
            q("subject"),
            q("role"),
            q("purpose"),
            q("audience"),
            self.profile,
            q("kid"),
            q("status"),
            q("reason"),
            q("proof"),
            q("prev")
        ))
    }
}

/// Strict reading of a checkpoint. It does not verify the signature.
pub fn read_checkpoint(token: &str) -> Option<Checkpoint> {
    if token.len() > 2048 {
        return None;
    }
    let parts: Vec<&str> = token.split('.').collect();
    let [h, p, s] = parts[..] else { return None };
    let header: Value = serde_json::from_slice(&b64::canonical(h, 1, 256)?).ok()?;
    let kid = text(header.as_object()?.get("kid"), is_hash)?;
    b64::canonical(kid, 32, 32)?;
    if h != b64::encode(format!("{{\"alg\":\"Ed25519\",\"typ\":\"{CHECKPOINT}\",\"kid\":\"{kid}\"}}").as_bytes()) {
        return None;
    }
    let payload: Value = serde_json::from_slice(&b64::canonical(p, 1, 1024)?).ok()?;
    let list = payload.as_array().filter(|l| l.len() == 6)?;
    if natural(list.first())? != 1 {
        return None;
    }
    let (id, seq, hash) = (text(list.get(1), is_journal_id)?, natural(list.get(2))?, text(list.get(3), is_hash)?);
    let (at, signer) = (natural(list.get(4))?, text(list.get(5), is_identifier)?);
    if p != b64::encode(format!("[1,\"{id}\",{seq},\"{hash}\",{at},\"{signer}\"]").as_bytes()) {
        return None;
    }
    Some(Checkpoint {
        id: id.into(),
        seq,
        hash: hash.into(),
        at,
        signer: signer.into(),
        kid: kid.into(),
        signed: format!("{h}.{p}").into_bytes(),
        signature: b64::canonical(s, 64, 64)?,
    })
}

fn trusted(token: &str, public_key: Option<&[u8; 32]>) -> Option<Checkpoint> {
    let (seal, key) = (read_checkpoint(token)?, public_key?);
    (seal.kid == digest(key) && ed25519_verify(key, &seal.signed, &seal.signature)).then_some(seal)
}

fn point(v: Option<&Value>) -> Option<(u64, &str)> {
    let m = v?.as_object()?;
    Some((natural(m.get("seq"))?, text(m.get("hash"), is_hash)?))
}

/// Verifies the JSON export of a journal. `public_key` is the raw Ed25519 key of the journal holder, obtained
/// through an independent channel. An input that is not a journal export at all is an error.
pub fn verify_journal_export(exported: &str, checkpoint: Option<&str>, public_key: Option<&[u8; 32]>) -> Result<JournalState> {
    let Ok(root) = serde_json::from_str::<Value>(exported) else { return invalid("journal export") };
    let parsed = (|| {
        let e = root.as_object()?;
        (e.get("format")?.as_str()? == JOURNAL).then_some(())?;
        let entries = e.get("entries")?.as_array().filter(|l| l.len() <= MAX_EXPORT)?;
        Some((text(e.get("id"), is_journal_id)?, point(e.get("base"))?, point(e.get("head"))?, entries))
    })();
    let Some((id, base, head, entries)) = parsed else { return invalid("journal export") };
    let seal = checkpoint.and_then(|token| trusted(token, public_key));
    let untrusted = checkpoint.is_some() && seal.is_none();
    let (mut seq, mut prev, mut at, mut count) = (base.0, base.1.to_string(), 0u64, 0u64);
    let walk = (|| -> std::result::Result<(), (&'static str, u64)> {
        let check = |ok: bool, reason: &'static str, line: u64| if ok { Ok(()) } else { Err((reason, line)) };
        check(base.0 > 0 || base.1 == genesis(id), "genesis_mismatch", 0)?;
        for raw in entries {
            let line = Line::read(raw);
            check(line.is_some(), "line_malformed", seq + 1)?;
            let line = line.expect("checked above");
            check(line.seq == seq + 1, "sequence_gap", seq + 1)?;
            check(line.get("prev") == prev, "chain_link_mismatch", line.seq)?;
            check(line.at >= at, "time_reversed", line.seq)?;
            check(line.line_hash() == line.get("hash"), "line_altered", line.seq)?;
            check(seal.as_ref().is_none_or(|s| s.id != id || line.seq != s.seq || line.get("hash") == s.hash), "checkpoint_mismatch", line.seq)?;
            (seq, prev, at, count) = (line.seq, line.get("hash").to_string(), line.at, count + 1);
        }
        check(head.0 == seq && head.1 == prev, "head_mismatch", seq)?;
        if let Some(s) = &seal {
            check(s.id == id, "checkpoint_for_another_journal", s.seq)?;
            check(s.seq <= seq, "truncated_after_checkpoint", seq)?;
            check(s.seq != base.0 || s.hash == base.1, "checkpoint_mismatch", s.seq)?;
        }
        Ok(())
    })();
    Ok(match (walk, seal) {
        (Err((reason, seq)), _) => JournalState::Broken { reason, seq },
        (Ok(()), None) => {
            JournalState::NotEvaluated { reason: if untrusted { "checkpoint_signature_invalid" } else { "no_checkpoint" }, entries: count, head: seq }
        }
        (Ok(()), Some(s)) if s.seq < base.0 => JournalState::NotEvaluated { reason: "checkpoint_before_retained_history", entries: count, head: seq },
        (Ok(()), Some(s)) => JournalState::Intact { entries: count, head: seq, sealed_through: s.seq, signer: s.signer },
    })
}
