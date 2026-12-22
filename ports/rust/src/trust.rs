//! Distributed trust (profile 1): quorum-signed snapshots with every history rule of `commitSnapshot`,
//! and managed packets checked against the current snapshot (`library/src/trust.mjs`).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};

use crate::b64;
use crate::error::{invalid, Error, Result};
use crate::json::{self, Value, MAX_SAFE_INTEGER};
use crate::proof::{
    digest, identifier, inspect, is_strong_ed25519, strong_key, is_identifier, is_role, js_length, millis, role_name, validate_expected, Ed25519Identity, Expected, Pin,
    SignInput, Status, Verdict,
};
use crate::replay::{ReplayGuard, ReplayState};

pub const SNAPSHOT_PURPOSE: &str = "distributed-trust-snapshot-v1";
const MAX_ENTRIES: usize = 256;
const MAX_KEYS: usize = 7;
const FORMAT: &str = "hua-proof-trust-realm-v1";

/// `managedAudience(realm, audience)`: `managed-v1:` + base64url(SHA-256(JSON `[realm,audience]`)).
pub fn managed_audience(realm: &str, audience: &str) -> Result<String> {
    identifier(realm, "identifier")?;
    identifier(audience, "identifier")?;
    let serial = format!("[{},{}]", json::quote_plain(realm), json::quote_plain(audience));
    Ok(format!("managed-v1:{}", digest(serial.as_bytes())))
}

/// An authority of the realm: identifier and raw Ed25519 public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    pub id: String,
    pub public_key: [u8; 32],
}

impl Authority {
    pub fn new(id: &str, public_key: [u8; 32]) -> Self {
        Authority { id: id.into(), public_key }
    }
}

/// Policy of a realm (`makeConfig`). Defaults: threshold 2, no recovery authorities, minimum sequence 1,
/// maximum document age 900 000 ms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPolicy {
    pub authorities: Vec<Authority>,
    pub recovery_authorities: Vec<Authority>,
    pub threshold: u64,
    pub recovery_threshold: u64,
    pub min_sequence: u64,
    pub max_age_ms: u64,
}

impl TrustPolicy {
    pub fn new(authorities: Vec<Authority>, threshold: u64) -> Self {
        TrustPolicy { authorities, recovery_authorities: Vec::new(), threshold, recovery_threshold: 2, min_sequence: 1, max_age_ms: 900_000 }
    }
}

/// A workload entry of a snapshot, for [`create_trust_document`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustEntry {
    pub id: String,
    pub role: String,
    pub public_key: [u8; 32],
    pub issuer: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    a: Vec<(String, String)>,
    r: Vec<(String, String)>,
    threshold: u64,
    recovery_threshold: u64,
    min_sequence: u64,
    max_age_ms: u64,
}

impl Config {
    /// `cfgHash`: SHA-256 of `JSON.stringify(cfg)` with the reference key order.
    fn digest(&self) -> String {
        let rows = |v: &[(String, String)]| {
            let items: Vec<String> = v.iter().map(|(id, k)| format!("[{},{}]", json::quote_plain(id), json::quote_plain(k))).collect();
            format!("[{}]", items.join(","))
        };
        let s = format!(
            "{{\"a\":{},\"r\":{},\"threshold\":{},\"recoveryThreshold\":{},\"minSequence\":{},\"maxAgeMs\":{}}}",
            rows(&self.a),
            rows(&self.r),
            self.threshold,
            self.recovery_threshold,
            self.min_sequence,
            self.max_age_ms
        );
        digest(s.as_bytes())
    }
}

fn int(n: u64, lo: u64, hi: u64, label: &str) -> Result<u64> {
    if n > MAX_SAFE_INTEGER || n < lo || n > hi {
        return invalid(label);
    }
    Ok(n)
}

/// `strict`: refuse weak keys (configuration by the host). Import of an older state is lenient: a weak
/// authority key is kept but never recognized (`pins_of` skips it), like the reference store.
fn roster(values: &[Authority], strict: bool) -> Result<Vec<(String, String)>> {
    if values.len() > MAX_KEYS {
        return invalid("authority roster");
    }
    let mut out = Vec::with_capacity(values.len());
    for x in values {
        identifier(&x.id, "identifier")?;
        if strict {
            strong_key(&x.public_key)?;
        }
        out.push((x.id.clone(), b64::encode(&x.public_key)));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn make_config(p: &TrustPolicy, strict: bool) -> Result<Config> {
    let a = roster(&p.authorities, strict)?;
    let r = roster(&p.recovery_authorities, strict)?;
    int(p.threshold, 1, a.len() as u64, "threshold")?;
    let recovery_threshold = if r.is_empty() { 0 } else { int(p.recovery_threshold, 2, r.len() as u64, "recovery threshold")? };
    let both: Vec<&(String, String)> = a.iter().chain(r.iter()).collect();
    let ids: BTreeSet<&String> = both.iter().map(|x| &x.0).collect();
    let keys: BTreeSet<&String> = both.iter().map(|x| &x.1).collect();
    if ids.len() != both.len() || keys.len() != both.len() {
        return Err(Error::Invalid("authority roles must use distinct identities and keys".into()));
    }
    Ok(Config {
        a,
        r,
        threshold: p.threshold,
        recovery_threshold,
        min_sequence: int(p.min_sequence, 1, MAX_SAFE_INTEGER, "sequence floor")?,
        max_age_ms: int(p.max_age_ms, 1000, 1_800_000, "maximum trust document age")?,
    })
}

/// One workload row of a snapshot: (id, role, raw key base64url, issuer).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Row {
    pub id: String,
    pub role: String,
    pub key: String,
    pub issuer: Option<String>,
}

/// The current accepted snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Snapshot {
    pub realm: String,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub entries: Vec<Row>,
    pub closed: Vec<String>,
    pub digest: String,
}

fn str_of(v: &Value) -> Option<String> {
    v.as_string()
}

/// `rowsFromWire`. `strict` refuses weak keys (every received body); only the import of an older state
/// is lenient, and such keys are then never recognized.
fn rows_from_wire(v: &Value, strict: bool) -> Option<Vec<Row>> {
    let values = v.as_array()?;
    if values.len() > MAX_ENTRIES {
        return None;
    }
    let mut prev: Option<String> = None;
    let mut keys = BTreeSet::new();
    let mut known: HashMap<String, String> = HashMap::new();
    let mut out = Vec::with_capacity(values.len());
    for row in values {
        let r = row.as_array()?;
        if r.len() != 4 {
            return None;
        }
        let id = str_of(&r[0]).filter(|s| is_identifier(s))?;
        let role = str_of(&r[1]).filter(|s| is_role(s))?;
        let key = str_of(&r[2])?;
        let raw: [u8; 32] = b64::canonical(&key, 32, 32)?.try_into().ok()?;
        if strict && !is_strong_ed25519(&raw) {
            return None;
        }
        let issuer = match &r[3] {
            Value::Null => None,
            other => Some(str_of(other).filter(|s| is_identifier(s))?),
        };
        if prev.as_ref().is_some_and(|p| p.as_str() >= id.as_str()) || keys.contains(&key) {
            return None;
        }
        if issuer.as_deref() == Some(id.as_str()) || (role == "service" && issuer.is_some()) {
            return None;
        }
        prev = Some(id.clone());
        keys.insert(key.clone());
        known.insert(id.clone(), role.clone());
        out.push(Row { id, role, key, issuer });
    }
    for row in &out {
        if let Some(issuer) = &row.issuer {
            if known.get(issuer).map(String::as_str) != Some("service") {
                return None;
            }
        }
    }
    Some(out)
}

/// `closedSubjects`.
fn closed_subjects(v: &Value) -> Option<Vec<String>> {
    let values = v.as_array()?;
    if values.len() > 256 {
        return None;
    }
    let mut out: Vec<String> = Vec::with_capacity(values.len());
    for s in values {
        let subject = str_of(s).filter(|x| is_identifier(x))?;
        if out.last().is_some_and(|p| p.as_str() >= subject.as_str()) {
            return None;
        }
        out.push(subject);
    }
    Some(out)
}

/// `bodySnapshot`: `None` whenever the reference throws.
fn body_snapshot(body: &[u8]) -> Option<Snapshot> {
    let parsed = json::canonical_value(body)?;
    let a = parsed.as_array()?;
    if a.len() != 7 || a[0].as_safe_uint()? != 1 {
        return None;
    }
    let realm = str_of(&a[1]).filter(|s| is_identifier(s))?;
    let sequence = a[2].as_safe_uint().filter(|&n| n >= 1)?;
    let issued_at = a[3].as_safe_uint()?;
    let expires_at = a[4].as_safe_uint()?;
    let lifetime = expires_at as i128 - issued_at as i128;
    if !(1000..=1_800_000).contains(&lifetime) {
        return None;
    }
    let entries = rows_from_wire(&a[5], true)?;
    let closed = closed_subjects(&a[6])?;
    Some(Snapshot { realm, sequence, issued_at, expires_at, entries, closed, digest: digest(body) })
}

/// An unsigned trust document (`createTrustDocument`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustDocument {
    pub body: Vec<u8>,
    pub realm: String,
    pub sequence: u64,
    pub issued_at: u64,
    pub expires_at: u64,
    pub digest: String,
}

/// `createTrustDocument`: entries are sorted by id and closed subjects sorted, then the body is checked
/// with the same rules as a received one.
pub fn create_trust_document(realm: &str, sequence: u64, entries: &[TrustEntry], closed: &[String], now: u64, ttl_ms: u64) -> Result<TrustDocument> {
    if entries.len() > MAX_ENTRIES {
        return invalid("trust entries");
    }
    let mut rows: Vec<&TrustEntry> = entries.iter().collect();
    for e in &rows {
        identifier(&e.id, "identifier")?;
        role_name(&e.role)?;
        strong_key(&e.public_key)?;
        if let Some(i) = &e.issuer {
            identifier(i, "identifier")?;
        }
    }
    rows.sort_by(|a, b| a.id.cmp(&b.id));
    let mut closed: Vec<String> = closed.to_vec();
    for c in &closed {
        identifier(c, "identifier")?;
    }
    closed.sort();
    identifier(realm, "identifier")?;
    let expires = now.checked_add(ttl_ms).ok_or_else(|| Error::Invalid("time".into()))?;
    let row_text: Vec<String> = rows
        .iter()
        .map(|e| {
            format!(
                "[{},{},{},{}]",
                json::quote_plain(&e.id),
                json::quote_plain(&e.role),
                json::quote_plain(&b64::encode(&e.public_key)),
                e.issuer.as_deref().map(json::quote_plain).unwrap_or_else(|| "null".into())
            )
        })
        .collect();
    let closed_text: Vec<String> = closed.iter().map(|c| json::quote_plain(c)).collect();
    let body = format!(
        "[1,{},{sequence},{now},{expires},[{}],[{}]]",
        json::quote_plain(realm),
        row_text.join(","),
        closed_text.join(",")
    )
    .into_bytes();
    let info = body_snapshot(&body).ok_or_else(|| Error::Invalid("trust document".into()))?;
    Ok(TrustDocument { body, realm: info.realm, sequence: info.sequence, issued_at: info.issued_at, expires_at: info.expires_at, digest: info.digest })
}

/// `signTrustDocument`: one authority signature over a document (role `service` required).
pub fn sign_trust_document(signer: &Ed25519Identity, document: &TrustDocument) -> Result<String> {
    if signer.role != "service" {
        return Err(Error::Invalid("snapshot authority required".into()));
    }
    let info = body_snapshot(&document.body).ok_or_else(|| Error::Invalid("trust document".into()))?;
    if info.realm != document.realm || info.sequence != document.sequence || info.expires_at != document.expires_at || info.digest != document.digest {
        return Err(Error::Invalid("document metadata does not match its signed body".into()));
    }
    let input = SignInput { purpose: SNAPSHOT_PURPOSE.into(), audience: info.realm, body: document.body.clone(), now: Some(info.issued_at), ttl_ms: Some(info.expires_at - info.issued_at), id: None };
    signer.sign(&input)
}

fn pins_of(rows: impl Iterator<Item = (String, String, String)>) -> HashMap<String, Pin> {
    let mut map = HashMap::new();
    for (id, role, raw) in rows {
        let Some(bytes) = b64::canonical(&raw, 32, 32) else { continue };
        let mut key = [0u8; 32];
        key.copy_from_slice(&bytes);
        // A weak key kept by an older state is never a usable pin (unknown signer, never an exception).
        if !is_strong_ed25519(&key) {
            continue;
        }
        map.insert(digest(&key), Pin { id, role, public_key: key, active: true });
    }
    map
}

/// Result of `signedByRoster` when accepted.
struct Quorum {
    body: Vec<u8>,
    issued_at: u64,
    expires_at: u64,
}

/// `signedByRoster`.
fn signed_by_roster<S: AsRef<str>>(tokens: &[S], roster: &[(String, String)], threshold: u64, realm: &str, now: u64) -> std::result::Result<Quorum, Verdict> {
    if (tokens.len() as u64) < threshold || tokens.len() > MAX_KEYS || threshold < 1 {
        return Err(Verdict::not_established("insufficient_authority_signatures"));
    }
    let p = pins_of(roster.iter().map(|(id, raw)| (id.clone(), "service".to_string(), raw.clone())));
    let mut subjects: BTreeSet<String> = BTreeSet::new();
    let mut first: Option<Quorum> = None;
    for token in tokens {
        let token = token.as_ref();
        // kid = JSON.parse(canonicalB64(firstSegment,1,256)).kid; any throw is malformed_authority_proof.
        if js_length(token) > 120_000 {
            return Err(Verdict::refused("malformed_authority_proof"));
        }
        let h = token.split('.').next().unwrap_or("");
        let Some(header) = b64::canonical(h, 1, 256) else { return Err(Verdict::refused("malformed_authority_proof")) };
        let Some(meta) = json::parse_bytes(&header) else { return Err(Verdict::refused("malformed_authority_proof")) };
        if meta == Value::Null {
            return Err(Verdict::refused("malformed_authority_proof"));
        }
        let actor = meta.get("kid").and_then(Value::as_string).and_then(|kid| p.get(&kid));
        let Some(actor) = actor else { return Err(Verdict::refused("unapproved_authority")) };
        let expected = Expected { subject: actor.id.clone(), role: "service".into(), purpose: SNAPSHOT_PURPOSE.into(), audience: realm.into() };
        let v = inspect(|k| p.get(k), token, &expected, now);
        if v.status != Status::Accepted {
            return Err(v);
        }
        let Some(proof) = v.proof else { return Err(Verdict::refused("malformed")) };
        if subjects.contains(&actor.id) {
            return Err(Verdict::refused("duplicate_authority"));
        }
        if let Some(f) = &first {
            if f.body != proof.body || f.issued_at != proof.issued_at || f.expires_at != proof.expires_at {
                return Err(Verdict::refused("authority_payloads_disagree"));
            }
        } else {
            first = Some(Quorum { body: proof.body, issued_at: proof.issued_at, expires_at: proof.expires_at });
        }
        subjects.insert(actor.id.clone());
    }
    if (subjects.len() as u64) < threshold {
        return Err(Verdict::not_established("insufficient_authority_signatures"));
    }
    first.ok_or_else(|| Verdict::not_established("insufficient_authority_signatures"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Actor {
    role: String,
    issuer: Option<String>,
    last_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KeyRecord {
    subject: String,
    retired: bool,
}

/// One trust realm with its own history, receipts and decision clock (shared between applying
/// snapshots and verifying managed packets, like the reference store).
#[derive(Debug, Clone)]
pub struct TrustRealm {
    realm: String,
    config: Config,
    snapshot: Option<Snapshot>,
    actors: BTreeMap<String, Actor>,
    authorities_seen: BTreeSet<(String, String)>,
    closed: BTreeSet<String>,
    key_history: BTreeMap<String, KeyRecord>,
    guard: ReplayGuard,
}

impl TrustRealm {
    /// `configureTrustRealm` on a fresh store.
    pub fn new(realm: &str, policy: &TrustPolicy) -> Result<Self> {
        identifier(realm, "realm")?;
        let config = make_config(policy, true)?;
        let authorities_seen = config.a.iter().chain(config.r.iter()).cloned().collect();
        Ok(TrustRealm {
            realm: realm.into(),
            config,
            snapshot: None,
            actors: BTreeMap::new(),
            authorities_seen,
            closed: BTreeSet::new(),
            key_history: BTreeMap::new(),
            guard: ReplayGuard::default(),
        })
    }

    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// `cfgHash` of the current policy, needed by [`TrustRealm::replace_authorities`].
    pub fn config_digest(&self) -> String {
        self.config.digest()
    }

    pub fn snapshot(&self) -> Option<&Snapshot> {
        self.snapshot.as_ref()
    }

    /// `replaceTrustAuthorities`: explicit rotation of the authority roster.
    pub fn replace_authorities(&mut self, expected_config_digest: &str, policy: &TrustPolicy) -> Result<String> {
        if b64::canonical(expected_config_digest, 32, 32).is_none() {
            return invalid("base64url");
        }
        let next = make_config(policy, true)?;
        if self.config.digest() != expected_config_digest {
            return Err(Error::Refused("trust configuration changed".into()));
        }
        let floor = self.config.min_sequence.max(self.snapshot.as_ref().map_or(0, |s| s.sequence));
        if next.min_sequence <= floor {
            return Err(Error::Refused("replacement must raise the minimum sequence".into()));
        }
        for (id, key) in next.a.iter().chain(next.r.iter()) {
            if self.actors.contains_key(id) || self.key_history.contains_key(key) {
                return Err(Error::Refused("workload identities or keys cannot be promoted to management".into()));
            }
        }
        for x in next.a.iter().chain(next.r.iter()) {
            self.authorities_seen.insert(x.clone());
        }
        self.config = next;
        Ok(self.config.digest())
    }

    fn was_authority(&self, id: &str, key: &str) -> bool {
        self.authorities_seen.iter().any(|(a, k)| a == id || k == key)
    }

    /// `applyTrustSnapshot`. Invalid time or a clock rewound by more than 30 s is an `Err`; any set of
    /// received tokens gives a verdict.
    pub fn apply_snapshot<S: AsRef<str>>(&mut self, tokens: &[S], now: u64) -> Result<Verdict> {
        millis(now, "time")?;
        let now = self.guard.clock(now)?;
        Ok(self.commit_snapshot(tokens, now))
    }

    /// `commitSnapshot`, check by check, in the reference order.
    fn commit_snapshot<S: AsRef<str>>(&mut self, tokens: &[S], now: u64) -> Verdict {
        let q = match signed_by_roster(tokens, &self.config.a, self.config.threshold, &self.realm, now) {
            Ok(q) => q,
            Err(v) => return v,
        };
        let Some(s) = body_snapshot(&q.body) else { return Verdict::refused("invalid_trust_metadata") };
        if s.realm != self.realm
            || s.issued_at > now
            || s.expires_at <= now
            || s.expires_at - s.issued_at > self.config.max_age_ms
            || s.issued_at != q.issued_at
            || s.expires_at != q.expires_at
        {
            return Verdict::refused("unacceptable_trust_validity");
        }
        let old = self.snapshot.as_ref();
        if s.sequence < self.config.min_sequence || old.is_some_and(|o| s.sequence < o.sequence) {
            return Verdict::refused("trust_rollback");
        }
        if let Some(o) = old {
            if s.sequence == o.sequence {
                if s.digest == o.digest {
                    return Verdict { sequence: Some(s.sequence), ..Verdict::accepted("trust_already_current", None) };
                }
                return Verdict::refused("conflicting_trust_sequence");
            }
            if s.issued_at < o.issued_at {
                return Verdict::refused("trust_issued_before_previous");
            }
        }
        let privileged: Vec<&(String, String)> = self.config.a.iter().chain(self.config.r.iter()).collect();
        let actors: BTreeSet<&str> = privileged.iter().map(|x| x.0.as_str()).collect();
        let keys: BTreeSet<&str> = privileged.iter().map(|x| x.1.as_str()).collect();
        let latest: BTreeSet<&str> = s.entries.iter().map(|x| x.key.as_str()).collect();
        let closed: BTreeSet<&str> = s.closed.iter().map(String::as_str).collect();
        if old.is_some_and(|o| o.closed.iter().any(|id| !closed.contains(id.as_str()))) {
            return Verdict::refused("closed_history_rollback");
        }
        for e in &s.entries {
            if closed.contains(e.id.as_str()) || self.closed.contains(&e.id) {
                return Verdict::refused("trust_subject_permanently_closed");
            }
            if actors.contains(e.id.as_str()) || keys.contains(e.key.as_str()) || self.was_authority(&e.id, &e.key) {
                return Verdict::refused("authority_key_used_as_workload");
            }
            if let Some(k) = self.key_history.get(&e.key) {
                if k.retired || k.subject != e.id {
                    return Verdict::refused("retired_or_reassigned_trust_key");
                }
            }
            if let Some(known) = self.actors.get(&e.id) {
                if known.role != e.role || known.issuer != e.issuer {
                    return Verdict::refused("trust_subject_changed_role_or_issuer");
                }
            }
        }
        let retire: Vec<String> = old.map(|o| o.entries.iter().filter(|r| !latest.contains(r.key.as_str())).map(|r| r.key.clone()).collect()).unwrap_or_default();
        for key in retire {
            if let Some(k) = self.key_history.get_mut(&key) {
                k.retired = true;
            }
        }
        for id in &s.closed {
            self.closed.insert(id.clone());
        }
        for e in &s.entries {
            self.actors
                .entry(e.id.clone())
                .and_modify(|a| a.last_key = e.key.clone())
                .or_insert_with(|| Actor { role: e.role.clone(), issuer: e.issuer.clone(), last_key: e.key.clone() });
            self.key_history.entry(e.key.clone()).or_insert_with(|| KeyRecord { subject: e.id.clone(), retired: false });
        }
        let (sequence, expires_at) = (s.sequence, s.expires_at);
        self.snapshot = Some(s);
        Verdict { sequence: Some(sequence), expires_at: Some(expires_at), ..Verdict::accepted("trust_updated", None) }
    }

    /// `trustState`.
    fn trust_state(&self, now: u64, min_sequence: u64) -> std::result::Result<&Snapshot, Verdict> {
        match &self.snapshot {
            Some(s) if s.sequence >= self.config.min_sequence.max(min_sequence) && s.issued_at <= now && s.expires_at > now => Ok(s),
            _ => Err(Verdict::not_established("trust_state_missing_or_stale")),
        }
    }

    /// `verifyManagedPacket`: `expected.audience` is the plain audience; the token must be signed for
    /// `managed_audience(realm, audience)` by a workload of the current fresh snapshot.
    pub fn verify_managed(&mut self, token: &str, expected: &Expected, min_sequence: Option<u64>, now: u64) -> Result<Verdict> {
        validate_expected(expected)?;
        millis(now, "time")?;
        let floor = match min_sequence {
            Some(n) => int(n, 1, MAX_SAFE_INTEGER, "sequence floor")?,
            None => 1,
        };
        let audience = managed_audience(&self.realm, &expected.audience)?;
        let now = self.guard.clock(now)?;
        let snapshot = match self.trust_state(now, floor) {
            Ok(s) => s,
            Err(v) => return Ok(v),
        };
        let map = pins_of(snapshot.entries.iter().map(|r| (r.id.clone(), r.role.clone(), r.key.clone())));
        let managed = Expected { audience, ..expected.clone() };
        let v = inspect(|k| map.get(k), token, &managed, now);
        if v.status != Status::Accepted {
            return Ok(v);
        }
        let Some(mut proof) = v.proof else { return Ok(Verdict::refused("malformed")) };
        if !self.guard.consume(&proof, now) {
            return Ok(Verdict::refused("already_received"));
        }
        proof.audience = expected.audience.clone();
        Ok(Verdict::accepted("verified_with_fresh_trust", Some(proof)))
    }

    /// Exports policy, snapshot, history, receipts and clock as JSON. Store it privately and atomically:
    /// restoring an older export reopens the replay window and forgets history.
    pub fn export_state(&self) -> Result<String> {
        let state = RealmState {
            format: FORMAT.into(),
            realm: self.realm.clone(),
            config: self.config.clone(),
            snapshot: self.snapshot.clone(),
            actors: self.actors.clone(),
            authorities_seen: self.authorities_seen.iter().cloned().collect(),
            closed_subjects: self.closed.iter().cloned().collect(),
            key_history: self.key_history.clone(),
            replay: self.guard.export(),
        };
        serde_json::to_string(&state).map_err(|e| Error::State(e.to_string()))
    }

    pub fn import_state(json_text: &str) -> Result<Self> {
        let st: RealmState = serde_json::from_str(json_text).map_err(|e| Error::State(e.to_string()))?;
        let bad = |what: &str| Error::State(what.to_string());
        if st.format != FORMAT || !is_identifier(&st.realm) {
            return Err(bad("format or realm"));
        }
        // The configuration must be one that make_config would have produced.
        let to_auth = |v: &[(String, String)]| -> Result<Vec<Authority>> {
            v.iter()
                .map(|(id, k)| {
                    let raw = b64::canonical(k, 32, 32).ok_or_else(|| bad("authority key"))?;
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&raw);
                    Ok(Authority { id: id.clone(), public_key: key })
                })
                .collect()
        };
        let policy = TrustPolicy {
            authorities: to_auth(&st.config.a)?,
            recovery_authorities: to_auth(&st.config.r)?,
            threshold: st.config.threshold,
            recovery_threshold: if st.config.r.is_empty() { 2 } else { st.config.recovery_threshold },
            min_sequence: st.config.min_sequence,
            max_age_ms: st.config.max_age_ms,
        };
        if make_config(&policy, false).map_err(|e| Error::State(e.to_string()))? != st.config {
            return Err(bad("configuration"));
        }
        if let Some(s) = &st.snapshot {
            if s.realm != st.realm || b64::canonical(&s.digest, 32, 32).is_none() {
                return Err(bad("snapshot"));
            }
            let wire = Value::Arr(
                s.entries
                    .iter()
                    .map(|r| {
                        Value::Arr(vec![
                            Value::Str(r.id.encode_utf16().collect()),
                            Value::Str(r.role.encode_utf16().collect()),
                            Value::Str(r.key.encode_utf16().collect()),
                            r.issuer.as_ref().map_or(Value::Null, |i| Value::Str(i.encode_utf16().collect())),
                        ])
                    })
                    .collect(),
            );
            let closed = Value::Arr(s.closed.iter().map(|c| Value::Str(c.encode_utf16().collect())).collect());
            if rows_from_wire(&wire, false).as_ref() != Some(&s.entries) || closed_subjects(&closed).as_ref() != Some(&s.closed) {
                return Err(bad("snapshot entries"));
            }
            if s.sequence < 1 || s.sequence > MAX_SAFE_INTEGER || s.expires_at > MAX_SAFE_INTEGER || s.expires_at <= s.issued_at {
                return Err(bad("snapshot times"));
            }
        }
        for (id, a) in &st.actors {
            if !is_identifier(id) || !is_role(&a.role) || a.issuer.as_deref().is_some_and(|i| !is_identifier(i)) || b64::canonical(&a.last_key, 32, 32).is_none() {
                return Err(bad("actor"));
            }
        }
        for (id, k) in &st.authorities_seen {
            if !is_identifier(id) || b64::canonical(k, 32, 32).is_none() {
                return Err(bad("authority history"));
            }
        }
        for id in &st.closed_subjects {
            if !is_identifier(id) {
                return Err(bad("closed subject"));
            }
        }
        for (k, r) in &st.key_history {
            if b64::canonical(k, 32, 32).is_none() || !is_identifier(&r.subject) {
                return Err(bad("key history"));
            }
        }
        let mut authorities_seen: BTreeSet<(String, String)> = st.authorities_seen.into_iter().collect();
        for x in st.config.a.iter().chain(st.config.r.iter()) {
            authorities_seen.insert(x.clone());
        }
        Ok(TrustRealm {
            realm: st.realm,
            config: st.config,
            snapshot: st.snapshot,
            actors: st.actors,
            authorities_seen,
            closed: st.closed_subjects.into_iter().collect(),
            key_history: st.key_history,
            guard: ReplayGuard::import(&st.replay)?,
        })
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RealmState {
    format: String,
    realm: String,
    config: Config,
    snapshot: Option<Snapshot>,
    actors: BTreeMap<String, Actor>,
    authorities_seen: Vec<(String, String)>,
    closed_subjects: Vec<String>,
    key_history: BTreeMap<String, KeyRecord>,
    replay: ReplayState,
}
