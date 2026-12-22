//! Profile 1 (`hua-proof-v1`, Ed25519): identifiers, signing, strict reading and the
//! ordered checks of `inspect` in `library/src/proof.mjs`.

use ed25519_dalek::{Signer as _, SigningKey, Verifier as _, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::b64;
use crate::error::{invalid, Error, Result};
use crate::json::{self, Value, MAX_SAFE_INTEGER};

pub const ROLES: [&str; 4] = ["service", "installation", "device", "agent"];
pub(crate) const MAX_PAYLOAD: usize = 65_536;
pub(crate) const MAX_PACKET: usize = 120_000;
pub(crate) const MAX_TTL: u64 = 86_400_000;
pub(crate) const SKEW_MS: u64 = 30_000;
const V1_TYPE: &str = "hua-proof-v1";
const V1_ALG: &str = "Ed25519";

/// `/^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$/`
pub fn is_identifier(x: &str) -> bool {
    let b = x.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"._:/@-".contains(c))
}

pub fn is_role(x: &str) -> bool {
    ROLES.contains(&x)
}

pub(crate) fn identifier(x: &str, label: &str) -> Result<()> {
    if is_identifier(x) { Ok(()) } else { invalid(label) }
}

pub(crate) fn role_name(x: &str) -> Result<()> {
    if is_role(x) { Ok(()) } else { invalid("role") }
}

/// `millis`: a safe non-negative integer.
pub(crate) fn millis(x: u64, label: &str) -> Result<u64> {
    if x <= MAX_SAFE_INTEGER { Ok(x) } else { invalid(label) }
}

/// SHA-256 as base64url without padding (`digest` in the reference).
pub fn digest(bytes: &[u8]) -> String {
    b64::encode(&Sha256::digest(bytes))
}

/// Length of a string in UTF-16 code units, as JavaScript `string.length`.
pub(crate) fn js_length(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Current wall-clock time in milliseconds since the Unix epoch.
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// A random 24-byte nonce, base64url (32 characters).
pub fn nonce() -> Result<String> {
    let mut b = [0u8; 24];
    getrandom::fill(&mut b).map_err(|e| Error::Refused(format!("random source failed: {e}")))?;
    Ok(b64::encode(&b))
}

/// The three verdict states. They never mix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Accepted,
    Refused,
    NotEstablished,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Accepted => "accepted",
            Status::Refused => "refused",
            Status::NotEstablished => "not_established",
        }
    }
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The checked content of an accepted proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub subject: String,
    pub role: String,
    pub purpose: String,
    /// The audience as checked. For a managed packet accepted by
    /// [`crate::TrustRealm::verify_managed`], this is the plain audience given by the host, like the
    /// reference result.
    pub audience: String,
    /// The nonce (`id`) of the proof.
    pub id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub body: Vec<u8>,
    /// SHA-256 fingerprint of the signer key (Ed25519 raw key, or ML-DSA-65 SPKI DER).
    pub kid: String,
}

/// A verdict: `status`, the exact `reason` of the reference, and what was proven when accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub status: Status,
    pub reason: &'static str,
    pub proof: Option<Proof>,
    /// For trust snapshot results that carry it (`trust_updated`, `trust_already_current`).
    pub sequence: Option<u64>,
    /// For `trust_updated`: expiry of the applied snapshot.
    pub expires_at: Option<u64>,
}

impl Verdict {
    pub(crate) fn new(status: Status, reason: &'static str) -> Self {
        Verdict { status, reason, proof: None, sequence: None, expires_at: None }
    }
    pub(crate) fn refused(reason: &'static str) -> Self {
        Self::new(Status::Refused, reason)
    }
    pub(crate) fn not_established(reason: &'static str) -> Self {
        Self::new(Status::NotEstablished, reason)
    }
    pub(crate) fn accepted(reason: &'static str, proof: Option<Proof>) -> Self {
        Verdict { proof, ..Self::new(Status::Accepted, reason) }
    }
    pub fn is_accepted(&self) -> bool {
        self.status == Status::Accepted
    }
}

/// What the verifier expects: identity, role and context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    pub subject: String,
    pub role: String,
    pub purpose: String,
    pub audience: String,
}

impl Expected {
    pub fn new(subject: &str, role: &str, purpose: &str, audience: &str) -> Self {
        Expected { subject: subject.into(), role: role.into(), purpose: purpose.into(), audience: audience.into() }
    }
}

/// `validateExpected`: an invalid expectation is an integrator error.
pub fn validate_expected(e: &Expected) -> Result<()> {
    identifier(&e.subject, "expected subject")?;
    role_name(&e.role)?;
    identifier(&e.purpose, "expected purpose")?;
    identifier(&e.audience, "expected audience")
}

/// Input for signing a packet.
#[derive(Debug, Clone)]
pub struct SignInput {
    pub purpose: String,
    pub audience: String,
    pub body: Vec<u8>,
    /// Issue time in ms; current time when `None`.
    pub now: Option<u64>,
    /// Lifetime in ms; 300 000 when `None`. At most 86 400 000.
    pub ttl_ms: Option<u64>,
    /// 24-byte nonce as base64url; random when `None`. Fixing it makes Ed25519 tokens reproducible.
    pub id: Option<String>,
}

impl SignInput {
    pub fn new(purpose: &str, audience: &str, body: &[u8]) -> Self {
        SignInput { purpose: purpose.into(), audience: audience.into(), body: body.to_vec(), now: None, ttl_ms: None, id: None }
    }
    pub fn at(mut self, now: u64) -> Self {
        self.now = Some(now);
        self
    }
    pub fn ttl(mut self, ttl_ms: u64) -> Self {
        self.ttl_ms = Some(ttl_ms);
        self
    }
    pub fn nonce(mut self, id: &str) -> Self {
        self.id = Some(id.into());
        self
    }
}

/// Builds `header.payload` for either profile after the checks of `signInputs` / `prepare`.
pub(crate) fn prepare(version: u8, alg: &str, typ: &str, kid: &str, subject: &str, role: &str, input: &SignInput) -> Result<String> {
    if input.body.is_empty() || input.body.len() > MAX_PAYLOAD {
        return invalid("body size");
    }
    let id = match &input.id {
        Some(id) => id.clone(),
        None => nonce()?,
    };
    let now = input.now.unwrap_or_else(now_ms);
    let ttl = input.ttl_ms.unwrap_or(300_000);
    let expires = now.checked_add(ttl).ok_or_else(|| Error::Invalid("time".into()))?;
    // fields(payload)
    identifier(subject, "identifier")?;
    role_name(role)?;
    identifier(&input.purpose, "purpose")?;
    identifier(&input.audience, "audience")?;
    if b64::canonical(&id, 24, 24).is_none() {
        return invalid("base64url nonce");
    }
    millis(now, "time")?;
    millis(expires, "time")?;
    if expires <= now || expires - now > MAX_TTL {
        return invalid("validity interval");
    }
    let header = format!("{{\"alg\":{},\"typ\":{},\"kid\":{}}}", json::quote_plain(alg), json::quote_plain(typ), json::quote_plain(kid));
    let payload = format!(
        "[{version},{},{},{},{},{},{now},{expires},{}]",
        json::quote_plain(subject),
        json::quote_plain(role),
        json::quote_plain(&input.purpose),
        json::quote_plain(&input.audience),
        json::quote_plain(&id),
        json::quote_plain(&b64::encode(&input.body)),
    );
    Ok(format!("{}.{}", b64::encode(header.as_bytes()), b64::encode(payload.as_bytes())))
}

/// An Ed25519 identity (profile 1).
pub struct Ed25519Identity {
    pub id: String,
    pub role: String,
    key: SigningKey,
}

impl std::fmt::Debug for Ed25519Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ed25519Identity").field("id", &self.id).field("role", &self.role).field("kid", &self.kid()).finish_non_exhaustive()
    }
}

impl Ed25519Identity {
    /// From a 32-byte seed (the RFC 8032 private key).
    pub fn from_seed(id: &str, role: &str, seed: &[u8; 32]) -> Result<Self> {
        identifier(id, "identifier")?;
        role_name(role)?;
        Ok(Ed25519Identity { id: id.into(), role: role.into(), key: SigningKey::from_bytes(seed) })
    }
    /// A fresh identity from the operating system random source.
    pub fn generate(id: &str, role: &str) -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| Error::Refused(format!("random source failed: {e}")))?;
        let identity = Self::from_seed(id, role, &seed);
        seed.fill(0);
        identity
    }
    /// The 32-byte seed, so that the host can store it privately. Never log it.
    pub fn seed(&self) -> [u8; 32] {
        self.key.to_bytes()
    }
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }
    /// SHA-256 of the raw public key, base64url (`keyFingerprint`).
    pub fn kid(&self) -> String {
        digest(&self.public_key())
    }
    /// `signPacket`: a compact v1 token. Deterministic for the same seed and the same input
    /// (including `id`, `now` and `ttl_ms`).
    pub fn sign(&self, input: &SignInput) -> Result<String> {
        let signed = prepare(1, V1_ALG, V1_TYPE, &self.kid(), &self.id, &self.role, input)?;
        let sig = self.key.sign(signed.as_bytes());
        Ok(format!("{signed}.{}", b64::encode(&sig.to_bytes())))
    }
}

/// A pinned Ed25519 key, as the reference store row joined with its entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub id: String,
    pub role: String,
    pub public_key: [u8; 32],
    /// `false` when the entity is revoked or the key retired (`inactive_signer`).
    pub active: bool,
}

pub(crate) struct Parsed {
    pub proof: Proof,
    pub signature: Vec<u8>,
    pub signed: Vec<u8>,
}

/// `fields` of both profiles (`p[0]` must be `version`).
pub(crate) fn fields(v: &Value, version: u64, kid: String) -> Option<Proof> {
    let a = v.as_array()?;
    if a.len() != 9 || a[0].as_safe_uint()? != version {
        return None;
    }
    let text = |i: usize| a[i].as_string();
    let subject = text(1).filter(|s| is_identifier(s))?;
    let role = text(2).filter(|s| is_role(s))?;
    let purpose = text(3).filter(|s| is_identifier(s))?;
    let audience = text(4).filter(|s| is_identifier(s))?;
    let id = text(5)?;
    b64::canonical(&id, 24, 24)?;
    let issued_at = a[6].as_safe_uint()?;
    let expires_at = a[7].as_safe_uint()?;
    if expires_at <= issued_at || expires_at - issued_at > MAX_TTL {
        return None;
    }
    let body = b64::canonical(&text(8)?, 1, MAX_PAYLOAD)?;
    Some(Proof { subject, role, purpose, audience, id, issued_at, expires_at, body, kid })
}

/// Reads `header.payload.signature` for either profile; `None` whenever the reference throws.
pub(crate) fn read_compact(token: &str, max_wire: usize, version: u64, alg: &str, typ: &str, sig_len: usize) -> Option<Parsed> {
    if js_length(token) > max_wire {
        return None;
    }
    let chunks: Vec<&str> = token.split('.').collect();
    if chunks.len() != 3 {
        return None;
    }
    let (h, p, s) = (chunks[0], chunks[1], chunks[2]);
    // The header must decode to exactly {"alg":…,"typ":…,"kid":"<kid>"} with a canonical 32-byte kid:
    // this is equivalent to JSON.parse + canonicalB64(kid) + h === encode(header(kid)).
    let header = b64::canonical(h, 1, 256)?;
    let prefix = format!("{{\"alg\":\"{alg}\",\"typ\":\"{typ}\",\"kid\":\"");
    let rest = header.strip_prefix(prefix.as_bytes())?;
    let kid_bytes = rest.strip_suffix(b"\"}")?;
    let kid = std::str::from_utf8(kid_bytes).ok()?;
    b64::canonical(kid, 32, 32)?;
    let payload_bytes = b64::canonical(p, 1, 88_500)?;
    let payload = json::canonical_value(&payload_bytes)?;
    let proof = fields(&payload, version, kid.to_string())?;
    let signature = b64::canonical(s, sig_len, sig_len)?;
    let signed = format!("{h}.{p}").into_bytes();
    Some(Parsed { proof, signature, signed })
}

/// `readPacket` (profile 1).
pub(crate) fn read_packet(token: &str) -> Option<Parsed> {
    read_compact(token, MAX_PACKET, 1, V1_ALG, V1_TYPE, 64)
}

/// `assertStrongEd25519`: a canonical encoding (y < p, no x = 0 with the sign bit) of a point of the
/// curve, of prime order and not the identity. A small-order key such as the identity point would let
/// anyone forge a signature on any message (OpenSSL verifies against any 32 bytes).
pub fn is_strong_ed25519(raw: &[u8; 32]) -> bool {
    let compressed = curve25519_dalek::edwards::CompressedEdwardsY(*raw);
    let Some(point) = compressed.decompress() else { return false };
    // Re-encoding gives back the received bytes only for a canonical encoding: this refuses y >= p
    // and a sign bit set on x = 0.
    if point.compress().0 != *raw {
        return false;
    }
    // Prime order and not the identity: [L]A = identity and A != identity.
    !point.is_small_order() && point.is_torsion_free()
}

pub(crate) fn strong_key(raw: &[u8; 32]) -> Result<()> {
    if is_strong_ed25519(raw) { Ok(()) } else { Err(Error::Invalid("Ed25519 public key (weak or noncanonical)".into())) }
}

/// Ed25519 verification as OpenSSL does it (cofactorless, canonical `s`), after the strong-key check
/// of the reference: a weak key kept by an older state never verifies anything (`invalid_signature`).
pub(crate) fn ed25519_verify(raw: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    if !is_strong_ed25519(raw) {
        return false;
    }
    let Ok(key) = VerifyingKey::from_bytes(raw) else { return false };
    let Ok(sig) = <[u8; 64]>::try_from(signature) else { return false };
    key.verify(message, &ed25519_dalek::Signature::from_bytes(&sig)).is_ok()
}

/// `inspect`: the ordered checks of a profile 1 proof against a pin lookup.
pub(crate) fn inspect<'a>(pin: impl Fn(&str) -> Option<&'a Pin>, token: &str, expected: &Expected, now: u64) -> Verdict {
    let Some(p) = read_packet(token) else { return Verdict::refused("malformed") };
    let Some(pin) = pin(&p.proof.kid) else { return Verdict::not_established("unknown_signer") };
    if !pin.active {
        return Verdict::refused("inactive_signer");
    }
    if !ed25519_verify(&pin.public_key, &p.signed, &p.signature) {
        return Verdict::refused("invalid_signature");
    }
    let q = p.proof;
    if pin.id != q.subject || pin.role != q.role || q.subject != expected.subject || q.role != expected.role {
        return Verdict::refused("unexpected_identity");
    }
    if q.purpose != expected.purpose || q.audience != expected.audience {
        return Verdict::refused("wrong_context");
    }
    if now >= q.expires_at || q.issued_at > now + SKEW_MS {
        return Verdict::refused("outside_validity_window");
    }
    Verdict::accepted("verified", Some(q))
}

/// Reads a v1 token without verifying it (for diagnostics): `None` when it is malformed.
pub fn read_v1_unverified(token: &str) -> Option<Proof> {
    read_packet(token).map(|p| p.proof)
}
