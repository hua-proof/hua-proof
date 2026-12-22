//! Profile 3 (`hua-proof-v3`): one proof, two signatures over the same bytes, ML-DSA-65 (post-quantum) and
//! Ed25519 (classical), combined exactly as RFC 10073 defines id-MLDSA65-Ed25519-SHA512, as
//! `library/src/hybrid.mjs`. A proof is valid only if both signatures verify. Nothing cryptographic is rewritten
//! here: `fips204` signs ML-DSA-65 and `ed25519-dalek` signs Ed25519; this module only assembles the bytes.

use ed25519_dalek::{Signer as _, SigningKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes, Signer as _, Verifier as _};
use sha2::{Digest, Sha512};

use crate::b64;
use crate::error::{invalid, Error, Result};
use crate::proof::{digest, ed25519_verify, identifier, millis, prepare, read_compact, role_name, strong_key, validate_expected, Expected, Parsed, SignInput, Verdict, SKEW_MS};

const TYPE: &str = "hua-proof-v3";
const ALG: &str = "MLDSA65-Ed25519-SHA512";
const ML_KEY: usize = 1952;
const ML_SIG: usize = 3309;
/// Length of the composite public key: the ML-DSA-65 key, then the Ed25519 key.
pub const COMPOSITE_KEY_LEN: usize = ML_KEY + 32;
/// Length of the composite signature: the ML-DSA-65 signature, then the Ed25519 signature.
pub const COMPOSITE_SIGNATURE_LEN: usize = ML_SIG + 64;
/// Length of the RFC 10073 private key: the ML-DSA-65 seed, then the Ed25519 seed.
pub const COMPOSITE_PRIVATE_KEY_LEN: usize = 64;
const MAX_WIRE: usize = 125_000;
const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// The application context of RFC 10073 for this profile: a signature made by the same composite key for another
/// use is never valid inside a proof.
const CONTEXT: &[u8] = b"hua-proof-v3";

/// M' of RFC 10073, section 3.2: Prefix || Label || len(ctx) || ctx || SHA-512(M). `None` if ctx is too long.
fn representative(message: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    let len = u8::try_from(ctx.len()).ok()?;
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(len);
    m.extend_from_slice(ctx);
    m.extend_from_slice(&Sha512::digest(message));
    Some(m)
}

/// A composite public key (RFC 10073, section 4.1).
#[derive(Clone)]
pub struct CompositePublicKey {
    ml: ml_dsa_65::PublicKey,
    ed: [u8; 32],
    raw: Vec<u8>,
}

impl std::fmt::Debug for CompositePublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CompositePublicKey({})", self.kid())
    }
}

impl CompositePublicKey {
    /// `importHybridPublicKey` from bytes: exactly 1 984 bytes, a canonical ML-DSA-65 key, a strong Ed25519 key.
    pub fn from_bytes(raw: &[u8]) -> Result<Self> {
        if raw.len() != COMPOSITE_KEY_LEN {
            return invalid("composite public key");
        }
        let mut ed = [0u8; 32];
        ed.copy_from_slice(&raw[ML_KEY..]);
        strong_key(&ed)?;
        let mut ml_raw = [0u8; ML_KEY];
        ml_raw.copy_from_slice(&raw[..ML_KEY]);
        let ml = ml_dsa_65::PublicKey::try_from_bytes(ml_raw).map_err(|_| Error::Invalid("ML-DSA-65 public key".into()))?;
        if ml.clone().into_bytes() != ml_raw {
            return invalid("noncanonical public key");
        }
        Ok(CompositePublicKey { ml, ed, raw: raw.to_vec() })
    }
    /// From the canonical base64url of the composite key (the `publicKey` of the vectors and port output).
    pub fn from_base64url(text: &str) -> Result<Self> {
        let raw = b64::canonical(text, COMPOSITE_KEY_LEN, COMPOSITE_KEY_LEN).ok_or_else(|| Error::Invalid("base64url public key".into()))?;
        Self::from_bytes(&raw)
    }
    pub fn to_bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn to_base64url(&self) -> String {
        b64::encode(&self.raw)
    }
    /// SHA-256 of the composite key, base64url (`hybridFingerprint`).
    pub fn kid(&self) -> String {
        digest(&self.raw)
    }
    /// RFC 10073, section 3.3: valid only if both signatures verify. Both are always checked.
    pub(crate) fn verify_with_context(&self, message: &[u8], signature: &[u8], ctx: &[u8]) -> bool {
        if signature.len() != COMPOSITE_SIGNATURE_LEN {
            return false;
        }
        let Some(m) = representative(message, ctx) else { return false };
        let Ok(ml_sig) = <[u8; ML_SIG]>::try_from(&signature[..ML_SIG]) else { return false };
        let post = self.ml.verify(&m, &ml_sig, LABEL);
        let classical = ed25519_verify(&self.ed, &m, &signature[ML_SIG..]);
        post && classical
    }
}

/// A profile-3 identity: one ML-DSA-65 key and one Ed25519 key.
pub struct CompositeIdentity {
    pub id: String,
    pub role: String,
    ml: ml_dsa_65::PrivateKey,
    ml_seed: [u8; 32],
    ed: SigningKey,
    public_key: CompositePublicKey,
}

impl std::fmt::Debug for CompositeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CompositeIdentity").field("id", &self.id).field("role", &self.role).field("kid", &self.kid()).finish_non_exhaustive()
    }
}

impl Drop for CompositeIdentity {
    fn drop(&mut self) {
        self.ml_seed.fill(0);
    }
}

impl CompositeIdentity {
    /// From the 64-byte RFC 10073 private key: the ML-DSA-65 seed, then the Ed25519 seed.
    pub fn from_private_key(id: &str, role: &str, key: &[u8]) -> Result<Self> {
        identifier(id, "identifier")?;
        role_name(role)?;
        if key.len() != COMPOSITE_PRIVATE_KEY_LEN {
            return invalid("composite private key");
        }
        let mut ml_seed = [0u8; 32];
        ml_seed.copy_from_slice(&key[..32]);
        let mut ed_seed = [0u8; 32];
        ed_seed.copy_from_slice(&key[32..]);
        let (ml_pub, ml) = ml_dsa_65::KG::keygen_from_seed(&ml_seed);
        let ed = SigningKey::from_bytes(&ed_seed);
        ed_seed.fill(0);
        let mut raw = ml_pub.into_bytes().to_vec();
        raw.extend_from_slice(&ed.verifying_key().to_bytes());
        let public_key = CompositePublicKey::from_bytes(&raw)?;
        Ok(CompositeIdentity { id: id.into(), role: role.into(), ml, ml_seed, ed, public_key })
    }
    /// A fresh identity from the operating system random source.
    pub fn generate(id: &str, role: &str) -> Result<Self> {
        let mut key = [0u8; COMPOSITE_PRIVATE_KEY_LEN];
        getrandom::fill(&mut key).map_err(|e| Error::Refused(format!("random source failed: {e}")))?;
        let identity = Self::from_private_key(id, role, &key);
        key.fill(0);
        identity
    }
    /// The 64-byte RFC 10073 private key, so that the host can store it privately. Never log it.
    pub fn private_key(&self) -> [u8; COMPOSITE_PRIVATE_KEY_LEN] {
        let mut out = [0u8; COMPOSITE_PRIVATE_KEY_LEN];
        out[..32].copy_from_slice(&self.ml_seed);
        out[32..].copy_from_slice(&self.ed.to_bytes());
        out
    }
    pub fn public_key(&self) -> &CompositePublicKey {
        &self.public_key
    }
    pub fn kid(&self) -> String {
        self.public_key.kid()
    }
    /// `signHybridPacket`. The ML-DSA-65 half is randomized (hedged), so two tokens differ even with the same
    /// input. `input.id` is honoured when given; otherwise a random nonce is drawn as in the reference.
    pub fn sign(&self, input: &SignInput) -> Result<String> {
        let packet = prepare(3, ALG, TYPE, &self.kid(), &self.id, &self.role, input)?;
        let m = representative(packet.as_bytes(), CONTEXT).ok_or_else(|| Error::Invalid("context".into()))?;
        let ml_sig = self.ml.try_sign(&m, LABEL).map_err(|e| Error::Refused(format!("ML-DSA-65 signing failed: {e}")))?;
        let mut sig = ml_sig.to_vec();
        sig.extend_from_slice(&self.ed.sign(&m).to_bytes());
        if !self.public_key.verify_with_context(packet.as_bytes(), &sig, CONTEXT) {
            return Err(Error::Refused("composite signature does not verify".into()));
        }
        Ok(format!("{packet}.{}", b64::encode(&sig)))
    }
}

/// A pinned profile-3 identity for [`verify_composite`].
#[derive(Debug, Clone)]
pub struct CompositePin {
    pub id: String,
    pub role: String,
    pub public_key: CompositePublicKey,
}

fn read_composite(token: &str) -> Option<Parsed> {
    read_compact(token, MAX_WIRE, 3, ALG, TYPE, COMPOSITE_SIGNATURE_LEN)
}

/// `verifyHybridPinned`: stateless verification of a profile-3 proof, in the order of the reference; the host
/// keeps the replay check. Any token that is not a profile-3 proof is malformed. Unlike the reference, an invalid
/// expectation or time is reported as an `Err` (integrator misuse).
pub fn verify_composite<'a>(token: &str, find_pin: impl Fn(&str) -> Option<&'a CompositePin>, expected: &Expected, now: u64) -> Result<Verdict> {
    validate_expected(expected)?;
    millis(now, "time")?;
    let Some(p) = read_composite(token) else { return Ok(Verdict::refused("malformed")) };
    let Some(pin) = find_pin(&p.proof.kid) else { return Ok(Verdict::not_established("unknown_signer")) };
    if !pin.public_key.verify_with_context(&p.signed, &p.signature, CONTEXT) {
        return Ok(Verdict::refused("invalid_signature"));
    }
    let q = p.proof;
    if q.subject != pin.id || q.subject != expected.subject || q.role != pin.role || q.role != expected.role {
        return Ok(Verdict::refused("unexpected_identity"));
    }
    if q.audience != expected.audience || q.purpose != expected.purpose {
        return Ok(Verdict::refused("wrong_context"));
    }
    if q.issued_at > now + SKEW_MS || q.expires_at <= now {
        return Ok(Verdict::refused("outside_validity_window"));
    }
    Ok(Verdict::accepted("verified", Some(q)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc_vector() -> serde_json::Value {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../library/test/vectors-real/rfc10073/mldsa65-ed25519.json")).unwrap();
        serde_json::from_str(&text).unwrap()
    }
    fn std_b64(v: &serde_json::Value, k: &str) -> Vec<u8> {
        // The RFC writes classic base64 with padding: decoded here without any extra dependency.
        let s = v[k].as_str().unwrap().trim_end_matches('=');
        let url: String = s.chars().map(|c| match c { '+' => '-', '/' => '_', c => c }).collect();
        b64::canonical(&url, 1, 16_384).unwrap()
    }

    #[test]
    fn rfc10073_official_vector() {
        let v = rfc_vector();
        let (m, ctx, pk, sk) = (std_b64(&v, "message"), std_b64(&v, "context"), std_b64(&v, "publicKey"), std_b64(&v, "privateKey"));
        let (s, sc) = (std_b64(&v, "signature"), std_b64(&v, "signatureWithContext"));
        let key = CompositePublicKey::from_bytes(&pk).unwrap();
        assert!(key.verify_with_context(&m, &s, b""), "signature over the empty context");
        assert!(key.verify_with_context(&m, &sc, &ctx), "signature over the given context");
        assert!(!key.verify_with_context(&m, &s, &ctx) && !key.verify_with_context(&m, &sc, b""));
        assert!(!key.verify_with_context(&m, &s, CONTEXT), "the profile context is never the empty one");
        let id = CompositeIdentity::from_private_key("rfc-vector", "service", &sk).unwrap();
        assert_eq!(id.public_key().to_bytes(), &pk[..], "the RFC private key gives the RFC public key");
        assert_eq!(&id.private_key()[..], &sk[..], "the private key is kept in the RFC 10073 form");
    }

    #[test]
    fn round_trip_and_altered_halves() {
        let id = CompositeIdentity::generate("agent-a", "agent").unwrap();
        let pin = CompositePin { id: "agent-a".into(), role: "agent".into(), public_key: id.public_key().clone() };
        let e = Expected::new("agent-a", "agent", "order", "shop");
        let t = 1_800_000_000_000u64;
        let token = id.sign(&SignInput::new("order", "shop", b"x").at(t)).unwrap();
        assert!(verify_composite(&token, |k| (k == pin.public_key.kid()).then_some(&pin), &e, t).unwrap().is_accepted());
        let parts: Vec<&str> = token.split('.').collect();
        let sig = b64::canonical(parts[2], COMPOSITE_SIGNATURE_LEN, COMPOSITE_SIGNATURE_LEN).unwrap();
        for at in [0, ML_SIG - 1, ML_SIG, COMPOSITE_SIGNATURE_LEN - 1] {
            let mut bad = sig.clone();
            bad[at] ^= 1;
            let forged = format!("{}.{}.{}", parts[0], parts[1], b64::encode(&bad));
            let r = verify_composite(&forged, |k| (k == pin.public_key.kid()).then_some(&pin), &e, t).unwrap();
            assert_eq!(r.reason, "invalid_signature", "one altered byte at {at}");
        }
        assert!(CompositeIdentity::from_private_key("x", "agent", &[0u8; 63]).is_err());
    }
}
