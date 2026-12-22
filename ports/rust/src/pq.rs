//! Profile 2 (`hua-proof-v2`, ML-DSA-65, FIPS 204 pure mode with an empty context), as
//! `library/src/pq.mjs`.

use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as _, Verifier as _};

use crate::b64;
use crate::error::{invalid, Error, Result};
use crate::proof::{digest, identifier, prepare, read_compact, role_name, validate_expected, Expected, Parsed, Proof, SignInput, Verdict, SKEW_MS};
use crate::proof::millis;

const TYPE: &str = "hua-proof-v2";
const ALG: &str = "ML-DSA-65";
pub const SIGNATURE_LEN: usize = 3309;
pub const SPKI_LEN: usize = 1974;
pub const RAW_PUBLIC_KEY_LEN: usize = 1952;
const MAX_WIRE: usize = 125_000;
/// DER prefix of a SubjectPublicKeyInfo for id-ml-dsa-65 (2.16.840.1.101.3.4.3.18).
pub const SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];
const EMPTY_CONTEXT: &[u8] = b"";

fn spki(raw: &[u8; RAW_PUBLIC_KEY_LEN]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SPKI_LEN);
    out.extend_from_slice(&SPKI_PREFIX);
    out.extend_from_slice(raw);
    out
}

/// An ML-DSA-65 public key, imported from its SPKI DER.
#[derive(Clone)]
pub struct MlDsaPublicKey {
    key: ml_dsa_65::PublicKey,
    spki: Vec<u8>,
}

impl std::fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "MlDsaPublicKey({})", self.kid())
    }
}

impl MlDsaPublicKey {
    /// `importMigrationPublicKey` from DER bytes: exactly 1 974 bytes, the fixed prefix, then the raw key.
    pub fn from_spki(der: &[u8]) -> Result<Self> {
        if der.len() != SPKI_LEN || der[..22] != SPKI_PREFIX {
            return invalid("ML-DSA-65 public key");
        }
        let mut raw = [0u8; RAW_PUBLIC_KEY_LEN];
        raw.copy_from_slice(&der[22..]);
        let key = ml_dsa_65::PublicKey::try_from_bytes(raw).map_err(|_| Error::Invalid("ML-DSA-65 public key".into()))?;
        let again = spki(&key.clone().into_bytes());
        if again != der {
            return invalid("noncanonical public key");
        }
        Ok(MlDsaPublicKey { key, spki: again })
    }
    /// From the canonical base64url of the SPKI DER (the `publicKey` of the vectors and port output).
    pub fn from_base64url(text: &str) -> Result<Self> {
        let der = b64::canonical(text, SPKI_LEN, SPKI_LEN).ok_or_else(|| Error::Invalid("base64url public key".into()))?;
        Self::from_spki(&der)
    }
    pub fn spki(&self) -> &[u8] {
        &self.spki
    }
    pub fn to_base64url(&self) -> String {
        b64::encode(&self.spki)
    }
    /// SHA-256 of the SPKI DER, base64url (`pqFingerprint`).
    pub fn kid(&self) -> String {
        digest(&self.spki)
    }
    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(sig) = <[u8; SIGNATURE_LEN]>::try_from(signature) else { return false };
        self.key.verify(message, &sig, EMPTY_CONTEXT)
    }
}

/// An ML-DSA-65 identity (profile 2).
pub struct MlDsaIdentity {
    pub id: String,
    pub role: String,
    private_key: ml_dsa_65::PrivateKey,
    public_key: MlDsaPublicKey,
}

impl std::fmt::Debug for MlDsaIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaIdentity").field("id", &self.id).field("role", &self.role).field("kid", &self.kid()).finish_non_exhaustive()
    }
}

impl MlDsaIdentity {
    /// `createMigrationIdentity`: a fresh key pair from the operating system random source.
    pub fn generate(id: &str, role: &str) -> Result<Self> {
        identifier(id, "identifier")?;
        role_name(role)?;
        let (pk, sk) = ml_dsa_65::try_keygen().map_err(|e| Error::Refused(format!("ML-DSA-65 key generation failed: {e}")))?;
        let public_key = MlDsaPublicKey::from_spki(&spki(&pk.into_bytes()))?;
        Ok(MlDsaIdentity { id: id.into(), role: role.into(), private_key: sk, public_key })
    }
    /// Restores an identity from the FIPS 204 private key encoding (4 032 bytes).
    pub fn from_private_key(id: &str, role: &str, bytes: &[u8]) -> Result<Self> {
        identifier(id, "identifier")?;
        role_name(role)?;
        let arr: [u8; ml_dsa_65::SK_LEN] = bytes.try_into().map_err(|_| Error::Invalid("ML-DSA-65 private key".into()))?;
        let sk = ml_dsa_65::PrivateKey::try_from_bytes(arr).map_err(|_| Error::Invalid("ML-DSA-65 private key".into()))?;
        let public_key = MlDsaPublicKey::from_spki(&spki(&sk.get_public_key().into_bytes()))?;
        Ok(MlDsaIdentity { id: id.into(), role: role.into(), private_key: sk, public_key })
    }
    /// The FIPS 204 private key encoding, so that the host can store it privately. Never log it.
    pub fn private_key_bytes(&self) -> Vec<u8> {
        self.private_key.clone().into_bytes().to_vec()
    }
    pub fn public_key(&self) -> &MlDsaPublicKey {
        &self.public_key
    }
    pub fn kid(&self) -> String {
        self.public_key.kid()
    }
    /// `signPQ`. ML-DSA signatures are randomized (hedged), so two tokens differ even with the same
    /// input. `input.id` is honoured when given; otherwise a random nonce is drawn as in the reference.
    pub fn sign(&self, input: &SignInput) -> Result<String> {
        let packet = prepare(2, ALG, TYPE, &self.kid(), &self.id, &self.role, input)?;
        let sig = self
            .private_key
            .try_sign(packet.as_bytes(), EMPTY_CONTEXT)
            .map_err(|e| Error::Refused(format!("ML-DSA-65 signing failed: {e}")))?;
        if !self.public_key.verify(packet.as_bytes(), &sig) {
            return Err(Error::Refused("ML-DSA-65 signature does not verify".into()));
        }
        Ok(format!("{packet}.{}", b64::encode(&sig)))
    }
}

/// A pinned ML-DSA-65 identity for [`verify_pq`].
#[derive(Debug, Clone)]
pub struct PqPin {
    pub id: String,
    pub role: String,
    pub public_key: MlDsaPublicKey,
}

/// `readPQ`.
fn read_pq(token: &str) -> Option<Parsed> {
    read_compact(token, MAX_WIRE, 2, ALG, TYPE, SIGNATURE_LEN)
}

/// Reads a v2 token without verifying it (for diagnostics): `None` when it is malformed.
pub fn read_v2_unverified(token: &str) -> Option<Proof> {
    read_pq(token).map(|p| p.proof)
}

/// `verifyPQ`: stateless verification of a profile 2 proof, in the order of the reference. Unlike the
/// reference, an invalid expectation or time is reported as an `Err` (integrator misuse).
pub fn verify_pq<'a>(token: &str, find_pin: impl Fn(&str) -> Option<&'a PqPin>, expected: &Expected, now: u64) -> Result<Verdict> {
    validate_expected(expected)?;
    millis(now, "time")?;
    let Some(p) = read_pq(token) else { return Ok(Verdict::refused("unsupported_profile_or_malformed")) };
    let Some(pin) = find_pin(&p.proof.kid) else { return Ok(Verdict::not_established("unknown_signer")) };
    if !pin.public_key.verify(&p.signed, &p.signature) {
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
