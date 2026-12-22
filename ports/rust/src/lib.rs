//! Native Rust port of the trust core of the HUA Proof library.
//!
//! Same verdicts, same reasons and same check order as the JavaScript reference (`library/`):
//!
//! * profile 1 proofs (`hua-proof-v1`, Ed25519): [`Ed25519Identity`], [`Verifier`];
//! * profile 2 proofs (`hua-proof-v2`, ML-DSA-65): [`MlDsaIdentity`], [`verify_pq`];
//! * profile 3 proofs (`hua-proof-v3`, ML-DSA-65 and Ed25519 together, RFC 10073): [`CompositeIdentity`], [`verify_composite`];
//! * replay receipts and a monotonic decision clock (30 s slack);
//! * distributed trust: quorum-signed snapshots and managed packets, [`TrustRealm`];
//! * [`managed_audience`];
//! * JSON export and import of all state.
//!
//! A received token, even hostile, always yields a [`Verdict`]; only integrator misuse (invalid
//! expectation, invalid time, rewound clock, invalid state) yields an [`Error`].
#![forbid(unsafe_code)]

mod b64;
mod composite;
#[doc(hidden)]
pub mod conformance;
mod error;
mod journal;
mod json;
mod pq;
mod proof;
mod replay;
mod trust;
mod verifier;

pub use composite::{verify_composite, CompositeIdentity, CompositePin, CompositePublicKey, COMPOSITE_KEY_LEN, COMPOSITE_PRIVATE_KEY_LEN, COMPOSITE_SIGNATURE_LEN};
pub use error::{Error, Result};
pub use journal::{read_checkpoint, verify_journal_export, Checkpoint, JournalState};
pub use pq::{read_v2_unverified, verify_pq, MlDsaIdentity, MlDsaPublicKey, PqPin, RAW_PUBLIC_KEY_LEN, SIGNATURE_LEN, SPKI_LEN, SPKI_PREFIX};
pub use proof::{
    digest, is_identifier, is_role, is_strong_ed25519, nonce, now_ms, read_v1_unverified, validate_expected, Ed25519Identity, Expected, Pin, Proof, SignInput, Status,
    Verdict, ROLES,
};
pub use replay::{Receipt, ReplayState};
pub use trust::{
    create_trust_document, managed_audience, sign_trust_document, Authority, Row, Snapshot, TrustDocument, TrustEntry, TrustPolicy, TrustRealm,
    SNAPSHOT_PURPOSE,
};
pub use verifier::Verifier;

/// Canonical base64url helpers (no padding; decoding refuses any non-canonical text).
pub mod base64url {
    /// Encodes bytes as base64url without padding.
    pub fn encode(bytes: &[u8]) -> String {
        crate::b64::encode(bytes)
    }
    /// Decodes canonical base64url whose decoded length lies in `min..=max`.
    pub fn decode(text: &str, min: usize, max: usize) -> Option<Vec<u8>> {
        crate::b64::canonical(text, min, max)
    }
}
