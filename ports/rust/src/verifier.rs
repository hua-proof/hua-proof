//! Stateful verifier of profile 1 proofs: pinned keys, receipts and the monotonic clock
//! (`verifyPacket` with an `IdentityStore` in the reference).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::b64;
use crate::error::{Error, Result};
use crate::proof::{digest, identifier, strong_key, inspect, is_identifier, is_role, millis, role_name, validate_expected, Expected, Pin, Verdict};
use crate::replay::{ReplayGuard, ReplayState};

const FORMAT: &str = "hua-proof-verifier-v1";

/// Holds pins (by key fingerprint), receipts and the decision clock.
#[derive(Debug, Clone, Default)]
pub struct Verifier {
    pins: BTreeMap<String, Pin>,
    guard: ReplayGuard,
}

impl Verifier {
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins a key for an identity. Returns its fingerprint (`kid`). The same key cannot be pinned twice,
    /// and an identity keeps one role (as an entity row of the reference store).
    /// A weak or noncanonical Ed25519 key (small order, mixed order, identity, y >= p...) is refused.
    pub fn add_pin(&mut self, id: &str, role: &str, public_key: [u8; 32], active: bool) -> Result<String> {
        strong_key(&public_key)?;
        self.insert_pin(id, role, public_key, active)
    }

    fn insert_pin(&mut self, id: &str, role: &str, public_key: [u8; 32], active: bool) -> Result<String> {
        identifier(id, "identifier")?;
        role_name(role)?;
        let kid = digest(&public_key);
        if self.pins.contains_key(&kid) {
            return Err(Error::Refused("key already pinned".into()));
        }
        if self.pins.values().any(|p| p.id == id && p.role != role) {
            return Err(Error::Refused("identity already pinned with another role".into()));
        }
        self.pins.insert(kid.clone(), Pin { id: id.into(), role: role.into(), public_key, active });
        Ok(kid)
    }

    /// Marks every key of an identity inactive (`revoke`). Returns `true` if one was active.
    pub fn revoke(&mut self, id: &str) -> bool {
        let mut changed = false;
        for p in self.pins.values_mut().filter(|p| p.id == id) {
            changed |= p.active;
            p.active = false;
        }
        changed
    }

    /// Marks one key inactive (for example after a rotation). Returns `true` if it was active.
    pub fn retire_key(&mut self, kid: &str) -> bool {
        match self.pins.get_mut(kid) {
            Some(p) if p.active => {
                p.active = false;
                true
            }
            _ => false,
        }
    }

    pub fn pin(&self, kid: &str) -> Option<&Pin> {
        self.pins.get(kid)
    }

    /// `verifyPacket`: invalid expectation or time, or a clock rewound by more than 30 s, is an `Err`.
    /// Any received token gives a verdict. An accepted proof is consumed: a second delivery gives
    /// `refused`/`already_received` until it expires.
    pub fn verify(&mut self, token: &str, expected: &Expected, now: u64) -> Result<Verdict> {
        validate_expected(expected)?;
        millis(now, "time")?;
        let now = self.guard.clock(now)?;
        let pins = &self.pins;
        let v = inspect(|k| pins.get(k), token, expected, now);
        let Some(proof) = v.proof.as_ref().filter(|_| v.is_accepted()) else { return Ok(v) };
        if !self.guard.consume(proof, now) {
            return Ok(Verdict::refused("already_received"));
        }
        Ok(v)
    }

    /// Exports pins, receipts and clock as JSON. Store it privately and atomically: restoring an older
    /// export reopens the replay window.
    pub fn export_state(&self) -> Result<String> {
        let state = VerifierState {
            format: FORMAT.into(),
            pins: self
                .pins
                .values()
                .map(|p| PinState { id: p.id.clone(), role: p.role.clone(), public_key: b64::encode(&p.public_key), active: p.active })
                .collect(),
            replay: self.guard.export(),
        };
        serde_json::to_string(&state).map_err(|e| Error::State(e.to_string()))
    }

    pub fn import_state(json: &str) -> Result<Self> {
        let state: VerifierState = serde_json::from_str(json).map_err(|e| Error::State(e.to_string()))?;
        if state.format != FORMAT {
            return Err(Error::State("format".into()));
        }
        let mut v = Verifier { pins: BTreeMap::new(), guard: ReplayGuard::import(&state.replay)? };
        for p in &state.pins {
            if !is_identifier(&p.id) || !is_role(&p.role) {
                return Err(Error::State("pin".into()));
            }
            let raw = b64::canonical(&p.public_key, 32, 32).ok_or_else(|| Error::State("pin key".into()))?;
            let mut key = [0u8; 32];
            key.copy_from_slice(&raw);
            // A weak key saved by an older release is kept so the rest of the state stays usable, but it
            // never verifies anything (`invalid_signature`), like a stored pin in the reference.
            v.insert_pin(&p.id, &p.role, key, p.active).map_err(|e| Error::State(e.to_string()))?;
        }
        Ok(v)
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PinState {
    id: String,
    role: String,
    public_key: String,
    active: bool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerifierState {
    format: String,
    pins: Vec<PinState>,
    replay: ReplayState,
}
