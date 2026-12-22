//! Monotonic decision clock and single-use receipts, as `clock` and `consume` in
//! `library/src/store.mjs`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::b64;
use crate::error::{Error, Result};
use crate::json::MAX_SAFE_INTEGER;
use crate::proof::{is_identifier, millis, Proof};

pub(crate) const CLOCK_SLACK_MS: u64 = 30_000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ReplayGuard {
    seen: Option<u64>,
    /// (subject, audience, nonce) -> expiry
    receipts: BTreeMap<(String, String, String), u64>,
}

impl ReplayGuard {
    /// Decision time never moves backwards. A step back of at most 30 000 ms is evaluated at the latest
    /// time already observed; a larger rewind is an error and changes nothing.
    pub(crate) fn clock(&mut self, now: u64) -> Result<u64> {
        millis(now, "time")?;
        if let Some(seen) = self.seen {
            if now < seen {
                if seen - now > CLOCK_SLACK_MS {
                    return Err(Error::ClockMovedBackwards { seen, now });
                }
                return Ok(seen);
            }
        }
        self.seen = Some(now);
        Ok(now)
    }

    /// Purges expired receipts (expiry <= now), then records this proof; `false` if already received.
    pub(crate) fn consume(&mut self, p: &Proof, now: u64) -> bool {
        self.receipts.retain(|_, expiry| *expiry > now);
        let key = (p.subject.clone(), p.audience.clone(), p.id.clone());
        if self.receipts.contains_key(&key) {
            return false;
        }
        self.receipts.insert(key, p.expires_at);
        true
    }

    pub(crate) fn export(&self) -> ReplayState {
        ReplayState {
            clock_seen: self.seen,
            receipts: self
                .receipts
                .iter()
                .map(|((subject, audience, id), expiry)| Receipt {
                    subject: subject.clone(),
                    audience: audience.clone(),
                    id: id.clone(),
                    expires_at: *expiry,
                })
                .collect(),
        }
    }

    pub(crate) fn import(state: &ReplayState) -> Result<Self> {
        if let Some(seen) = state.clock_seen {
            if seen > MAX_SAFE_INTEGER {
                return Err(Error::State("clock".into()));
            }
        }
        let mut receipts = BTreeMap::new();
        for r in &state.receipts {
            if !is_identifier(&r.subject) || !is_identifier(&r.audience) || b64::canonical(&r.id, 24, 24).is_none() || r.expires_at > MAX_SAFE_INTEGER {
                return Err(Error::State("receipt".into()));
            }
            if receipts.insert((r.subject.clone(), r.audience.clone(), r.id.clone()), r.expires_at).is_some() {
                return Err(Error::State("duplicate receipt".into()));
            }
        }
        Ok(ReplayGuard { seen: state.clock_seen, receipts })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub subject: String,
    pub audience: String,
    pub id: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReplayState {
    pub clock_seen: Option<u64>,
    pub receipts: Vec<Receipt>,
}
