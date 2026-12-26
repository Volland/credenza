//! Tenant isolation (relay-host "Tenants are isolated", design D5).
//!
//! Every operation names one owner and reaches only that owner's instance: the pool opens a
//! file by the owner VID's store name, the routing table maps a receiver to exactly one owner,
//! and a read looks a record up in the named owner's file alone, so a CID that exists only in
//! another owner's file reads as one that exists nowhere. A receiver no hosted owner serves
//! (never hosted, or offboarded) is refused `(envelope, "unknown-owner")` before any owner file
//! is opened: the refusal carries nothing, its reply bytes are a constant and no receipt is
//! written, so the relay does not reveal whom it hosts or hosted.

use cz_store::NodeTime;

use crate::quota::EnvelopeOutcome;
use crate::{Relay, RelayError};

/// The rule of a message for a receiver the relay does not host.
pub const UNKNOWN_OWNER: &str = "unknown-owner";

impl EnvelopeOutcome {
    /// The refusal the relay replies with, as JCS bytes `{"rule":…,"stage":"envelope"}`, or
    /// `None` when the envelope passed. A refusal's reply names its rule and nothing else: no
    /// receipt id, owner or receiver.
    pub fn reply(&self) -> Option<Vec<u8>> {
        let rule = match self {
            EnvelopeOutcome::Passed => return None,
            EnvelopeOutcome::Refused { rule, .. } => rule.as_str(),
            EnvelopeOutcome::UnknownOwner => UNKNOWN_OWNER,
        };
        Some(format!(r#"{{"rule":"{rule}","stage":"envelope"}}"#).into_bytes())
    }
}

impl Relay {
    /// The `unknown-owner` refusal at node time `at`: logged in the system file without the
    /// payload or the receiver, and no owner file opened.
    ///
    /// # Errors
    ///
    /// A system-file failure.
    // @tg: implements:: [[openspec:relay-host#Tenants are isolated]]
    pub(crate) fn unknown_owner(&self, at: NodeTime) -> Result<EnvelopeOutcome, RelayError> {
        self.system.log_unknown_owner(at.0)?;
        Ok(EnvelopeOutcome::UnknownOwner)
    }
}
