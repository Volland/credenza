//! Custody routing (relay-host "Custody routing implements route", design D1, "Rust shape"
//! `RelayRouter`): every inbound message's outcome is the refinement of `route .relay` from the
//! authorization model, `cz_ingest::relay_outcome`, the one function relay ingest decides through.
//!
//! - A message sealed to the owner, or of an owner-custody type, gets the envelope stage only and
//!   is `receiptOnly`: [`Relay::hold_for_owner`] keeps the opaque inner message in the owner's
//!   mailbox as a receipt.
//! - A node-custody message gets the full `decide` and projection ([`Relay::receive`]).
//!
//! [`route`] runs the same function on an in-memory tenant (a model state and policy): the
//! entry point the `route` corpus is replayed through.

use cz_ingest::HeldEnvelope;
use cz_model::{Message, Outcome, Policy, State};
use cz_store::NodeTime;

use crate::quota::{Arrival, EnvelopeOutcome};
use crate::tenants::FixedNow;
use crate::{Relay, RelayError};

/// An owner file held in memory as the model sees it.
#[derive(Debug, Clone)]
pub struct InMemoryTenant {
    pub state: State,
    pub policy: Policy,
}

/// The relay's outcome for `m` at an in-memory tenant: `route .relay`, refined by the node
/// delegation hook (absent in memory: a model state carries no node VID).
pub fn route(t: &InMemoryTenant, m: &Message) -> Outcome {
    cz_ingest::relay_outcome(&t.state, &t.policy, m, None)
}

/// What became of a message sealed to the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// `receiptOnly`: held in the owner's mailbox under `receipt`.
    ReceiptOnly { receipt: String },
    /// Refused at the envelope stage.
    Refused { rule: String, receipt: String },
    /// Refused `(envelope, "unknown-owner")`, with no receipt.
    UnknownOwner,
}

impl Relay {
    /// A message sealed to the owner VID: the envelope stage, then, when it passes, a receipt that
    /// holds the opaque inner message for the owner. Nothing is decrypted.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, or a store failure.
    // @tg: implements:: [[openspec:relay-host#Custody routing implements route]] {note: "owner custody"}
    pub fn hold_for_owner(&self, a: &Arrival<'_>, inner: &[u8]) -> Result<Held, RelayError> {
        match self.envelope(a)? {
            EnvelopeOutcome::Passed => {}
            EnvelopeOutcome::Refused { rule, receipt } => {
                return Ok(Held::Refused { rule, receipt });
            }
            EnvelopeOutcome::UnknownOwner => return Ok(Held::UnknownOwner),
        }
        let tenant = self.for_receiver(a.receiver)?;
        let owner = tenant.owner_vid().to_string();
        let receipt = tenant.write(&FixedNow(a.at.0), |store, now: NodeTime| {
            cz_ingest::hold_opaque(
                store,
                &HeldEnvelope {
                    sender: a.sender,
                    inner_receiver: &owner,
                    size: u64::try_from(a.envelope.len()).unwrap_or(u64::MAX),
                    inner,
                },
                now,
            )
        })?;
        Ok(Held::ReceiptOnly { receipt })
    }
}
