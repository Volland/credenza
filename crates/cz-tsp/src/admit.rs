//! Admission of an opened TSP payload into an owner file (tsp-messaging "Payload is a canonical
//! Credenza message", "Payload data is referenced by CID", "sealedTo comes from the envelope",
//! "Replays are idempotent"): chunks go to the assembler; a message is decoded strictly, its
//! envelope custody compared with its type's custody (at the owner core), and handed to ingest
//! with the sender and `sealedTo` of its envelope. Every refusal here writes a receipt, as
//! ingest's do.

use cz_core::CoreError;
use cz_ingest::{
    CompiledInputs, HeldEnvelope, IngestError, IngestOutcome, SignedMessage, stage_name,
};
use cz_model::wire::{Payload, decode_payload, is_chunk};
use cz_model::{Custody, Host, Stage};
use cz_store::{NodeTime, OwnerStore, Refusal as StoreRefusal, StoreError};

use crate::chunk::{Assembled, Assembler, Expired};
use crate::receive::{Held, Opened};
use crate::rules;

pub use cz_ingest::vocab::{HELD, INNER_RECEIVER};

/// The inputs admission decides under.
#[derive(Clone, Copy)]
pub enum Inputs<'a> {
    /// The production composition of the owner store over `base` (cz-core `compose`); `node` is
    /// the relay's node VID on a relay.
    Composed {
        base: &'a dyn CompiledInputs,
        node: Option<&'a str>,
    },
    /// Fixed inputs (tests, fixtures); a relay when their host is `Relay`.
    Fixed(&'a dyn CompiledInputs),
}

/// What admission did with an opened payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admitted {
    /// Ingest decided (admitted, existing, refused or receipt only).
    Ingested(IngestOutcome),
    /// A chunk, or a message waiting for its chunks: nothing written yet.
    Pending,
    /// Refused before ingest; a receipt was written.
    Refused {
        stage: Stage,
        rule: String,
        receipt: String,
    },
}

/// Where the payload is admitted: the owner's core, or the owner's relay (owner-custody types
/// become receipts only, by `route`).
pub struct Admission<'a> {
    pub store: &'a OwnerStore,
    pub inputs: Inputs<'a>,
}

impl Admission<'_> {
    fn relay(&self) -> bool {
        match self.inputs {
            Inputs::Composed { node, .. } => node.is_some(),
            Inputs::Fixed(i) => i.host() == Host::Relay,
        }
    }

    fn refuse(
        &self,
        sender: &str,
        payload: &[u8],
        now: NodeTime,
        stage: Stage,
        rule: &str,
    ) -> Result<Admitted, CoreError> {
        let receipt = self.store.write_refusal(&StoreRefusal {
            sender,
            payload,
            received_at: now,
            stage: stage_name(stage),
            rule,
        })?;
        Ok(Admitted::Refused {
            stage,
            rule: rule.to_string(),
            receipt,
        })
    }

    /// Admits one opened payload at node time `now`.
    ///
    /// # Errors
    ///
    /// A store failure, or ingest failing without deciding.
    // @tg: implements:: [[openspec:tsp-messaging#Payload is a canonical Credenza message]]
    // @tg: implements:: [[openspec:tsp-messaging#sealedTo comes from the envelope]] {note: "fed to decide"}
    pub fn admit(
        &self,
        opened: &Opened,
        assembler: &mut Assembler,
        now: NodeTime,
    ) -> Result<Admitted, CoreError> {
        let at = u64::try_from(now.0).unwrap_or(0);
        let sender = opened.sender.as_str();
        let bytes = if is_chunk(&opened.payload) {
            match assembler.chunk(sender, &opened.payload, at) {
                Ok(Assembled::Waiting) => return Ok(Admitted::Pending),
                Ok(Assembled::Ready(b)) => b,
                Err(rule) => {
                    return self.refuse(sender, &opened.payload, now, Stage::Admission, rule);
                }
            }
        } else {
            opened.payload.clone()
        };
        let p = match decode_payload(&bytes) {
            Ok(p) => p,
            Err(e) => return self.refuse(sender, &bytes, now, Stage::Admission, e.rule()),
        };
        // A message naming data it does not carry waits for its chunks.
        if p.data.is_none() && p.message.data_cid.is_some() {
            return match assembler.message(sender, p, at) {
                Ok(Assembled::Waiting) => Ok(Admitted::Pending),
                Ok(Assembled::Ready(b)) => self.ingest(opened, b, now),
                Err(rule) => self.refuse(sender, &bytes, now, Stage::Admission, rule),
            };
        }
        if let Some(rule) = self.custody_mismatch(&p, opened.sealed_to(), now)? {
            return self.refuse(sender, &bytes, now, Stage::Admission, rule);
        }
        self.ingest(opened, bytes, now)
    }

    fn ingest(
        &self,
        opened: &Opened,
        bytes: Vec<u8>,
        now: NodeTime,
    ) -> Result<Admitted, CoreError> {
        let signed = SignedMessage::from_envelope(bytes, &opened.sender, opened.sealed_to());
        match self.inputs {
            Inputs::Composed { base, node } => cz_core::ingest(self.store, signed, base, node, now),
            Inputs::Fixed(i) => {
                cz_ingest::ingest(self.store, signed, i, now).map_err(CoreError::from)
            }
        }
        .map(Admitted::Ingested)
    }

    /// At the owner core, an envelope whose custody differs from the type's is refused
    /// (`custody-mismatch`); an unknown protocol or path is left to `decide`. On a relay, `route`
    /// judges custody instead.
    fn custody_mismatch(
        &self,
        p: &Payload,
        sealed_to: Custody,
        now: NodeTime,
    ) -> Result<Option<&'static str>, CoreError> {
        if self.relay() {
            return Ok(None);
        }
        let hash = &p.message.protocol.hash;
        let path = &p.message.path;
        let of = |inputs: &dyn CompiledInputs| {
            inputs
                .protocols()
                .iter()
                .find(|proto| proto.hash == *hash)
                .and_then(|proto| proto.rules.iter().find(|r| r.path == *path))
                .map(|r| r.custody)
        };
        let custody = match self.inputs {
            Inputs::Composed { base, .. } => cz_core::with_inputs(self.store, base, None, now, of)?,
            Inputs::Fixed(i) => of(i),
        };
        Ok(custody
            .is_some_and(|c| c != sealed_to)
            .then_some(rules::CUSTODY_MISMATCH))
    }

    /// Records the expiry of incomplete chunk uploads at node time `now`: one
    /// `(admission, data-incomplete)` receipt each.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn expire(
        &self,
        assembler: &mut Assembler,
        now: NodeTime,
    ) -> Result<Vec<String>, CoreError> {
        let at = u64::try_from(now.0).unwrap_or(0);
        let mut receipts = Vec::new();
        for Expired {
            sender, data_cid, ..
        } in assembler.expire(at)
        {
            let r = self.refuse(
                &sender,
                data_cid.as_bytes(),
                now,
                Stage::Admission,
                rules::DATA_INCOMPLETE,
            )?;
            if let Admitted::Refused { receipt, .. } = r {
                receipts.push(receipt);
            }
        }
        Ok(receipts)
    }
}

/// The sender written to the receipt of an envelope that names none (it did not parse).
pub const UNKNOWN_SENDER: &str = "urn:cz:sender:unknown";

/// Records an envelope refusal: a receipt with the sender VID the envelope names, the envelope's
/// size and CID, the stage, the rule and the node time; nothing from the payload. Returns the
/// receipt IRI.
///
/// # Errors
///
/// A store failure.
pub fn record(
    store: &OwnerStore,
    refusal: &crate::envelope::Refusal,
    envelope: &[u8],
    now: NodeTime,
) -> Result<String, StoreError> {
    store.write_refusal(&StoreRefusal {
        sender: refusal.receipt.sender.as_deref().unwrap_or(UNKNOWN_SENDER),
        payload: envelope,
        received_at: now,
        stage: stage_name(refusal.stage),
        rule: &refusal.rule,
    })
}

/// The relay's receipt of a held owner-custody message, with the opaque inner bytes as its blob
/// for the owner's mailbox: sender VID, inner receiver VID, size, CID of the inner bytes and node
/// time (`receivedAt`); nothing from the inner payload. Written by `cz_ingest::hold_opaque` (ingest
/// stays the only write path). Returns the receipt IRI.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:tsp-messaging#Owner-custody messages travel nested through the relay]] {note: "envelope-only receipt"}
pub fn hold(store: &OwnerStore, held: &Held, now: NodeTime) -> Result<String, IngestError> {
    cz_ingest::hold_opaque(
        store,
        &HeldEnvelope {
            sender: &held.receipt.sender,
            inner_receiver: &held.receipt.inner_receiver,
            size: held.receipt.size,
            inner: &held.inner,
        },
        now,
    )
}
