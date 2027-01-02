//! The ingest pipeline (m1-storage-ingest, `record-ingest`): the only write path into an owner
//! store. Every record, the owner's own writes and system records alike, enters through
//! [`ingest`] (or, for DID documents, [`import_did`]), in the fixed order of design D7:
//!
//! decode → bind data → author signature → `decide` (`route` on a relay) → issuer proofs →
//! shapes → blob → commit.
//!
//! Each step is a private function returning `Result<_, Refusal>`. A refusal writes a receipt
//! (sender, payload CID and size, `receivedAt`, stage, rule) and nothing else; an admission writes
//! the record node, its layers, its projection and any cascade in one tiramemsu transaction.
#![forbid(unsafe_code)]

mod decode;
mod did;
pub mod grants;
pub mod inputs;
pub mod inspect;
pub mod mailbox;
mod pipeline;
mod project;
mod proofs;
mod read;
pub mod recheck;
pub mod relationships;
mod rules;
mod state;
pub mod vocab;

#[cfg(feature = "failpoints")]
pub mod failpoints;

pub use decode::{
    DecodeError, Decoded, MAX_MESSAGE_BYTES, MAX_PATH_SEGMENTS, MAX_PAYLOAD_BYTES, MAX_VID_BYTES,
    Message, ProtocolRef, SIGNED_TYPE, SIGNING_PREFIX, decode_base64url, decode_message,
    encode_base64url, signed_form, signing_input,
};
pub use did::{
    DidSource, IMPORT_TYPE, ImportOutcome, OwnerSignature, did_known, import_did, import_request,
    peer_did, verification_method_at,
};
pub use grants::{
    Effect, GrantEntry, GrantHooks, HookHalt, HookMessage, StoredGrant, grant_iri, stored_grants,
};
pub use inputs::{
    AdmittedRecord, CompiledInputs, DEFAULT_MAX_SIZE, DecidedWrite, Envelope, FactError,
    InputsBuilder, InputsError, Layer, MAX_SIZE_CEILING, MapContexts, ShapeCheck, StaticInputs,
    TypeRules, Verified, WriteCheck,
};
pub use pipeline::{
    HeldEnvelope, hold_opaque, ingest, record_revocations, record_timeouts, relay_outcome,
};
pub use project::{CREDENTIAL_TYPES, JSONLD_TYPES, error_variant};
pub use proofs::{EDDSA_RDFC_2022, MLDSA65_RDFC_2024, ProofCheck};
pub use rules::{Refusal, RefusalRule, stage_name};

use cz_model::{Custody, Stage, Witness};
use cz_store::{Cid, StoreError};

/// What `ingest` receives: the signed form's bytes and what the envelope says about them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedMessage {
    /// `{"type":"credenza/message/v1","message":M,"authorSig":S,"data"?}` (design D19).
    pub payload: Vec<u8>,
    /// The TSP sender; `None` for local entry, where the sender is the message's author.
    pub sender: Option<String>,
    /// The custody of the envelope's receiver VID (local entry: `node`).
    pub sealed_to: Custody,
    /// A presentation attached to the message: the grant chain on first contact, or a relay
    /// grant held by the sender (grant-lifecycle). `None` when nothing is attached.
    pub presentation: Option<Vec<u8>>,
}

impl SignedMessage {
    /// Local entry (M1): the sender is the author, sealed to the node.
    pub fn local(payload: Vec<u8>) -> Self {
        SignedMessage {
            payload,
            sender: None,
            sealed_to: Custody::Node,
            presentation: None,
        }
    }

    /// A message from an envelope with this sender and receiver custody.
    pub fn from_envelope(payload: Vec<u8>, sender: &str, sealed_to: Custody) -> Self {
        SignedMessage {
            payload,
            sender: Some(sender.to_string()),
            sealed_to,
            presentation: None,
        }
    }

    /// The same message with a presentation attached (JSON bytes of a verifiable presentation).
    #[must_use]
    pub fn with_presentation(mut self, presentation: Vec<u8>) -> Self {
        self.presentation = Some(presentation);
        self
    }
}

/// The reason a refusal carries when a predicate its rule uses could not be evaluated.
pub const PREDICATE_ERROR: &str = "predicate-error";

/// The sender written to the receipt of an undecodable local payload (no author is known).
pub const LOCAL_SENDER: &str = "urn:cz:sender:local";

/// The result of [`ingest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestOutcome {
    /// The message became the record `record`, admitted under `witness`.
    Admitted { record: Cid, witness: Witness },
    /// The record was already admitted; nothing was written.
    Existing { record: Cid },
    /// The message was refused and only a receipt written. `error` names the expansion error of
    /// `projection-failed`.
    Refused {
        stage: Stage,
        rule: String,
        receipt: String,
        error: Option<String>,
    },
    /// On a relay, an owner-custody message: kept as a receipt only (`route`).
    ReceiptOnly { receipt: String },
}

/// Why ingest failed without deciding: the store or a verifier failed, nothing was committed
/// (apart from an orphan blob).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IngestError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("DID log: {0}")]
    Identity(#[from] cz_identity::IdentityError),
    /// A `did:peer:2` identifier that does not parse.
    #[error("invalid did:peer:2: {reason}")]
    DidInvalid { reason: String },
    /// The store holds statements ingest cannot read back.
    #[error("store inconsistent: {0}")]
    Inconsistent(String),
    /// A failpoint simulated a crash inside the ingest transaction (feature `failpoints`).
    #[cfg(feature = "failpoints")]
    #[error("injected crash at {point}")]
    InjectedCrash { point: &'static str },
}

impl From<cz_store::tiramemsu::Error> for IngestError {
    fn from(e: cz_store::tiramemsu::Error) -> Self {
        IngestError::Store(StoreError::from(e))
    }
}
