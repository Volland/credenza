//! Install (protocol-definitions "Protocols are owner-signed records", design D6): a protocol
//! document is installed as an owner-signed record of `credenza:protocols`, written through
//! `ingest` like any message. Ingest's write check ([`crate::ProtocolInputs`]) refuses other
//! authors (`install-not-owner`) and invalid documents; this function only maps the outcome to
//! a typed result.

use std::sync::Arc;

use cz_ingest::{
    CompiledInputs, IngestError, IngestOutcome, SignedMessage, decode_message, ingest,
};
use cz_model::Stage;
use cz_store::{Cid, NodeTime, OpenMode, OwnerStore, StoreError, StoreHost};

use crate::error::ProtocolError;
use crate::inputs::ProtocolInputs;
use crate::rules;
use crate::store::Installed;

/// An admitted install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallOutcome {
    /// The record `record` installs protocol `uri` at `hash`.
    Installed {
        record: Cid,
        uri: String,
        hash: String,
    },
    /// This install record was already admitted; nothing was written.
    Existing { record: Cid },
}

/// Why an install failed. A refusal wrote a receipt; an `Ingest` error wrote nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InstallError {
    /// The document is invalid (`InvalidProtocol`) or uses an unsupported shape feature.
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    /// Ingest refused the install for another reason (`install-not-owner`, a decide rule, …).
    #[error("install refused at {stage:?}: {rule}")]
    Refused { stage: Stage, rule: String },
    #[error(transparent)]
    Ingest(#[from] IngestError),
}

/// Creates an owner store. The system protocols need no record: they are built into the release
/// and installed in every store ([`Installed::load`] always lists them).
///
/// # Errors
///
/// As `OwnerStore::open` with `OpenMode::Create`.
// @tg: implements:: [[openspec:protocol-definitions#System protocols are built in]] {note: "on store creation"}
pub fn create_store(host: Arc<dyn StoreHost>, owner: &str) -> Result<OwnerStore, StoreError> {
    OwnerStore::open(host, owner, OpenMode::Create)
}

/// Installs the protocol document a signed `credenza:protocols` message carries, at node time
/// `now`: the store's installed protocols over `base` decide, and ingest writes the record (or a
/// receipt).
///
/// # Errors
///
/// [`InstallError::Protocol`] with the structured error of an invalid document,
/// [`InstallError::Refused`] for any other refusal, [`InstallError::Ingest`] when the store
/// failed.
// @tg: implements:: [[openspec:protocol-definitions#Protocols are owner-signed records]]
pub fn install(
    store: &OwnerStore,
    signed: SignedMessage,
    base: &dyn CompiledInputs,
    now: NodeTime,
) -> Result<InstallOutcome, InstallError> {
    let installed = Installed::load(store)?;
    let inputs = ProtocolInputs::new(store, &installed, base)?;
    let data = decode_message(&signed.payload).ok().and_then(|d| d.data);
    match ingest(store, signed, &inputs, now)? {
        IngestOutcome::Admitted { record, .. } => {
            let c = data
                .as_deref()
                .map(|d| installed.check_document(d, base.pins()));
            match c {
                Some(Ok(c)) => Ok(InstallOutcome::Installed {
                    record,
                    uri: c.uri,
                    hash: c.hash,
                }),
                // The write check admitted it, so the document checks; anything else is a store
                // that changed underneath.
                _ => Err(
                    IngestError::Inconsistent("installed document no longer checks".into()).into(),
                ),
            }
        }
        IngestOutcome::Existing { record } => Ok(InstallOutcome::Existing { record }),
        IngestOutcome::Refused { stage, rule, .. } => {
            if (rule == rules::INVALID_PROTOCOL || rule == rules::UNSUPPORTED_SHAPE)
                && let Some(Err(e)) = data
                    .as_deref()
                    .map(|d| installed.check_document(d, base.pins()))
            {
                return Err(InstallError::Protocol(e));
            }
            Err(InstallError::Refused { stage, rule })
        }
        IngestOutcome::ReceiptOnly { .. } => Err(InstallError::Refused {
            stage: Stage::Envelope,
            rule: "receipt-only".into(),
        }),
    }
}
