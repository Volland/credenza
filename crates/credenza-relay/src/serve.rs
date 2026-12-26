//! Messages and reads served by an owner's instance on the relay (relay-host "Node-custody
//! processing is bounded by the delegation grant", design D3).
//!
//! The relay ingests as host `relay` with its node VID: the proven `route .relay` keeps an
//! owner-custody message as a receipt, and a node-custody message is projected only while a node
//! delegation valid at its node time covers its protocol and path with `process` and `read`;
//! otherwise it is held as `receiptOnly` for the owner. A grantee read on the relay is served under
//! the same bound: from the delegation's revocation on, it is refused `(admission, "no-authority")`.

use cz_core::Base;
use cz_grants::{GrantInputs, node_may_process, read_under};
use cz_ingest::{IngestOutcome, SignedMessage};
use cz_model::{Host, Stage};
use cz_store::{Cid, NodeTime};

use crate::tenants::FixedNow;
use crate::{Relay, RelayError};

/// The refusal reason of a read the node has no authority to serve.
pub const NO_AUTHORITY: &str = "no-authority";

/// The answer to a grantee read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadOutcome {
    /// The record's data.
    Data(Vec<u8>),
    /// No such record visible to the reader under the grant (the same answer for a record that
    /// does not exist).
    NotFound,
    /// The node may not serve the record's protocol and path at that node time.
    Refused { stage: Stage, reason: String },
}

/// The relay's inputs for `store`: host `relay`, related to every peer the owner's relationship
/// book has accepted (relationships "Accepted peers feed decide").
pub(crate) fn base_of(store: &cz_store::OwnerStore) -> Result<Base, RelayError> {
    let book = cz_relationship::store::load(
        store,
        store.vid(),
        cz_model::relationship::Mode::Auto,
        false,
        0,
    )?;
    Ok(cz_relationship::accepted(&book)
        .iter()
        .fold(Base::new().host(Host::Relay), |b, v| b.relationship(v)))
}

impl Relay {
    /// Ingests `signed`, received for `receiver`, in the owning instance at node time `now`.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` when no hosted owner serves `receiver`, or a store or ingest failure.
    // @tg: implements:: [[openspec:relay-host#Node-custody processing is bounded by the delegation grant]] {note: "receive"}
    pub fn receive(
        &self,
        receiver: &str,
        signed: SignedMessage,
        now: NodeTime,
    ) -> Result<IngestOutcome, RelayError> {
        let tenant = self.for_receiver(receiver)?;
        tenant.write(&FixedNow(now.0), |store, at| {
            let base = base_of(store)?;
            Ok(cz_core::ingest(
                store,
                signed,
                &base,
                Some(&self.node_vid),
                at,
            )?)
        })
    }

    /// Serves `reader`'s read of `record` in `owner_vid`'s file under grant `grant` at node time
    /// `now`.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, or a store failure.
    // @tg: implements:: [[openspec:relay-host#Node-custody processing is bounded by the delegation grant]] {note: "serve"}
    pub fn serve_read(
        &self,
        owner_vid: &str,
        reader: &str,
        grant: &str,
        record: &Cid,
        now: NodeTime,
    ) -> Result<ReadOutcome, RelayError> {
        let tenant = self.tenant(owner_vid)?;
        let store = tenant.store();
        let base = base_of(store)?;
        let inputs = GrantInputs::load(store, &base)?;
        let Some(r) = cz_ingest::inspect::model_record(store, record)? else {
            return Ok(ReadOutcome::NotFound);
        };
        let at = u64::try_from(now.0).unwrap_or(0);
        let state = inputs.state(store.vid());
        if !node_may_process(&state, &self.node_vid, &r.protocol, &r.path, at) {
            return Ok(ReadOutcome::Refused {
                stage: Stage::Admission,
                reason: NO_AUTHORITY.to_string(),
            });
        }
        Ok(
            match read_under(store, &inputs, reader, grant, record, now)? {
                Some(d) => ReadOutcome::Data(d),
                None => ReadOutcome::NotFound,
            },
        )
    }
}
