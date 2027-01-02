//! Owner-relay sync on the relay (m3-sync task 5.5): the relay serves the owner's change sets and
//! pulls from an owner's tenant file through the same [`cz_sync::store::Endpoint`] the owner's core
//! runs, so one code path checks the gate, the sender, the key and the partition at both ends.
//!
//! Every call runs as the owner's single writer, at the writer's node time. Only the TSP sender the
//! envelope authenticated is checked against the endpoint's peer: no other transport carries a
//! change set.

use cz_store::NodeTime;
use cz_sync::store::{Endpoint, EndpointError};
use rand_core::CryptoRng;

use crate::tenants::FixedNow;
use crate::{Relay, RelayError};

/// Why a sync call on the relay did not complete.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncHostError {
    /// The owner is not hosted here, or its file failed.
    #[error("relay: {0}")]
    Relay(String),
    /// The endpoint refused or failed.
    #[error("sync: {0:?}")]
    Endpoint(EndpointError),
}

impl SyncHostError {
    /// The rule id of the error reply to the TSP sender, when the refusal has one.
    #[must_use]
    pub fn rule(&self) -> Option<&'static str> {
        match self {
            Self::Endpoint(e) => e.rule(),
            Self::Relay(_) => None,
        }
    }
}

impl Relay {
    /// `gateOpen`: whether the owner's node delegation to this relay is valid at node time `now`.
    /// A revocation closes it for every sync call from then on.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` (as [`SyncHostError::Relay`]) or a store failure.
    // @tg: implements:: [[openspec:owner-sync#Revoked node delegation stops sync]] {note: "gate"}
    pub fn sync_gate_open(&self, owner_vid: &str, now: NodeTime) -> Result<bool, SyncHostError> {
        let relay = |e: RelayError| SyncHostError::Relay(e.to_string());
        let tenant = self.tenant(owner_vid).map_err(relay)?;
        let store = tenant.store();
        let base = crate::serve::base_of(store).map_err(relay)?;
        let inputs = cz_grants::GrantInputs::load(store, &base)
            .map_err(|e| SyncHostError::Relay(e.to_string()))?;
        let state = inputs.state(store.vid());
        Ok(cz_grants::node_delegation_valid(
            &state,
            &self.node_vid,
            u64::try_from(now.0).unwrap_or(0),
        ))
    }

    /// Accepts a change set and its blobs for `owner_vid` from the TSP sender `sender`, merging them
    /// into the owner's file in one transaction.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` (as [`SyncHostError::Relay`]) or the endpoint's first refusing rule.
    // @tg: implements:: [[openspec:owner-sync#Change sets travel only between owner and node VIDs over TSP]] {note: "relay"}
    pub fn sync_accept(
        &self,
        owner_vid: &str,
        endpoint: &Endpoint<'_>,
        sender: &str,
        payloads: &[Vec<u8>],
        now: NodeTime,
    ) -> Result<cz_store::tiramemsu::MergeReport, SyncHostError> {
        let tenant = self
            .tenant(owner_vid)
            .map_err(|e: RelayError| SyncHostError::Relay(e.to_string()))?;
        tenant
            .write(&FixedNow(now.0), |store, at| {
                endpoint.accept(store, sender, payloads, at)
            })
            .map_err(SyncHostError::Endpoint)
    }

    /// Answers a pull from the TSP sender `sender` with the signed change set and blobs after the
    /// asker's cursor, each as one payload to send back in order.
    ///
    /// # Errors
    ///
    /// `UnknownOwner` (as [`SyncHostError::Relay`]) or the endpoint's first refusing rule.
    // @tg: implements:: [[openspec:owner-sync#Revoked node delegation stops sync]] {note: "relay"}
    pub fn sync_answer_pull<R: CryptoRng + ?Sized>(
        &self,
        owner_vid: &str,
        endpoint: &Endpoint<'_>,
        sender: &str,
        payload: &[u8],
        now: NodeTime,
        rng: &mut R,
    ) -> Result<Vec<Vec<u8>>, SyncHostError> {
        let tenant = self
            .tenant(owner_vid)
            .map_err(|e: RelayError| SyncHostError::Relay(e.to_string()))?;
        tenant
            .write(&FixedNow(now.0), |store, at| {
                endpoint.answer_pull(store, sender, payload, at, rng)
            })
            .map_err(SyncHostError::Endpoint)
    }
}
