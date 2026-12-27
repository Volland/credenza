//! The Credenza facade (m0-bindings design D1): a small, stable Rust API over the M0 core that the
//! language bindings (`credenza-ffi`, `credenza-node`) expose unchanged.
//!
//! - Model types are opaque objects built with `from_json` and read with `to_json`, in the
//!   differential-oracle case format; their JCS form is what conformance compares.
//! - Private keys are opaque handles: no function takes or returns private key bytes. A key is
//!   persisted only as a blob sealed under a per-key data-encryption key, which crosses to the host
//!   only into its [`KeyEncryptionKey`].
//! - Owner storage (m1-storage-ingest): a [`Store`] on the native filesystem, written only through
//!   ingest ([`Store::ingest`], and the protocol, grant and policy writes of
//!   m1-protocols-grants-policy) and [`Store::import_did`], under the inputs compiled from the
//!   store over an optional [`Inputs`] base given as JSON.
//! - Records API (m1-records-api): [`Store::write_record`], [`Store::read`], [`Store::query`] and
//!   pull-based [`Store::subscribe`] / [`Store::poll`], JSON in and JCS JSON out, refusals as
//!   results.
//! - TSP (m2-tsp-identity task 5.1): [`TspParty`] (pairwise or named), [`Resolver`] over a host
//!   [`DidFetch`], [`seal_to_owner`] and [`chunk_data`] to send, [`Store::receive`] and
//!   [`Store::expire_uploads`] to receive, and [`OwnerDid`] to create and onboard an owner DID.
//! - Relay and relationships (m2-relay-relationships task 7.1): [`OwnerDid::onboard_payload`] and
//!   [`OwnerDid::offboard_payload`] for the relay, and the owner's relationship book through
//!   [`Store::relationship_request`], [`Store::relationship_receive`],
//!   [`Store::relationship_approve`], [`Store::relationship_decline`],
//!   [`Store::relationship_cancel`] and [`Store::relationship_block`], each returning the TSP
//!   message to send.
//! - No transport: the facade opens no socket; the host moves TSP envelope bytes (adr:0020).
#![forbid(unsafe_code)]

mod authz;
mod crypto;
mod error;
mod jsonld;
mod keywrap;
mod mailbox;
mod model;
mod panic;
mod records;
mod relationships;
mod store;
mod tsp;

pub use authz::{accept_composite, decide, policy_wf, route, visible};
pub use crypto::{CompositeKey, XWingKey, accept_inbound, jcs, seal, verify_composite};
pub use cz_model::{Custody, Host, Strength};
pub use error::{CredenzaError, HostError};
pub use jsonld::{
    CanonHash, ContextStore, Dataset, ExpandOptions, Limits, PinManifest, canonicalize, expand,
};
pub use keywrap::KeyEncryptionKey;
pub use model::{Decision, Grant, Message, Outcome, Policy, Record, State};
#[cfg(feature = "test-panic")]
pub use panic::__panic_for_test;
pub use panic::contain;
pub use records::{RecordOp, RecordWrite, Subscription};
pub use relationships::{NOT_A_RELATIONSHIP_MESSAGE, RelationshipResult};
pub use store::{
    DidSource, GrantResult, GrantSpec, ImportOutcome, ImportResult, IngestOutcome, IngestResult,
    Inputs, OpenMode, OwnerSignature, Store, data_cid, peer_did, protocol_hash, signed_grant_write,
    signed_message, signed_revocation_write,
};
pub use tsp::{
    DidFetch, FetchFailure, FetchResponse, OwnerDid, ReceiveOutcome, ReceiveResult, ResolvedVid,
    Resolver, Sealed, TspParty, chunk_data, seal_to_owner,
};
