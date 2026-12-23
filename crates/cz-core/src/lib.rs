//! The owner core around ingest (m1-protocols-grants-policy, `policy-records`): the policy in force
//! at a message's node time, the facts its predicates need before `decide`, and the
//! post-admission effects that never refuse. Records, policy records included, are written only by
//! `cz_ingest::ingest`; this crate supplies its hooks through [`policy::PolicyInputs`].
#![forbid(unsafe_code)]

pub mod facts;
pub mod policy;
pub mod post;
mod read;

pub use facts::compute_facts;
pub use policy::{InputsRetentions, PolicyInputs, PolicyVersion, policy_at, version_at, versions};
pub use post::{Notifier, NotifyError, PostReport, WakeToken};

/// Why the core could not read what it needs from the owner store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CoreError {
    #[error("store: {0}")]
    Store(#[from] cz_store::StoreError),
    /// A stored policy version whose document cannot be read back or no longer compiles.
    #[error("policy record {record} unreadable: {reason}")]
    PolicyUnreadable { record: String, reason: String },
}

impl From<cz_store::tiramemsu::Error> for CoreError {
    fn from(e: cz_store::tiramemsu::Error) -> Self {
        CoreError::Store(cz_store::StoreError::from(e))
    }
}
