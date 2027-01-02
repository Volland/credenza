//! The relay host (m2-relay-relationships, relay-host capability; design D1–D9, "Rust shape").
//!
//! - [`system`]: the system file (registry, routing, quotas, message counts and tombstones);
//! - [`tenants`]: one core instance per owner file, each its owner's single writer;
//! - [`backup`]: per-owner backups, sealed under the relay backup key, and restore;
//! - [`isolation`]: the `unknown-owner` refusal;
//! - [`keystore`]: the node VID's keys, and nothing else;
//! - [`mailbox`]: each owner's mailbox on the relay: opacity, `unfetchedTtl`, ticks and subscriptions;
//! - [`accept`]: node acceptance, a peer's relationship with the node VID;
//! - [`offboard`]: export, offboarding and deletion after the grace period;
//! - [`onboard`]: onboarding over TSP with the node delegation grant;
//! - [`quota`]: the envelope stage: storage, message and rate quotas, and message counting;
//! - [`router`]: custody routing, the refinement of `route .relay`, and the owner's mailbox;
//! - [`serve`]: messages and grantee reads, bounded by the node delegation;
//! - [`Relay`]: all of them, under one root directory, for one node VID.
#![forbid(unsafe_code)]

pub mod accept;
pub mod backup;
pub mod isolation;
pub mod keystore;
pub mod mailbox;
pub mod offboard;
pub mod onboard;
pub mod quota;
pub mod router;
pub mod serve;
pub mod sync;
pub mod system;
pub mod tenants;
pub mod tombstone;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use system::{Registration, SystemFile};
use tenants::{Tenant, TenantPool};

/// Why a relay operation failed.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// No hosted owner for the VID. The same refusal for a VID never hosted and one that left
    /// (design D5).
    #[error("unknown-owner")]
    UnknownOwner,
    #[error("store: {0}")]
    Store(#[from] cz_store::StoreError),
    #[error("ingest: {0}")]
    Ingest(#[from] cz_ingest::IngestError),
    #[error("core: {0}")]
    Core(#[from] cz_core::CoreError),
    #[error("graph: {0}")]
    Graph(#[from] cz_store::tiramemsu::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("keys: {0}")]
    Keys(String),
    #[error("host: {0}")]
    Host(#[from] cz_store::HostError),
    #[error("mailbox: {0}")]
    Mailbox(#[from] cz_mailbox::MailboxError),
    /// A relay setting outside its allowed range; nothing was changed.
    #[error("invalid setting: {0}")]
    InvalidSetting(String),
}

/// A relay rooted at one directory: `<root>/system/system.tm` and `<root>/owners/…`.
pub struct Relay {
    root: PathBuf,
    /// The relay's node VID: the grantee of every node delegation.
    node_vid: String,
    /// The base TSP endpoint owners' endpoints are assigned under.
    endpoint: String,
    system: Arc<SystemFile>,
    tenants: TenantPool,
    /// Per-sender rate windows (memory only).
    rates: quota::RateWindows,
    /// Per-owner, per-sender windows of the owners' stage-one rate rules (memory only).
    stage1: std::sync::Mutex<std::collections::BTreeMap<String, cz_core::stage1::SenderWindows>>,
}

impl Relay {
    /// Opens (or creates) the relay of node VID `node_vid` under `root`, serving TSP at
    /// `endpoint`.
    ///
    /// # Errors
    ///
    /// An I/O or graph failure.
    pub fn open(root: &Path, node_vid: &str, endpoint: &str) -> Result<Relay, RelayError> {
        Ok(Relay {
            root: root.to_path_buf(),
            node_vid: node_vid.to_string(),
            endpoint: endpoint.to_string(),
            system: Arc::new(SystemFile::open(root)?),
            tenants: TenantPool::new(root),
            rates: quota::RateWindows::default(),
            stage1: std::sync::Mutex::default(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn node_vid(&self) -> &str {
        &self.node_vid
    }

    pub fn system(&self) -> &SystemFile {
        &self.system
    }

    pub fn tenants(&self) -> &TenantPool {
        &self.tenants
    }

    /// Hosts an owner without onboarding: creates its owner file and registers it. [`Relay::onboard`]
    /// is the way owners arrive; this is for tests and operator tooling.
    ///
    /// # Errors
    ///
    /// A store or graph failure.
    pub fn host_owner(&self, r: &Registration) -> Result<Arc<Tenant>, RelayError> {
        let t = self.tenants.create(&r.owner_vid)?;
        self.system.register(r)?;
        Ok(t)
    }

    /// The instance of a hosted owner. A file that opens now is ticked first (m2-mailbox D6, D11).
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, or a store failure.
    pub fn tenant(&self, owner_vid: &str) -> Result<Arc<Tenant>, RelayError> {
        let (t, opened) = self.tenants.tenant_opened(&self.system, owner_vid)?;
        self.tick_if_opened(&t, opened)?;
        Ok(t)
    }

    /// The instance serving a receiver VID, through the routing table.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, or a store failure.
    pub fn for_receiver(&self, receiver: &str) -> Result<Arc<Tenant>, RelayError> {
        let owner = self
            .system
            .route(receiver)?
            .ok_or(RelayError::UnknownOwner)?;
        self.tenant(&owner)
    }
}
