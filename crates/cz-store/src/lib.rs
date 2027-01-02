//! Owner storage (m1-storage-ingest, `owner-storage`): one tiramemsu graph file and one
//! encrypted, content-addressed blob directory per owner VID, named by the hash of the VID.
//!
//! The crate does no I/O of its own: files, locks, blobs and randomness come from a
//! [`StoreHost`] (native filesystem in `cz-store-native`, the browser's Origin Private File System
//! in `cz-store-opfs`). It never deletes structure: expiry and erasure delete blobs and shred keys,
//! and every change is a new statement.
#![forbid(unsafe_code)]

mod backup;
mod cid;
mod erasure_log;
mod error;
#[cfg(feature = "failpoints")]
pub mod failpoints;
mod graph;
mod host;
mod migrate;
mod name;
mod part;
mod seal;
mod store;
mod types;
pub mod vocab;

pub use backup::{BackupManifest, BackupSink, BackupSource, MemoryBackup};
pub use cid::{Cid, CidParseError};
pub use erasure_log::{ErasureVerifier, LogEntry, VerifiedErasure, parse as parse_erasure_log};
pub use error::StoreError;
pub use host::{BlobEntry, BlobStore, HostError, StoreHost, WriteLock};
pub use migrate::{MIGRATED_FROM, MigrationReport, migrate};
pub use name::StoreName;
pub use part::{AssertIn, PartGraph, RECEIPT_GRAPH, SYSTEM_GRAPH, item_iri};
pub use store::{
    ERASE_NOT_OWNER, ERASE_STAGE, LAYOUT_VERSION, LOCK_WAIT, OwnerStore, attach_content_key,
};
pub use types::{
    CommitReport, CommittedItem, EraseOutcome, ErasureRequest, ItemInfo, ItemKind, ItemWrite,
    NodeTime, OpenMode, OpenReport, Refusal, Retention, SweepReport,
};

/// The pinned graph store, re-exported so callers of [`OwnerStore::commit`] and
/// [`OwnerStore::db`] use the same version.
pub use tiramemsu;

/// Stops at a named write point when the `failpoints` feature armed it (task 2.6).
#[cfg(feature = "failpoints")]
pub(crate) fn fail_point(point: &'static str) -> Result<(), StoreError> {
    failpoints::hit(point)
}

#[cfg(not(feature = "failpoints"))]
#[inline(always)]
pub(crate) fn fail_point(_point: &'static str) -> Result<(), StoreError> {
    Ok(())
}
