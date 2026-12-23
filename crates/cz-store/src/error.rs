//! `StoreError` (design "Rust shape").

use crate::cid::Cid;
use crate::host::HostError;

/// Why a storage operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The owner has no store and the caller did not ask to create one.
    #[error("no store exists for this owner")]
    OwnerNotFound,
    /// The store records a layout this core does not support.
    #[error("store layout {found} is not supported (this core supports {supported})")]
    UnsupportedLayout {
        /// The layout version the store records (0 when it records none).
        found: u64,
        /// The layout version this core writes and reads.
        supported: u64,
    },
    /// Another writer holds the store.
    #[error("the store is locked by another writer")]
    StoreLocked,
    /// A blob is missing, fails authentication or does not hash to its CID.
    #[error("blob {cid} is corrupt")]
    BlobCorrupt {
        /// The blob's CID.
        cid: Cid,
    },
    /// The content was erased or has expired: its key is shredded and its blob deleted.
    #[error("the content was erased")]
    ContentErased,
    /// A backup lacks blobs its snapshot references (or holds them corrupt).
    #[error("backup incomplete: {} blob(s) missing", missing.len())]
    BackupIncomplete {
        /// The CIDs missing or corrupt, in CID order.
        missing: Vec<Cid>,
    },
    /// An erasure log entry is malformed, tampered with, or fails its signature check.
    #[error("erasure log entry {entry} is invalid")]
    ErasureLogInvalid {
        /// The 0-based index of the first invalid entry.
        entry: usize,
    },
    /// The device or the origin quota is full; nothing was committed.
    #[error("storage full")]
    StorageFull,
    /// No item (record or receipt) has this IRI.
    #[error("no item {iri}")]
    ItemNotFound {
        /// The item IRI.
        iri: String,
    },
    /// An item with this IRI is already stored.
    #[error("item {iri} already exists")]
    ItemExists {
        /// The item IRI.
        iri: String,
    },
    /// The store was opened with [`crate::OpenMode::Read`].
    #[error("the store is open read-only")]
    ReadOnly,
    /// A restore targets an owner that already has a store.
    #[error("a store already exists for this owner")]
    StoreExists,
    /// The store's own statements contradict each other (wrong owner VID, missing key).
    #[error("store inconsistent: {0}")]
    Inconsistent(String),
    /// The graph store (tiramemsu) failed.
    #[error("graph store: {0}")]
    Graph(String),
    /// The host failed.
    #[error("host: {0}")]
    Host(String),
    /// A failpoint simulated a crash at this write point (feature `failpoints` only).
    #[cfg(feature = "failpoints")]
    #[error("injected crash at {point}")]
    InjectedCrash {
        /// The failpoint's name.
        point: &'static str,
    },
}

impl From<tiramemsu::Error> for StoreError {
    fn from(e: tiramemsu::Error) -> Self {
        StoreError::Graph(e.to_string())
    }
}

impl From<HostError> for StoreError {
    fn from(e: HostError) -> Self {
        match e {
            HostError::Locked => StoreError::StoreLocked,
            HostError::Full => StoreError::StorageFull,
            HostError::NotFound => StoreError::OwnerNotFound,
            HostError::AlreadyExists => StoreError::StoreExists,
            HostError::Io(m) => StoreError::Host(m),
        }
    }
}
