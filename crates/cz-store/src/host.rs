//! Host traits (design D6). `cz-store` reaches files, locks, blobs and randomness only through
//! these, so the same logic runs over the native filesystem and over the browser's Origin Private
//! File System.

use std::sync::Arc;
use std::time::Duration;

use tiramemsu::Db;

use crate::name::StoreName;

/// A failure reported by a host.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostError {
    /// The named file or directory does not exist.
    #[error("not found")]
    NotFound,
    /// The named file or directory already exists.
    #[error("already exists")]
    AlreadyExists,
    /// Another writer holds the store's lock.
    #[error("locked by another writer")]
    Locked,
    /// The device or the origin quota is full.
    #[error("storage full")]
    Full,
    /// Any other I/O failure.
    #[error("host I/O: {0}")]
    Io(String),
}

/// One stored blob file, as listed by [`BlobStore::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobEntry {
    /// The key it was stored under (the CID string).
    pub key: String,
    /// Its size at rest, in bytes.
    pub size: u64,
}

/// The blob directory of one owner store. Keys are CID strings (base32 lower, no separators).
pub trait BlobStore: Send + Sync {
    /// Stores `bytes` under `key`, replacing any previous file atomically, and returns only once
    /// the bytes are durable (flushed), so a graph commit that follows can reference them.
    ///
    /// # Errors
    ///
    /// [`HostError::Full`] when there is no room; nothing is left under `key` then.
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), HostError>;
    /// The bytes under `key`, or `None`.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, HostError>;
    /// Deletes `key`; false when it was absent.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn delete(&self, key: &str) -> Result<bool, HostError>;
    /// Every stored blob with its size at rest.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn list(&self) -> Result<Vec<BlobEntry>, HostError>;
}

/// The single-writer lock of one owner store, held until dropped.
pub trait WriteLock: Send + Sync {}

/// Where owner stores live: one graph file, one blob directory, one lock and one erasure log per
/// [`StoreName`].
pub trait StoreHost: Send + Sync {
    /// Whether the graph file of `name` exists. Must not create anything.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn exists(&self, name: &StoreName) -> Result<bool, HostError>;

    /// Opens the graph file of `name` with crypto-shredding enabled; with `create`, creates it and
    /// the blob directory first when absent.
    ///
    /// # Errors
    ///
    /// [`HostError::NotFound`] without `create` when the file is absent, or an I/O failure.
    fn open_graph(&self, name: &StoreName, create: bool) -> Result<Db, HostError>;

    /// Takes the exclusive writer lock of `name` (across processes), waiting at most `wait`.
    ///
    /// # Errors
    ///
    /// [`HostError::Locked`] when another writer still holds it after `wait`.
    fn lock(&self, name: &StoreName, wait: Duration) -> Result<Box<dyn WriteLock>, HostError>;

    /// The blob directory of `name`.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn blobs(&self, name: &StoreName) -> Result<Arc<dyn BlobStore>, HostError>;

    /// The bytes of a consistent copy of the graph file of `name`, as of `db`'s last committed
    /// transaction. The caller excludes every writer of `db` for the duration of the call.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn snapshot_graph(&self, name: &StoreName, db: &Db) -> Result<Vec<u8>, HostError>;

    /// Writes `bytes` as the graph file of `name` and creates its empty blob directory.
    ///
    /// # Errors
    ///
    /// [`HostError::AlreadyExists`] when the store exists.
    fn install_graph(&self, name: &StoreName, bytes: &[u8]) -> Result<(), HostError>;

    /// Renames every file of store `from` (graph, blobs, erasure log) to store `to`.
    ///
    /// # Errors
    ///
    /// [`HostError::AlreadyExists`] when `to` exists.
    fn rename_store(&self, from: &StoreName, to: &StoreName) -> Result<(), HostError>;

    /// Removes every file of store `name`; a no-op for an absent store.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn remove_store(&self, name: &StoreName) -> Result<(), HostError>;

    /// Appends `entry` to the erasure log of `name` (created on first use) and returns once it is
    /// durable. The erasure log is never part of a backup.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn append_erasure_log(&self, name: &StoreName, entry: &[u8]) -> Result<(), HostError>;

    /// The whole erasure log of `name` (empty when there is none).
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn read_erasure_log(&self, name: &StoreName) -> Result<Vec<u8>, HostError>;

    /// Fills `buf` from a cryptographically secure random source.
    ///
    /// # Errors
    ///
    /// The source is unavailable.
    fn fill_random(&self, buf: &mut [u8]) -> Result<(), HostError>;
}
