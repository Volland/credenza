//! Backup sinks and sources: a backup is a graph snapshot as of one transaction plus every blob
//! the snapshot references, as stored (encrypted).

use std::collections::BTreeMap;

use crate::cid::Cid;
use crate::host::HostError;

/// What a backup holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupManifest {
    /// The transaction the snapshot is as of.
    pub t: u64,
    /// The blobs it includes: every blob referenced by a non-erased, non-expired item as of `t`.
    pub blobs: Vec<Cid>,
}

/// Where [`crate::OwnerStore::backup`] writes.
pub trait BackupSink {
    /// The graph snapshot.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn put_graph(&mut self, bytes: &[u8]) -> Result<(), HostError>;
    /// One blob file, as stored (encrypted).
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn put_blob(&mut self, cid: &Cid, bytes: &[u8]) -> Result<(), HostError>;
    /// The manifest, written last.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn finish(&mut self, manifest: &BackupManifest) -> Result<(), HostError>;
}

/// What [`crate::OwnerStore::restore`] reads.
pub trait BackupSource {
    /// The graph snapshot.
    ///
    /// # Errors
    ///
    /// An I/O failure, or `NotFound` when the backup has no snapshot.
    fn graph(&self) -> Result<Vec<u8>, HostError>;
    /// The CIDs of the blobs the backup holds.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn blob_cids(&self) -> Result<Vec<Cid>, HostError>;
    /// One blob file.
    ///
    /// # Errors
    ///
    /// An I/O failure.
    fn blob(&self, cid: &Cid) -> Result<Option<Vec<u8>>, HostError>;
}

/// A backup held in memory: both a sink and a source.
#[derive(Clone, Debug, Default)]
pub struct MemoryBackup {
    graph: Option<Vec<u8>>,
    blobs: BTreeMap<Cid, Vec<u8>>,
    manifest: Option<BackupManifest>,
}

impl MemoryBackup {
    /// An empty backup.
    pub fn new() -> MemoryBackup {
        MemoryBackup::default()
    }

    /// The manifest, once the backup finished.
    pub fn manifest(&self) -> Option<&BackupManifest> {
        self.manifest.as_ref()
    }

    /// The graph snapshot bytes.
    pub fn graph_bytes(&self) -> Option<&[u8]> {
        self.graph.as_deref()
    }

    /// The stored blobs.
    pub fn blobs(&self) -> &BTreeMap<Cid, Vec<u8>> {
        &self.blobs
    }

    /// Removes a blob (tests of incomplete backups).
    pub fn remove_blob(&mut self, cid: &Cid) -> Option<Vec<u8>> {
        self.blobs.remove(cid)
    }
}

impl BackupSink for MemoryBackup {
    fn put_graph(&mut self, bytes: &[u8]) -> Result<(), HostError> {
        self.graph = Some(bytes.to_vec());
        Ok(())
    }

    fn put_blob(&mut self, cid: &Cid, bytes: &[u8]) -> Result<(), HostError> {
        self.blobs.insert(*cid, bytes.to_vec());
        Ok(())
    }

    fn finish(&mut self, manifest: &BackupManifest) -> Result<(), HostError> {
        self.manifest = Some(manifest.clone());
        Ok(())
    }
}

impl BackupSource for MemoryBackup {
    fn graph(&self) -> Result<Vec<u8>, HostError> {
        self.graph.clone().ok_or(HostError::NotFound)
    }

    fn blob_cids(&self) -> Result<Vec<Cid>, HostError> {
        Ok(self.blobs.keys().copied().collect())
    }

    fn blob(&self, cid: &Cid) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self.blobs.get(cid).cloned())
    }
}
