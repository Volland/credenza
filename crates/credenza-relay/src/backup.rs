//! Per-owner backups (relay-host "Per-owner backups are consistent", design D6).
//!
//! A backup is one owner's pair (graph snapshot as of transaction `t`, every blob a live item
//! references as of `t`), taken under the owner's single writer so it is one node time: the
//! file's last `receivedAt`. It goes under `<root>/backups/<store hex>/<label>/` as `graph`,
//! `manifest` and `blobs/<cid>`, each file sealed with ChaCha20-Poly1305 under the relay backup
//! key, with associated data naming the owner store, the backup and the file, so a file cannot be
//! swapped into another owner's or another backup's place. The key is the operator's and is never
//! written under the relay root. A restore touches one owner: its instance is closed, its file,
//! sidecars and blobs replaced through a staging store, and its inbound sync cursor set back to
//! the value it had when the backup was taken, so the owner re-sends what the relay lost.

use std::path::PathBuf;

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use cz_store::{
    BackupManifest, BackupSink, BackupSource, Cid, ErasureVerifier, HostError, OwnerStore,
    StoreName,
};
use zeroize::Zeroizing;

use crate::tenants::high_water;
use crate::{Relay, RelayError};

const NONCE_LEN: usize = 12;
const AAD_PREFIX: &str = "credenza-relay-backup:v1";

/// The relay backup key, 256 bits; zeroed on drop. Held by the operator, never under the relay
/// root.
pub struct BackupKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupKey(..)")
    }
}

impl BackupKey {
    /// A fresh key from the OS random generator.
    ///
    /// # Errors
    ///
    /// The random generator failed.
    pub fn generate() -> Result<BackupKey, RelayError> {
        let mut k = Zeroizing::new([0u8; 32]);
        getrandom::fill(k.as_mut_slice()).map_err(|e| RelayError::Keys(e.to_string()))?;
        Ok(BackupKey(k))
    }

    /// A key from its 32 bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> BackupKey {
        BackupKey(Zeroizing::new(bytes))
    }

    fn seal(&self, aad: &str, plain: &[u8]) -> Result<Vec<u8>, HostError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|e| HostError::Io(e.to_string()))?;
        let aead = ChaCha20Poly1305::new_from_slice(self.0.as_slice())
            .map_err(|_| HostError::Io("backup key length".into()))?;
        let ct = aead
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| HostError::Io("backup encryption failed".into()))?;
        let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    fn open(&self, aad: &str, file: &[u8]) -> Result<Vec<u8>, HostError> {
        let bad = || HostError::Io(format!("backup file {aad} does not open under the key"));
        let (nonce, ct) = file.split_at_checked(NONCE_LEN).ok_or_else(bad)?;
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| bad())?;
        let aead = ChaCha20Poly1305::new_from_slice(self.0.as_slice()).map_err(|_| bad())?;
        aead.decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| bad())
    }
}

/// What a finished backup holds.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupInfo {
    /// The backup's name under the owner's backup directory.
    pub label: String,
    /// The transaction the snapshot is as of.
    pub t: u64,
    /// The node time of the snapshot: the last `receivedAt` in the file (0 when empty).
    pub node_time: i64,
    /// The blobs it holds: every blob a live item references as of `t`.
    pub blobs: Vec<String>,
    /// The owner's inbound sync cursor when the backup was taken.
    pub sync_cursor: i64,
}

/// One backup directory, sealed under the backup key: a [`BackupSink`] and a [`BackupSource`].
struct SealedDir<'k> {
    dir: PathBuf,
    aad: String,
    key: &'k BackupKey,
}

impl SealedDir<'_> {
    fn aad(&self, file: &str) -> String {
        format!("{}/{file}", self.aad)
    }

    fn put(&self, file: &str, plain: &[u8]) -> Result<(), HostError> {
        let path = self.dir.join(file);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        std::fs::write(path, self.key.seal(&self.aad(file), plain)?).map_err(io)
    }

    fn get(&self, file: &str) -> Result<Option<Vec<u8>>, HostError> {
        match std::fs::read(self.dir.join(file)) {
            Ok(bytes) => self.key.open(&self.aad(file), &bytes).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(e)),
        }
    }
}

fn io(e: std::io::Error) -> HostError {
    HostError::Io(e.to_string())
}

fn blob_file(cid: &Cid) -> String {
    format!("blobs/{cid}")
}

impl BackupSink for SealedDir<'_> {
    fn put_graph(&mut self, bytes: &[u8]) -> Result<(), HostError> {
        self.put("graph", bytes)
    }
    fn put_blob(&mut self, cid: &Cid, bytes: &[u8]) -> Result<(), HostError> {
        self.put(&blob_file(cid), bytes)
    }
    fn finish(&mut self, _manifest: &BackupManifest) -> Result<(), HostError> {
        // the relay's own manifest, with the node time and sync cursor, is written after
        Ok(())
    }
}

impl BackupSource for SealedDir<'_> {
    fn graph(&self) -> Result<Vec<u8>, HostError> {
        self.get("graph")?.ok_or(HostError::NotFound)
    }
    fn blob_cids(&self) -> Result<Vec<Cid>, HostError> {
        let dir = self.dir.join("blobs");
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(io(e)),
        };
        let mut out = Vec::new();
        for e in entries {
            let name = e.map_err(io)?.file_name();
            if let Some(cid) = name.to_str().and_then(|n| Cid::parse(n).ok()) {
                out.push(cid);
            }
        }
        Ok(out)
    }
    fn blob(&self, cid: &Cid) -> Result<Option<Vec<u8>>, HostError> {
        self.get(&blob_file(cid))
    }
}

impl Relay {
    /// The directory holding `owner_vid`'s backups.
    pub fn backup_dir(&self, owner_vid: &str) -> PathBuf {
        self.root
            .join("backups")
            .join(StoreName::for_vid(owner_vid).as_hex())
    }

    fn sealed<'k>(&self, owner_vid: &str, label: &str, key: &'k BackupKey) -> SealedDir<'k> {
        let store = StoreName::for_vid(owner_vid).as_hex();
        SealedDir {
            dir: self.backup_dir(owner_vid).join(label),
            aad: format!("{AAD_PREFIX}/{store}/{label}"),
            key,
        }
    }

    /// Backs up `owner_vid` as `label`, sealed under `key`. Writers for the owner wait while it
    /// runs, so the snapshot and its blob set are one node time.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, a backup named `label` that exists, or a store or I/O failure.
    // @tg: implements:: [[openspec:relay-host#Per-owner backups are consistent]]
    pub fn backup_owner(
        &self,
        owner_vid: &str,
        label: &str,
        key: &BackupKey,
    ) -> Result<BackupInfo, RelayError> {
        valid_label(label)?;
        let tenant = self.tenant(owner_vid)?;
        let mut dir = self.sealed(owner_vid, label, key);
        if dir.dir.exists() {
            return Err(RelayError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("backup {label} exists"),
            )));
        }
        let sync_cursor = self.system.sync_cursor(owner_vid)?;
        let (manifest, node_time) = tenant.quiesced(|store| {
            let m = store.backup(&mut dir)?;
            Ok::<_, RelayError>((m, high_water(store)?))
        })?;
        let info = BackupInfo {
            label: label.to_string(),
            t: manifest.t,
            node_time,
            blobs: manifest.blobs.iter().map(ToString::to_string).collect(),
            sync_cursor,
        };
        let json = serde_json::to_vec(&info).map_err(|e| RelayError::Io(e.into()))?;
        dir.put("manifest", &json)?;
        Ok(info)
    }

    /// The manifest of `owner_vid`'s backup `label`.
    ///
    /// # Errors
    ///
    /// No such backup, a file that does not open under `key`, or an I/O failure.
    pub fn backup_info(
        &self,
        owner_vid: &str,
        label: &str,
        key: &BackupKey,
    ) -> Result<BackupInfo, RelayError> {
        valid_label(label)?;
        let json = self
            .sealed(owner_vid, label, key)
            .get("manifest")?
            .ok_or(RelayError::Host(HostError::NotFound))?;
        serde_json::from_slice(&json).map_err(|e| RelayError::Io(e.into()))
    }

    /// Restores `owner_vid` from its backup `label`: closes its instance, replaces its file and
    /// blobs (re-applying its erasure log, each entry checked by `verifier`), and sets its
    /// inbound sync cursor back to the backup's. No other owner's file is opened or touched.
    ///
    /// # Errors
    ///
    /// `UnknownOwner`, an owner file in use, a backup that is missing, incomplete or does not
    /// open under `key`, or a store or I/O failure. On a failure before the old file is removed,
    /// nothing changes.
    // @tg: implements:: [[openspec:relay-host#Per-owner backups are consistent]] {note: "restore one owner"}
    pub fn restore_owner(
        &self,
        owner_vid: &str,
        label: &str,
        key: &BackupKey,
        verifier: &dyn ErasureVerifier,
    ) -> Result<BackupInfo, RelayError> {
        match self.system.registration(owner_vid)? {
            Some(r) if r.offboarded_at.is_none() => {}
            _ => return Err(RelayError::UnknownOwner),
        }
        let info = self.backup_info(owner_vid, label, key)?;
        let source = self.sealed(owner_vid, label, key);
        // the backup must open before anything is removed
        source.graph()?;
        let host = self.tenants.host();
        let erasure_log = match std::fs::read(host.erasure_log_path(&StoreName::for_vid(owner_vid)))
        {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        self.tenants.close(owner_vid)?;
        self.tenants.discard(owner_vid)?;
        let restored = OwnerStore::restore(
            self.tenants.host_arc(),
            owner_vid,
            &source,
            &erasure_log,
            verifier,
        )?;
        drop(restored);
        self.system.set_sync_cursor(owner_vid, info.sync_cursor)?;
        Ok(info)
    }
}

fn valid_label(label: &str) -> Result<(), RelayError> {
    let ok = !label.is_empty()
        && label.len() <= 64
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(RelayError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a backup label is 1-64 of [A-Za-z0-9_-]",
        )))
    }
}
