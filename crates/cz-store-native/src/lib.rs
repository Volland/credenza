//! Filesystem host for `cz-store` (design D6): owner graph files, blob directories, erasure logs
//! and the single-writer lock (`flock`, through the standard library's `File::try_lock`).
//!
//! Layout under the root directory, every name the 64-hex [`StoreName`]:
//!
//! ```text
//! graphs/<name>          tiramemsu file (with SQLite's -wal and -shm beside it)
//! blobs/<name>/<cid>     encrypted blob files
//! locks/<name>           flock target of the single writer
//! erasure-logs/<name>    the erasure log, never part of a backup
//! ```
#![forbid(unsafe_code)]

use std::fs::{self, File, OpenOptions as FsOpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cz_store::tiramemsu::{Backend, Db, OpenOptions};
use cz_store::{
    BackupManifest, BackupSink, BackupSource, BlobEntry, BlobStore, Cid, HostError, StoreHost,
    StoreName, WriteLock,
};

const TMP_SUFFIX: &str = ".tmp";

fn io(e: std::io::Error) -> HostError {
    match e.kind() {
        ErrorKind::NotFound => HostError::NotFound,
        ErrorKind::AlreadyExists => HostError::AlreadyExists,
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => HostError::Full,
        _ => HostError::Io(e.to_string()),
    }
}

/// Writes `bytes` to `path` atomically and durably: a temporary file, `fsync`, rename, and an
/// `fsync` of the directory.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), HostError> {
    let dir = path
        .parent()
        .ok_or_else(|| HostError::Io("path without parent".into()))?;
    let mut tmp_name = path
        .file_name()
        .ok_or_else(|| HostError::Io("path without file name".into()))?
        .to_os_string();
    tmp_name.push(TMP_SUFFIX);
    let tmp = dir.join(tmp_name);
    let written = (|| {
        let mut f = File::create(&tmp).map_err(io)?;
        f.write_all(bytes).map_err(io)?;
        f.sync_all().map_err(io)?;
        fs::rename(&tmp, path).map_err(io)?;
        sync_dir(dir)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

fn sync_dir(dir: &Path) -> Result<(), HostError> {
    File::open(dir).and_then(|d| d.sync_all()).map_err(io)
}

/// Owner stores in a directory of the local filesystem.
#[derive(Debug, Clone)]
pub struct NativeHost {
    root: PathBuf,
}

impl NativeHost {
    /// A host rooted at `root` (created on first use).
    pub fn new(root: impl Into<PathBuf>) -> NativeHost {
        NativeHost { root: root.into() }
    }

    /// The root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The graph file of `name`.
    pub fn graph_path(&self, name: &StoreName) -> PathBuf {
        self.root.join("graphs").join(name.as_hex())
    }

    /// The blob directory of `name`.
    pub fn blob_dir(&self, name: &StoreName) -> PathBuf {
        self.root.join("blobs").join(name.as_hex())
    }

    /// The lock file of `name`.
    pub fn lock_path(&self, name: &StoreName) -> PathBuf {
        self.root.join("locks").join(name.as_hex())
    }

    /// The erasure log of `name`.
    pub fn erasure_log_path(&self, name: &StoreName) -> PathBuf {
        self.root.join("erasure-logs").join(name.as_hex())
    }

    fn graph_sidecars(&self, name: &StoreName) -> [PathBuf; 3] {
        let g = self.graph_path(name);
        let with = |ext: &str| {
            let mut s = g.clone().into_os_string();
            s.push(ext);
            PathBuf::from(s)
        };
        [g.clone(), with("-wal"), with("-shm")]
    }
}

struct FlockGuard {
    _file: File,
}

impl WriteLock for FlockGuard {}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        let _ = self._file.unlock();
    }
}

impl StoreHost for NativeHost {
    fn exists(&self, name: &StoreName) -> Result<bool, HostError> {
        match fs::metadata(self.graph_path(name)) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io(e)),
        }
    }

    fn open_graph(&self, name: &StoreName, create: bool) -> Result<Db, HostError> {
        let path = self.graph_path(name);
        if !path.exists() {
            if !create {
                return Err(HostError::NotFound);
            }
            fs::create_dir_all(self.root.join("graphs")).map_err(io)?;
            fs::create_dir_all(self.blob_dir(name)).map_err(io)?;
            return Db::create(&path, Backend::Sqlite, OpenOptions::default())
                .map_err(|e| HostError::Io(e.to_string()));
        }
        fs::create_dir_all(self.blob_dir(name)).map_err(io)?;
        Db::open(&path, OpenOptions::default()).map_err(|e| HostError::Io(e.to_string()))
    }

    // @tg: implements:: [[openspec:owner-storage#Single writer per owner store]]
    fn lock(&self, name: &StoreName, wait: Duration) -> Result<Box<dyn WriteLock>, HostError> {
        let path = self.lock_path(name);
        fs::create_dir_all(self.root.join("locks")).map_err(io)?;
        let file = FsOpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&path)
            .map_err(io)?;
        let start = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Box::new(FlockGuard { _file: file })),
                Err(fs::TryLockError::WouldBlock) => {
                    if start.elapsed() >= wait {
                        return Err(HostError::Locked);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(fs::TryLockError::Error(e)) => return Err(io(e)),
            }
        }
    }

    fn blobs(&self, name: &StoreName) -> Result<Arc<dyn BlobStore>, HostError> {
        let dir = self.blob_dir(name);
        fs::create_dir_all(&dir).map_err(io)?;
        Ok(Arc::new(DirBlobs { dir }))
    }

    fn snapshot_graph(&self, name: &StoreName, db: &Db) -> Result<Vec<u8>, HostError> {
        // a full WAL checkpoint makes the main file hold every committed transaction; writers are
        // excluded by the caller, so the file is a consistent copy until the call returns
        db.sync().map_err(|e| HostError::Io(e.to_string()))?;
        fs::read(self.graph_path(name)).map_err(io)
    }

    fn install_graph(&self, name: &StoreName, bytes: &[u8]) -> Result<(), HostError> {
        if self.exists(name)? {
            return Err(HostError::AlreadyExists);
        }
        fs::create_dir_all(self.root.join("graphs")).map_err(io)?;
        for p in self.graph_sidecars(name).iter().skip(1) {
            let _ = fs::remove_file(p);
        }
        write_atomic(&self.graph_path(name), bytes)?;
        fs::create_dir_all(self.blob_dir(name)).map_err(io)
    }

    fn rename_store(&self, from: &StoreName, to: &StoreName) -> Result<(), HostError> {
        if self.exists(to)? {
            return Err(HostError::AlreadyExists);
        }
        if self.blob_dir(to).exists() {
            fs::remove_dir_all(self.blob_dir(to)).map_err(io)?;
        }
        let _ = fs::remove_file(self.erasure_log_path(to));
        fs::rename(self.blob_dir(from), self.blob_dir(to)).map_err(io)?;
        if self.erasure_log_path(from).exists() {
            fs::create_dir_all(self.root.join("erasure-logs")).map_err(io)?;
            fs::rename(self.erasure_log_path(from), self.erasure_log_path(to)).map_err(io)?;
        }
        let src = self.graph_sidecars(from);
        let dst = self.graph_sidecars(to);
        // sidecars first, the main file last: the store exists only once it is complete
        for (s, d) in src.iter().zip(dst.iter()).skip(1) {
            if s.exists() {
                fs::rename(s, d).map_err(io)?;
            }
        }
        if let (Some(s), Some(d)) = (src.first(), dst.first()) {
            fs::rename(s, d).map_err(io)?;
        }
        sync_dir(&self.root.join("graphs"))
    }

    fn remove_store(&self, name: &StoreName) -> Result<(), HostError> {
        for p in self.graph_sidecars(name) {
            match fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(io(e)),
            }
        }
        match fs::remove_dir_all(self.blob_dir(name)) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(io(e)),
        }
        match fs::remove_file(self.erasure_log_path(name)) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io(e)),
        }
    }

    fn append_erasure_log(&self, name: &StoreName, entry: &[u8]) -> Result<(), HostError> {
        let dir = self.root.join("erasure-logs");
        fs::create_dir_all(&dir).map_err(io)?;
        let mut f = FsOpenOptions::new()
            .create(true)
            .append(true)
            .open(self.erasure_log_path(name))
            .map_err(io)?;
        f.write_all(entry).map_err(io)?;
        f.sync_all().map_err(io)?;
        sync_dir(&dir)
    }

    fn read_erasure_log(&self, name: &StoreName) -> Result<Vec<u8>, HostError> {
        match fs::read(self.erasure_log_path(name)) {
            Ok(b) => Ok(b),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(io(e)),
        }
    }

    fn fill_random(&self, buf: &mut [u8]) -> Result<(), HostError> {
        getrandom::fill(buf).map_err(|e| HostError::Io(e.to_string()))
    }
}

/// A blob directory: one file per CID.
#[derive(Debug)]
pub struct DirBlobs {
    dir: PathBuf,
}

impl DirBlobs {
    fn path(&self, key: &str) -> Result<PathBuf, HostError> {
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(HostError::Io(format!("invalid blob key {key:?}")));
        }
        Ok(self.dir.join(key))
    }
}

impl BlobStore for DirBlobs {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), HostError> {
        write_atomic(&self.path(key)?, bytes)
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, HostError> {
        let mut f = match File::open(self.path(key)?) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io(e)),
        };
        let mut out = Vec::new();
        f.read_to_end(&mut out).map_err(io)?;
        Ok(Some(out))
    }

    fn delete(&self, key: &str) -> Result<bool, HostError> {
        match fs::remove_file(self.path(key)?) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(io(e)),
        }
    }

    fn list(&self) -> Result<Vec<BlobEntry>, HostError> {
        let mut out = Vec::new();
        let entries = match fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(io(e)),
        };
        for entry in entries {
            let entry = entry.map_err(io)?;
            let Ok(key) = entry.file_name().into_string() else {
                continue;
            };
            if key.ends_with(TMP_SUFFIX) {
                // a put interrupted before its rename: never referenced
                let _ = fs::remove_file(entry.path());
                continue;
            }
            let size = entry.metadata().map_err(io)?.len();
            out.push(BlobEntry { key, size });
        }
        out.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(out)
    }
}

/// A backup in a directory: `graph`, `blobs/<cid>` and `manifest` (the transaction number and
/// the CIDs, one per line).
#[derive(Debug, Clone)]
pub struct DirBackup {
    dir: PathBuf,
}

impl DirBackup {
    /// A backup directory at `dir` (created on first write).
    pub fn new(dir: impl Into<PathBuf>) -> DirBackup {
        DirBackup { dir: dir.into() }
    }

    /// The directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn blob_path(&self, cid: &Cid) -> PathBuf {
        self.dir.join("blobs").join(cid.to_string())
    }
}

impl BackupSink for DirBackup {
    fn put_graph(&mut self, bytes: &[u8]) -> Result<(), HostError> {
        fs::create_dir_all(self.dir.join("blobs")).map_err(io)?;
        write_atomic(&self.dir.join("graph"), bytes)
    }

    fn put_blob(&mut self, cid: &Cid, bytes: &[u8]) -> Result<(), HostError> {
        write_atomic(&self.blob_path(cid), bytes)
    }

    fn finish(&mut self, manifest: &BackupManifest) -> Result<(), HostError> {
        let mut s = format!("t {}\n", manifest.t);
        for c in &manifest.blobs {
            s.push_str(&c.to_string());
            s.push('\n');
        }
        write_atomic(&self.dir.join("manifest"), s.as_bytes())
    }
}

impl BackupSource for DirBackup {
    fn graph(&self) -> Result<Vec<u8>, HostError> {
        fs::read(self.dir.join("graph")).map_err(io)
    }

    fn blob_cids(&self) -> Result<Vec<Cid>, HostError> {
        let mut out = Vec::new();
        let entries = match fs::read_dir(self.dir.join("blobs")) {
            Ok(e) => e,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(out),
            Err(e) => return Err(io(e)),
        };
        for entry in entries {
            let entry = entry.map_err(io)?;
            if let Some(c) = entry.file_name().to_str().and_then(|s| Cid::parse(s).ok()) {
                out.push(c);
            }
        }
        out.sort();
        Ok(out)
    }

    fn blob(&self, cid: &Cid) -> Result<Option<Vec<u8>>, HostError> {
        match fs::read(self.blob_path(cid)) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(e)),
        }
    }
}
