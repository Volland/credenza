//! The shared storage suite against the native filesystem host (`cz-store-native`). The same
//! test list runs in headless Chromium against the OPFS host (`tests/browser.rs`).
#![cfg(not(target_family = "wasm"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[macro_use]
mod suite;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use cz_store::tiramemsu::Db;
use cz_store::{BlobEntry, BlobStore, HostError, StoreHost, StoreName, WriteLock};
use cz_store_native::NativeHost;

use suite::{Backend, Env};

/// Every file and directory under `root`, relative and slash-separated, sorted.
fn walk(root: &Path) -> Vec<String> {
    fn go(dir: &Path, root: &Path, out: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for e in entries {
            let p = e.unwrap().path();
            let rel = p
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
            if p.is_dir() {
                go(&p, root, out);
            }
        }
    }
    let mut out = Vec::new();
    go(root, root, &mut out);
    out.sort();
    out
}

struct Native;

impl Native {
    fn env_of(&self, quota: Option<u64>) -> Env {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("stores");
        let native = Arc::new(NativeHost::new(&root));
        let host: Arc<dyn StoreHost> = match quota {
            None => native,
            Some(quota) => Arc::new(QuotaHost {
                inner: native,
                quota,
            }),
        };
        Env::new(host, Box::new(move || walk(&root)), Box::new(dir))
    }
}

impl Backend for Native {
    fn env(&self) -> Env {
        self.env_of(None)
    }

    fn env_with_quota(&self, bytes: u64) -> Env {
        self.env_of(Some(bytes))
    }
}

/// The native host with a byte quota on its blob files, reported as `HostError::Full` as the
/// browser reports an exhausted origin quota.
struct QuotaHost {
    inner: Arc<NativeHost>,
    quota: u64,
}

struct QuotaBlobs {
    inner: Arc<dyn BlobStore>,
    quota: u64,
}

impl BlobStore for QuotaBlobs {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), HostError> {
        let used: u64 = self
            .inner
            .list()?
            .iter()
            .filter(|e| e.key != key)
            .map(|e| e.size)
            .sum();
        if used + bytes.len() as u64 > self.quota {
            return Err(HostError::Full);
        }
        self.inner.put(key, bytes)
    }
    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, HostError> {
        self.inner.get(key)
    }
    fn delete(&self, key: &str) -> Result<bool, HostError> {
        self.inner.delete(key)
    }
    fn list(&self) -> Result<Vec<BlobEntry>, HostError> {
        self.inner.list()
    }
}

impl StoreHost for QuotaHost {
    fn exists(&self, name: &StoreName) -> Result<bool, HostError> {
        self.inner.exists(name)
    }
    fn open_graph(&self, name: &StoreName, create: bool) -> Result<Db, HostError> {
        self.inner.open_graph(name, create)
    }
    fn lock(&self, name: &StoreName, wait: Duration) -> Result<Box<dyn WriteLock>, HostError> {
        self.inner.lock(name, wait)
    }
    fn blobs(&self, name: &StoreName) -> Result<Arc<dyn BlobStore>, HostError> {
        Ok(Arc::new(QuotaBlobs {
            inner: self.inner.blobs(name)?,
            quota: self.quota,
        }))
    }
    fn snapshot_graph(&self, name: &StoreName, db: &Db) -> Result<Vec<u8>, HostError> {
        self.inner.snapshot_graph(name, db)
    }
    fn install_graph(&self, name: &StoreName, bytes: &[u8]) -> Result<(), HostError> {
        self.inner.install_graph(name, bytes)
    }
    fn rename_store(&self, from: &StoreName, to: &StoreName) -> Result<(), HostError> {
        self.inner.rename_store(from, to)
    }
    fn remove_store(&self, name: &StoreName) -> Result<(), HostError> {
        self.inner.remove_store(name)
    }
    fn append_erasure_log(&self, name: &StoreName, entry: &[u8]) -> Result<(), HostError> {
        self.inner.append_erasure_log(name, entry)
    }
    fn read_erasure_log(&self, name: &StoreName) -> Result<Vec<u8>, HostError> {
        self.inner.read_erasure_log(name)
    }
    fn fill_random(&self, buf: &mut [u8]) -> Result<(), HostError> {
        self.inner.fill_random(buf)
    }
}

macro_rules! native_tests {
    ($($name:ident),* $(,)?) => {
        $(
            #[test]
            fn $name() {
                suite::$name(&Native);
            }
        )*
    };
}

// @tg: verifies:: [[openspec:owner-storage#Same storage behaviour on native and wasm32#Suite passes on both hosts]]
suite_tests!(native_tests);
