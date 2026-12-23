//! Browser host for `cz-store` (design D6, `owner-storage` "Same storage behaviour on native and
//! wasm32"): owner graph files, blob directories and erasure logs in the Origin Private File
//! System, for `wasm32-unknown-unknown` in a dedicated Web Worker.
//!
//! - Graph files are tiramemsu files opened through tm-wasm's OPFS sync-access-handle pool VFS
//!   (SQLite compiled to WebAssembly), with a rollback journal: neither WASM VFS has the shared
//!   memory WAL needs, and the file format is the same, so a backup moves between hosts.
//! - Blobs and erasure logs live in a pool of OPFS files held open through
//!   `FileSystemSyncAccessHandle`s; each file's header names its path, so the pool is a
//!   directory tree that survives reloads.
//! - Every handle is exclusive. The directory's `LOCK` handle is the single-writer lock against
//!   other workers and tabs; within the worker the host admits one writer per owner store.
//! - An exhausted origin quota (`QuotaExceededError`), an exhausted pool and a configured byte
//!   quota ([`OpfsHost::with_quota`]) are all [`cz_store::HostError::Full`], which `cz-store`
//!   reports as `StorageFull` with nothing committed.
//!
//! On every other target the crate is empty; its storage suite (`tests/suite`) runs there
//! against `cz-store-native`, and in headless Chromium against this host, with the same test
//! list.
#![forbid(unsafe_code)]

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
mod host;
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
mod pool;

#[cfg(all(target_family = "wasm", target_os = "unknown"))]
pub use host::{OpfsHost, OpfsOptions};
