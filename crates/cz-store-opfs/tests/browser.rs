//! The shared storage suite against the OPFS host, in a dedicated Web Worker in headless
//! Chromium (`wasm-pack test --headless --chrome crates/cz-store-opfs`). The same test list runs
//! natively against `cz-store-native` (`tests/native.rs`).
#![cfg(all(target_family = "wasm", target_os = "unknown"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[macro_use]
mod suite;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cz_store::{HostError, OpenMode, OwnerStore, Retention, StoreError, StoreName};
use cz_store_opfs::{OpfsHost, OpfsOptions};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

use suite::{ALICE, Backend, Env};

// OPFS sync access handles exist only in a dedicated worker
wasm_bindgen_test_configure!(run_in_dedicated_worker);

const DIRECTORY: &str = ".cz-store-opfs-test";

/// Each env gets a root of its own in the one installed directory.
static NEXT_ROOT: AtomicU64 = AtomicU64::new(0);

struct Opfs {
    base: OpfsHost,
}

/// Removes an env's files when the env is dropped.
struct Cleanup(OpfsHost);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = self.0.remove_all();
    }
}

impl Opfs {
    /// The installed host with room for the largest test (about 350 blob files, a few graphs).
    async fn get() -> Opfs {
        let base = OpfsHost::install(&OpfsOptions {
            directory: DIRECTORY.to_string(),
            graph_capacity: 24,
            file_capacity: 400,
        })
        .await
        .unwrap();
        if NEXT_ROOT.load(Ordering::SeqCst) == 0 {
            // a fresh run starts from an empty directory
            base.remove_all().unwrap();
        }
        base.reserve(400, 24).await.unwrap();
        Opfs { base }
    }

    fn env_of(&self, quota: Option<u64>) -> Env {
        let n = NEXT_ROOT.fetch_add(1, Ordering::SeqCst);
        let mut host = self.base.scoped(&format!("t{n}")).unwrap();
        if let Some(q) = quota {
            host = host.with_quota(q);
        }
        let listed = host.clone();
        Env::new(
            Arc::new(host.clone()),
            Box::new(move || listed.paths().unwrap()),
            Box::new(Cleanup(host)),
        )
    }
}

impl Backend for Opfs {
    fn env(&self) -> Env {
        self.env_of(None)
    }

    fn env_with_quota(&self, bytes: u64) -> Env {
        self.env_of(Some(bytes))
    }
}

macro_rules! browser_tests {
    ($($name:ident),* $(,)?) => {
        $(
            #[wasm_bindgen_test]
            async fn $name() {
                suite::$name(&Opfs::get().await);
            }
        )*
    };
}

// @tg: verifies:: [[openspec:owner-storage#Same storage behaviour on native and wasm32#Suite passes on both hosts]]
suite_tests!(browser_tests);

// Browser-only behaviour of the host itself, beyond the shared suite.

/// The directory's `LOCK` sync access handle is exclusive: a second installation of the file pool
/// on the same directory (as a second worker or tab would make) is refused while the first holds
/// it.
// @tg: verifies:: [[openspec:owner-storage#Single writer per owner store]]
#[wasm_bindgen_test]
async fn opfs_directory_lock_refuses_a_second_context() {
    let first = Opfs::get().await;
    let env = first.env();
    let store = env.create(ALICE);
    assert_eq!(
        OwnerStore::open(env.host(), ALICE, OpenMode::Write).err(),
        Some(StoreError::StoreLocked)
    );
    // one connection per graph file: a reader beside the writer is refused, not opened on a
    // second connection the pool VFS cannot keep apart
    assert_eq!(
        OwnerStore::open(env.host(), ALICE, OpenMode::Read).err(),
        Some(StoreError::StoreLocked)
    );
    drop(store);
    OwnerStore::open(env.host(), ALICE, OpenMode::Read).unwrap();
    // another directory installs in a worker that has one already: refused, not shared
    let other = OpfsHost::install(&OpfsOptions {
        directory: ".cz-store-opfs-other".to_string(),
        ..OpfsOptions::default()
    })
    .await;
    assert!(matches!(other, Err(HostError::Io(_))), "{other:?}");
    // the LOCK handle of the installed directory cannot be acquired a second time
    let second = cz_store_opfs_lock_probe(DIRECTORY).await;
    assert_eq!(second, Err(HostError::Locked));
}

/// Acquires the sync access handle of `<dir>/files/LOCK`, as a second context would.
async fn cz_store_opfs_lock_probe(dir: &str) -> Result<(), HostError> {
    use wasm_bindgen::JsCast as _;
    use wasm_bindgen_futures::JsFuture;
    let scope: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    let mut d: web_sys::FileSystemDirectoryHandle =
        JsFuture::from(scope.navigator().storage().get_directory())
            .await
            .unwrap()
            .unchecked_into();
    for part in [dir, "files"] {
        d = JsFuture::from(d.get_directory_handle(part))
            .await
            .unwrap()
            .unchecked_into();
    }
    let f: web_sys::FileSystemFileHandle = JsFuture::from(d.get_file_handle("LOCK"))
        .await
        .unwrap()
        .unchecked_into();
    match JsFuture::from(f.create_sync_access_handle()).await {
        Ok(h) => {
            h.unchecked_into::<web_sys::FileSystemSyncAccessHandle>()
                .close();
            Ok(())
        }
        Err(e) => {
            let name = e
                .dyn_ref::<web_sys::DomException>()
                .map(|d| d.name())
                .unwrap_or_default();
            if name == "NoModificationAllowedError" {
                Err(HostError::Locked)
            } else {
                Err(HostError::Io(name))
            }
        }
    }
}

/// Blobs and the erasure log survive closing and reacquiring the file pool, which re-reads every
/// file's header from OPFS: what a worker reload does.
#[wasm_bindgen_test]
async fn opfs_files_survive_reopening_the_pool() {
    let opfs = Opfs::get().await;
    let env = opfs.env();
    let name = StoreName::for_vid(ALICE);
    let store = env.create(ALICE);
    let w = suite::record(
        &store,
        1,
        Some(b"kept across reloads"),
        Retention::Forever,
        suite::T0,
    );
    drop(store);
    // a replaced blob leaves a freed slot behind, so the reload reads both kinds of slot
    let cid = w.data_cid.unwrap();
    let blob = env.blob(ALICE, &cid).unwrap();
    env.put_blob(ALICE, &cid, &blob);
    env.host().append_erasure_log(&name, b"first ").unwrap();
    env.host().append_erasure_log(&name, b"second").unwrap();
    let before = env.paths();

    opfs.base.reopen_files().await.unwrap();

    assert_eq!(env.paths(), before);
    assert_eq!(env.blob(ALICE, &cid).unwrap(), blob);
    assert_eq!(env.host().read_erasure_log(&name).unwrap(), b"first second");
    let store = OwnerStore::open(env.host(), ALICE, OpenMode::Read).unwrap();
    assert_eq!(
        store.read_data(&w.iri).unwrap().unwrap(),
        b"kept across reloads"
    );
}
