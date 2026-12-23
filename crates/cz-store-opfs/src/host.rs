//! [`OpfsHost`]: the [`StoreHost`] of `cz-store` in a dedicated Web Worker.

use std::cell::RefCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use cz_store::tiramemsu::{Db, OpenOptions};
use cz_store::{BlobEntry, BlobStore, HostError, StoreHost, StoreName, WriteLock};
use sqlite_wasm_rs::WasmOsCallback;
use sqlite_wasm_vfs::sahpool::{self, OpfsSAHError, OpfsSAHPoolCfg, OpfsSAHPoolUtil};
use tm_core::{Capabilities, Executor, Host, HostOptions, HostRegistry, Interrupt, SqlValue};
use tm_wasm::{Journal, Storage, WasmClock, WasmHost};

use crate::pool::{FilePool, js_err};

/// The SQLite VFS name `tm_wasm::install_opfs` registers its sync-access-handle pool under. The
/// host takes a management handle on the same pool by installing under this name again, which
/// returns the registered pool. Were the name to change upstream, that second install would try
/// to acquire the pool's files a second time and fail with `Locked`, not share them silently.
const TM_WASM_OPFS_VFS: &str = "tiramemsu-opfs";

/// Options of [`OpfsHost::install`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpfsOptions {
    /// The OPFS directory holding every owner store of this host (default `.credenza`). Graph
    /// files live in its `graphs` pool, blobs and erasure logs in its `files` pool.
    pub directory: String,
    /// Free graph slots to hold: each open owner store needs one for its file and one for its
    /// rollback journal while a transaction runs (default 16).
    pub graph_capacity: u32,
    /// Free blob and erasure-log slots to hold: one per blob file (default 256).
    pub file_capacity: u32,
}

impl Default for OpfsOptions {
    fn default() -> Self {
        OpfsOptions {
            directory: ".credenza".to_string(),
            graph_capacity: 16,
            file_capacity: 256,
        }
    }
}

struct State {
    directory: String,
    /// `None` only after a failed [`OpfsHost::reopen_files`].
    files: Option<FilePool>,
    graphs: OpfsSAHPoolUtil,
    sqlite: GuardedHost,
    locks: HashSet<String>,
}

impl State {
    fn files(&self) -> Result<&FilePool, HostError> {
        self.files.as_ref().ok_or_else(files_closed)
    }

    fn files_mut(&mut self) -> Result<&mut FilePool, HostError> {
        self.files.as_mut().ok_or_else(files_closed)
    }
}

fn files_closed() -> HostError {
    HostError::Io("the OPFS file pool is closed: call OpfsHost::reopen_files".into())
}

thread_local! {
    // One installation per worker: tm-wasm keeps a single OPFS VFS per worker as well.
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn with_state<R>(f: impl FnOnce(&mut State) -> Result<R, HostError>) -> Result<R, HostError> {
    STATE.with(|s| match s.borrow_mut().as_mut() {
        Some(state) => f(state),
        None => Err(HostError::Io(
            "the OPFS host is not installed: call OpfsHost::install in the worker first".into(),
        )),
    })
}

fn sah_err(e: OpfsSAHError) -> HostError {
    match &e {
        OpfsSAHError::Write(js) | OpfsSAHError::Truncate(js) | OpfsSAHError::Flush(js) => {
            js_err(js)
        }
        OpfsSAHError::CreateSyncAccessHandle(js) => js_err(js),
        OpfsSAHError::Generic(msg) if msg.contains("No files available") => HostError::Full,
        _ => HostError::Io(e.to_string()),
    }
}

/// Owner stores in the Origin Private File System, for `cz-store` on `wasm32-unknown-unknown`.
///
/// Layout under the root of this host, every store named by its 64-hex [`StoreName`]:
///
/// ```text
/// graphs/<name>          tiramemsu file, through tm-wasm's OPFS VFS (rollback journal beside it)
/// blobs/<name>/<cid>     encrypted blob files, in the file pool
/// erasure-logs/<name>    the erasure log, in the file pool, never part of a backup
/// ```
///
/// Every file is held open through an exclusive `FileSystemSyncAccessHandle`, acquired when the
/// host is installed, so all calls are synchronous. The directory's `LOCK` handle is the
/// cross-context single-writer lock: a second worker or tab installing a host on the same
/// directory gets [`HostError::Locked`]. Within the worker, [`StoreHost::lock`] admits one writer
/// per owner store and refuses a second at once (nothing could release the lock while a
/// single-threaded worker waits).
///
/// A host is a cheap handle (a root and an optional quota); [`OpfsHost::scoped`] gives another
/// root in the same directory.
// @tg: implements:: [[openspec:owner-storage#Same storage behaviour on native and wasm32]]
#[derive(Clone, Debug)]
pub struct OpfsHost {
    root: String,
    quota: Option<u64>,
}

impl OpfsHost {
    /// Installs the host in this dedicated Web Worker: takes the directory's lock, installs
    /// tm-wasm's OPFS VFS for the graph files and opens the file pool. A second call with the
    /// same directory returns another handle on the same installation.
    ///
    /// # Errors
    ///
    /// [`HostError::Locked`] when another context holds the directory, [`HostError::Io`]
    /// outside a dedicated worker, without OPFS, or when the worker already installed another
    /// directory.
    pub async fn install(opts: &OpfsOptions) -> Result<OpfsHost, HostError> {
        let installed = STATE.with(|s| s.borrow().as_ref().map(|st| st.directory.clone()));
        if let Some(dir) = installed {
            if dir == opts.directory {
                return Ok(OpfsHost {
                    root: String::new(),
                    quota: None,
                });
            }
            return Err(HostError::Io(format!(
                "this worker already installed the OPFS host on {dir}"
            )));
        }
        // the file pool takes the directory lock first: a second context stops here
        let files =
            FilePool::open(&format!("{}/files", opts.directory), opts.file_capacity).await?;
        let graph_dir = format!("{}/graphs", opts.directory);
        tm_wasm::install_opfs(&tm_wasm::OpfsOptions {
            directory: graph_dir.clone(),
            capacity: opts.graph_capacity,
            clear_on_init: false,
        })
        .await
        .map_err(|e| HostError::Io(e.to_string()))?;
        let graphs = sahpool::install::<WasmOsCallback>(
            &OpfsSAHPoolCfg {
                vfs_name: TM_WASM_OPFS_VFS.to_string(),
                directory: graph_dir,
                clear_on_init: false,
                initial_capacity: opts.graph_capacity,
            },
            false,
        )
        .await
        .map_err(sah_err)?;
        graphs
            .reserve_minimum_capacity(graphs.count().saturating_add(opts.graph_capacity))
            .await
            .map_err(sah_err)?;
        STATE.with(|s| {
            *s.borrow_mut() = Some(State {
                directory: opts.directory.clone(),
                files: Some(files),
                graphs,
                sqlite: GuardedHost {
                    inner: WasmHost::new(Storage::Opfs, Journal::Rollback),
                },
                locks: HashSet::new(),
            });
        });
        Ok(OpfsHost {
            root: String::new(),
            quota: None,
        })
    }

    /// A handle on the same installation whose stores live under `root` (ASCII letters, digits,
    /// `-` and `_`; empty for the directory itself).
    ///
    /// # Errors
    ///
    /// [`HostError::Io`] for any other character.
    pub fn scoped(&self, root: &str) -> Result<OpfsHost, HostError> {
        if !root
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(HostError::Io(format!("invalid OPFS host root {root:?}")));
        }
        Ok(OpfsHost {
            root: root.to_string(),
            quota: self.quota,
        })
    }

    /// This handle with a byte quota on its blob and erasure-log files: a write past it fails
    /// with [`HostError::Full`], as one past the origin's quota does.
    pub fn with_quota(mut self, bytes: u64) -> OpfsHost {
        self.quota = Some(bytes);
        self
    }

    /// Grows the pools until they hold at least `files` free file slots and `graphs` free graph
    /// slots. Call it between operations (while it runs, the host's other calls fail); an
    /// operation that finds no free slot fails with [`HostError::Full`].
    ///
    /// # Errors
    ///
    /// An OPFS failure, or the host is not installed.
    pub async fn reserve(&self, files: u32, graphs: u32) -> Result<(), HostError> {
        // the pools live in a thread-local and their growth awaits: take them out meanwhile
        let state = STATE.with(|s| s.borrow_mut().take());
        let Some(mut state) = state else {
            return with_state(|_| Ok(()));
        };
        let grown = async {
            state.files_mut()?.reserve(files).await?;
            let used = state.graphs.count();
            state
                .graphs
                .reserve_minimum_capacity(used.saturating_add(graphs))
                .await
                .map_err(sah_err)
        }
        .await;
        STATE.with(|s| *s.borrow_mut() = Some(state));
        grown
    }

    /// Closes the blob and erasure-log files and acquires them again, re-reading every file's
    /// header from OPFS: what reloading the worker does to them. The file pool's handles, the
    /// directory's `LOCK` included, are released in between; graph files stay open.
    ///
    /// # Errors
    ///
    /// An OPFS failure (the files are then closed until a later call succeeds), or the host is
    /// not installed.
    pub async fn reopen_files(&self) -> Result<(), HostError> {
        let state = STATE.with(|s| s.borrow_mut().take());
        let Some(mut state) = state else {
            return with_state(|_| Ok(()));
        };
        let capacity = state
            .files
            .take()
            .map_or(0, |f| u32::try_from(f.free_slots()).unwrap_or(u32::MAX));
        let reopened = FilePool::open(&format!("{}/files", state.directory), capacity).await;
        let result = reopened.map(|files| {
            state.files = Some(files);
        });
        STATE.with(|s| *s.borrow_mut() = Some(state));
        result
    }

    /// The number of free blob and erasure-log slots.
    ///
    /// # Errors
    ///
    /// The host is not installed.
    pub fn free_file_slots(&self) -> Result<usize, HostError> {
        with_state(|s| Ok(s.files()?.free_slots()))
    }

    /// Every file of this host's root, relative to it (`graphs/<name>`, `blobs/<name>/<cid>`,
    /// `erasure-logs/<name>`), sorted.
    ///
    /// # Errors
    ///
    /// The host is not installed.
    pub fn paths(&self) -> Result<Vec<String>, HostError> {
        let base = self.base();
        with_state(|s| {
            let mut out: Vec<String> = s
                .graphs
                .list()
                .into_iter()
                .chain(s.files()?.list(&base)?.into_iter().map(|(p, _)| p))
                .filter_map(|p| p.strip_prefix(&base).map(str::to_string))
                .collect();
            out.sort();
            Ok(out)
        })
    }

    /// Removes every store of this host's root. Every store must be closed.
    ///
    /// # Errors
    ///
    /// An OPFS failure, or the host is not installed.
    pub fn remove_all(&self) -> Result<(), HostError> {
        let base = self.base();
        with_state(|s| {
            for p in s.graphs.list() {
                if p.starts_with(&base) {
                    s.graphs.delete_db(&p).map_err(sah_err)?;
                }
            }
            s.files_mut()?.remove_prefix(&base)
        })
    }

    /// `/<root>/`, the prefix of every path of this host.
    fn base(&self) -> String {
        if self.root.is_empty() {
            "/".to_string()
        } else {
            format!("/{}/", self.root)
        }
    }

    fn graph_path(&self, name: &StoreName) -> String {
        format!("{}graphs/{}", self.base(), name.as_hex())
    }

    fn blob_prefix(&self, name: &StoreName) -> String {
        format!("{}blobs/{}/", self.base(), name.as_hex())
    }

    fn erasure_log_path(&self, name: &StoreName) -> String {
        format!("{}erasure-logs/{}", self.base(), name.as_hex())
    }

    fn check_quota(&self, state: &State, adding: usize, replacing: &str) -> Result<(), HostError> {
        let Some(quota) = self.quota else {
            return Ok(());
        };
        let used = state.files()?.usage(&self.base())?;
        let old = state.files()?.size(replacing)?.unwrap_or(0);
        if used.saturating_sub(old).saturating_add(adding as u64) > quota {
            return Err(HostError::Full);
        }
        Ok(())
    }
}

/// The message of a second connection to an open graph file, mapped to [`HostError::Locked`].
const ALREADY_OPEN: &str = "graph file already open in this worker";

thread_local! {
    static OPEN_GRAPHS: RefCell<HashSet<PathBuf>> = RefCell::new(HashSet::new());
}

/// tm-wasm's host, admitting one connection per graph file. The OPFS pool VFS keeps one handle
/// per file and does no locking between connections (closing a second connection to a file
/// aborts the worker), so a second store on an open file is refused, and the writer's connection
/// serves every read of its store.
#[derive(Clone)]
struct GuardedHost {
    inner: WasmHost,
}

impl Host for GuardedHost {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn open_writer(&self, path: &Path, opts: &HostOptions) -> tm_core::Result<Box<dyn Executor>> {
        let fresh = OPEN_GRAPHS.with(|o| o.borrow_mut().insert(path.to_path_buf()));
        if !fresh {
            return Err(tm_core::Error::custom(format!(
                "{ALREADY_OPEN}: {}",
                path.display()
            )));
        }
        match self.inner.open_writer(path, opts) {
            Ok(inner) => Ok(Box::new(GuardedExec {
                inner,
                path: path.to_path_buf(),
            })),
            Err(e) => {
                release_graph(path);
                Err(e)
            }
        }
    }

    fn open_reader(&self, path: &Path, opts: &HostOptions) -> tm_core::Result<Box<dyn Executor>> {
        self.inner.open_reader(path, opts)
    }
}

fn release_graph(path: &Path) {
    let _ = OPEN_GRAPHS.try_with(|o| {
        if let Ok(mut o) = o.try_borrow_mut() {
            o.remove(path);
        }
    });
}

/// A connection of [`GuardedHost`]; its file is free again once it is dropped.
struct GuardedExec {
    inner: Box<dyn Executor>,
    path: PathBuf,
}

impl Drop for GuardedExec {
    fn drop(&mut self) {
        release_graph(&self.path);
    }
}

impl Executor for GuardedExec {
    fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
    }

    fn execute(&mut self, sql: &str, params: &[SqlValue]) -> tm_core::Result<usize> {
        self.inner.execute(sql, params)
    }

    fn query(
        &mut self,
        sql: &str,
        params: &[SqlValue],
        row: &mut dyn FnMut(&[SqlValue]) -> tm_core::Result<()>,
    ) -> tm_core::Result<()> {
        self.inner.query(sql, params, row)
    }

    fn execute_batch(&mut self, sql: &str) -> tm_core::Result<()> {
        self.inner.execute_batch(sql)
    }

    fn begin_immediate(&mut self) -> tm_core::Result<()> {
        self.inner.begin_immediate()
    }

    fn begin_read(&mut self) -> tm_core::Result<()> {
        self.inner.begin_read()
    }

    fn commit(&mut self) -> tm_core::Result<()> {
        self.inner.commit()
    }

    fn rollback(&mut self) -> tm_core::Result<()> {
        self.inner.rollback()
    }

    fn savepoint(&mut self, name: &str) -> tm_core::Result<()> {
        self.inner.savepoint(name)
    }

    fn rollback_to(&mut self, name: &str) -> tm_core::Result<()> {
        self.inner.rollback_to(name)
    }

    fn release(&mut self, name: &str) -> tm_core::Result<()> {
        self.inner.release(name)
    }

    fn set_interrupt(&mut self, interrupt: Option<Interrupt>) {
        self.inner.set_interrupt(interrupt);
    }

    fn registry(&mut self) -> Option<&mut dyn HostRegistry> {
        self.inner.registry()
    }
}

fn journal(path: &str) -> String {
    format!("{path}-journal")
}

/// The writer lock of one owner store in this worker, released on drop.
struct OpfsLock {
    key: String,
}

impl WriteLock for OpfsLock {}

impl Drop for OpfsLock {
    fn drop(&mut self) {
        let _ = STATE.try_with(|s| {
            if let Ok(mut s) = s.try_borrow_mut()
                && let Some(state) = s.as_mut()
            {
                state.locks.remove(&self.key);
            }
        });
    }
}

impl StoreHost for OpfsHost {
    fn exists(&self, name: &StoreName) -> Result<bool, HostError> {
        let path = self.graph_path(name);
        with_state(|s| s.graphs.exists(&path).map_err(sah_err))
    }

    fn open_graph(&self, name: &StoreName, create: bool) -> Result<Db, HostError> {
        let path = self.graph_path(name);
        let sqlite = with_state(|s| {
            if !create && !s.graphs.exists(&path).map_err(sah_err)? {
                return Err(HostError::NotFound);
            }
            Ok(s.sqlite.clone())
        })?;
        let opts = OpenOptions {
            // Date.now(): std's clocks are unavailable on wasm32
            clock: Arc::new(WasmClock),
            ..OpenOptions::default()
        };
        Db::open_with_host(sqlite, &path, opts).map_err(|e| {
            let msg = e.to_string();
            if msg.contains(ALREADY_OPEN) {
                HostError::Locked
            } else {
                HostError::Io(msg)
            }
        })
    }

    // @tg: implements:: [[openspec:owner-storage#Single writer per owner store]]
    fn lock(&self, name: &StoreName, _wait: Duration) -> Result<Box<dyn WriteLock>, HostError> {
        let key = format!("{}{}", self.base(), name.as_hex());
        with_state(|s| {
            if s.locks.insert(key.clone()) {
                Ok(Box::new(OpfsLock { key }) as Box<dyn WriteLock>)
            } else {
                Err(HostError::Locked)
            }
        })
    }

    fn blobs(&self, name: &StoreName) -> Result<Arc<dyn BlobStore>, HostError> {
        with_state(|_| Ok(()))?;
        Ok(Arc::new(OpfsBlobs {
            host: self.clone(),
            prefix: self.blob_prefix(name),
        }))
    }

    fn snapshot_graph(&self, name: &StoreName, db: &Db) -> Result<Vec<u8>, HostError> {
        // a rollback-journal file holds exactly its committed state between transactions; the
        // caller excludes writers, and the checkpoint is a no-op outside WAL mode
        db.sync().map_err(|e| HostError::Io(e.to_string()))?;
        let path = self.graph_path(name);
        with_state(|s| s.graphs.export_db(&path).map_err(sah_err))
    }

    fn install_graph(&self, name: &StoreName, bytes: &[u8]) -> Result<(), HostError> {
        let path = self.graph_path(name);
        with_state(|s| {
            if s.graphs.exists(&path).map_err(sah_err)? {
                return Err(HostError::AlreadyExists);
            }
            s.graphs.delete_db(&journal(&path)).map_err(sah_err)?;
            // a WAL-mode file (as native hosts write) is switched to a rollback journal
            s.graphs.import_db(&path, bytes).map_err(sah_err)
        })
    }

    fn rename_store(&self, from: &StoreName, to: &StoreName) -> Result<(), HostError> {
        let (gfrom, gto) = (self.graph_path(from), self.graph_path(to));
        let (bfrom, bto) = (self.blob_prefix(from), self.blob_prefix(to));
        let (lfrom, lto) = (self.erasure_log_path(from), self.erasure_log_path(to));
        with_state(|s| {
            if s.graphs.exists(&gto).map_err(sah_err)? {
                return Err(HostError::AlreadyExists);
            }
            s.files_mut()?.remove_prefix(&bto)?;
            s.files_mut()?.delete(&lto)?;
            s.files_mut()?.rename_prefix(&bfrom, &bto)?;
            s.files_mut()?.rename_prefix(&lfrom, &lto)?;
            // the VFS has no rename: copy the closed file (and a hot journal, if any), then
            // delete the source; the main file goes in last, so the store exists only once whole
            s.graphs.delete_db(&journal(&gto)).map_err(sah_err)?;
            if s.graphs.exists(&journal(&gfrom)).map_err(sah_err)? {
                let j = s.graphs.export_db(&journal(&gfrom)).map_err(sah_err)?;
                s.graphs
                    .import_db_unchecked(&journal(&gto), &j)
                    .map_err(sah_err)?;
            }
            let bytes = s.graphs.export_db(&gfrom).map_err(sah_err)?;
            s.graphs
                .import_db_unchecked(&gto, &bytes)
                .map_err(sah_err)?;
            s.graphs.delete_db(&gfrom).map_err(sah_err)?;
            s.graphs.delete_db(&journal(&gfrom)).map_err(sah_err)?;
            Ok(())
        })
    }

    fn remove_store(&self, name: &StoreName) -> Result<(), HostError> {
        let graph = self.graph_path(name);
        let (blobs, log) = (self.blob_prefix(name), self.erasure_log_path(name));
        with_state(|s| {
            s.graphs.delete_db(&graph).map_err(sah_err)?;
            s.graphs.delete_db(&journal(&graph)).map_err(sah_err)?;
            s.files_mut()?.remove_prefix(&blobs)?;
            s.files_mut()?.delete(&log)?;
            Ok(())
        })
    }

    fn append_erasure_log(&self, name: &StoreName, entry: &[u8]) -> Result<(), HostError> {
        let path = self.erasure_log_path(name);
        with_state(|s| {
            self.check_quota(s, entry.len(), "")?;
            s.files_mut()?.append(&path, entry)
        })
    }

    fn read_erasure_log(&self, name: &StoreName) -> Result<Vec<u8>, HostError> {
        let path = self.erasure_log_path(name);
        with_state(|s| Ok(s.files()?.get(&path)?.unwrap_or_default()))
    }

    fn fill_random(&self, buf: &mut [u8]) -> Result<(), HostError> {
        getrandom::fill(buf).map_err(|e| HostError::Io(e.to_string()))
    }
}

/// The blob directory of one owner store in the file pool.
struct OpfsBlobs {
    host: OpfsHost,
    /// `/<root>/blobs/<name>/`
    prefix: String,
}

impl OpfsBlobs {
    fn path(&self, key: &str) -> Result<String, HostError> {
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(HostError::Io(format!("invalid blob key {key:?}")));
        }
        Ok(format!("{}{key}", self.prefix))
    }
}

impl BlobStore for OpfsBlobs {
    fn put(&self, key: &str, bytes: &[u8]) -> Result<(), HostError> {
        let path = self.path(key)?;
        with_state(|s| {
            self.host.check_quota(s, bytes.len(), &path)?;
            s.files_mut()?.put(&path, bytes)
        })
    }

    fn get(&self, key: &str) -> Result<Option<Vec<u8>>, HostError> {
        let path = self.path(key)?;
        with_state(|s| s.files()?.get(&path))
    }

    fn delete(&self, key: &str) -> Result<bool, HostError> {
        let path = self.path(key)?;
        with_state(|s| s.files_mut()?.delete(&path))
    }

    fn list(&self) -> Result<Vec<BlobEntry>, HostError> {
        with_state(|s| {
            Ok(s.files()?
                .list(&self.prefix)?
                .into_iter()
                .filter_map(|(p, size)| {
                    p.strip_prefix(&self.prefix)
                        .filter(|k| !k.contains('/'))
                        .map(|k| BlobEntry {
                            key: k.to_string(),
                            size,
                        })
                })
                .collect())
        })
    }
}
