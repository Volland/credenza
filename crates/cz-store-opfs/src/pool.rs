//! A pool of OPFS files held open through `FileSystemSyncAccessHandle`s, holding the blob
//! directories and erasure logs of the owner stores.
//!
//! OPFS creates files and acquires access handles only asynchronously, while [`cz_store`] calls
//! its host synchronously. The pool therefore acquires its handles up front (and again in
//! [`FilePool::reserve`]); after that every operation is a synchronous read, write, truncate or
//! flush on a handle it already holds. Each slot file starts with a header naming the virtual
//! path it holds (`/<root>/blobs/<store>/<cid>`), so the pool is a directory tree in OPFS that
//! survives reloads. A slot whose header is empty is free.
//!
//! The pool directory also holds `LOCK`, acquired first and held for the life of the pool. A
//! sync access handle is exclusive, so a second worker, tab or host opening the same directory
//! fails with [`HostError::Locked`] instead of writing beside the first.

use std::collections::HashMap;

use cz_store::HostError;
use wasm_bindgen::{JsCast as _, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    DomException, FileSystemDirectoryHandle, FileSystemFileHandle, FileSystemGetDirectoryOptions,
    FileSystemGetFileOptions, FileSystemReadWriteOptions, FileSystemSyncAccessHandle,
    WorkerGlobalScope,
};

/// Bytes before a slot's data: magic, sequence number, path length, path.
const HEADER: usize = 1024;
const MAGIC: &[u8; 4] = b"CZF1";
/// magic (4) + sequence number (8) + path length (2)
const HEADER_FIXED: usize = 14;
/// The longest virtual path a slot can hold.
pub(crate) const MAX_PATH: usize = HEADER - HEADER_FIXED;
const SLOT_DIR: &str = "slots";
const LOCK_FILE: &str = "LOCK";

/// Maps a rejected OPFS call to a host error: an exhausted origin quota is
/// [`HostError::Full`], a handle another context holds is [`HostError::Locked`].
pub(crate) fn js_err(e: &JsValue) -> HostError {
    if let Some(d) = e.dyn_ref::<DomException>() {
        return match d.name().as_str() {
            "QuotaExceededError" => HostError::Full,
            "NoModificationAllowedError" => HostError::Locked,
            "NotFoundError" => HostError::NotFound,
            name => HostError::Io(format!("{name}: {}", d.message())),
        };
    }
    HostError::Io(format!("{e:?}"))
}

fn at(offset: usize) -> FileSystemReadWriteOptions {
    let o = FileSystemReadWriteOptions::new();
    o.set_at(offset as f64);
    o
}

/// The OPFS directory at `path` (slash-separated, created when absent).
pub(crate) async fn directory(path: &str) -> Result<FileSystemDirectoryHandle, HostError> {
    let scope: WorkerGlobalScope = js_sys::global().dyn_into().map_err(|_| {
        HostError::Io("the OPFS host runs only in a dedicated Web Worker".to_string())
    })?;
    let root = JsFuture::from(scope.navigator().storage().get_directory())
        .await
        .map_err(|e| js_err(&e))?;
    let mut dir: FileSystemDirectoryHandle = root.unchecked_into();
    let create = FileSystemGetDirectoryOptions::new();
    create.set_create(true);
    for part in path.split('/').filter(|p| !p.is_empty()) {
        dir = JsFuture::from(dir.get_directory_handle_with_options(part, &create))
            .await
            .map_err(|e| js_err(&e))?
            .unchecked_into();
    }
    Ok(dir)
}

async fn open_handle(
    dir: &FileSystemDirectoryHandle,
    name: &str,
) -> Result<FileSystemSyncAccessHandle, HostError> {
    let create = FileSystemGetFileOptions::new();
    create.set_create(true);
    let file: FileSystemFileHandle =
        JsFuture::from(dir.get_file_handle_with_options(name, &create))
            .await
            .map_err(|e| js_err(&e))?
            .unchecked_into();
    Ok(JsFuture::from(file.create_sync_access_handle())
        .await
        .map_err(|e| js_err(&e))?
        .unchecked_into())
}

/// The names of the files in `dir`.
async fn file_names(dir: &FileSystemDirectoryHandle) -> Result<Vec<String>, HostError> {
    let keys = dir.keys();
    let mut out = Vec::new();
    loop {
        let next = JsFuture::from(keys.next().map_err(|e| js_err(&e))?)
            .await
            .map_err(|e| js_err(&e))?;
        let done = js_sys::Reflect::get(&next, &JsValue::from_str("done"))
            .map_err(|e| js_err(&e))?
            .is_truthy();
        if done {
            return Ok(out);
        }
        if let Some(name) = js_sys::Reflect::get(&next, &JsValue::from_str("value"))
            .map_err(|e| js_err(&e))?
            .as_string()
        {
            out.push(name);
        }
    }
}

struct Slot {
    handle: FileSystemSyncAccessHandle,
}

impl Drop for Slot {
    fn drop(&mut self) {
        // release the exclusive handle now, not when the garbage collector gets to it
        self.handle.close();
    }
}

impl Slot {
    fn size(&self) -> Result<usize, HostError> {
        let total = self.handle.get_size().map_err(|e| js_err(&e))? as usize;
        Ok(total.saturating_sub(HEADER))
    }

    /// The sequence number and path in the header, or `None` for a free slot.
    fn header(&self) -> Result<Option<(u64, String)>, HostError> {
        let mut buf = [0u8; HEADER];
        let n = self
            .handle
            .read_with_u8_array_and_options(&mut buf, &at(0))
            .map_err(|e| js_err(&e))? as usize;
        if n < HEADER {
            return Ok(None);
        }
        let (Some(magic), Some(seq), Some(len)) = (buf.get(..4), buf.get(4..12), buf.get(12..14))
        else {
            return Ok(None);
        };
        if magic != MAGIC {
            return Ok(None);
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(seq);
        let len = usize::from(u16::from_be_bytes([
            len.first().copied().unwrap_or(0),
            len.get(1).copied().unwrap_or(0),
        ]));
        let Some(path) = buf.get(HEADER_FIXED..HEADER_FIXED + len) else {
            return Ok(None);
        };
        match std::str::from_utf8(path) {
            Ok(p) if !p.is_empty() => Ok(Some((u64::from_be_bytes(seq_bytes), p.to_string()))),
            _ => Ok(None),
        }
    }

    fn write_header(&self, seq: u64, path: &str) -> Result<(), HostError> {
        let len = u16::try_from(path.len())
            .ok()
            .filter(|&l| usize::from(l) <= MAX_PATH)
            .ok_or_else(|| HostError::Io(format!("path too long for the file pool: {path}")))?;
        let mut buf = [0u8; HEADER];
        let fixed = [&MAGIC[..], &seq.to_be_bytes()[..], &len.to_be_bytes()[..]].concat();
        for (dst, src) in buf.iter_mut().zip(fixed.iter().chain(path.as_bytes())) {
            *dst = *src;
        }
        self.write_all(0, &buf)?;
        self.handle.flush().map_err(|e| js_err(&e))
    }

    fn write_all(&self, offset: usize, bytes: &[u8]) -> Result<(), HostError> {
        let n = self
            .handle
            .write_with_u8_array_and_options(bytes, &at(offset))
            .map_err(|e| js_err(&e))? as usize;
        if n != bytes.len() {
            return Err(HostError::Io(format!(
                "short write to the file pool: {n} of {} bytes",
                bytes.len()
            )));
        }
        Ok(())
    }

    fn read(&self) -> Result<Vec<u8>, HostError> {
        let mut out = vec![0u8; self.size()?];
        if !out.is_empty() {
            let n = self
                .handle
                .read_with_u8_array_and_options(&mut out, &at(HEADER))
                .map_err(|e| js_err(&e))? as usize;
            out.truncate(n);
        }
        Ok(out)
    }

    /// Empties the slot (header and data): it is free from here on, also after a reload.
    fn clear(&self) -> Result<(), HostError> {
        self.handle.truncate_with_u32(0).map_err(|e| js_err(&e))?;
        self.handle.flush().map_err(|e| js_err(&e))
    }
}

/// The file pool of one OPFS directory.
pub(crate) struct FilePool {
    slots: FileSystemDirectoryHandle,
    /// The directory's `LOCK` file, held for the life of the pool.
    _lock: Slot,
    files: HashMap<String, Slot>,
    free: Vec<Slot>,
    seq: u64,
    next_name: u64,
}

impl FilePool {
    /// Opens the pool in the OPFS directory `dir`, holding at least `capacity` free slots.
    ///
    /// Errors: [`HostError::Locked`] when another context holds the directory.
    pub(crate) async fn open(dir: &str, capacity: u32) -> Result<FilePool, HostError> {
        let dir = directory(dir).await?;
        let lock = open_handle(&dir, LOCK_FILE).await?;
        let create = FileSystemGetDirectoryOptions::new();
        create.set_create(true);
        let slots: FileSystemDirectoryHandle =
            JsFuture::from(dir.get_directory_handle_with_options(SLOT_DIR, &create))
                .await
                .map_err(|e| js_err(&e))?
                .unchecked_into();
        let mut pool = FilePool {
            slots,
            _lock: Slot { handle: lock },
            files: HashMap::new(),
            free: Vec::new(),
            seq: 0,
            next_name: 0,
        };
        let mut claimed: HashMap<String, (u64, Slot)> = HashMap::new();
        for name in file_names(&pool.slots).await? {
            if let Some(n) = name.strip_prefix('s').and_then(|n| n.parse::<u64>().ok()) {
                pool.next_name = pool.next_name.max(n.saturating_add(1));
            }
            let slot = Slot {
                handle: open_handle(&pool.slots, &name).await?,
            };
            match slot.header()? {
                None => pool.free.push(slot),
                Some((seq, path)) => {
                    pool.seq = pool.seq.max(seq);
                    // a replace interrupted before the old slot was freed: the newer one wins
                    match claimed.remove(&path) {
                        Some((old_seq, old)) if old_seq > seq => {
                            slot.clear()?;
                            pool.free.push(slot);
                            claimed.insert(path, (old_seq, old));
                        }
                        Some((_, old)) => {
                            old.clear()?;
                            pool.free.push(old);
                            claimed.insert(path, (seq, slot));
                        }
                        None => {
                            claimed.insert(path, (seq, slot));
                        }
                    }
                }
            }
        }
        pool.files = claimed.into_iter().map(|(p, (_, s))| (p, s)).collect();
        pool.reserve(capacity).await?;
        Ok(pool)
    }

    /// Grows the pool until it holds at least `free` free slots.
    pub(crate) async fn reserve(&mut self, free: u32) -> Result<(), HostError> {
        while self.free.len() < free as usize {
            let name = format!("s{:010}", self.next_name);
            self.next_name = self.next_name.saturating_add(1);
            let slot = Slot {
                handle: open_handle(&self.slots, &name).await?,
            };
            slot.clear()?;
            self.free.push(slot);
        }
        Ok(())
    }

    fn next_seq(&mut self) -> u64 {
        self.seq = self.seq.saturating_add(1);
        self.seq
    }

    /// Stores `bytes` as `path`, replacing any previous file atomically: the data goes to a free
    /// slot and is flushed before its header names `path`, and only then is the old slot freed.
    ///
    /// Errors: [`HostError::Full`] when the origin quota is exhausted or no free slot is left
    /// ([`FilePool::reserve`]); nothing is left under `path` then except its previous file.
    pub(crate) fn put(&mut self, path: &str, bytes: &[u8]) -> Result<(), HostError> {
        if path.len() > MAX_PATH {
            return Err(HostError::Io(format!(
                "path too long for the file pool: {path}"
            )));
        }
        let slot = self.free.pop().ok_or(HostError::Full)?;
        let seq = self.next_seq();
        let written = slot
            .write_all(HEADER, bytes)
            .and_then(|()| slot.handle.flush().map_err(|e| js_err(&e)))
            .and_then(|()| slot.write_header(seq, path));
        if let Err(e) = written {
            let _ = slot.clear();
            self.free.push(slot);
            return Err(e);
        }
        if let Some(old) = self.files.insert(path.to_string(), slot) {
            old.clear()?;
            self.free.push(old);
        }
        Ok(())
    }

    /// Appends `bytes` to `path` (created when absent) and flushes.
    pub(crate) fn append(&mut self, path: &str, bytes: &[u8]) -> Result<(), HostError> {
        let Some(slot) = self.files.get(path) else {
            return self.put(path, bytes);
        };
        let end = HEADER.saturating_add(slot.size()?);
        let written = slot
            .write_all(end, bytes)
            .and_then(|()| slot.handle.flush().map_err(|e| js_err(&e)));
        if written.is_err() {
            // never leave a torn entry behind the durable part of the file
            let _ = slot.handle.truncate_with_f64(end as f64);
            let _ = slot.handle.flush();
        }
        written
    }

    pub(crate) fn get(&self, path: &str) -> Result<Option<Vec<u8>>, HostError> {
        self.files.get(path).map(Slot::read).transpose()
    }

    /// The size of `path`, or `None`.
    pub(crate) fn size(&self, path: &str) -> Result<Option<u64>, HostError> {
        self.files
            .get(path)
            .map(|s| s.size().map(|n| n as u64))
            .transpose()
    }

    /// Deletes `path`; false when it was absent.
    pub(crate) fn delete(&mut self, path: &str) -> Result<bool, HostError> {
        match self.files.remove(path) {
            None => Ok(false),
            Some(slot) => {
                let cleared = slot.clear();
                self.free.push(slot);
                cleared.map(|()| true)
            }
        }
    }

    /// Every file under `prefix`, with its size.
    pub(crate) fn list(&self, prefix: &str) -> Result<Vec<(String, u64)>, HostError> {
        let mut out = Vec::new();
        for (path, slot) in &self.files {
            if path.starts_with(prefix) {
                out.push((path.clone(), slot.size()? as u64));
            }
        }
        out.sort();
        Ok(out)
    }

    /// The total size of the files under `prefix`.
    pub(crate) fn usage(&self, prefix: &str) -> Result<u64, HostError> {
        Ok(self.list(prefix)?.iter().map(|(_, n)| n).sum())
    }

    /// Deletes every file under `prefix`.
    pub(crate) fn remove_prefix(&mut self, prefix: &str) -> Result<(), HostError> {
        for (path, _) in self.list(prefix)? {
            self.delete(&path)?;
        }
        Ok(())
    }

    /// Renames every file under `from` to the same path under `to` by rewriting slot headers.
    pub(crate) fn rename_prefix(&mut self, from: &str, to: &str) -> Result<(), HostError> {
        let paths: Vec<String> = self
            .files
            .keys()
            .filter(|p| p.starts_with(from))
            .cloned()
            .collect();
        for path in paths {
            let target = format!("{to}{}", path.get(from.len()..).unwrap_or_default());
            if target.len() > MAX_PATH {
                return Err(HostError::Io(format!(
                    "path too long for the file pool: {target}"
                )));
            }
            self.delete(&target)?;
            let seq = self.next_seq();
            if let Some(slot) = self.files.remove(&path) {
                let renamed = slot.write_header(seq, &target);
                match renamed {
                    Ok(()) => {
                        self.files.insert(target, slot);
                    }
                    Err(e) => {
                        self.files.insert(path, slot);
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }

    /// The number of free slots.
    pub(crate) fn free_slots(&self) -> usize {
        self.free.len()
    }
}
