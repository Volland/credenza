//! `OwnerStore`: one owner's graph file and blob directory.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tiramemsu::{Db, TimeRef, TxOptions, Valid, Value, View};
use zeroize::Zeroizing;

use crate::backup::{BackupManifest, BackupSink, BackupSource};
use crate::cid::Cid;
use crate::erasure_log::{self, ErasureVerifier, LogEntry};
use crate::error::StoreError;
use crate::graph::{self, Shred, iri};
use crate::host::{BlobStore, StoreHost, WriteLock};
use crate::name::StoreName;
use crate::part::{AssertIn, PartGraph};
use crate::seal::{self, ContentKey, KEY_LEN};
use crate::types::{
    CommitReport, CommittedItem, EraseOutcome, ErasureRequest, ItemInfo, ItemKind, ItemWrite,
    NodeTime, OpenMode, OpenReport, Refusal, Retention, SweepReport,
};
use crate::vocab;

/// A blob as another store receives it: its stored ciphertext and its content key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportedBlob {
    /// The stored ciphertext (nonce, ciphertext and tag), with the CID as associated data.
    pub ciphertext: Vec<u8>,
    /// The content key it decrypts under.
    pub key: Vec<u8>,
}

/// The store layout this core writes and reads.
pub const LAYOUT_VERSION: u64 = 2;

/// How long opening for writing waits for another writer's lock before `StoreLocked`.
pub const LOCK_WAIT: Duration = Duration::from_secs(2);

/// The stage and rule of a non-owner's erasure request.
pub const ERASE_STAGE: &str = "admission";
/// The rule id refusing an erasure request from any VID but the owner.
pub const ERASE_NOT_OWNER: &str = "erase-not-owner";

/// One owner's store: a tiramemsu graph file and an encrypted, content-addressed blob directory,
/// both named by the hash of the owner VID, reached through a [`StoreHost`].
///
/// An `OwnerStore` is `Send + Sync`: tasks share one behind an `Arc`, and its writes are
/// serialized. No method deletes or changes a committed statement: expiry, erasure and every
/// other change are new statements or key shredding, and tiramemsu's triggers reject a direct
/// `DELETE` or `UPDATE` of a statement row.
// @tg: implements:: [[openspec:owner-storage#Structure is never deleted]]
pub struct OwnerStore {
    host: Arc<dyn StoreHost>,
    vid: String,
    name: StoreName,
    mode: OpenMode,
    db: Db,
    blobs: Arc<dyn BlobStore>,
    writer: Mutex<()>,
    report: OpenReport,
    // dropped last: the lock outlives the graph connection
    _lock: Option<Box<dyn WriteLock>>,
}

impl std::fmt::Debug for OwnerStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OwnerStore")
            .field("vid", &self.vid)
            .field("name", &self.name)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Init {
    /// A fresh file: write the layout, then the schema.
    Fresh,
    /// The layout is written; the schema transaction is missing (an interrupted create).
    SchemaOnly,
    Done,
}

impl OwnerStore {
    /// Opens the store of `vid` on `host`.
    ///
    /// `Write` and `Create` take the single-writer lock, re-apply any erasure-log entry the graph
    /// does not reflect yet, and collect orphan blobs, all before the first write. `Read` takes no
    /// lock and writes nothing.
    ///
    /// # Errors
    ///
    /// `OwnerNotFound` (nothing is created), `StoreLocked`, `UnsupportedLayout` (nothing is
    /// written), `ErasureLogInvalid`, or a host or graph failure.
    // @tg: implements:: [[openspec:owner-storage#One store per owner VID]]
    // @tg: implements:: [[openspec:owner-storage#Store layout is versioned]]
    // @tg: implements:: [[openspec:owner-storage#Single writer per owner store]]
    // @tg: implements:: [[openspec:owner-storage#Orphan blobs are collected on open]]
    pub fn open(
        host: Arc<dyn StoreHost>,
        vid: &str,
        mode: OpenMode,
    ) -> Result<OwnerStore, StoreError> {
        let name = StoreName::for_vid(vid);
        if mode != OpenMode::Create && !host.exists(&name)? {
            return Err(StoreError::OwnerNotFound);
        }
        let lock = match mode {
            OpenMode::Read => None,
            OpenMode::Write | OpenMode::Create => Some(host.lock(&name, LOCK_WAIT)?),
        };
        let db = host
            .open_graph(&name, mode == OpenMode::Create)
            .map_err(|e| match e {
                crate::HostError::NotFound => StoreError::OwnerNotFound,
                e => e.into(),
            })?;
        let blobs = host.blobs(&name)?;
        let init = {
            let view = db.now();
            if db.last_t()? == 0 {
                Init::Fresh
            } else {
                // the layout is checked before anything is written
                let found = graph::layout(&view)?;
                if found != LAYOUT_VERSION {
                    return Err(StoreError::UnsupportedLayout {
                        found,
                        supported: LAYOUT_VERSION,
                    });
                }
                match graph::owner(&view)? {
                    None => Init::SchemaOnly,
                    Some(v) if v == vid => Init::Done,
                    Some(_) => {
                        return Err(StoreError::Inconsistent(
                            "the store records another owner VID".into(),
                        ));
                    }
                }
            }
        };
        let mut store = OwnerStore {
            host,
            vid: vid.to_string(),
            name,
            mode,
            db,
            blobs,
            writer: Mutex::new(()),
            report: OpenReport::default(),
            _lock: lock,
        };
        if init != Init::Done {
            if mode == OpenMode::Read {
                return Err(StoreError::UnsupportedLayout {
                    found: 0,
                    supported: LAYOUT_VERSION,
                });
            }
            store.initialize(init)?;
        }
        if mode != OpenMode::Read {
            store.report.erasures_replayed = store.replay_erasure_log()?;
            let (n, bytes) = store.collect_orphans()?;
            store.report.orphans_collected = n;
            store.report.bytes = bytes;
        }
        Ok(store)
    }

    /// The first transaction records the layout version and nothing else; the second declares the
    /// sealed content-key predicate and records the owner VID.
    fn initialize(&self, init: Init) -> Result<(), StoreError> {
        let store = iri(vocab::STORE);
        if init == Init::Fresh {
            self.db.transact(TxOptions::default(), |tx| {
                tx.assert(
                    &store,
                    iri(vocab::LAYOUT_VERSION),
                    Value::Int(i64::try_from(LAYOUT_VERSION).unwrap_or(1)),
                    Valid::ALWAYS,
                )?;
                Ok(())
            })?;
        }
        self.db.transact(TxOptions::default(), |tx| {
            tx.assert(
                iri(vocab::CONTENT_KEY),
                iri(vocab::SYS_SENSITIVE),
                Value::Bool(true),
                Valid::ALWAYS,
            )?;
            tx.assert(
                &store,
                iri(vocab::OWNER_VID),
                Value::str(self.vid.clone()),
                Valid::ALWAYS,
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// The owner VID.
    pub fn vid(&self) -> &str {
        &self.vid
    }

    /// The store's name (the hash of the owner VID).
    pub fn name(&self) -> StoreName {
        self.name
    }

    /// The mode the store was opened in.
    pub fn mode(&self) -> OpenMode {
        self.mode
    }

    /// What opening did before the first write.
    pub fn open_report(&self) -> OpenReport {
        self.report
    }

    /// The graph, for reads (`now`, `as_of`, `history`). Writes go through [`OwnerStore::commit`].
    pub fn db(&self) -> &Db {
        &self.db
    }

    /// The number of the last committed transaction.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn last_t(&self) -> Result<u64, StoreError> {
        Ok(self.db.last_t()?)
    }

    fn writable(&self) -> Result<MutexGuard<'_, ()>, StoreError> {
        if self.mode == OpenMode::Read {
            return Err(StoreError::ReadOnly);
        }
        Ok(self.writer.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn random_key(&self) -> Result<ContentKey, StoreError> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        self.host.fill_random(key.as_mut_slice())?;
        Ok(key)
    }

    /// Commits `items` and whatever `extra` writes in one transaction. Each item's blob is
    /// encrypted under its content key and durably stored before the transaction that references
    /// it commits; a blob whose CID is already referenced is not written again.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `ItemExists`, `StorageFull` (nothing is committed), or a graph failure
    /// (including one returned by `extra`), in which case nothing is committed.
    // @tg: implements:: [[openspec:owner-storage#Blob before graph]]
    // @tg: implements:: [[openspec:relay-host#Crash recovery keeps write order]] {note: "blob durable before the commit that references it"}
    // @tg: implements:: [[openspec:owner-storage#Blobs are content addressed]]
    // @tg: implements:: [[openspec:owner-storage#Blob content is encrypted under the record key]]
    pub fn commit<F>(&self, items: &[ItemWrite<'_>], extra: F) -> Result<CommitReport, StoreError>
    where
        F: FnOnce(&mut tiramemsu::Tx<'_>) -> tiramemsu::Result<()>,
    {
        let _w = self.writable()?;
        // plan: which key each item's blob is under, and which blobs must be written
        let mut keys: BTreeMap<Cid, (ContentKey, bool)> = BTreeMap::new();
        {
            let view = self.db.now();
            for (n, item) in items.iter().enumerate() {
                if graph::item_id(&view, &item.iri)?.is_some()
                    || items.iter().take(n).any(|i| i.iri == item.iri)
                {
                    return Err(StoreError::ItemExists {
                        iri: item.iri.clone(),
                    });
                }
                let Some(data) = item.data else { continue };
                let cid = Cid::of(data);
                if keys.contains_key(&cid) {
                    continue;
                }
                match self.existing_key(&view, &cid)? {
                    Some(k) => keys.insert(cid, (k, false)),
                    None => keys.insert(cid, (self.random_key()?, true)),
                };
            }
        }
        crate::fail_point("commit:before-blob")?;
        for item in items {
            let Some(data) = item.data else { continue };
            let cid = Cid::of(data);
            if let Some((key, write)) = keys.get_mut(&cid)
                && *write
            {
                let mut nonce = [0u8; 12];
                self.host.fill_random(&mut nonce)?;
                let file = seal::encrypt(key, &nonce, &cid, data)?;
                self.blobs.put(&cid.to_string(), &file)?;
                *write = false;
            }
        }
        crate::fail_point("commit:after-blob")?;
        let mut injected: Option<StoreError> = None;
        let report = self.db.transact(TxOptions::default(), |tx| {
            for item in items {
                let s = iri(&item.iri);
                let kind = match item.kind {
                    ItemKind::Record => vocab::KIND_RECORD,
                    ItemKind::Receipt => vocab::KIND_RECEIPT,
                };
                tx.assert_in(
                    PartGraph::ItemOf(&item.iri),
                    &s,
                    iri(vocab::KIND),
                    iri(kind),
                    Valid::ALWAYS,
                )?;
                tx.assert_in(
                    PartGraph::ItemOf(&item.iri),
                    &s,
                    iri(vocab::RECEIVED_AT),
                    Value::Int(item.received_at.0),
                    Valid::ALWAYS,
                )?;
                tx.assert_in(
                    PartGraph::ItemOf(&item.iri),
                    &s,
                    iri(vocab::RETENTION),
                    Value::str(item.retention.label()),
                    Valid::ALWAYS,
                )?;
                if let Retention::Ttl(d) = item.retention {
                    tx.assert_in(
                        PartGraph::ItemOf(&item.iri),
                        &s,
                        iri(vocab::EXPIRES_AT),
                        Value::Int(item.received_at.plus(d).0),
                        Valid::ALWAYS,
                    )?;
                }
                if let Some(data) = item.data {
                    let cid = Cid::of(data);
                    tx.assert_in(
                        PartGraph::ItemOf(&item.iri),
                        &s,
                        iri(vocab::DATA_CID),
                        Value::str(cid.to_string()),
                        Valid::ALWAYS,
                    )?;
                    if let Some((key, _)) = keys.get(&cid) {
                        let hex = seal::key_to_hex(key);
                        tx.assert_in(
                            PartGraph::ItemOf(&item.iri),
                            &s,
                            iri(vocab::CONTENT_KEY),
                            Value::str(hex.as_str()),
                            Valid::ALWAYS,
                        )?;
                    }
                }
            }
            extra(tx)?;
            if let Err(e) = crate::fail_point("commit:before-graph-commit") {
                injected = Some(e);
                return Err(tiramemsu::Error::custom("injected crash"));
            }
            Ok(())
        });
        if let Some(e) = injected {
            return Err(e);
        }
        let report = report?;
        crate::fail_point("commit:after-graph-commit")?;
        Ok(CommitReport {
            t: report.t.0,
            items: items
                .iter()
                .map(|i| CommittedItem {
                    iri: i.iri.clone(),
                    data_cid: i.data.map(Cid::of),
                })
                .collect(),
        })
    }

    /// The key of a stored blob that a live item references.
    fn existing_key(&self, view: &View<'_>, cid: &Cid) -> Result<Option<ContentKey>, StoreError> {
        for item in graph::refs_of(view, cid)? {
            if let Ok(Some(k)) = graph::content_key(view, item) {
                return Ok(Some(k));
            }
        }
        Ok(None)
    }

    /// The stored ciphertext and the content key of the blob with CID `cid`, for a peer that is
    /// allowed to hold it (`m3-sync-blobs`); `None` when no live item holds the key, the blob is
    /// missing or its content was erased.
    ///
    /// # Errors
    ///
    /// A host or graph failure.
    // @tg: implements:: [[openspec:owner-sync#Blobs travel with the change set that references them]]
    pub fn export_blob(&self, cid: &Cid) -> Result<Option<ExportedBlob>, StoreError> {
        let view = self.db.now();
        let Some(key) = self.existing_key(&view, cid)? else {
            return Ok(None);
        };
        let Some(file) = self.blobs.get(&cid.to_string())? else {
            return Ok(None);
        };
        Ok(Some(ExportedBlob {
            ciphertext: file,
            key: key.to_vec(),
        }))
    }

    /// The plaintext of a blob another store exported, when `ciphertext` decrypts under `key` with
    /// `cid` as associated data and hashes to `cid`; nothing is stored.
    ///
    /// # Errors
    ///
    /// `BlobCorrupt` for ciphertext that does not verify.
    pub fn open_blob(cid: &Cid, ciphertext: &[u8], key: &[u8]) -> Result<Vec<u8>, StoreError> {
        let key = seal::key_from_slice(key).ok_or(StoreError::BlobCorrupt { cid: *cid })?;
        seal::decrypt(&key, cid, ciphertext)
    }

    /// Stores a blob another store exported: the ciphertext must decrypt under `key` with `cid` as
    /// associated data and hash to `cid`. Writing a blob already held is a no-op. The key is attached
    /// to its items by [`attach_content_key`] in the transaction that merges their statements.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `BlobCorrupt` for ciphertext that does not verify, or a host failure.
    // @tg: implements:: [[openspec:owner-sync#Blobs travel with the change set that references them]]
    pub fn import_blob(&self, cid: &Cid, ciphertext: &[u8], key: &[u8]) -> Result<(), StoreError> {
        let _w = self.writable()?;
        let key = seal::key_from_slice(key).ok_or(StoreError::BlobCorrupt { cid: *cid })?;
        seal::decrypt(&key, cid, ciphertext)?;
        if self.blobs.get(&cid.to_string())?.is_none() {
            self.blobs.put(&cid.to_string(), ciphertext)?;
        }
        Ok(())
    }

    /// The stored facts of an item, or `None`.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn item(&self, item_iri: &str) -> Result<Option<ItemInfo>, StoreError> {
        graph::item_info(&self.db.now(), item_iri)
    }

    /// The IRIs of every item (records and receipts), in id order.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn items(&self) -> Result<Vec<String>, StoreError> {
        let view = self.db.now();
        let Some(p) = view.encode(&iri(vocab::KIND))? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for t in view.triples(None, Some(p), None)? {
            if let Value::Iri(s) = view.decode(t.s)? {
                out.push(s);
            }
        }
        Ok(out)
    }

    /// The plaintext of an item's blob (`None` when it has none), decrypted and checked against
    /// its CID.
    ///
    /// # Errors
    ///
    /// `ItemNotFound`, `ContentErased` once erased or expired, `BlobCorrupt` when the blob is
    /// missing, fails authentication or does not hash to its CID.
    pub fn read_data(&self, item_iri: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let view = self.db.now();
        let item = graph::item_id(&view, item_iri)?.ok_or_else(|| StoreError::ItemNotFound {
            iri: item_iri.to_string(),
        })?;
        if graph::shredded(&view, item)? {
            return Err(StoreError::ContentErased);
        }
        let Some(cid) = graph::string(graph::one(&view, item, vocab::DATA_CID)?) else {
            return Ok(None);
        };
        let cid = Cid::parse(&cid).map_err(|_| StoreError::Inconsistent("bad dataCid".into()))?;
        graph::read_blob(&view, &*self.blobs, &cid, item).map(Some)
    }

    /// Writes a refusal receipt: sender, payload CID and size, `receivedAt`, stage and rule, and
    /// no content. Writing the same refusal twice returns the same receipt.
    ///
    /// # Errors
    ///
    /// `ReadOnly` or a graph failure.
    pub fn write_refusal(&self, r: &Refusal<'_>) -> Result<String, StoreError> {
        let id = refusal_id(r);
        let receipt = vocab::receipt_iri(&id);
        if graph::item_id(&self.db.now(), &receipt)?.is_some() {
            return Ok(receipt);
        }
        let payload = Cid::of(r.payload);
        let size = i64::try_from(r.payload.len()).unwrap_or(i64::MAX);
        let s = iri(&receipt);
        let written = self.commit(
            &[ItemWrite {
                kind: ItemKind::Receipt,
                iri: receipt.clone(),
                data: None,
                retention: Retention::Forever,
                received_at: r.received_at,
            }],
            |tx| {
                tx.assert_in(
                    PartGraph::ItemOf(&receipt),
                    &s,
                    iri(vocab::SENDER),
                    Value::str(r.sender),
                    Valid::ALWAYS,
                )?;
                tx.assert_in(
                    PartGraph::ItemOf(&receipt),
                    &s,
                    iri(vocab::PAYLOAD_CID),
                    Value::str(payload.to_string()),
                    Valid::ALWAYS,
                )?;
                tx.assert_in(
                    PartGraph::ItemOf(&receipt),
                    &s,
                    iri(vocab::PAYLOAD_SIZE),
                    Value::Int(size),
                    Valid::ALWAYS,
                )?;
                tx.assert_in(
                    PartGraph::ItemOf(&receipt),
                    &s,
                    iri(vocab::STAGE),
                    Value::str(r.stage),
                    Valid::ALWAYS,
                )?;
                tx.assert_in(
                    PartGraph::ItemOf(&receipt),
                    &s,
                    iri(vocab::RULE),
                    Value::str(r.rule),
                    Valid::ALWAYS,
                )?;
                Ok(())
            },
        );
        match written {
            Ok(_) | Err(StoreError::ItemExists { .. }) => Ok(receipt),
            Err(e) => Err(e),
        }
    }

    /// Erases a record at the owner's request: appends the signed request to the erasure log,
    /// then in one transaction shreds the record's key (its blob key and every sealed literal of
    /// the record subject) and records `erasedAt` and the request CID, then deletes the blob.
    /// The record's structure and provenance stay. A request from any VID but the owner is
    /// refused with rule `erase-not-owner` and a refusal receipt.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `ItemNotFound` when no such record exists, or a host or graph failure.
    // @tg: implements:: [[openspec:owner-storage#Owner-requested erasure]]
    // @tg: implements:: [[openspec:owner-storage#Erasures survive restore]]
    pub fn erase(
        &self,
        req: &ErasureRequest<'_>,
        now: NodeTime,
    ) -> Result<EraseOutcome, StoreError> {
        if req.requester != self.vid {
            let receipt = self.write_refusal(&Refusal {
                sender: req.requester,
                payload: req.signed,
                received_at: now,
                stage: ERASE_STAGE,
                rule: ERASE_NOT_OWNER,
            })?;
            return Ok(EraseOutcome::Refused {
                stage: ERASE_STAGE,
                rule: ERASE_NOT_OWNER,
                receipt,
            });
        }
        let _w = self.writable()?;
        let record = vocab::record_iri(&req.record);
        {
            let view = self.db.now();
            let info = graph::item_info(&view, &record)?;
            match info {
                Some(i) if i.kind == ItemKind::Record => {
                    if i.erased_at.is_some() {
                        return Ok(EraseOutcome::AlreadyErased);
                    }
                }
                _ => return Err(StoreError::ItemNotFound { iri: record }),
            }
        }
        // the log first: an erasure the log holds is re-applied on the next open if the process
        // dies before the graph commit
        let log = self.host.read_erasure_log(&self.name)?;
        let prev = erasure_log::last_chain(&log)?;
        let entry = LogEntry {
            erased_at: now,
            record: req.record,
            signed: req.signed.to_vec(),
        };
        self.host
            .append_erasure_log(&self.name, &erasure_log::encode(&prev, &entry)?)?;
        crate::fail_point("erase:after-log")?;
        let request = Cid::of(req.signed);
        let t = graph::shred(
            &self.db,
            &*self.blobs,
            &[record],
            &Shred::Erase {
                request,
                signed: req.signed.to_vec(),
            },
            now,
            "erase:after-graph-commit",
        )?;
        Ok(EraseOutcome::Erased { t, request })
    }

    /// The erasure log beside this store, to keep with backups (it is never inside one).
    ///
    /// # Errors
    ///
    /// A host failure.
    pub fn erasure_log(&self) -> Result<Vec<u8>, StoreError> {
        Ok(self.host.read_erasure_log(&self.name)?)
    }

    /// Expires every `ttl` item whose expiry is at or before `now` (node time): in one
    /// transaction, shreds each item's key and records `expiredAt`, then deletes the blobs. The
    /// item nodes, CIDs, authors, provenance and admission layers stay.
    ///
    /// # Errors
    ///
    /// `ReadOnly` or a host or graph failure.
    // @tg: implements:: [[openspec:owner-storage#Retention expiry erases content only]]
    pub fn sweep_expired(&self, now: NodeTime) -> Result<SweepReport, StoreError> {
        let _w = self.writable()?;
        let due = {
            let view = self.db.now();
            let mut due = Vec::new();
            if let Some(p) = view.encode(&iri(vocab::EXPIRES_AT))? {
                for t in view.triples(None, Some(p), None)? {
                    let at = match view.decode(t.o)? {
                        Value::Int(n) => n,
                        _ => continue,
                    };
                    if at <= now.0
                        && !graph::shredded(&view, t.s)?
                        && let Value::Iri(s) = view.decode(t.s)?
                    {
                        due.push(s);
                    }
                }
            }
            due
        };
        if due.is_empty() {
            return Ok(SweepReport::default());
        }
        let t = graph::shred(
            &self.db,
            &*self.blobs,
            &due,
            &Shred::Expire,
            now,
            "expire:after-graph-commit",
        )?;
        Ok(SweepReport {
            t: Some(t),
            expired: due,
        })
    }

    /// Shortens an item's retention (a post-admission retention override, policy-records "Retention
    /// overrides only shorten"): `forever` becomes a TTL or `until-ack`, a TTL a TTL that expires
    /// earlier. The previous retention statements are retracted, never deleted. False, with
    /// nothing written, when `to` would not shorten the item's retention or its content is already
    /// gone.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `ItemNotFound`, or a graph failure.
    pub fn shorten_retention(&self, item_iri: &str, to: Retention) -> Result<bool, StoreError> {
        let _w = self.writable()?;
        let info = graph::item_info(&self.db.now(), item_iri)?.ok_or_else(|| {
            StoreError::ItemNotFound {
                iri: item_iri.to_string(),
            }
        })?;
        if info.expired_at.is_some() || info.erased_at.is_some() {
            return Ok(false);
        }
        let received = info.received_at.unwrap_or(NodeTime(0));
        let shorter = match (info.retention.as_deref(), to) {
            (Some("forever"), Retention::Ttl(_) | Retention::UntilAck) => true,
            (Some("ttl"), Retention::Ttl(d)) => {
                info.expires_at.is_none_or(|old| received.plus(d) < old)
            }
            _ => false,
        };
        if !shorter {
            return Ok(false);
        }
        self.db.transact(TxOptions::default(), |tx| {
            let s = iri(item_iri);
            let Some(sid) = tx.lookup(&s)? else {
                return Err(tiramemsu::Error::custom("item vanished"));
            };
            for p in [vocab::RETENTION, vocab::EXPIRES_AT] {
                if let Some(pid) = tx.lookup(&iri(p))? {
                    tx.retract_matching(Some(sid), Some(pid), None)?;
                }
            }
            tx.assert_in(
                PartGraph::ItemOf(item_iri),
                &s,
                iri(vocab::RETENTION),
                Value::str(to.label()),
                Valid::ALWAYS,
            )?;
            if let Retention::Ttl(d) = to {
                tx.assert_in(
                    PartGraph::ItemOf(item_iri),
                    &s,
                    iri(vocab::EXPIRES_AT),
                    Value::Int(received.plus(d).0),
                    Valid::ALWAYS,
                )?;
            }
            Ok(())
        })?;
        Ok(true)
    }

    /// Destroys the content key and the blob of a record whose erasure arrived in a merge: the
    /// merged `erasedAt` statement marks the record erased, but the key the blob exchange carried
    /// is still here until this runs. False when nothing was left to destroy.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `ItemNotFound`, or a host or graph failure.
    // @tg: implements:: [[openspec:owner-sync#Erasure reaches the relay's blob copy]]
    pub fn shred_merged_erasure(
        &self,
        record: &Cid,
        signed: &[u8],
        now: NodeTime,
    ) -> Result<bool, StoreError> {
        let _w = self.writable()?;
        let iri_s = vocab::record_iri(record);
        let holds_key = {
            let view = self.db.now();
            let item = graph::item_id(&view, &iri_s)?
                .ok_or_else(|| StoreError::ItemNotFound { iri: iri_s.clone() })?;
            graph::content_key(&view, item)?.is_some()
        };
        if !holds_key {
            return Ok(false);
        }
        graph::shred(
            &self.db,
            &*self.blobs,
            &[iri_s],
            &Shred::Erase {
                request: Cid::of(signed),
                signed: signed.to_vec(),
            },
            now,
            "erase:after-graph-commit",
        )?;
        Ok(true)
    }

    /// Acknowledges an `until-ack` item: its content expires now (`ackedAt`, `expiredAt`, key
    /// shredded, blob deleted). False when the item is not `until-ack` or already expired.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `ItemNotFound`, or a host or graph failure.
    pub fn ack(&self, item_iri: &str, now: NodeTime) -> Result<bool, StoreError> {
        let _w = self.writable()?;
        let info = graph::item_info(&self.db.now(), item_iri)?.ok_or_else(|| {
            StoreError::ItemNotFound {
                iri: item_iri.to_string(),
            }
        })?;
        if info.retention.as_deref() != Some("until-ack")
            || info.expired_at.is_some()
            || info.erased_at.is_some()
        {
            return Ok(false);
        }
        graph::shred(
            &self.db,
            &*self.blobs,
            &[item_iri.to_string()],
            &Shred::Ack,
            now,
            "expire:after-graph-commit",
        )?;
        Ok(true)
    }

    /// Claims the lease on `(subject, key)` for `holder` (all three IRIs) at node time `at` until
    /// `until` (exclusive), in the file's volatile table: granted unless another holder's lease
    /// is live at `at`; the holder's own claim renews it. A lease is not a statement and has no
    /// history; a granted claim records a `tx` row and nothing else.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, or a graph failure (`InvalidLease` when `until <= at`).
    // @tg: [[decisions-relay#Subscriptions hold leases in the owner file]]
    pub fn claim_lease(
        &self,
        subject: &str,
        key: &str,
        holder: &str,
        at: NodeTime,
        until: i64,
    ) -> Result<tiramemsu::LeaseClaim, StoreError> {
        let _w = self.writable()?;
        let mut out = None;
        self.db.transact(TxOptions::default(), |tx| {
            out = Some(tx.claim_lease(iri(subject), iri(key), iri(holder), at.0, until)?);
            Ok(())
        })?;
        out.ok_or_else(|| StoreError::Inconsistent("lease claim returned no outcome".into()))
    }

    /// Releases an item's blob at node time `now`, whatever its retention: in one transaction,
    /// shreds its key and records `expiredAt`, then deletes the blob (m2-mailbox design D10, D11:
    /// acked opaque entries and unfetched opaque payloads). The item, its CIDs and provenance stay.
    /// False, with nothing written, when the item has no blob or its content is already gone.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `ItemNotFound`, or a host or graph failure.
    pub fn release_blob(&self, item_iri: &str, now: NodeTime) -> Result<bool, StoreError> {
        let _w = self.writable()?;
        let info = graph::item_info(&self.db.now(), item_iri)?.ok_or_else(|| {
            StoreError::ItemNotFound {
                iri: item_iri.to_string(),
            }
        })?;
        if info.data_cid.is_none() || info.expired_at.is_some() || info.erased_at.is_some() {
            return Ok(false);
        }
        graph::shred(
            &self.db,
            &*self.blobs,
            &[item_iri.to_string()],
            &Shred::Expire,
            now,
            "expire:after-graph-commit",
        )?;
        Ok(true)
    }

    /// [`Self::claim_lease`], first releasing `replace`'s lease on `(subject, key)` in the same
    /// transaction (m2-mailbox design D7: a lease whose grant chain is revoked is not live, so a
    /// claim releases it before claiming).
    ///
    /// # Errors
    ///
    /// `ReadOnly`, or a graph failure (`InvalidLease` when `until <= at`).
    pub fn claim_lease_replacing(
        &self,
        subject: &str,
        key: &str,
        replace: &str,
        holder: &str,
        at: NodeTime,
        until: i64,
    ) -> Result<tiramemsu::LeaseClaim, StoreError> {
        let _w = self.writable()?;
        let mut out = None;
        self.db.transact(TxOptions::default(), |tx| {
            tx.release_lease(iri(subject), iri(key), iri(replace))?;
            out = Some(tx.claim_lease(iri(subject), iri(key), iri(holder), at.0, until)?);
            Ok(())
        })?;
        out.ok_or_else(|| StoreError::Inconsistent("lease claim returned no outcome".into()))
    }

    /// Releases `holder`'s lease on `(subject, key)`, live or expired; false when there is none
    /// or another holder has it.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, or a graph failure.
    pub fn release_lease(
        &self,
        subject: &str,
        key: &str,
        holder: &str,
    ) -> Result<bool, StoreError> {
        let _w = self.writable()?;
        let mut out = false;
        self.db.transact(TxOptions::default(), |tx| {
            out = tx.release_lease(iri(subject), iri(key), iri(holder))?;
            Ok(())
        })?;
        Ok(out)
    }

    /// The leases on `subject` live at node time `at`, as `(key IRI, lease)` ascending by key.
    ///
    /// # Errors
    ///
    /// A graph failure.
    pub fn live_leases(
        &self,
        subject: &str,
        at: NodeTime,
    ) -> Result<Vec<(String, tiramemsu::Lease)>, StoreError> {
        let view = self.db.now();
        let Some(s) = view.encode(&iri(subject))? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for (ls, key, lease) in view.leases(at.0)? {
            if ls != s {
                continue;
            }
            if let Value::Iri(k) = view.decode(key)? {
                out.push((k, lease));
            }
        }
        Ok(out)
    }

    /// Writes a backup: a snapshot of the graph file as of the last committed transaction `t`,
    /// and every blob referenced by a non-erased, non-expired item as of `t`. Writers wait while
    /// the backup runs.
    ///
    /// # Errors
    ///
    /// `ReadOnly`, `BlobCorrupt` when a referenced blob is missing, or a host or graph failure.
    // @tg: implements:: [[openspec:owner-storage#Backups are consistent units]]
    pub fn backup(&self, sink: &mut dyn BackupSink) -> Result<BackupManifest, StoreError> {
        let _w = self.writable()?;
        let t = self.db.last_t()?;
        let snapshot = self.host.snapshot_graph(&self.name, &self.db)?;
        let refs = graph::live_refs(&self.db.as_of(TimeRef::Tx(t)))?;
        sink.put_graph(&snapshot)?;
        for cid in refs.keys() {
            let file = self
                .blobs
                .get(&cid.to_string())?
                .ok_or(StoreError::BlobCorrupt { cid: *cid })?;
            sink.put_blob(cid, &file)?;
        }
        let manifest = BackupManifest {
            t,
            blobs: refs.keys().copied().collect(),
        };
        sink.finish(&manifest)?;
        Ok(manifest)
    }

    /// Restores the store of `vid` from `source` and re-applies `erasure_log`, then opens it for
    /// writing. Every log entry is verified with `verifier` first; the snapshot is unpacked into a
    /// staging store, each logged erasure whose record it holds is re-applied with its original
    /// `erasedAt`, and every blob a non-erased, non-expired item references must be present and
    /// decrypt to its CID. Only then is the staging store renamed into place and opened; on any
    /// failure it is removed and nothing is opened.
    ///
    /// # Errors
    ///
    /// `StoreExists`, `ErasureLogInvalid { entry }`, `BackupIncomplete { missing }`,
    /// `UnsupportedLayout`, or a host or graph failure.
    // @tg: implements:: [[openspec:owner-storage#Backups are consistent units]]
    // @tg: implements:: [[openspec:owner-storage#Erasures survive restore]]
    pub fn restore(
        host: Arc<dyn StoreHost>,
        vid: &str,
        source: &dyn BackupSource,
        erasure_log: &[u8],
        verifier: &dyn ErasureVerifier,
    ) -> Result<OwnerStore, StoreError> {
        let name = StoreName::for_vid(vid);
        if host.exists(&name)? {
            return Err(StoreError::StoreExists);
        }
        let entries = erasure_log::parse(erasure_log)?;
        for (n, e) in entries.iter().enumerate() {
            let v = verifier
                .verify(&e.signed)
                .map_err(|_| StoreError::ErasureLogInvalid { entry: n })?;
            if v.author != vid || v.record != e.record {
                return Err(StoreError::ErasureLogInvalid { entry: n });
            }
        }
        let staging = name.staging();
        host.remove_store(&staging)?;
        let staged = stage(&*host, vid, &staging, source, &entries, erasure_log);
        if let Err(e) = staged {
            let _ = host.remove_store(&staging);
            return Err(e);
        }
        host.rename_store(&staging, &name)?;
        OwnerStore::open(host, vid, OpenMode::Write)
    }

    /// Re-applies every log entry whose record exists and is not yet erased.
    fn replay_erasure_log(&self) -> Result<u64, StoreError> {
        let log = self.host.read_erasure_log(&self.name)?;
        let entries = erasure_log::parse(&log)?;
        apply_log(&self.db, &*self.blobs, &entries)
    }

    /// Deletes every blob no non-erased, non-expired item references.
    // @tg: implements:: [[openspec:relay-host#Crash recovery keeps write order]] {note: "orphans of an interrupted write deleted at open"}
    fn collect_orphans(&self) -> Result<(u64, u64), StoreError> {
        let refs = graph::live_refs(&self.db.now())?;
        let mut n = 0u64;
        let mut bytes = 0u64;
        for b in self.blobs.list()? {
            let referenced = Cid::parse(&b.key).is_ok_and(|c| refs.contains_key(&c));
            if referenced {
                continue;
            }
            if n > 0 {
                crate::fail_point("open:collecting")?;
            }
            if self.blobs.delete(&b.key)? {
                n += 1;
                bytes += b.size;
            }
        }
        Ok((n, bytes))
    }
}

fn refusal_id(r: &Refusal<'_>) -> Cid {
    let mut b = Vec::new();
    b.extend_from_slice(b"credenza/refusal-receipt/v1\0");
    b.extend_from_slice(r.sender.as_bytes());
    b.push(0);
    b.extend_from_slice(&Cid::of(r.payload).to_bytes());
    b.extend_from_slice(&r.received_at.0.to_be_bytes());
    b.extend_from_slice(r.stage.as_bytes());
    b.push(0);
    b.extend_from_slice(r.rule.as_bytes());
    Cid::of(&b)
}

fn apply_log(db: &Db, blobs: &dyn BlobStore, entries: &[LogEntry]) -> Result<u64, StoreError> {
    if entries.is_empty() {
        return Ok(0);
    }
    // the records already erased, read once
    let erased: std::collections::BTreeSet<String> = {
        let view = db.now();
        let mut set = std::collections::BTreeSet::new();
        if let Some(p) = view.encode(&iri(vocab::ERASED_AT))? {
            for t in view.triples(None, Some(p), None)? {
                if let Value::Iri(s) = view.decode(t.s)? {
                    set.insert(s);
                }
            }
        }
        set
    };
    let mut n = 0;
    for e in entries {
        let record = vocab::record_iri(&e.record);
        if erased.contains(&record) {
            continue;
        }
        let pending = matches!(
            graph::item_info(&db.now(), &record)?,
            Some(i) if i.kind == ItemKind::Record && i.erased_at.is_none()
        );
        if pending {
            graph::shred(
                db,
                blobs,
                &[record],
                &Shred::Erase {
                    request: Cid::of(&e.signed),
                    signed: e.signed.clone(),
                },
                e.erased_at,
                "erase:after-graph-commit",
            )?;
            n += 1;
        }
    }
    Ok(n)
}

fn stage(
    host: &dyn StoreHost,
    vid: &str,
    staging: &StoreName,
    source: &dyn BackupSource,
    entries: &[LogEntry],
    erasure_log: &[u8],
) -> Result<(), StoreError> {
    host.install_graph(staging, &source.graph()?)?;
    let blobs = host.blobs(staging)?;
    for cid in source.blob_cids()? {
        if let Some(file) = source.blob(&cid)? {
            blobs.put(&cid.to_string(), &file)?;
        }
    }
    let db = host.open_graph(staging, false)?;
    {
        let view = db.now();
        let found = graph::layout(&view)?;
        if found != LAYOUT_VERSION {
            return Err(StoreError::UnsupportedLayout {
                found,
                supported: LAYOUT_VERSION,
            });
        }
        if graph::owner(&view)?.as_deref() != Some(vid) {
            return Err(StoreError::Inconsistent(
                "the backup belongs to another owner VID".into(),
            ));
        }
    }
    apply_log(&db, &*blobs, entries)?;
    let mut missing = Vec::new();
    {
        let view = db.now();
        for (cid, items) in graph::live_refs(&view)? {
            let ok = items
                .first()
                .is_some_and(|&i| graph::read_blob(&view, &*blobs, &cid, i).is_ok());
            if !ok {
                missing.push(cid);
            }
        }
    }
    if !missing.is_empty() {
        return Err(StoreError::BackupIncomplete { missing });
    }
    if !erasure_log.is_empty() {
        host.append_erasure_log(staging, erasure_log)?;
    }
    drop(db);
    Ok(())
}

/// Attaches the content key of an imported blob to `item_iri` inside a merge transaction, so the
/// statements and the key commit together.
///
/// # Errors
///
/// A graph failure, or an invalid key length.
pub fn attach_content_key(
    tx: &mut tiramemsu::Tx<'_>,
    item_iri: &str,
    key: &[u8],
) -> tiramemsu::Result<()> {
    use crate::part::{AssertIn, PartGraph};
    let key = seal::key_from_slice(key)
        .ok_or_else(|| tiramemsu::Error::custom("content key has the wrong length"))?;
    let hex = seal::key_to_hex(&key);
    tx.assert_in(
        PartGraph::ItemOf(item_iri),
        iri(item_iri),
        iri(vocab::CONTENT_KEY),
        Value::str(hex.as_str()),
        Valid::ALWAYS,
    )?;
    Ok(())
}
