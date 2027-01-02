//! The storage suite that runs unchanged against every host (`owner-storage` "Same storage
//! behaviour on native and wasm32"): natively against `cz-store-native` (`tests/native.rs`) and in
//! headless Chromium against `cz-store-opfs` (`tests/browser.rs`). [`suite_tests!`] is the one
//! test list both files expand, so both runs pass the same test names.
//!
//! The bodies are those of `cz-store`'s own tests, with every look at the host's files made
//! through the host traits ([`StoreHost`], [`BlobStore`]) instead of the native filesystem. Tests
//! that need what only one platform has stay in `cz-store`: threads (`backup_during_writes`,
//! the concurrent-writer and child-process lock tests), direct SQLite access to the file
//! (`direct_delete_is_rejected`) and the failpoint crash harness.
#![allow(dead_code)]

use std::any::Any;
use std::sync::Arc;
use std::time::Duration;

use cz_store::tiramemsu::{TimeRef, Valid, Value, View};
use cz_store::{
    BlobStore, Cid, ERASE_NOT_OWNER, ERASE_STAGE, EraseOutcome, ErasureRequest, ItemKind,
    ItemWrite, LAYOUT_VERSION, MemoryBackup, NodeTime, OpenMode, OpenReport, OwnerStore, Refusal,
    Retention, StoreError, StoreHost, StoreName, VerifiedErasure, parse_erasure_log, vocab,
};

/// Every test of the suite, in one list: `suite_tests!(m)` expands `m!(name, ...)`.
macro_rules! suite_tests {
    ($m:ident) => {
        $m!(
            two_owners_are_isolated,
            unknown_owner_is_not_created_implicitly,
            isolation_names_do_not_depend_on_vid_syntax,
            isolation_records_have_a_store_each_in_one_process,
            newer_layout_is_refused,
            layout_1_store_opens_only_through_the_migration,
            new_store_records_its_layout,
            lock_second_writer_in_process_is_refused,
            blobs_cid_vectors,
            duplicate_blob_write_is_a_no_op,
            corrupted_blob_is_detected,
            blob_file_holds_no_plaintext,
            swapped_blob_fails_authentication,
            encryption_receipt_blob_uses_the_receipt_key,
            orphan_is_removed,
            referenced_blobs_survive_collection,
            ttl_expiry,
            retention_not_yet_expired,
            retention_forever_is_never_swept,
            retention_until_ack_expires_on_ack,
            retention_shared_blob_outlives_one_expiry,
            owner_erases_a_credential,
            grantee_cannot_erase,
            later_backups_hold_no_erased_content,
            erasure_of_an_unknown_record_fails,
            never_forget_retraction_keeps_history,
            never_forget_as_of_reads_see_erased_records,
            backup_blob_missing_from_backup,
            erasure_log_backup_older_than_an_erasure,
            erasure_log_tampered_entry_is_refused,
            erasure_log_entry_with_a_bad_signature_is_refused,
            erasure_log_is_replayed_on_open_after_a_crash,
            quota_exceeded_fails_with_storage_full,
        );
    };
}

pub const ALICE: &str = "did:webvh:alice.example";
pub const BOB: &str = "did:webvh:bob.example";
pub const T0: NodeTime = NodeTime(1_700_000_000_000);

/// Makes fresh, empty hosts of one kind.
pub trait Backend {
    /// A fresh, empty host.
    fn env(&self) -> Env;
    /// A fresh, empty host whose blob writes fail with `HostError::Full` past `bytes` in all.
    fn env_with_quota(&self, bytes: u64) -> Env;
}

/// One fresh host, removed when dropped.
pub struct Env {
    host: Arc<dyn StoreHost>,
    paths: Box<dyn Fn() -> Vec<String>>,
    _cleanup: Box<dyn Any>,
}

impl Env {
    /// `paths` lists every file and directory the host holds, relative to its root and
    /// slash-separated; `cleanup` is dropped with the env.
    pub fn new(
        host: Arc<dyn StoreHost>,
        paths: Box<dyn Fn() -> Vec<String>>,
        cleanup: Box<dyn Any>,
    ) -> Env {
        Env {
            host,
            paths,
            _cleanup: cleanup,
        }
    }

    pub fn host(&self) -> Arc<dyn StoreHost> {
        self.host.clone()
    }

    pub fn create(&self, vid: &str) -> OwnerStore {
        OwnerStore::open(self.host(), vid, OpenMode::Create).unwrap()
    }

    pub fn open(&self, vid: &str) -> OwnerStore {
        OwnerStore::open(self.host(), vid, OpenMode::Write).unwrap()
    }

    pub fn paths(&self) -> Vec<String> {
        (self.paths)()
    }

    pub fn blobs(&self, vid: &str) -> Arc<dyn BlobStore> {
        self.host.blobs(&StoreName::for_vid(vid)).unwrap()
    }

    /// The stored blob keys of `vid`, sorted.
    pub fn blob_keys(&self, vid: &str) -> Vec<String> {
        let mut v: Vec<String> = self
            .blobs(vid)
            .list()
            .unwrap()
            .into_iter()
            .map(|e| e.key)
            .collect();
        v.sort();
        v
    }

    pub fn blob(&self, vid: &str, cid: &Cid) -> Option<Vec<u8>> {
        self.blobs(vid).get(&cid.to_string()).unwrap()
    }

    pub fn has_blob(&self, vid: &str, cid: &Cid) -> bool {
        self.blob(vid, cid).is_some()
    }

    pub fn put_blob(&self, vid: &str, cid: &Cid, bytes: &[u8]) {
        self.blobs(vid).put(&cid.to_string(), bytes).unwrap();
    }

    pub fn delete_blob(&self, vid: &str, cid: &Cid) {
        assert!(self.blobs(vid).delete(&cid.to_string()).unwrap());
    }

    /// The bytes of a consistent copy of `vid`'s graph file; the store must be closed.
    pub fn graph_bytes(&self, vid: &str) -> Vec<u8> {
        let name = StoreName::for_vid(vid);
        let db = self.host.open_graph(&name, false).unwrap();
        self.host.snapshot_graph(&name, &db).unwrap()
    }
}

/// The record id of the `n`-th test message of `vid`.
pub fn message_cid(vid: &str, n: u64) -> Cid {
    Cid::of(format!("signed-message:{vid}:{n}").as_bytes())
}

pub struct Written {
    pub cid: Cid,
    pub iri: String,
    pub data_cid: Option<Cid>,
    pub t: u64,
}

/// Commits record `n` of the store's owner with `data`, an author and an `admittedUnder` layer.
pub fn record(
    store: &OwnerStore,
    n: u64,
    data: Option<&[u8]>,
    retention: Retention,
    at: NodeTime,
) -> Written {
    let cid = message_cid(store.vid(), n);
    let iri = vocab::record_iri(&cid);
    let s = Value::iri(iri.clone());
    let report = store
        .commit(
            &[ItemWrite {
                kind: ItemKind::Record,
                iri: iri.clone(),
                data,
                retention,
                received_at: at,
            }],
            |tx| {
                tx.assert(
                    &s,
                    Value::iri("urn:cz:p:author"),
                    Value::str(store.vid()),
                    Valid::ALWAYS,
                )?;
                tx.assert(
                    &s,
                    Value::iri("urn:cz:p:admittedUnder"),
                    Value::str("owner"),
                    Valid::ALWAYS,
                )?;
                Ok(())
            },
        )
        .unwrap();
    let data_cid = report.items[0].data_cid;
    Written {
        cid,
        iri,
        data_cid,
        t: report.t,
    }
}

/// The decoded objects of `(iri, p, ?)` in `view`.
pub fn objects(view: &View<'_>, iri: &str, p: &str) -> Vec<Value> {
    let (Some(s), Some(p)) = (
        view.encode(&Value::iri(iri)).unwrap(),
        view.encode(&Value::iri(p)).unwrap(),
    ) else {
        return Vec::new();
    };
    view.triples(Some(s), Some(p), None)
        .unwrap()
        .into_iter()
        .map(|t| view.decode(t.o).unwrap())
        .collect()
}

/// Every live statement of `view`, decoded, sorted.
pub fn statements(view: &View<'_>) -> Vec<String> {
    let mut v: Vec<String> = view
        .triples(None, None, None)
        .unwrap()
        .into_iter()
        .map(|t| {
            format!(
                "{:?} {:?} {:?} {:?} t{}",
                t.eid,
                view.decode(t.s).unwrap(),
                view.decode(t.p).unwrap(),
                view.decode(t.o).unwrap(),
                t.t_add.0
            )
        })
        .collect();
    v.sort();
    v
}

/// An owner-signed erasure request (composite Ed25519 + ML-DSA-65 over JCS of the payload) and a
/// verifier for it.
pub struct Signer {
    key: cz_crypto::composite::CompositeSigningKey,
    pub vid: String,
}

impl Signer {
    pub fn new(vid: &str, seed: u8) -> Signer {
        Signer {
            key: cz_crypto::composite::CompositeSigningKey::from_seeds(
                &[seed; 32],
                &[seed ^ 0x5a; 32],
            ),
            vid: vid.to_string(),
        }
    }

    /// The signed bytes of a request by `self.vid` to erase `record`.
    pub fn erase_request(&self, record: &Cid) -> Vec<u8> {
        use rand_core::SeedableRng as _;
        let payload = serde_json::json!({
            "author": self.vid,
            "erase": record.to_string(),
            "type": "credenza/erase",
        })
        .to_string();
        let mut rng = chacha20::ChaCha20Rng::from_seed([7; 32]);
        let sig = self.key.sign(payload.as_bytes(), &mut rng).unwrap();
        serde_json::json!({ "payload": payload, "sig": sig })
            .to_string()
            .into_bytes()
    }

    /// Verifies requests against this signer's public key.
    pub fn verifier(&self) -> impl Fn(&[u8]) -> Result<VerifiedErasure, String> + use<> {
        let pk = self.key.public_key();
        move |signed: &[u8]| {
            let v: serde_json::Value = serde_json::from_slice(signed).map_err(|e| e.to_string())?;
            let payload = v["payload"].as_str().ok_or("no payload")?;
            let sig = v["sig"].as_str().ok_or("no sig")?;
            cz_crypto::composite::verify(&pk, payload.as_bytes(), sig)
                .map_err(|e| e.to_string())?;
            let p: serde_json::Value = serde_json::from_str(payload).map_err(|e| e.to_string())?;
            Ok(VerifiedErasure {
                author: p["author"].as_str().ok_or("no author")?.to_string(),
                record: Cid::parse(p["erase"].as_str().ok_or("no record")?)
                    .map_err(|e| e.to_string())?,
            })
        }
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

// ---------------------------------------------------------------- one store per owner VID

fn ingest_one(store: &OwnerStore, data: &[u8]) -> (String, String) {
    let w = record(store, 1, Some(data), Retention::Forever, T0);
    let receipt = store
        .write_refusal(&Refusal {
            sender: "did:webvh:stranger.example",
            payload: b"refused payload",
            received_at: T0,
            stage: "admission",
            rule: "no-rule-matched",
        })
        .unwrap();
    (w.iri, receipt)
}

pub fn two_owners_are_isolated(b: &dyn Backend) {
    let env = b.env();
    let a = env.create("did:webvh:a");
    let bs = env.create("did:webvh:b");
    let (rec_a, rcpt_a) = ingest_one(&a, b"data of a");
    let (rec_b, rcpt_b) = ingest_one(&bs, b"data of b");

    let mut items_a = a.items().unwrap();
    items_a.sort();
    let mut want_a = vec![rec_a.clone(), rcpt_a.clone()];
    want_a.sort();
    assert_eq!(items_a, want_a);
    let mut items_b = bs.items().unwrap();
    items_b.sort();
    let mut want_b = vec![rec_b.clone(), rcpt_b];
    want_b.sort();
    assert_eq!(items_b, want_b);

    // exactly one blob each, and each store reads only its own data
    assert_eq!(env.blob_keys("did:webvh:a").len(), 1);
    assert_eq!(env.blob_keys("did:webvh:b").len(), 1);
    assert_eq!(a.read_data(&rec_a).unwrap().unwrap(), b"data of a");
    assert!(matches!(
        a.read_data(&rec_b),
        Err(StoreError::ItemNotFound { .. })
    ));

    // a query over every statement of a's store finds nothing written by b
    let all_a = statements(&a.db().now());
    assert!(!all_a.is_empty());
    for s in &all_a {
        assert!(!s.contains("did:webvh:b"), "{s}");
        assert!(!s.contains(&rec_b), "{s}");
    }
    // two graph files
    let paths = env.paths();
    for vid in ["did:webvh:a", "did:webvh:b"] {
        let graph = format!("graphs/{}", StoreName::for_vid(vid).as_hex());
        assert!(paths.contains(&graph), "{graph} not in {paths:?}");
    }
}

pub fn unknown_owner_is_not_created_implicitly(b: &dyn Backend) {
    let env = b.env();
    for mode in [OpenMode::Write, OpenMode::Read] {
        let r = OwnerStore::open(env.host(), "did:webvh:nobody", mode);
        assert!(matches!(r, Err(StoreError::OwnerNotFound)), "{r:?}");
    }
    // no file or directory was created
    assert_eq!(env.paths(), Vec::<String>::new());
    assert!(
        !env.host()
            .exists(&StoreName::for_vid("did:webvh:nobody"))
            .unwrap()
    );
}

pub fn isolation_names_do_not_depend_on_vid_syntax(b: &dyn Backend) {
    let env = b.env();
    let vid = "did:webvh:QmSCID:example.com%3A8443:users/alice";
    let store = env.create(vid);
    let w = record(&store, 1, Some(b"x"), Retention::Forever, T0);
    let hex = StoreName::for_vid(vid).as_hex();
    let paths = env.paths();
    assert!(paths.contains(&format!("graphs/{hex}")), "{paths:?}");
    assert!(
        paths.contains(&format!("blobs/{hex}/{}", w.data_cid.unwrap())),
        "{paths:?}"
    );
    // every name is fixed: a directory of the layout, the 64-hex store name (with SQLite's
    // sidecar suffixes) or a blob CID; nothing of the VID's syntax reaches the host
    for p in &paths {
        for part in p.split('/') {
            let base = part
                .strip_suffix("-journal")
                .or_else(|| part.strip_suffix("-wal"))
                .or_else(|| part.strip_suffix("-shm"))
                .unwrap_or(part);
            assert!(
                matches!(part, "graphs" | "blobs" | "locks" | "erasure-logs")
                    || is_hex64(base)
                    || Cid::parse(part).is_ok(),
                "{p}"
            );
        }
    }
}

pub fn isolation_records_have_a_store_each_in_one_process(b: &dyn Backend) {
    // the same record id in two stores stays two records
    let env = b.env();
    let a = env.create(ALICE);
    let bs = env.create(BOB);
    let cid = message_cid("shared", 1);
    for s in [&a, &bs] {
        s.commit(
            &[ItemWrite {
                kind: ItemKind::Record,
                iri: vocab::record_iri(&cid),
                data: Some(s.vid().as_bytes()),
                retention: Retention::Forever,
                received_at: NodeTime(1),
            }],
            |_| Ok(()),
        )
        .unwrap();
    }
    let iri = vocab::record_iri(&cid);
    assert_eq!(a.read_data(&iri).unwrap().unwrap(), ALICE.as_bytes());
    assert_eq!(bs.read_data(&iri).unwrap().unwrap(), BOB.as_bytes());
    assert_eq!(
        objects(&a.db().now(), vocab::STORE, vocab::OWNER_VID),
        vec![Value::str(ALICE)]
    );
}

// ---------------------------------------------------------------- store layout is versioned

/// A fixture store that records layout `n`: created by this core (layout 2), then rewritten
/// with tiramemsu directly, through the host.
fn layout_fixture(env: &Env, vid: &str, n: i64) -> u64 {
    let store = env.create(vid);
    record(&store, 1, Some(b"payload"), Retention::Forever, T0);
    drop(store);
    let db = env
        .host()
        .open_graph(&StoreName::for_vid(vid), false)
        .unwrap();
    if n != 2 {
        db.transact(Default::default(), |tx| {
            let s = tx.encode(Value::iri(vocab::STORE))?;
            let p = tx.encode(Value::iri(vocab::LAYOUT_VERSION))?;
            tx.retract_matching(Some(s), Some(p), None)?;
            tx.assert(
                Value::iri(vocab::STORE),
                Value::iri(vocab::LAYOUT_VERSION),
                Value::Int(n),
                Valid::ALWAYS,
            )?;
            Ok(())
        })
        .unwrap();
    }
    db.last_t().unwrap()
}

pub fn newer_layout_is_refused(b: &dyn Backend) {
    let env = b.env();
    let before = layout_fixture(&env, ALICE, 3);
    for mode in [OpenMode::Write, OpenMode::Read, OpenMode::Create] {
        let r = OwnerStore::open(env.host(), ALICE, mode);
        assert_eq!(
            r.err(),
            Some(StoreError::UnsupportedLayout {
                found: 3,
                supported: 2
            })
        );
    }
    // nothing was written
    let db = env
        .host()
        .open_graph(&StoreName::for_vid(ALICE), false)
        .unwrap();
    assert_eq!(db.last_t().unwrap(), before);
}

pub fn layout_1_store_opens_only_through_the_migration(b: &dyn Backend) {
    let env = b.env();
    let before = layout_fixture(&env, ALICE, 1);
    for mode in [OpenMode::Write, OpenMode::Read] {
        let r = OwnerStore::open(env.host(), ALICE, mode);
        assert_eq!(
            r.err(),
            Some(StoreError::UnsupportedLayout {
                found: 1,
                supported: LAYOUT_VERSION
            })
        );
    }
    let db = env
        .host()
        .open_graph(&StoreName::for_vid(ALICE), false)
        .unwrap();
    assert_eq!(db.last_t().unwrap(), before);
    drop(db);
    let first = cz_store::migrate(&env.host(), ALICE).unwrap();
    assert_eq!(first.from, 1);
    let store = env.open(ALICE);
    let after = store.last_t().unwrap();
    drop(store);
    let second = cz_store::migrate(&env.host(), ALICE).unwrap();
    assert_eq!((second.from, second.grouped), (LAYOUT_VERSION, 0));
    assert_eq!(env.open(ALICE).last_t().unwrap(), after);
}

pub fn new_store_records_its_layout(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let view = store.db().history();
    let first: Vec<_> = view
        .triples(None, None, None)
        .unwrap()
        .into_iter()
        .filter(|t| t.t_add.0 == 1)
        .map(|t| {
            (
                view.decode(t.s).unwrap(),
                view.decode(t.p).unwrap(),
                view.decode(t.o).unwrap(),
            )
        })
        .collect();
    assert_eq!(
        first,
        vec![(
            Value::iri(vocab::STORE),
            Value::iri(vocab::LAYOUT_VERSION),
            Value::Int(2)
        )]
    );
}

// ---------------------------------------------------------------- single writer per owner store

pub fn lock_second_writer_in_process_is_refused(b: &dyn Backend) {
    let env = b.env();
    let a = env.create(ALICE);
    assert_eq!(
        OwnerStore::open(env.host(), ALICE, OpenMode::Write).err(),
        Some(StoreError::StoreLocked)
    );
    // the writer still works, and once it is gone the next writer opens; a read-only store
    // refuses writes (readers beside a writer: cz-store-native's lock tests, as the browser's
    // single connection per file refuses them with StoreLocked)
    record(&a, 1, Some(b"written"), Retention::Forever, T0);
    drop(a);
    let r = OwnerStore::open(env.host(), ALICE, OpenMode::Read).unwrap();
    assert_eq!(
        r.sweep_expired(NodeTime(0)).err(),
        Some(StoreError::ReadOnly)
    );
    drop(r);
    let w = env.open(ALICE);
    assert_eq!(w.items().unwrap().len(), 1);
}

// ---------------------------------------------------------------- blobs are content addressed

/// CIDv1 `raw` sha2-256 base32 vectors (multiformats; `ipfs add --cid-version 1 --raw-leaves`).
pub fn blobs_cid_vectors(_: &dyn Backend) {
    let vectors: &[(&[u8], &str)] = &[
        (
            b"",
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
        ),
        (
            b"hello world",
            "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e",
        ),
    ];
    for (bytes, want) in vectors {
        let cid = Cid::of(bytes);
        assert_eq!(cid.to_string(), *want);
        assert_eq!(Cid::parse(want).unwrap(), cid);
        assert_eq!(Cid::from_binary(&cid.to_bytes()).unwrap(), cid);
    }
}

pub fn duplicate_blob_write_is_a_no_op(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let payload: Vec<u8> = (0..10 * 1024u32).map(|i| (i % 251) as u8).collect();
    let a = record(&store, 1, Some(&payload), Retention::Forever, T0);
    let file = env.blob(ALICE, &a.data_cid.unwrap()).unwrap();
    let bw = record(&store, 2, Some(&payload), Retention::Forever, T0);
    assert_eq!(a.data_cid, bw.data_cid);
    assert_eq!(a.data_cid, Some(Cid::of(&payload)));
    assert_eq!(env.blob_keys(ALICE).len(), 1);
    // the second write did not touch the stored file
    assert_eq!(env.blob(ALICE, &a.data_cid.unwrap()).unwrap(), file);
    assert_eq!(store.read_data(&a.iri).unwrap().unwrap(), payload);
    assert_eq!(store.read_data(&bw.iri).unwrap().unwrap(), payload);
}

pub fn corrupted_blob_is_detected(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = record(&store, 1, Some(b"some record data"), Retention::Forever, T0);
    let cid = w.data_cid.unwrap();
    let bytes = env.blob(ALICE, &cid).unwrap();
    for i in [0, 12, bytes.len() / 2, bytes.len() - 1] {
        let mut flipped = bytes.clone();
        flipped[i] ^= 0x01;
        env.put_blob(ALICE, &cid, &flipped);
        assert_eq!(
            store.read_data(&w.iri),
            Err(StoreError::BlobCorrupt { cid }),
            "byte {i}"
        );
    }
    // a missing blob is corrupt too, and the intact one reads again
    env.delete_blob(ALICE, &cid);
    assert_eq!(
        store.read_data(&w.iri),
        Err(StoreError::BlobCorrupt { cid })
    );
    env.put_blob(ALICE, &cid, &bytes);
    assert_eq!(
        store.read_data(&w.iri).unwrap().unwrap(),
        b"some record data"
    );
}

// ---------------------------------------------------------------- blob content is encrypted

pub fn blob_file_holds_no_plaintext(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = record(
        &store,
        1,
        Some(br#"{"name":"Alice Example"}"#),
        Retention::Forever,
        T0,
    );
    let keys = env.blob_keys(ALICE);
    assert_eq!(keys.len(), 1);
    for k in keys {
        let file = env.blobs(ALICE).get(&k).unwrap().unwrap();
        assert!(!contains(&file, b"Alice Example"));
    }
    assert_eq!(
        store.read_data(&w.iri).unwrap().unwrap(),
        br#"{"name":"Alice Example"}"#
    );
    // the content key is a sealed literal: the graph file does not hold it in clear
    let key = match &objects(&store.db().now(), &w.iri, vocab::CONTENT_KEY)[..] {
        [Value::Str(k)] => k.clone(),
        other => panic!("{other:?}"),
    };
    drop(store);
    let graph = env.graph_bytes(ALICE);
    assert!(graph.starts_with(b"SQLite format 3\0"));
    assert!(!contains(&graph, key.as_bytes()));
}

pub fn swapped_blob_fails_authentication(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let a = record(&store, 1, Some(b"first record"), Retention::Forever, T0);
    let bw = record(&store, 2, Some(b"second record"), Retention::Forever, T0);
    let (ca, cb) = (a.data_cid.unwrap(), bw.data_cid.unwrap());
    let (fa, fb) = (env.blob(ALICE, &ca).unwrap(), env.blob(ALICE, &cb).unwrap());
    env.put_blob(ALICE, &ca, &fb);
    env.put_blob(ALICE, &cb, &fa);
    assert_eq!(
        store.read_data(&a.iri),
        Err(StoreError::BlobCorrupt { cid: ca })
    );
    assert_eq!(
        store.read_data(&bw.iri),
        Err(StoreError::BlobCorrupt { cid: cb })
    );
}

pub fn encryption_receipt_blob_uses_the_receipt_key(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let receipt = vocab::receipt_iri(&message_cid("receipt", 1));
    store
        .commit(
            &[ItemWrite {
                kind: ItemKind::Receipt,
                iri: receipt.clone(),
                data: Some(b"receipt-only content"),
                retention: Retention::UntilAck,
                received_at: T0,
            }],
            |_| Ok(()),
        )
        .unwrap();
    assert_eq!(
        store.read_data(&receipt).unwrap().unwrap(),
        b"receipt-only content"
    );
    // shredding the receipt's own subject key makes its blob unreadable
    assert!(store.ack(&receipt, T0).unwrap());
    assert_eq!(store.read_data(&receipt), Err(StoreError::ContentErased));
    assert_eq!(
        objects(&store.db().now(), &receipt, vocab::CONTENT_KEY),
        vec![Value::Erased]
    );
    assert!(env.blob_keys(ALICE).is_empty());
}

// ---------------------------------------------------------------- orphan blobs

pub fn orphan_is_removed(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let kept = record(&store, 1, Some(b"referenced"), Retention::Forever, T0);
    drop(store);
    // a 4 KiB blob that no statement references
    let orphan = Cid::of(b"never committed");
    env.put_blob(ALICE, &orphan, &[0xab; 4096]);
    assert_eq!(env.blob_keys(ALICE).len(), 2);

    // a reader does not collect
    let reader = OwnerStore::open(env.host(), ALICE, OpenMode::Read).unwrap();
    assert_eq!(reader.open_report(), OpenReport::default());
    drop(reader);
    assert_eq!(env.blob_keys(ALICE).len(), 2);

    let store = env.open(ALICE);
    let r = store.open_report();
    assert_eq!((r.orphans_collected, r.bytes), (1, 4096));
    assert!(!env.has_blob(ALICE, &orphan));
    assert_eq!(store.read_data(&kept.iri).unwrap().unwrap(), b"referenced");
}

pub fn referenced_blobs_survive_collection(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let written: Vec<_> = (0..50u64)
        .map(|n| {
            record(
                &store,
                n,
                Some(format!("blob {n}").as_bytes()),
                Retention::Forever,
                T0,
            )
        })
        .collect();
    drop(store);
    let store = env.open(ALICE);
    assert_eq!(store.open_report().orphans_collected, 0);
    assert_eq!(store.open_report().bytes, 0);
    assert_eq!(env.blob_keys(ALICE).len(), 50);
    for (n, w) in written.iter().enumerate() {
        assert_eq!(
            store.read_data(&w.iri).unwrap().unwrap(),
            format!("blob {n}").as_bytes()
        );
    }
}

// ---------------------------------------------------------------- retention expiry

const HOUR: Duration = Duration::from_secs(3600);

pub fn ttl_expiry(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = record(&store, 1, Some(b"ephemeral"), Retention::Ttl(HOUR), T0);
    let cid = w.data_cid.unwrap();
    assert!(env.has_blob(ALICE, &cid));

    let at = T0.plus(HOUR);
    let report = store.sweep_expired(at).unwrap();
    assert_eq!(report.expired, vec![w.iri.clone()]);

    // blob deleted, key shredded, expiredAt recorded
    assert!(!env.has_blob(ALICE, &cid));
    let now = store.db().now();
    assert_eq!(
        objects(&now, &w.iri, vocab::CONTENT_KEY),
        vec![Value::Erased]
    );
    assert_eq!(store.read_data(&w.iri), Err(StoreError::ContentErased));
    let info = store.item(&w.iri).unwrap().unwrap();
    assert_eq!(info.expired_at, Some(at));
    // the record node, its CID and its admittedUnder layer are still there
    assert_eq!(info.data_cid, Some(cid));
    assert_eq!(info.received_at, Some(T0));
    assert_eq!(
        objects(&now, &w.iri, "urn:cz:p:admittedUnder"),
        vec![Value::str("owner")]
    );
    assert_eq!(
        objects(&now, &w.iri, "urn:cz:p:author"),
        vec![Value::str(ALICE)]
    );
    // a second sweep finds nothing
    assert_eq!(
        store.sweep_expired(at.plus(HOUR)).unwrap().expired,
        Vec::<String>::new()
    );
}

pub fn retention_not_yet_expired(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = record(&store, 1, Some(b"ephemeral"), Retention::Ttl(HOUR), T0);
    let before = statements(&store.db().history());
    let t = store.last_t().unwrap();
    let report = store
        .sweep_expired(T0.plus(Duration::from_secs(59 * 60)))
        .unwrap();
    assert!(report.expired.is_empty());
    assert_eq!(report.t, None);
    assert_eq!(store.last_t().unwrap(), t);
    assert_eq!(statements(&store.db().history()), before);
    assert_eq!(store.read_data(&w.iri).unwrap().unwrap(), b"ephemeral");
}

pub fn retention_forever_is_never_swept(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = record(&store, 1, Some(b"kept"), Retention::Forever, T0);
    let ten_years = NodeTime(T0.0 + 10 * 366 * 24 * 3600 * 1000);
    let t = store.last_t().unwrap();
    assert!(store.sweep_expired(ten_years).unwrap().expired.is_empty());
    assert_eq!(store.last_t().unwrap(), t);
    assert!(env.has_blob(ALICE, &w.data_cid.unwrap()));
    assert_eq!(store.read_data(&w.iri).unwrap().unwrap(), b"kept");
    assert!(matches!(
        &objects(&store.db().now(), &w.iri, vocab::CONTENT_KEY)[..],
        [Value::Str(_)]
    ));
}

pub fn retention_until_ack_expires_on_ack(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = record(&store, 1, Some(b"deliver once"), Retention::UntilAck, T0);
    let forever = record(&store, 2, Some(b"other"), Retention::Forever, T0);
    // sweeping never expires until-ack items
    assert!(
        store
            .sweep_expired(NodeTime(i64::MAX))
            .unwrap()
            .expired
            .is_empty()
    );
    assert!(!store.ack(&forever.iri, T0).unwrap());
    let at = NodeTime(T0.0 + 5);
    assert!(store.ack(&w.iri, at).unwrap());
    assert!(!store.ack(&w.iri, at).unwrap());
    let info = store.item(&w.iri).unwrap().unwrap();
    assert_eq!((info.acked_at, info.expired_at), (Some(at), Some(at)));
    assert_eq!(store.read_data(&w.iri), Err(StoreError::ContentErased));
    assert!(!env.has_blob(ALICE, &w.data_cid.unwrap()));
    assert_eq!(store.read_data(&forever.iri).unwrap().unwrap(), b"other");
}

pub fn retention_shared_blob_outlives_one_expiry(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let short = record(&store, 1, Some(b"same bytes"), Retention::Ttl(HOUR), T0);
    let long = record(&store, 2, Some(b"same bytes"), Retention::Forever, T0);
    store.sweep_expired(T0.plus(HOUR)).unwrap();
    assert_eq!(store.read_data(&short.iri), Err(StoreError::ContentErased));
    assert_eq!(store.read_data(&long.iri).unwrap().unwrap(), b"same bytes");
}

// ---------------------------------------------------------------- owner-requested erasure

const VC: &[u8] = br#"{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"credentialSubject":{"name":"Alice Example"}}"#;
const NAME: &str = "urn:test:projected:name";
const T_ERASE: NodeTime = NodeTime(1_700_000_500_000);

/// A credential record whose projected literal is sealed under the record's subject key.
fn credential(store: &OwnerStore) -> Written {
    let cid = message_cid(store.vid(), 1);
    let iri = vocab::record_iri(&cid);
    let graph = Value::iri(vocab::record_graph(&cid));
    let s = Value::iri(iri.clone());
    let report = store
        .commit(
            &[ItemWrite {
                kind: ItemKind::Record,
                iri: iri.clone(),
                data: Some(VC),
                retention: Retention::Forever,
                received_at: T0,
            }],
            |tx| {
                tx.assert(
                    Value::iri(NAME),
                    Value::iri(vocab::SYS_SENSITIVE),
                    Value::Bool(true),
                    Valid::ALWAYS,
                )?;
                tx.assert(
                    &s,
                    Value::iri("urn:cz:p:author"),
                    Value::str(store.vid()),
                    Valid::ALWAYS,
                )?;
                tx.assert(
                    &s,
                    Value::iri("urn:cz:p:admittedUnder"),
                    Value::str("owner"),
                    Valid::ALWAYS,
                )?;
                let e = tx
                    .assert(
                        &s,
                        Value::iri(NAME),
                        Value::str("Alice Example"),
                        Valid::ALWAYS,
                    )?
                    .eid();
                tx.add_to_graph(e, &graph, Default::default())?;
                Ok(())
            },
        )
        .unwrap();
    Written {
        cid,
        iri,
        data_cid: report.items[0].data_cid,
        t: report.t,
    }
}

pub fn owner_erases_a_credential(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = credential(&store);
    assert_eq!(
        objects(&store.db().now(), &w.iri, NAME),
        vec![Value::str("Alice Example")]
    );
    let signer = Signer::new(ALICE, 1);
    let signed = signer.erase_request(&w.cid);
    let out = store
        .erase(
            &ErasureRequest {
                requester: ALICE,
                record: w.cid,
                signed: &signed,
            },
            T_ERASE,
        )
        .unwrap();
    let request = Cid::of(&signed);
    assert!(matches!(out, EraseOutcome::Erased { request: r, .. } if r == request));

    // data reads fail, projected literals read as erased, the blob is gone
    assert_eq!(store.read_data(&w.iri), Err(StoreError::ContentErased));
    let now = store.db().now();
    assert_eq!(objects(&now, &w.iri, NAME), vec![Value::Erased]);
    assert!(!env.has_blob(ALICE, &w.data_cid.unwrap()));
    // provenance stays: CID, author, receivedAt, admittedUnder, erasedAt, request
    let info = store.item(&w.iri).unwrap().unwrap();
    assert_eq!(info.data_cid, w.data_cid);
    assert_eq!(info.received_at, Some(T0));
    assert_eq!(info.erased_at, Some(T_ERASE));
    assert_eq!(info.erasure_request, Some(request));
    assert_eq!(
        objects(&now, &w.iri, "urn:cz:p:author"),
        vec![Value::str(ALICE)]
    );
    assert_eq!(
        objects(&now, &w.iri, "urn:cz:p:admittedUnder"),
        vec![Value::str("owner")]
    );
    // irreversible, and idempotent
    assert_eq!(
        store
            .erase(
                &ErasureRequest {
                    requester: ALICE,
                    record: w.cid,
                    signed: &signed
                },
                T_ERASE
            )
            .unwrap(),
        EraseOutcome::AlreadyErased
    );
    drop(store);
    let store = env.open(ALICE);
    assert_eq!(store.read_data(&w.iri), Err(StoreError::ContentErased));
    assert_eq!(store.open_report().erasures_replayed, 0);
}

pub fn grantee_cannot_erase(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = credential(&store);
    let grantee = "did:webvh:grantee.example";
    let signed = Signer::new(grantee, 2).erase_request(&w.cid);
    let out = store
        .erase(
            &ErasureRequest {
                requester: grantee,
                record: w.cid,
                signed: &signed,
            },
            T_ERASE,
        )
        .unwrap();
    let EraseOutcome::Refused {
        stage,
        rule,
        receipt,
    } = out
    else {
        panic!("{out:?}")
    };
    assert_eq!((stage, rule), (ERASE_STAGE, ERASE_NOT_OWNER));
    assert_eq!((stage, rule), ("admission", "erase-not-owner"));
    // the refusal receipt records who, what, when, stage and rule, and holds no content
    let info = store.item(&receipt).unwrap().unwrap();
    assert_eq!(info.kind, ItemKind::Receipt);
    assert_eq!(info.received_at, Some(T_ERASE));
    assert_eq!(info.data_cid, None);
    let now = store.db().now();
    assert_eq!(
        objects(&now, &receipt, vocab::SENDER),
        vec![Value::str(grantee)]
    );
    assert_eq!(
        objects(&now, &receipt, vocab::STAGE),
        vec![Value::str("admission")]
    );
    assert_eq!(
        objects(&now, &receipt, vocab::RULE),
        vec![Value::str("erase-not-owner")]
    );
    assert_eq!(
        objects(&now, &receipt, vocab::PAYLOAD_CID),
        vec![Value::str(Cid::of(&signed).to_string())]
    );
    // nothing was erased, and nothing logged
    assert_eq!(store.read_data(&w.iri).unwrap().unwrap(), VC);
    assert!(store.item(&w.iri).unwrap().unwrap().erased_at.is_none());
    assert!(store.erasure_log().unwrap().is_empty());
}

pub fn later_backups_hold_no_erased_content(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = credential(&store);
    let other = record(&store, 2, Some(b"unrelated"), Retention::Forever, T0);
    let signer = Signer::new(ALICE, 1);
    let signed = signer.erase_request(&w.cid);
    store
        .erase(
            &ErasureRequest {
                requester: ALICE,
                record: w.cid,
                signed: &signed,
            },
            T_ERASE,
        )
        .unwrap();
    let mut backup = MemoryBackup::new();
    let manifest = store.backup(&mut backup).unwrap();
    // no blob of the erased record, and its key destroyed in the snapshot
    assert!(!backup.blobs().contains_key(&w.data_cid.unwrap()));
    assert_eq!(manifest.blobs, vec![other.data_cid.unwrap()]);
    let log = store.erasure_log().unwrap();

    let env2 = b.env();
    let restored =
        OwnerStore::restore(env2.host(), ALICE, &backup, &log, &signer.verifier()).unwrap();
    assert_eq!(restored.read_data(&w.iri), Err(StoreError::ContentErased));
    assert_eq!(
        objects(&restored.db().now(), &w.iri, NAME),
        vec![Value::Erased]
    );
    assert_eq!(
        objects(&restored.db().now(), &w.iri, vocab::CONTENT_KEY),
        vec![Value::Erased]
    );
    let keys = restored
        .db()
        .seal_key_status(&Value::iri(w.iri.clone()))
        .unwrap();
    assert!(
        !keys.is_empty() && keys.iter().all(|k| !k.is_live()),
        "{keys:?}"
    );
    assert_eq!(
        restored.read_data(&other.iri).unwrap().unwrap(),
        b"unrelated"
    );
    // even without the erasure log the erased content stays erased
    let env3 = b.env();
    let bare = OwnerStore::restore(env3.host(), ALICE, &backup, &[], &signer.verifier()).unwrap();
    assert_eq!(bare.read_data(&w.iri), Err(StoreError::ContentErased));
}

pub fn erasure_of_an_unknown_record_fails(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let cid = message_cid(ALICE, 99);
    let r = store.erase(
        &ErasureRequest {
            requester: ALICE,
            record: cid,
            signed: b"x",
        },
        T0,
    );
    assert!(matches!(r, Err(StoreError::ItemNotFound { .. })), "{r:?}");
    assert!(store.erasure_log().unwrap().is_empty());
}

// ---------------------------------------------------------------- structure is never deleted

pub fn never_forget_retraction_keeps_history(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let cid = message_cid(ALICE, 1);
    let iri = vocab::record_iri(&cid);
    let graph = Value::iri(vocab::record_graph(&cid));
    let subject = Value::iri("did:example:subject");
    store
        .commit(
            &[ItemWrite {
                kind: ItemKind::Record,
                iri: iri.clone(),
                data: Some(b"{}"),
                retention: Retention::Forever,
                received_at: T0,
            }],
            |tx| {
                for (p, o) in [("urn:test:p:name", "Alice"), ("urn:test:p:city", "Kyiv")] {
                    let e = tx
                        .assert(&subject, Value::iri(p), Value::str(o), Valid::ALWAYS)?
                        .eid();
                    tx.add_to_graph(e, &graph, Default::default())?;
                }
                Ok(())
            },
        )
        .unwrap();
    let projected = |view: &View<'_>| {
        let mut v = objects(view, "did:example:subject", "urn:test:p:name");
        v.extend(objects(view, "did:example:subject", "urn:test:p:city"));
        v
    };
    let before = projected(&store.db().now());
    assert_eq!(before.len(), 2);
    // retract the projection (as a retraction cascade would)
    let t = store
        .commit(&[], |tx| {
            let s = tx.encode(&subject)?;
            tx.retract_matching(Some(s), None, None)?;
            Ok(())
        })
        .unwrap()
        .t;
    assert!(projected(&store.db().now()).is_empty());
    assert_eq!(projected(&store.db().as_of(TimeRef::Tx(t - 1))), before);
}

pub fn never_forget_as_of_reads_see_erased_records(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let w = record(&store, 1, Some(b"secret"), Retention::Forever, T0);
    let signed = Signer::new(ALICE, 1).erase_request(&w.cid);
    store
        .erase(
            &ErasureRequest {
                requester: ALICE,
                record: w.cid,
                signed: &signed,
            },
            NodeTime(T0.0 + 1),
        )
        .unwrap();
    // before the erasure the record and its key were there; after, the node still is
    let then = store.db().as_of(TimeRef::Tx(w.t));
    assert_eq!(
        objects(&then, &w.iri, vocab::KIND),
        vec![Value::iri(vocab::KIND_RECORD)]
    );
    assert_eq!(
        objects(&then, &w.iri, vocab::DATA_CID),
        vec![Value::str(w.data_cid.unwrap().to_string())]
    );
    assert!(objects(&then, &w.iri, vocab::ERASED_AT).is_empty());
    let now = store.db().now();
    assert_eq!(
        objects(&now, &w.iri, vocab::KIND),
        vec![Value::iri(vocab::KIND_RECORD)]
    );
    assert_eq!(
        objects(&now, &w.iri, vocab::DATA_CID),
        vec![Value::str(w.data_cid.unwrap().to_string())]
    );
    // the shredded key reads as erased in every view, past ones included
    assert_eq!(
        objects(&then, &w.iri, vocab::CONTENT_KEY),
        vec![Value::Erased]
    );
    // no statement was retracted by the erasure
    let history = store.db().history();
    assert!(
        history
            .triples(None, None, None)
            .unwrap()
            .iter()
            .all(|t| t.t_ret.is_none())
    );
}

// ---------------------------------------------------------------- backups

pub fn backup_blob_missing_from_backup(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let written: Vec<_> = (0..5u64)
        .map(|n| {
            record(
                &store,
                n,
                Some(format!("payload {n}").as_bytes()),
                Retention::Forever,
                T0,
            )
        })
        .collect();
    let mut backup = MemoryBackup::new();
    let manifest = store.backup(&mut backup).unwrap();
    assert_eq!(manifest.t, store.last_t().unwrap());
    assert_eq!(manifest.blobs.len(), 5);
    let gone = written[3].data_cid.unwrap();
    backup.remove_blob(&gone).unwrap();

    let env2 = b.env();
    let signer = Signer::new(ALICE, 1);
    let r = OwnerStore::restore(env2.host(), ALICE, &backup, &[], &signer.verifier());
    assert_eq!(
        r.err(),
        Some(StoreError::BackupIncomplete {
            missing: vec![gone]
        })
    );
    // the restored store was not opened, and nothing of it is left
    let name = StoreName::for_vid(ALICE);
    assert!(!env2.host().exists(&name).unwrap());
    assert!(!env2.host().exists(&name.staging()).unwrap());
    assert!(matches!(
        OwnerStore::open(env2.host(), ALICE, OpenMode::Write),
        Err(StoreError::OwnerNotFound)
    ));
    // a corrupt blob counts as missing too
    let mut corrupt = MemoryBackup::new();
    store.backup(&mut corrupt).unwrap();
    let bad = written[1].data_cid.unwrap();
    let mut file = corrupt.blobs()[&bad].clone();
    file[20] ^= 0xff;
    cz_store::BackupSink::put_blob(&mut corrupt, &bad, &file).unwrap();
    let r = OwnerStore::restore(env2.host(), ALICE, &corrupt, &[], &signer.verifier());
    assert_eq!(
        r.err(),
        Some(StoreError::BackupIncomplete { missing: vec![bad] })
    );
    // the complete backup restores
    let mut full = MemoryBackup::new();
    store.backup(&mut full).unwrap();
    let restored = OwnerStore::restore(env2.host(), ALICE, &full, &[], &signer.verifier()).unwrap();
    for (n, w) in written.iter().enumerate() {
        assert_eq!(
            restored.read_data(&w.iri).unwrap().unwrap(),
            format!("payload {n}").as_bytes()
        );
    }
    // restoring over an existing store is refused
    let again = OwnerStore::restore(env2.host(), ALICE, &full, &[], &signer.verifier());
    assert_eq!(again.err(), Some(StoreError::StoreExists));
}

// ---------------------------------------------------------------- erasures survive restore

pub fn erasure_log_backup_older_than_an_erasure(b: &dyn Backend) {
    let env = b.env();
    let store = env.create(ALICE);
    let signer = Signer::new(ALICE, 3);
    let target = record(&store, 0, Some(b"to be erased"), Retention::Forever, T0);
    let mut n = 1;
    while store.last_t().unwrap() < 100 {
        record(
            &store,
            n,
            Some(format!("filler {n}").as_bytes()),
            Retention::Forever,
            T0,
        );
        n += 1;
    }
    let mut backup = MemoryBackup::new();
    assert_eq!(store.backup(&mut backup).unwrap().t, 100);
    while store.last_t().unwrap() < 119 {
        record(
            &store,
            n,
            Some(format!("filler {n}").as_bytes()),
            Retention::Forever,
            T0,
        );
        n += 1;
    }
    let erased_at = NodeTime(T0.0 + 120_000);
    let signed = signer.erase_request(&target.cid);
    let out = store
        .erase(
            &ErasureRequest {
                requester: ALICE,
                record: target.cid,
                signed: &signed,
            },
            erased_at,
        )
        .unwrap();
    assert!(
        matches!(out, EraseOutcome::Erased { t: 120, .. }),
        "{out:?}"
    );
    let log = store.erasure_log().unwrap();
    assert_eq!(parse_erasure_log(&log).unwrap().len(), 1);

    // the backup alone would bring the content back
    let env_bare = b.env();
    let bare =
        OwnerStore::restore(env_bare.host(), ALICE, &backup, &[], &signer.verifier()).unwrap();
    assert_eq!(
        bare.read_data(&target.iri).unwrap().unwrap(),
        b"to be erased"
    );

    // with the log it stays erased, with the original erasedAt
    let env2 = b.env();
    let restored =
        OwnerStore::restore(env2.host(), ALICE, &backup, &log, &signer.verifier()).unwrap();
    assert_eq!(
        restored.read_data(&target.iri),
        Err(StoreError::ContentErased)
    );
    let info = restored.item(&target.iri).unwrap().unwrap();
    assert_eq!(info.erased_at, Some(erased_at));
    assert_eq!(info.erasure_request, Some(Cid::of(&signed)));
    assert!(!env2.has_blob(ALICE, &target.data_cid.unwrap()));
    // the restored store keeps the log for the next restore
    assert_eq!(restored.erasure_log().unwrap(), log);
    assert_eq!(
        restored
            .read_data(&vocab::record_iri(&message_cid(ALICE, 1)))
            .unwrap()
            .unwrap(),
        b"filler 1"
    );
}

/// A store with two erasures; returns its pre-erasure backup and its log.
fn two_erasures(
    b: &dyn Backend,
    signer: &Signer,
    forged: Option<&Signer>,
) -> (MemoryBackup, Vec<u8>, Vec<Written>) {
    let env = b.env();
    let store = env.create(ALICE);
    let w: Vec<_> = (0..3u64)
        .map(|n| {
            record(
                &store,
                n,
                Some(format!("r{n}").as_bytes()),
                Retention::Forever,
                T0,
            )
        })
        .collect();
    let mut backup = MemoryBackup::new();
    store.backup(&mut backup).unwrap();
    for (i, rec) in w.iter().take(2).enumerate() {
        let who = if i == 1 {
            forged.unwrap_or(signer)
        } else {
            signer
        };
        let signed = who.erase_request(&rec.cid);
        store
            .erase(
                &ErasureRequest {
                    requester: ALICE,
                    record: rec.cid,
                    signed: &signed,
                },
                NodeTime(T0.0 + i as i64),
            )
            .unwrap();
    }
    let log = store.erasure_log().unwrap();
    (backup, log, w)
}

pub fn erasure_log_tampered_entry_is_refused(b: &dyn Backend) {
    let signer = Signer::new(ALICE, 4);
    let (backup, log, w) = two_erasures(b, &signer, None);
    let entries = parse_erasure_log(&log).unwrap();
    assert_eq!(entries.len(), 2);
    let first_len = log.len() - (4 + 4 + 8 + 36 + entries[1].signed.len() + 32);
    // a modified byte anywhere in the second entry: magic, length, erasedAt, record, request, chain
    for offset in [0, 5, 9, 20, 60, 200, log.len() - first_len - 1] {
        let mut bad = log.clone();
        bad[first_len + offset] ^= 0x01;
        let env = b.env();
        let r = OwnerStore::restore(env.host(), ALICE, &backup, &bad, &signer.verifier());
        assert_eq!(
            r.err(),
            Some(StoreError::ErasureLogInvalid { entry: 1 }),
            "offset {offset}"
        );
        let name = StoreName::for_vid(ALICE);
        assert!(!env.host().exists(&name).unwrap());
        assert!(!env.host().exists(&name.staging()).unwrap());
    }
    // a modified byte in the first entry names entry 0
    let mut bad = log.clone();
    bad[30] ^= 0x80;
    let env = b.env();
    let r = OwnerStore::restore(env.host(), ALICE, &backup, &bad, &signer.verifier());
    assert_eq!(r.err(), Some(StoreError::ErasureLogInvalid { entry: 0 }));
    // the intact log restores with both erasures
    let env = b.env();
    let ok = OwnerStore::restore(env.host(), ALICE, &backup, &log, &signer.verifier()).unwrap();
    assert_eq!(ok.read_data(&w[0].iri), Err(StoreError::ContentErased));
    assert_eq!(ok.read_data(&w[1].iri), Err(StoreError::ContentErased));
    assert_eq!(ok.read_data(&w[2].iri).unwrap().unwrap(), b"r2");
}

pub fn erasure_log_entry_with_a_bad_signature_is_refused(b: &dyn Backend) {
    // a well-chained entry whose request is signed by another key
    let signer = Signer::new(ALICE, 5);
    let forger = Signer::new(ALICE, 6);
    let (backup, log, _) = two_erasures(b, &signer, Some(&forger));
    let env = b.env();
    let r = OwnerStore::restore(env.host(), ALICE, &backup, &log, &signer.verifier());
    assert_eq!(r.err(), Some(StoreError::ErasureLogInvalid { entry: 1 }));
    // and an entry signed by someone other than the owner
    let mallory = Signer::new("did:webvh:mallory.example", 7);
    let (backup, log, _) = two_erasures(b, &mallory, None);
    let r = OwnerStore::restore(env.host(), ALICE, &backup, &log, &mallory.verifier());
    assert_eq!(r.err(), Some(StoreError::ErasureLogInvalid { entry: 0 }));
}

pub fn erasure_log_is_replayed_on_open_after_a_crash(b: &dyn Backend) {
    // the log entry is durable before the graph commit; the next open re-applies it
    let env = b.env();
    let store = env.create(ALICE);
    let w = record(&store, 1, Some(b"erase me"), Retention::Forever, T0);
    let signed = Signer::new(ALICE, 8).erase_request(&w.cid);
    store
        .erase(
            &ErasureRequest {
                requester: ALICE,
                record: w.cid,
                signed: &signed,
            },
            NodeTime(9),
        )
        .unwrap();
    let log = store.erasure_log().unwrap();
    drop(store);
    // a second store whose log holds the entry but whose graph does not reflect it
    let env2 = b.env();
    let s2 = env2.create(ALICE);
    let w2 = record(&s2, 1, Some(b"erase me"), Retention::Forever, T0);
    assert_eq!(w2.iri, w.iri);
    drop(s2);
    env2.host()
        .append_erasure_log(&StoreName::for_vid(ALICE), &log)
        .unwrap();
    let s2 = env2.open(ALICE);
    assert_eq!(s2.open_report().erasures_replayed, 1);
    assert_eq!(s2.read_data(&w.iri), Err(StoreError::ContentErased));
    assert_eq!(
        s2.item(&w.iri).unwrap().unwrap().erased_at,
        Some(NodeTime(9))
    );
    assert_eq!(
        s2.open_report().orphans_collected,
        0,
        "the blob was deleted with the erasure"
    );
}

// ---------------------------------------------------------------- storage full

// @tg: verifies:: [[openspec:owner-storage#Same storage behaviour on native and wasm32#Quota exceeded in the browser]]
pub fn quota_exceeded_fails_with_storage_full(b: &dyn Backend) {
    let env = b.env_with_quota(16 * 1024);
    let store = env.create(ALICE);
    let small = record(&store, 1, Some(b"fits"), Retention::Forever, T0);
    let (t, items, keys) = (
        store.last_t().unwrap(),
        store.items().unwrap(),
        env.blob_keys(ALICE),
    );

    // a blob past the quota: the ingest fails with StorageFull and nothing is committed
    let big = vec![0x5a; 32 * 1024];
    let cid = message_cid(ALICE, 2);
    let r = store.commit(
        &[ItemWrite {
            kind: ItemKind::Record,
            iri: vocab::record_iri(&cid),
            data: Some(&big),
            retention: Retention::Forever,
            received_at: T0,
        }],
        |_| Ok(()),
    );
    assert_eq!(r.err(), Some(StoreError::StorageFull));
    assert_eq!(store.last_t().unwrap(), t);
    assert_eq!(store.items().unwrap(), items);
    assert_eq!(env.blob_keys(ALICE), keys);
    assert_eq!(store.item(&vocab::record_iri(&cid)).unwrap(), None);

    // the store remains usable: smaller writes commit, and it reopens
    let after = record(&store, 3, Some(b"still fits"), Retention::Forever, T0);
    assert_eq!(after.t, t + 1);
    drop(store);
    let store = env.open(ALICE);
    assert_eq!(store.read_data(&small.iri).unwrap().unwrap(), b"fits");
    assert_eq!(store.read_data(&after.iri).unwrap().unwrap(), b"still fits");
}
