//! Shared fixtures of the storage suite: a temporary native host, record writers and an
//! owner-signed erasure request with its verifier.
#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use cz_store::tiramemsu::{Value, View};
use cz_store::{
    Cid, ItemKind, ItemWrite, NodeTime, OpenMode, OwnerStore, Retention, StoreHost, StoreName,
    VerifiedErasure, vocab,
};
use cz_store_native::NativeHost;

pub const ALICE: &str = "did:webvh:alice.example";
pub const BOB: &str = "did:webvh:bob.example";
pub const T0: NodeTime = NodeTime(1_700_000_000_000);

pub struct Env {
    pub dir: tempfile::TempDir,
    pub native: Arc<NativeHost>,
}

impl Env {
    pub fn new() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let native = Arc::new(NativeHost::new(dir.path().join("stores")));
        Env { dir, native }
    }

    pub fn host(&self) -> Arc<dyn StoreHost> {
        self.native.clone()
    }

    pub fn create(&self, vid: &str) -> OwnerStore {
        OwnerStore::open(self.host(), vid, OpenMode::Create).unwrap()
    }

    pub fn open(&self, vid: &str) -> OwnerStore {
        OwnerStore::open(self.host(), vid, OpenMode::Write).unwrap()
    }

    pub fn blob_dir(&self, vid: &str) -> PathBuf {
        self.native.blob_dir(&StoreName::for_vid(vid))
    }

    pub fn graph_path(&self, vid: &str) -> PathBuf {
        self.native.graph_path(&StoreName::for_vid(vid))
    }

    pub fn blob_files(&self, vid: &str) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(self.blob_dir(vid))
            .map(|d| d.map(|e| e.unwrap().path()).collect())
            .unwrap_or_default();
        v.sort();
        v
    }

    pub fn blob_path(&self, vid: &str, cid: &Cid) -> PathBuf {
        self.blob_dir(vid).join(cid.to_string())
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
                    cz_store::tiramemsu::Valid::ALWAYS,
                )?;
                tx.assert(
                    &s,
                    Value::iri("urn:cz:p:admittedUnder"),
                    Value::str("owner"),
                    cz_store::tiramemsu::Valid::ALWAYS,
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
