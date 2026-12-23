//! Shared fixtures of the ingest suite: a temporary owner store whose owner DID is seeded,
//! deterministic composite parties (`did:peer:2`), message builders and signers, credential
//! signers for the two Data Integrity suites.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use chacha20::ChaCha20Rng;
use cz_crypto::composite::{CTX, CompositeSignature, CompositeSigningKey};
use cz_identity::PublicKey;
use cz_ingest::{
    CompiledInputs, DidSource, ImportOutcome, IngestOutcome, InputsBuilder, OwnerSignature,
    SignedMessage, StaticInputs, TypeRules, import_did, import_request, ingest, peer_did,
    signed_form, signing_input,
};
use cz_jsonld::{CanonHash, Limits, PinManifest, canonical_nquads};
use cz_model::{Action, ActionRule, Who};
use cz_store::{Cid, NodeTime, OpenMode, OwnerStore, StoreHost};
use cz_store_native::NativeHost;
use ml_dsa::MlDsa65;
use rand_core::SeedableRng;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256, Sha384};

/// 2027-01-15T08:00:00Z.
pub const T0: NodeTime = NodeTime(1_800_000_000_000);
pub const P1: &str = "P1";
pub const P1_URI: &str = "https://example.com/protocols/p1";
pub const EXAMPLES_V2: &str = "https://www.w3.org/ns/credentials/examples/v2";
pub const CREDENTIALS_V2: &str = "https://www.w3.org/ns/credentials/v2";
pub const EXAMPLES_CONTEXT: &[u8] = include_bytes!("../vectors/credentials-examples-v2.jsonld");

pub fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

pub fn later(t: NodeTime, ms: i64) -> NodeTime {
    NodeTime(t.0 + ms)
}

/// A party with a composite key and its `did:peer:2`.
pub struct Party {
    pub seed: u8,
    pub key: CompositeSigningKey,
    pub did: String,
}

pub fn composite(seed: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32])
}

/// The `did:peer:2` of composite key `seed`, computed once per process (base58 of a composite
/// key is quadratic and slow in test builds).
pub fn peer_of(seed: u8) -> String {
    static DIDS: std::sync::OnceLock<std::sync::Mutex<std::collections::BTreeMap<u8, String>>> =
        std::sync::OnceLock::new();
    let map = DIDS.get_or_init(Default::default);
    if let Some(d) = map.lock().unwrap().get(&seed) {
        return d.clone();
    }
    let did = peer_did(&[PublicKey::Composite(composite(seed).public_key())]);
    map.lock().unwrap().insert(seed, did.clone());
    did
}

pub fn party(seed: u8) -> Party {
    Party {
        seed,
        key: composite(seed),
        did: peer_of(seed),
    }
}

pub fn owner() -> Party {
    party(1)
}
pub fn bob() -> Party {
    party(2)
}
pub fn carol() -> Party {
    party(3)
}
pub fn mallory() -> Party {
    party(9)
}

/// A composite signature over the message bytes an author signs.
pub fn sign_with(key: &CompositeSigningKey, message: &Value, seed: u8) -> String {
    let m = signing_input(&serde_json::to_vec(message).unwrap()).unwrap();
    key.sign_rfc10073(&m, CTX, &mut rng(seed)).unwrap().encode()
}

/// A signature whose ML-DSA-65 or Ed25519 half is corrupted.
pub fn corrupt_half(sig: &str, ml_dsa: bool) -> String {
    let mut s = cz_crypto::composite::decode_composite_signature(sig).unwrap();
    if ml_dsa {
        s.ml_dsa_65[7] ^= 1;
    } else {
        s.ed25519[7] ^= 1;
    }
    CompositeSignature::encode(&s)
}

/// A message under protocol P1.
pub fn msg(author: &str, op: &str, path: &[&str]) -> Value {
    json!({
        "op": op,
        "author": author,
        "protocol": {"uri": P1_URI, "hash": P1},
        "path": path,
        "dateCreated": "2027-01-15T08:00:00Z",
    })
}

pub fn set(mut v: Value, k: &str, x: impl Into<Value>) -> Value {
    v[k] = x.into();
    v
}

/// Attaches data: `dataCid` and `dataFormat`.
pub fn with_data(v: Value, format: &str, data: &[u8]) -> Value {
    let v = set(v, "dataCid", Cid::of(data).to_string());
    set(v, "dataFormat", format)
}

/// The signed form of `m` by `p`, optionally with data.
pub fn signed(p: &Party, m: &Value, data: Option<&[u8]>) -> SignedMessage {
    SignedMessage::local(signed_form(m, &sign_with(&p.key, m, p.seed), data))
}

/// A data message by `p` of `format` with `data`, signed.
pub fn data_msg(p: &Party, path: &[&str], format: &str, data: &[u8]) -> SignedMessage {
    let m = with_data(msg(&p.did, "create", path), format, data);
    signed(p, &m, Some(data))
}

/// The record id of a signed message (CID of JCS of the signed form without data).
pub fn record_cid(s: &SignedMessage) -> Cid {
    cz_ingest::decode_message(&s.payload).unwrap().signed_cid
}

pub struct Env {
    pub dir: tempfile::TempDir,
    pub native: Arc<NativeHost>,
    pub owner: Party,
    pub store: OwnerStore,
}

impl Env {
    /// An owner store whose owner `did:peer:2` is imported.
    pub fn new() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let native = Arc::new(NativeHost::new(dir.path().join("stores")));
        let owner = owner();
        let host: Arc<dyn StoreHost> = native.clone();
        let store = OwnerStore::open(host, &owner.did, OpenMode::Create).unwrap();
        let env = Env {
            dir,
            native,
            owner,
            store,
        };
        env.import_peer(&env.owner.did.clone());
        env
    }

    pub fn host(&self) -> Arc<dyn StoreHost> {
        self.native.clone()
    }

    /// Reopens the owner's store.
    pub fn reopen(&self) -> OwnerStore {
        OwnerStore::open(self.host(), &self.owner.did, OpenMode::Write).unwrap()
    }

    pub fn owner_sig(&self, source: &DidSource<'_>) -> String {
        self.owner
            .key
            .sign(&import_request(source), &mut rng(77))
            .unwrap()
    }

    pub fn import(&self, source: &DidSource<'_>, now: NodeTime) -> ImportOutcome {
        let sig = self.owner_sig(source);
        import_did(
            &self.store,
            &OwnerSignature {
                signer: &self.owner.did,
                signature: &sig,
            },
            source,
            now,
        )
        .unwrap()
    }

    pub fn import_peer(&self, did: &str) {
        match self.import(&DidSource::Peer(did), T0) {
            ImportOutcome::Imported { .. } => {}
            other => panic!("import of {did} refused: {other:?}"),
        }
    }

    pub fn ingest(&self, s: SignedMessage, inputs: &dyn CompiledInputs) -> IngestOutcome {
        ingest(&self.store, s, inputs, T0).unwrap()
    }

    pub fn ingest_at(
        &self,
        s: SignedMessage,
        inputs: &dyn CompiledInputs,
        at: NodeTime,
    ) -> IngestOutcome {
        ingest(&self.store, s, inputs, at).unwrap()
    }
}

/// The type rules of P1 types in the open inputs.
pub fn open_rules() -> TypeRules {
    TypeRules::default()
        .formats(&[
            "application/json",
            "image/png",
            "application/vc",
            "application/vp",
            "application/ld+json",
        ])
        .contexts(&[CREDENTIALS_V2, EXAMPLES_V2])
}

pub fn anyone(can: &[Action]) -> Vec<ActionRule> {
    vec![ActionRule {
        who: Who::Anyone,
        can: can.to_vec(),
    }]
}

/// P1 with types `thread`, `thread/reply` and `doc` that anyone may create, update and delete,
/// related to bob and carol, with the examples context pinned.
pub fn open_builder() -> InputsBuilder {
    let all = [Action::Create, Action::Update, Action::Delete];
    StaticInputs::builder()
        .type_(P1, &["thread"], anyone(&all), open_rules())
        .type_(P1, &["thread", "reply"], anyone(&all), open_rules())
        .type_(P1, &["doc"], anyone(&all), open_rules())
        .relationship(&bob().did)
        .relationship(&carol().did)
        .context(EXAMPLES_V2, EXAMPLES_CONTEXT)
}

pub fn open_inputs() -> StaticInputs {
    open_builder().build().unwrap()
}

pub fn admitted(o: &IngestOutcome) -> Cid {
    match o {
        IngestOutcome::Admitted { record, .. } => *record,
        other => panic!("expected an admission, got {other:?}"),
    }
}

pub fn refused_rule(o: &IngestOutcome) -> String {
    match o {
        IngestOutcome::Refused { rule, .. } => rule.clone(),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// --- credentials ------------------------------------------------------------------------------

/// A degree credential with three claims about its subject.
pub fn credential(issuer: &str, valid: Option<(&str, &str)>) -> Value {
    let mut c = json!({
        "@context": [CREDENTIALS_V2, EXAMPLES_V2],
        "id": "urn:uuid:58172aac-d8ba-11ed-83dd-0b3aef56cc33",
        "type": ["VerifiableCredential", "ExampleDegreeCredential"],
        "issuer": issuer,
        "credentialSubject": {
            "id": "did:example:ebfeb1f712ebc6f1c276e12ec21",
            "name": "Alice Example",
            "degree": {"type": "ExampleBachelorDegree", "name": "Bachelor of Science and Arts"},
        },
    });
    if let Some((from, until)) = valid {
        c["validFrom"] = json!(from);
        c["validUntil"] = json!(until);
    }
    c
}

pub fn canon(v: &Value, hash: CanonHash) -> String {
    let mut ctx = cz_ingest::MapContexts::builtin();
    ctx.insert(EXAMPLES_V2, EXAMPLES_CONTEXT);
    let pins = PinManifest::builtin().with(EXAMPLES_V2, cz_jsonld::sha256(EXAMPLES_CONTEXT));
    canonical_nquads(
        &serde_json::to_vec(v).unwrap(),
        &ctx,
        &pins,
        &Limits::default(),
        hash,
    )
    .unwrap()
}

/// `hashData` of a Data Integrity proof over `doc` (without `proof`).
pub fn hash_data(doc: &Value, proof_config: &Value, hash: CanonHash) -> Vec<u8> {
    let mut d = doc.clone();
    d.as_object_mut().unwrap().remove("proof");
    let mut cfg = proof_config.clone();
    cfg["@context"] = doc["@context"].clone();
    let (a, b) = (canon(&cfg, hash), canon(&d, hash));
    match hash {
        CanonHash::Sha256 => [
            Sha256::digest(a.as_bytes()).to_vec(),
            Sha256::digest(b.as_bytes()).to_vec(),
        ]
        .concat(),
        CanonHash::Sha384 => [
            Sha384::digest(a.as_bytes()).to_vec(),
            Sha384::digest(b.as_bytes()).to_vec(),
        ]
        .concat(),
    }
}

/// The `did:key` verification method of a composite key (`did:key:<mk>#<mk>`).
pub fn composite_vm(key: &CompositeSigningKey) -> String {
    let mk = cz_identity::composite_multikey(&key.public_key());
    format!("did:key:{mk}#{mk}")
}

pub fn proof_config(suite: &str, vm: &str) -> Value {
    json!({
        "type": "DataIntegrityProof",
        "cryptosuite": suite,
        "created": "2027-01-01T00:00:00Z",
        "verificationMethod": vm,
        "proofPurpose": "assertionMethod",
    })
}

/// An `eddsa-rdfc-2022` proof by the Ed25519 half of `key` (seeded like [`composite`]).
pub fn eddsa_proof(doc: &Value, seed: u8) -> Value {
    let key = composite(seed);
    let cfg = proof_config(cz_ingest::EDDSA_RDFC_2022, &composite_vm(&key));
    let h = hash_data(doc, &cfg, CanonHash::Sha256);
    let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    use ed25519_dalek::Signer as _;
    let sig = sk.sign(&h);
    let mut p = cfg;
    p["proofValue"] = json!(format!("z{}", bs58::encode(sig.to_bytes()).into_string()));
    p
}

/// An `mldsa65-rdfc-2024` proof by the ML-DSA-65 half of `key` (seeded like [`composite`]).
pub fn mldsa_proof(doc: &Value, seed: u8) -> Value {
    let key = composite(seed);
    let cfg = proof_config(cz_ingest::MLDSA65_RDFC_2024, &composite_vm(&key));
    let h = hash_data(doc, &cfg, CanonHash::Sha384);
    let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&[seed.wrapping_add(100); 32].into());
    let sig = sk.expanded_key().sign_deterministic(&h, &[]).unwrap();
    let mut p = cfg;
    p["proofValue"] = json!(format!(
        "z{}",
        bs58::encode(sig.encode().as_slice()).into_string()
    ));
    p
}

/// A proof of a suite Credenza does not implement.
pub fn unsupported_proof(seed: u8) -> Value {
    let key = composite(seed);
    let mut p = proof_config("bbs-2023", &composite_vm(&key));
    p["proofValue"] = json!("u2V0ChVhAAAAA");
    p
}

/// `doc` with these proofs (one object, or an array of several).
pub fn with_proofs(doc: &Value, proofs: Vec<Value>) -> Value {
    let mut d = doc.clone();
    d["proof"] = if proofs.len() == 1 {
        proofs.into_iter().next().unwrap()
    } else {
        Value::Array(proofs)
    };
    d
}

/// A credential message of `format` by `p` (the default `application/vc`).
pub fn vc_msg(p: &Party, path: &[&str], vc: &Value) -> SignedMessage {
    let data = serde_json::to_vec(vc).unwrap();
    data_msg(p, path, "application/vc", &data)
}

// --- did:webvh fixtures ------------------------------------------------------------------------

pub const JAN: &str = "2027-01-01T00:00:00Z";
pub const MAR: &str = "2027-03-01T00:00:00Z";
pub const JUN: &str = "2027-06-01T00:00:00Z";
pub const SEP: &str = "2027-09-01T00:00:00Z";

pub fn ts(s: &str) -> cz_identity::Timestamp {
    cz_identity::Timestamp::from_rfc3339(s).unwrap()
}

/// The node time of an RFC 3339 instant.
pub fn at(s: &str) -> NodeTime {
    NodeTime(ts(s).unix_millis())
}

/// A DID document for `did` whose `#key-1` assertion method is composite key `seed`.
pub fn webvh_doc(did: &str, seed: u8) -> Value {
    let mk = cz_identity::composite_multikey(&composite(seed).public_key());
    let key = format!("{did}#key-1");
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [{
            "id": key, "type": "Multikey", "controller": did, "publicKeyMultibase": mk,
        }],
        "authentication": [key],
        "assertionMethod": [key],
    })
}

/// A standard `did:webvh` log on `example.com`, updated by Ed25519 key 50, with one entry per
/// `(versionTime, assertion key seed)`.
pub fn webvh_log(entries: &[(&str, u8)]) -> cz_identity::LogWriter {
    let update = ed25519_dalek::SigningKey::from_bytes(&[50; 32]);
    let update_mk = cz_identity::ed25519_multikey(&update.verifying_key());
    let mut params = serde_json::Map::new();
    params.insert("updateKeys".into(), json!([update_mk]));
    let (first, rest) = entries.split_first().unwrap();
    let mut w = cz_identity::LogWriter::create(
        cz_identity::LogMethod::Standard,
        ts(first.0),
        params,
        webvh_doc("did:webvh:{SCID}:example.com", first.1),
        &cz_identity::Signer::Ed25519(&update),
        &mut rng(50),
        |_| {},
    )
    .unwrap();
    for &(time, seed) in rest {
        let did = w.last_state().unwrap()["id"].as_str().unwrap().to_string();
        w.append(
            ts(time),
            serde_json::Map::new(),
            webvh_doc(&did, seed),
            &cz_identity::Signer::Ed25519(&update),
            &mut rng(50),
            |_| {},
        )
        .unwrap();
    }
    w
}

/// The DID of a log.
pub fn log_did(w: &cz_identity::LogWriter) -> String {
    w.last_state().unwrap()["id"].as_str().unwrap().to_string()
}

/// A party signing as `did` with composite key `seed`.
pub fn as_did(did: &str, seed: u8) -> Party {
    Party {
        seed,
        key: composite(seed),
        did: did.to_string(),
    }
}

/// The number of blob files in the owner's blob directory.
pub fn blob_count(env: &Env) -> usize {
    let dir = env
        .native
        .blob_dir(&cz_store::StoreName::for_vid(&env.owner.did));
    std::fs::read_dir(dir).map_or(0, |d| d.count())
}
