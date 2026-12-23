//! Shared fixtures of the cz-protocol suites: protocol documents, and (natively) a temporary owner
//! store whose owner `did:peer:2` is seeded, composite parties, message builders and installs.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_jsonld::PROTOCOL_CONTEXT_V1;
use serde_json::{Value, json};

/// A protocol document with these types under `structure`.
pub fn doc(uri: &str, structure: Value) -> Value {
    json!({
        "@context": PROTOCOL_CONTEXT_V1,
        "type": "CredenzaProtocol",
        "uri": uri,
        "structure": structure,
    })
}

/// A type accepting JSON, with these `$actions`.
pub fn ty(actions: Value) -> Value {
    json!({"$actions": actions, "dataFormats": ["application/json"]})
}

pub fn bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

/// Parse, validate (built-in pins) and compile.
pub fn compiled(v: &Value) -> cz_protocol::Compiled {
    cz_protocol::check(&bytes(v), &cz_jsonld::PinManifest::builtin()).unwrap()
}

/// The error of a document that must not install.
pub fn rejected(v: &Value) -> cz_protocol::ProtocolError {
    cz_protocol::check(&bytes(v), &cz_jsonld::PinManifest::builtin()).unwrap_err()
}

pub fn fixture(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

#[cfg(not(target_arch = "wasm32"))]
pub mod store {
    use std::sync::Arc;

    use chacha20::ChaCha20Rng;
    use cz_crypto::composite::{CTX, CompositeSigningKey};
    use cz_identity::PublicKey;
    use cz_ingest::{
        CompiledInputs, DidSource, ImportOutcome, IngestOutcome, OwnerSignature, SignedMessage,
        StaticInputs, import_did, import_request, ingest, peer_did, signed_form, signing_input,
    };
    use cz_protocol::{
        InstallError, InstallOutcome, Installed, PROTOCOLS_HASH, PROTOCOLS_URI, ProtocolInputs,
    };
    use cz_store::{Cid, NodeTime, OwnerStore, StoreHost};
    use cz_store_native::NativeHost;
    use rand_core::SeedableRng;
    use serde_json::{Value, json};

    /// 2027-01-15T08:00:00Z.
    pub const T0: NodeTime = NodeTime(1_800_000_000_000);

    pub fn later(t: NodeTime, ms: i64) -> NodeTime {
        NodeTime(t.0 + ms)
    }

    pub fn rng(seed: u8) -> ChaCha20Rng {
        ChaCha20Rng::from_seed([seed; 32])
    }

    pub struct Party {
        pub seed: u8,
        pub key: CompositeSigningKey,
        pub did: String,
    }

    pub fn composite(seed: u8) -> CompositeSigningKey {
        CompositeSigningKey::from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32])
    }

    /// The `did:peer:2` of composite key `seed`, computed once per process.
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
    pub fn agent() -> Party {
        party(5)
    }
    pub fn node() -> Party {
        party(6)
    }

    pub fn sign_with(key: &CompositeSigningKey, message: &Value, seed: u8) -> String {
        let m = signing_input(&serde_json::to_vec(message).unwrap()).unwrap();
        key.sign_rfc10073(&m, CTX, &mut rng(seed)).unwrap().encode()
    }

    /// A message of `p` under protocol `(uri, hash)`.
    pub fn msg(author: &str, op: &str, uri: &str, hash: &str, path: &[&str]) -> Value {
        json!({
            "op": op,
            "author": author,
            "protocol": {"uri": uri, "hash": hash},
            "path": path,
            "dateCreated": "2027-01-15T08:00:00Z",
        })
    }

    pub fn with_data(mut v: Value, format: &str, data: &[u8]) -> Value {
        v["dataCid"] = json!(Cid::of(data).to_string());
        v["dataFormat"] = json!(format);
        v
    }

    pub fn signed(p: &Party, m: &Value, data: Option<&[u8]>) -> SignedMessage {
        SignedMessage::local(signed_form(m, &sign_with(&p.key, m, p.seed), data))
    }

    /// The signed install of `document` by `p`.
    pub fn install_msg(p: &Party, document: &Value) -> SignedMessage {
        let data = serde_json::to_vec(document).unwrap();
        let m = with_data(
            msg(
                &p.did,
                "create",
                PROTOCOLS_URI,
                PROTOCOLS_HASH,
                &["protocol"],
            ),
            "application/ld+json",
            &data,
        );
        signed(p, &m, Some(&data))
    }

    pub struct Env {
        pub dir: tempfile::TempDir,
        pub native: Arc<NativeHost>,
        pub owner: Party,
        pub store: OwnerStore,
    }

    impl Env {
        /// A store created by `cz_protocol::create_store`, its owner's `did:peer:2` imported.
        pub fn new() -> Env {
            let dir = tempfile::tempdir().unwrap();
            let native = Arc::new(NativeHost::new(dir.path().join("stores")));
            let owner = owner();
            let host: Arc<dyn StoreHost> = native.clone();
            let store = cz_protocol::create_store(host, &owner.did).unwrap();
            let env = Env {
                dir,
                native,
                owner,
                store,
            };
            env.import_peer(&env.owner.did.clone());
            env
        }

        pub fn import_peer(&self, did: &str) {
            let source = DidSource::Peer(did);
            let sig = self
                .owner
                .key
                .sign(&import_request(&source), &mut rng(77))
                .unwrap();
            match import_did(
                &self.store,
                &OwnerSignature {
                    signer: &self.owner.did,
                    signature: &sig,
                },
                &source,
                T0,
            )
            .unwrap()
            {
                ImportOutcome::Imported { .. } => {}
                other => panic!("import of {did} refused: {other:?}"),
            }
        }

        pub fn installed(&self) -> Installed {
            Installed::load(&self.store).unwrap()
        }

        /// Installs `document` signed by the owner, over `base`.
        pub fn install_with(
            &self,
            document: &Value,
            base: &dyn CompiledInputs,
            at: NodeTime,
        ) -> Result<InstallOutcome, InstallError> {
            cz_protocol::install(&self.store, install_msg(&self.owner, document), base, at)
        }

        /// Installs `document` (owner, empty base) and returns its hash.
        pub fn install(&self, document: &Value) -> String {
            match self.install_with(document, &empty(), T0).unwrap() {
                InstallOutcome::Installed { hash, .. } => hash,
                other => panic!("expected an install, got {other:?}"),
            }
        }

        /// Ingests `s` at `at` under the store's installed protocols over `base`.
        pub fn ingest_with(
            &self,
            s: SignedMessage,
            base: &dyn CompiledInputs,
            at: NodeTime,
        ) -> IngestOutcome {
            let installed = self.installed();
            let inputs = ProtocolInputs::new(&self.store, &installed, base).unwrap();
            ingest(&self.store, s, &inputs, at).unwrap()
        }
    }

    /// Base inputs with nothing beyond the defaults.
    pub fn empty() -> StaticInputs {
        StaticInputs::builder().build().unwrap()
    }

    /// Base inputs relating these parties to the owner.
    pub fn related(vids: &[&str]) -> StaticInputs {
        let mut b = StaticInputs::builder();
        for v in vids {
            b = b.relationship(v);
        }
        b.build().unwrap()
    }

    pub fn admitted(o: &IngestOutcome) -> Cid {
        match o {
            IngestOutcome::Admitted { record, .. } => *record,
            other => panic!("expected an admission, got {other:?}"),
        }
    }

    pub fn refused(o: &IngestOutcome) -> (cz_model::Stage, String) {
        match o {
            IngestOutcome::Refused { stage, rule, .. } => (*stage, rule.clone()),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }
    // --- credentials (hybrid Data Integrity proofs, as in the ingest suite) ---------------------

    pub const CREDENTIALS_V2: &str = "https://www.w3.org/ns/credentials/v2";

    fn canon(v: &Value, hash: cz_jsonld::CanonHash) -> String {
        cz_jsonld::canonical_nquads(
            &serde_json::to_vec(v).unwrap(),
            &cz_ingest::MapContexts::builtin(),
            &cz_jsonld::PinManifest::builtin(),
            &cz_jsonld::Limits::default(),
            hash,
        )
        .unwrap()
    }

    fn hash_data(doc: &Value, cfg: &Value, hash: cz_jsonld::CanonHash) -> Vec<u8> {
        use sha2::{Digest as _, Sha256, Sha384};
        let mut d = doc.clone();
        d.as_object_mut().unwrap().remove("proof");
        let mut c = cfg.clone();
        c["@context"] = doc["@context"].clone();
        let (a, b) = (canon(&c, hash), canon(&d, hash));
        match hash {
            cz_jsonld::CanonHash::Sha256 => [
                Sha256::digest(a.as_bytes()).to_vec(),
                Sha256::digest(b.as_bytes()).to_vec(),
            ]
            .concat(),
            cz_jsonld::CanonHash::Sha384 => [
                Sha384::digest(a.as_bytes()).to_vec(),
                Sha384::digest(b.as_bytes()).to_vec(),
            ]
            .concat(),
        }
    }

    fn proof_config(suite: &str, seed: u8) -> Value {
        let mk = cz_identity::composite_multikey(&composite(seed).public_key());
        json!({
            "type": "DataIntegrityProof",
            "cryptosuite": suite,
            "created": "2027-01-01T00:00:00Z",
            "verificationMethod": format!("did:key:{mk}#{mk}"),
            "proofPurpose": "assertionMethod",
        })
    }

    /// The `did:key` of composite key `seed`.
    pub fn issuer_key(seed: u8) -> String {
        let mk = cz_identity::composite_multikey(&composite(seed).public_key());
        format!("did:key:{mk}")
    }

    /// `vc` with an `eddsa-rdfc-2022` and an `mldsa65-rdfc-2024` proof by key `seed`.
    pub fn hybrid(vc: &Value, seed: u8) -> Value {
        use ed25519_dalek::Signer as _;
        let cfg = proof_config(cz_ingest::EDDSA_RDFC_2022, seed);
        let h = hash_data(vc, &cfg, cz_jsonld::CanonHash::Sha256);
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        let mut p1 = cfg;
        p1["proofValue"] = json!(format!(
            "z{}",
            bs58::encode(sk.sign(&h).to_bytes()).into_string()
        ));
        let cfg = proof_config(cz_ingest::MLDSA65_RDFC_2024, seed);
        let h = hash_data(vc, &cfg, cz_jsonld::CanonHash::Sha384);
        let sk =
            ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&[seed.wrapping_add(100); 32].into());
        let sig = sk.expanded_key().sign_deterministic(&h, &[]).unwrap();
        let mut p2 = cfg;
        p2["proofValue"] = json!(format!(
            "z{}",
            bs58::encode(sig.encode().as_slice()).into_string()
        ));
        let mut d = vc.clone();
        d["proof"] = json!([p1, p2]);
        d
    }
}
