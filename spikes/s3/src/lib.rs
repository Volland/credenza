//! Spike S3 (m0-hybrid-crypto design D5): Data Integrity proof sets with `eddsa-rdfc-2022` and the
//! W3C draft `mldsa65-rdfc-2024` (w3c/vc-di-quantum-resistant @ 7024c66e, 2026-12-14), over the
//! JSON-LD stack m0-pinned-jsonld will choose from. Offline: contexts come only from
//! `fixtures/contexts`, each pinned by SHA-256.

use base64::Engine as _;
use json_ld::syntax::Parse as _;
use json_ld::{JsonLdProcessor as _, RemoteDocument};
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256, Sha384};
use std::collections::BTreeMap;

/// Pinned contexts: URL, file under `fixtures/contexts`, SHA-256 of the file.
pub const CONTEXTS: &[(&str, &str, &str)] = &[
    (
        "https://www.w3.org/ns/credentials/v2",
        include_str!("../fixtures/contexts/www.w3.org_ns_credentials_v2.jsonld"),
        "59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734",
    ),
    (
        "https://www.w3.org/ns/credentials/examples/v2",
        include_str!("../fixtures/contexts/www.w3.org_ns_credentials_examples_v2.jsonld"),
        "57393fbc69d6efb9b9b5dc9cb6b9880b0944360abfe2eaf459c9e58cf2279d7c",
    ),
    (
        "https://w3id.org/citizenship/v4rc1",
        include_str!("../fixtures/contexts/w3id.org_citizenship_v4rc1.jsonld"),
        "5038c7383afd7ab2158f1b997913a8f60978a0abcf96e0b0d08e29f146d2db1e",
    ),
    (
        "urn:credenza:spike:grant:v0",
        include_str!("../fixtures/contexts/credenza-grant-spike-v0.jsonld"),
        "",
    ),
];

pub type Error = String;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn loader() -> Result<BTreeMap<iref::IriBuf, RemoteDocument>, Error> {
    let mut map = BTreeMap::new();
    for (url, text, sha) in CONTEXTS {
        let got = hex(&Sha256::digest(text.as_bytes()));
        if !sha.is_empty() && got != *sha {
            return Err(format!("context {url}: SHA-256 {got}, pinned {sha}"));
        }
        let iri = iref::IriBuf::new(url.to_string()).map_err(|e| format!("{e:?}"))?;
        let (json, _) = json_ld::syntax::Value::parse_str(text).map_err(|e| format!("{e:?}"))?;
        map.insert(iri.clone(), RemoteDocument::new(Some(iri), None, json));
    }
    Ok(map)
}

/// The hash RDFC-1.0 uses to label blank nodes: SHA-256 by default, SHA-384 for the ML-DSA-65
/// suites of the quantum-resistant draft (`transform-rdfc-sha384`).
#[derive(Clone, Copy, Debug)]
pub enum CanonHash {
    Sha256,
    Sha384,
}

/// RDFC-1.0 canonical N-Quads of a JSON-LD document, using only the pinned contexts.
pub fn canonicalize(doc: &Value, h: CanonHash) -> Result<String, Error> {
    let loader = loader()?;
    let (json, _) =
        json_ld::syntax::Value::parse_str(&doc.to_string()).map_err(|e| format!("{e:?}"))?;
    let remote = RemoteDocument::new(None, None, json);
    let mut generator = rdf_types::generator::Blank::new_with_prefix("b".to_string());
    let mut rdf = pollster::block_on(remote.to_rdf(&mut generator, &loader))
        .map_err(|e| format!("to RDF: {e:?}"))?;
    let mut nquads = String::new();
    for q in rdf.cloned_quads() {
        use rdf_types::RdfDisplay as _;
        nquads.push_str(&q.rdf_display().to_string());
        nquads.push_str(" .\n");
    }
    let quads: Vec<oxrdf::Quad> = oxttl::NQuadsParser::new()
        .for_slice(nquads.as_bytes())
        .collect::<Result<_, _>>()
        .map_err(|e| format!("N-Quads: {e}"))?;
    let options = rdf_canon::CanonicalizationOptions::default();
    match h {
        CanonHash::Sha256 => {
            rdf_canon::canonicalize_quads_with::<sha2_010::Sha256>(&quads, &options)
        }
        CanonHash::Sha384 => {
            rdf_canon::canonicalize_quads_with::<sha2_010::Sha384>(&quads, &options)
        }
    }
    .map_err(|e| format!("RDFC-1.0: {e:?}"))
}

/// The two cryptosuites of the proof set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suite {
    EddsaRdfc2022,
    Mldsa65Rdfc2024,
}

impl Suite {
    pub fn id(self) -> &'static str {
        match self {
            Suite::EddsaRdfc2022 => "eddsa-rdfc-2022",
            Suite::Mldsa65Rdfc2024 => "mldsa65-rdfc-2024",
        }
    }
    pub fn from_id(id: &str) -> Option<Self> {
        [Suite::EddsaRdfc2022, Suite::Mldsa65Rdfc2024]
            .into_iter()
            .find(|s| s.id() == id)
    }
    fn canon_hash(self) -> CanonHash {
        match self {
            Suite::EddsaRdfc2022 => CanonHash::Sha256,
            Suite::Mldsa65Rdfc2024 => CanonHash::Sha384,
        }
    }
    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Suite::EddsaRdfc2022 => Sha256::digest(data).to_vec(),
            Suite::Mldsa65Rdfc2024 => Sha384::digest(data).to_vec(),
        }
    }
}

/// The document without any proof: a proof set signs the same unsecured document.
pub fn unsecured(doc: &Value) -> Value {
    let mut d = doc.clone();
    if let Some(o) = d.as_object_mut() {
        o.remove("proof");
    }
    d
}

/// `hashData` of VC Data Integrity (proof configuration hash, then document hash), with the
/// canonical forms it hashed.
pub struct HashData {
    pub canonical_proof_config: String,
    pub canonical_document: String,
    pub hash_data: Vec<u8>,
}

pub fn hash_data(suite: Suite, doc: &Value, proof_options: &Value) -> Result<HashData, Error> {
    let mut config = proof_options.as_object().cloned().unwrap_or_default();
    config.remove("proofValue");
    if let Some(ctx) = doc.get("@context") {
        config.insert("@context".into(), ctx.clone());
    }
    let canonical_proof_config = canonicalize(&Value::Object(config), suite.canon_hash())?;
    let canonical_document = canonicalize(&unsecured(doc), suite.canon_hash())?;
    let mut hash_data = suite.hash(canonical_proof_config.as_bytes());
    hash_data.extend(suite.hash(canonical_document.as_bytes()));
    Ok(HashData {
        canonical_proof_config,
        canonical_document,
        hash_data,
    })
}

/// A signer of one suite.
pub enum Signer {
    Ed25519(ed25519_dalek::SigningKey),
    MlDsa65(Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
}

impl Signer {
    pub fn suite(&self) -> Suite {
        match self {
            Signer::Ed25519(_) => Suite::EddsaRdfc2022,
            Signer::MlDsa65(_) => Suite::Mldsa65Rdfc2024,
        }
    }
    /// The Multikey (`publicKeyMultibase`): `z` base58btc for Ed25519 as in did:key, `u`
    /// base64url for ML-DSA-65 as in the quantum-resistant draft's vectors.
    pub fn multikey(&self) -> String {
        match self {
            Signer::Ed25519(k) => {
                let mut b = vec![0xed, 0x01];
                b.extend(k.verifying_key().as_bytes());
                format!("z{}", bs58::encode(b).into_string())
            }
            Signer::MlDsa65(k) => {
                use ml_dsa::Keypair as _;
                let mut b = vec![0x91, 0x24];
                b.extend(k.verifying_key().encode().as_slice());
                format!(
                    "u{}",
                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
                )
            }
        }
    }
    fn sign(&self, data: &[u8]) -> Result<String, Error> {
        match self {
            Signer::Ed25519(k) => {
                use ed25519_dalek::Signer as _;
                Ok(format!(
                    "z{}",
                    bs58::encode(k.sign(data).to_bytes()).into_string()
                ))
            }
            Signer::MlDsa65(k) => {
                let sig = k
                    .expanded_key()
                    .sign_deterministic(data, b"")
                    .map_err(|e| format!("ML-DSA: {e:?}"))?;
                Ok(format!(
                    "u{}",
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(sig.encode().as_slice())
                ))
            }
        }
    }
}

/// Adds a proof by `signer` to the document's proof set (an independent proof, no
/// `previousProof`).
pub fn add_proof(doc: &Value, signer: &Signer, created: &str) -> Result<Value, Error> {
    let mk = signer.multikey();
    let options = serde_json::json!({
        "type": "DataIntegrityProof",
        "cryptosuite": signer.suite().id(),
        "created": created,
        "verificationMethod": format!("did:key:{mk}#{mk}"),
        "proofPurpose": "assertionMethod",
    });
    let hd = hash_data(signer.suite(), doc, &options)?;
    let mut proof = options.as_object().cloned().unwrap_or_default();
    proof.insert(
        "proofValue".into(),
        Value::String(signer.sign(&hd.hash_data)?),
    );
    let mut out = doc.as_object().cloned().unwrap_or_default();
    let mut proofs = match out.remove("proof") {
        Some(Value::Array(a)) => a,
        Some(p) => vec![p],
        None => vec![],
    };
    proofs.push(Value::Object(proof));
    out.insert(
        "proof".into(),
        if proofs.len() == 1 {
            proofs.remove(0)
        } else {
            Value::Array(proofs)
        },
    );
    Ok(Value::Object(out))
}

fn multibase(s: &str) -> Result<Vec<u8>, Error> {
    match s.split_at_checked(1) {
        Some(("z", rest)) => bs58::decode(rest).into_vec().map_err(|e| e.to_string()),
        Some(("u", rest)) => base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(rest)
            .map_err(|e| e.to_string()),
        _ => Err(format!("unsupported multibase: {s:.8}")),
    }
}

/// Verifies one proof of `doc` against the key its `did:key` verification method names.
pub fn verify_proof(doc: &Value, proof: &Map<String, Value>) -> Result<Suite, Error> {
    let suite = proof
        .get("cryptosuite")
        .and_then(Value::as_str)
        .and_then(Suite::from_id)
        .ok_or("unsupported cryptosuite")?;
    let vm = proof
        .get("verificationMethod")
        .and_then(Value::as_str)
        .ok_or("no verificationMethod")?;
    let mk = vm.strip_prefix("did:key:").ok_or("not a did:key")?;
    let key = multibase(mk.split('#').next().unwrap_or_default())?;
    let sig = multibase(
        proof
            .get("proofValue")
            .and_then(Value::as_str)
            .ok_or("no proofValue")?,
    )?;
    let hd = hash_data(suite, doc, &Value::Object(proof.clone()))?;
    match (suite, key.split_first_chunk::<2>()) {
        (Suite::EddsaRdfc2022, Some(([0xed, 0x01], pk))) => {
            let pk =
                ed25519_dalek::VerifyingKey::from_bytes(pk.try_into().map_err(|_| "key length")?)
                    .map_err(|e| e.to_string())?;
            let sig = ed25519_dalek::Signature::from_slice(&sig).map_err(|e| e.to_string())?;
            pk.verify_strict(&hd.hash_data, &sig)
                .map_err(|e| e.to_string())?;
        }
        (Suite::Mldsa65Rdfc2024, Some(([0x91, 0x24], pk))) => {
            let pk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(
                &pk.try_into().map_err(|_| "key length")?,
            );
            let sig = ml_dsa::Signature::<ml_dsa::MlDsa65>::decode(
                &sig.as_slice().try_into().map_err(|_| "signature length")?,
            )
            .ok_or("malformed ML-DSA signature")?;
            if !pk.verify_with_context(&hd.hash_data, b"", &sig) {
                return Err("ML-DSA-65 signature invalid".into());
            }
        }
        _ => return Err(format!("{}: key type does not match the suite", suite.id())),
    }
    Ok(suite)
}

/// Every proof of the document's proof set, each verified on its own.
pub fn verify_all(doc: &Value) -> Vec<(String, Result<Suite, Error>)> {
    let proofs = match doc.get("proof") {
        Some(Value::Array(a)) => a.clone(),
        Some(p) => vec![p.clone()],
        None => vec![],
    };
    proofs
        .iter()
        .map(|p| {
            let id = p
                .get("cryptosuite")
                .and_then(Value::as_str)
                .unwrap_or("?")
                .to_string();
            let r = p
                .as_object()
                .ok_or_else(|| "proof is not an object".to_string())
                .and_then(|p| verify_proof(doc, p));
            (id, r)
        })
        .collect()
}

/// The spike's fixed keys (seeds `[1; 32]` and `[2; 32]`): reproducible output, no key custody.
pub fn spike_signers() -> (Signer, Signer) {
    let ed = Signer::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[1; 32]));
    let ml = Signer::MlDsa65(Box::new(ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(
        &[2; 32].into(),
    )));
    (ed, ml)
}

/// The proof set of task 2.1: `eddsa-rdfc-2022` then `mldsa65-rdfc-2024`, both over the same
/// unsecured credential.
pub fn prove(doc: &Value, created: &str) -> Result<Value, Error> {
    let (ed, ml) = spike_signers();
    let one = add_proof(doc, &ed, created)?;
    add_proof(&one, &ml, created)
}
