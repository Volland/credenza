//! Issuer proofs, verified once at ingest (record-ingest "Issuer proofs are verified once at
//! ingest"): every W3C Data Integrity proof of a credential or presentation, with contexts only
//! from the pinned, type-declared set, classified for `acceptInbound`.
//!
//! Suites:
//! - `eddsa-rdfc-2022` (classical): Ed25519 over `SHA-256(RDFC(proof config)) ‖
//!   SHA-256(RDFC(document))`, as the W3C Data Integrity EdDSA Cryptosuites v1.0 specify.
//! - `mldsa65-rdfc-2024` (post-quantum): the same construction with RDFC-1.0 and the hashes in
//!   SHA-384 and a pure ML-DSA-65 signature (empty context), following the W3C CCG quantum-safe
//!   cryptosuites draft.
//! - any other suite or proof type is `unsupported` and ignored by acceptance.
//!
//! A proof whose verification method does not resolve at node time, whose purpose is not
//! `assertionMethod`, whose value does not decode, or whose signature fails is `failed`.

use cz_crypto::accept::{Check, PqClass};
use cz_identity::PublicKey;
use cz_jsonld::{CanonHash, ContextStore, Limits, PinManifest, canonical_nquads};
use cz_store::{NodeTime, OwnerStore};
use ml_dsa::{EncodedSignature, MlDsa65};
use serde_json::Value;
use sha2::{Digest as _, Sha256, Sha384};

use crate::IngestError;

/// `eddsa-rdfc-2022`.
pub const EDDSA_RDFC_2022: &str = "eddsa-rdfc-2022";
/// `mldsa65-rdfc-2024`.
pub const MLDSA65_RDFC_2024: &str = "mldsa65-rdfc-2024";

/// The check of one issuer proof, stored as a `proofResult` layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofCheck {
    /// The proof's position among all proofs checked for the data.
    pub index: usize,
    /// The document the proof belongs to: 0 for the data itself, `n` for the `n`th credential a
    /// presentation embeds.
    pub document: usize,
    /// The `cryptosuite` (or the proof `type` when it has none).
    pub suite: String,
    pub cls: PqClass,
    pub check: Check,
    /// The verification method the proof names.
    pub method: Option<String>,
    /// Whether the verification method belongs to the document's issuer (a credential) or holder
    /// (a presentation): the DID before `#` equals the issuer or holder id. A verified proof that
    /// is not issuer-bound proves the bytes, not the issuer claim; consumers decide (notes N9).
    pub issuer_bound: bool,
}

/// The id a proof's verification method must belong to: the credential's `issuer`, else the
/// presentation's `holder`, as a string or an object's `id`.
fn expected_controller(doc: &Value) -> Option<&str> {
    fn id(v: &Value) -> Option<&str> {
        match v {
            Value::String(s) => Some(s.as_str()),
            Value::Object(m) => m.get("id").and_then(Value::as_str),
            _ => None,
        }
    }
    doc.get("issuer")
        .and_then(id)
        .or_else(|| doc.get("holder").and_then(id))
}

/// Whether `method` (a DID URL) belongs to the issuer or holder of `doc`.
fn bound_to(doc: &Value, method: Option<&str>) -> bool {
    match (expected_controller(doc), method) {
        (Some(c), Some(m)) => m.split('#').next() == Some(c),
        _ => false,
    }
}

impl ProofCheck {
    /// The model's view of the proof, for `acceptInbound`.
    pub fn model(&self) -> cz_model::Proof {
        cz_model::Proof {
            suite: self.suite.clone(),
            cls: self.cls,
            check: self.check,
        }
    }
}

fn proofs_of(doc: &Value) -> Vec<&Value> {
    match doc.get("proof") {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(p @ Value::Object(_)) => vec![p],
        _ => Vec::new(),
    }
}

/// The documents whose proofs are checked: the data itself and, for a presentation, each embedded
/// credential object.
fn documents(doc: &Value) -> Vec<&Value> {
    let mut out = vec![doc];
    match doc.get("verifiableCredential") {
        Some(Value::Array(a)) => out.extend(a.iter().filter(|v| v.is_object())),
        Some(v @ Value::Object(_)) => out.push(v),
        _ => {}
    }
    out
}

/// A copy of `doc` without its `proof`.
pub(crate) fn without_proof(doc: &Value) -> Value {
    let mut d = doc.clone();
    if let Value::Object(m) = &mut d {
        m.remove("proof");
    }
    d
}

fn decode_z(s: &str) -> Option<Vec<u8>> {
    let body = s.strip_prefix('z')?;
    let raw = bs58::decode(body).into_vec().ok()?;
    (bs58::encode(&raw).into_string() == body).then_some(raw)
}

/// Inputs of one verification.
pub(crate) struct ProofEnv<'a> {
    pub store: &'a OwnerStore,
    pub contexts: &'a dyn ContextStore,
    pub pins: &'a PinManifest,
    pub now: NodeTime,
}

fn hash_data(
    env: &ProofEnv<'_>,
    doc: &Value,
    proof: &serde_json::Map<String, Value>,
    hash: CanonHash,
) -> Option<Vec<u8>> {
    let mut config = proof.clone();
    config.remove("proofValue");
    if let Some(ctx) = doc.get("@context") {
        config.insert("@context".into(), ctx.clone());
    }
    let canon = |v: &Value| -> Option<String> {
        let bytes = serde_json::to_vec(v).ok()?;
        canonical_nquads(&bytes, env.contexts, env.pins, &Limits::default(), hash).ok()
    };
    let canon_proof = canon(&Value::Object(config))?;
    let canon_doc = canon(&without_proof(doc))?;
    Some(match hash {
        CanonHash::Sha256 => {
            let mut h = Sha256::digest(canon_proof.as_bytes()).to_vec();
            h.extend_from_slice(&Sha256::digest(canon_doc.as_bytes()));
            h
        }
        CanonHash::Sha384 => {
            let mut h = Sha384::digest(canon_proof.as_bytes()).to_vec();
            h.extend_from_slice(&Sha384::digest(canon_doc.as_bytes()));
            h
        }
    })
}

fn verify_one(
    env: &ProofEnv<'_>,
    doc: &Value,
    proof: &serde_json::Map<String, Value>,
    suite: &str,
    method: Option<&str>,
) -> Result<Check, IngestError> {
    if suite != EDDSA_RDFC_2022 && suite != MLDSA65_RDFC_2024 {
        return Ok(Check::Unsupported);
    }
    if proof.get("proofPurpose").and_then(Value::as_str) != Some("assertionMethod") {
        return Ok(Check::Failed);
    }
    let Some(vm) = method else {
        return Ok(Check::Failed);
    };
    let Some(vm) = crate::did::method_at(env.store, vm, env.now)? else {
        return Ok(Check::Failed);
    };
    let Some(sig) = proof
        .get("proofValue")
        .and_then(Value::as_str)
        .and_then(decode_z)
    else {
        return Ok(Check::Failed);
    };
    let ok = match suite {
        EDDSA_RDFC_2022 => {
            let key = match &vm.key {
                PublicKey::Ed25519(k) => *k,
                PublicKey::Composite(k) => *k.ed25519(),
            };
            let Ok(sig) = <[u8; 64]>::try_from(sig.as_slice()) else {
                return Ok(Check::Failed);
            };
            hash_data(env, doc, proof, CanonHash::Sha256).is_some_and(|h| {
                key.verify_strict(&h, &ed25519_dalek::Signature::from_bytes(&sig))
                    .is_ok()
            })
        }
        MLDSA65_RDFC_2024 => {
            let PublicKey::Composite(k) = &vm.key else {
                return Ok(Check::Failed);
            };
            let Ok(enc) = EncodedSignature::<MlDsa65>::try_from(sig.as_slice()) else {
                return Ok(Check::Failed);
            };
            let Some(s) = ml_dsa::Signature::<MlDsa65>::decode(&enc) else {
                return Ok(Check::Failed);
            };
            hash_data(env, doc, proof, CanonHash::Sha384)
                .is_some_and(|h| k.ml_dsa_65().verify_with_context(&h, &[], &s))
        }
        _ => return Ok(Check::Unsupported),
    };
    Ok(if ok { Check::Verified } else { Check::Failed })
}

/// Checks every proof of `doc` (and of each credential a presentation embeds), once.
pub(crate) fn verify_proofs(
    env: &ProofEnv<'_>,
    doc: &Value,
) -> Result<Vec<ProofCheck>, IngestError> {
    let mut out = Vec::new();
    for (document, d) in documents(doc).into_iter().enumerate() {
        for p in proofs_of(d) {
            let index = out.len();
            let Value::Object(proof) = p else {
                out.push(ProofCheck {
                    index,
                    document,
                    suite: String::new(),
                    cls: PqClass::Classical,
                    check: Check::Failed,
                    method: None,
                    issuer_bound: false,
                });
                continue;
            };
            let ty = proof.get("type").and_then(Value::as_str).unwrap_or("");
            let cryptosuite = proof.get("cryptosuite").and_then(Value::as_str);
            let suite = cryptosuite.unwrap_or(ty).to_string();
            let method = proof
                .get("verificationMethod")
                .and_then(Value::as_str)
                .map(str::to_string);
            let cls = if suite == MLDSA65_RDFC_2024 {
                PqClass::PostQuantum
            } else {
                PqClass::Classical
            };
            let check = if ty != "DataIntegrityProof" {
                Check::Unsupported
            } else {
                verify_one(env, d, proof, &suite, method.as_deref())?
            };
            let issuer_bound = bound_to(d, method.as_deref());
            out.push(ProofCheck {
                index,
                document,
                suite,
                cls,
                check,
                method,
                issuer_bound,
            });
        }
    }
    Ok(out)
}
