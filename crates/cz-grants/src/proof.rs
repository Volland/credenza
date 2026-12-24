//! The composite proof of grants and presentations: a `DataIntegrityProof` with cryptosuite
//! `credenza-composite-jcs-v1`, the composite Ed25519 + ML-DSA-65 signature (hybrid-signatures)
//! over the JCS of `{"proof": <proof configuration>, "entry": <document without proof>}`, the
//! construction adr:0023 defines for log entries. Both halves must verify.

use cz_crypto::accept::accept_composite;
use cz_crypto::composite::{CompositeSigningKey, CryptoError};
use cz_identity::PublicKey;
use cz_ingest::IngestError;
use cz_store::{NodeTime, OwnerStore};
use rand_core::CryptoRng;
use serde_json::{Map, Value, json};

use crate::COMPOSITE_SUITE;
use crate::credential::instant_ms;
use crate::refusal::{GrantError, GrantRefusal};

/// `assertionMethod`: the purpose of a grant's proof.
pub const ASSERTION: &str = "assertionMethod";
/// `authentication`: the purpose of a presentation's proof.
pub const AUTHENTICATION: &str = "authentication";

/// Where issuer and holder keys come from: in M1 only the owner store (design D17).
pub trait KeyResolver {
    /// The key of verification method `vm` valid at node time `at`; `None` when there is none.
    ///
    /// # Errors
    ///
    /// A store failure.
    fn key_at(&self, vm: &str, at: NodeTime) -> Result<Option<PublicKey>, IngestError>;
}

/// Keys from the DID versions stored in an owner store (owner, `did:peer:2`, imported `did:webvh`).
pub struct StoreKeys<'a>(pub &'a OwnerStore);

impl KeyResolver for StoreKeys<'_> {
    fn key_at(&self, vm: &str, at: NodeTime) -> Result<Option<PublicKey>, IngestError> {
        Ok(cz_ingest::verification_method_at(self.0, vm, at)?.map(|m| m.key))
    }
}

fn without_proof(doc: &Value) -> Value {
    let mut d = doc.clone();
    if let Value::Object(m) = &mut d {
        m.remove("proof");
    }
    d
}

fn payload(config: &Map<String, Value>, doc: &Value) -> Vec<u8> {
    let p = json!({"proof": Value::Object(config.clone()), "entry": without_proof(doc)});
    serde_json::to_vec(&p).unwrap_or_default()
}

/// `doc` signed by `key` as `vm`, created at `created` (RFC 3339), for `purpose`.
///
/// # Errors
///
/// A signing failure.
pub fn sign_document<R: CryptoRng + ?Sized>(
    doc: &Value,
    key: &CompositeSigningKey,
    vm: &str,
    created: &str,
    purpose: &str,
    rng: &mut R,
) -> Result<Value, CryptoError> {
    let mut config = Map::new();
    config.insert("type".into(), json!("DataIntegrityProof"));
    config.insert("cryptosuite".into(), json!(COMPOSITE_SUITE));
    config.insert("created".into(), json!(created));
    config.insert("verificationMethod".into(), json!(vm));
    config.insert("proofPurpose".into(), json!(purpose));
    let sig = key.sign(&payload(&config, doc), rng)?;
    config.insert("proofValue".into(), json!(sig));
    let mut out = without_proof(doc);
    if let Value::Object(m) = &mut out {
        m.insert("proof".into(), Value::Object(config));
    }
    Ok(out)
}

/// The malformed-proof reason of a proof whose `created` is later than the node time of receipt.
pub const PROOF_CREATED_IN_FUTURE: &str = "ProofCreatedInFuture";

/// Node time (epoch ms) as a timestamp.
fn timestamp(ms: i64) -> cz_identity::Timestamp {
    let secs = ms.div_euclid(1000);
    let nanos = u32::try_from(ms.rem_euclid(1000) * 1_000_000).unwrap_or(0);
    cz_identity::Timestamp::from_unix(secs, nanos)
        .unwrap_or(cz_identity::Timestamp::from_unix_secs(secs))
}

/// Why a proof did not verify, beside a plain signature failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofFailure {
    /// The proof is not one composite `DataIntegrityProof` of the right purpose.
    Malformed(String),
    /// The verification method does not resolve in the owner store at the proof's time.
    Unresolvable,
}

/// Verifies the composite proof of `doc` as a proof by `controller`: the verification method must
/// belong to `controller` and resolve at the proof's `created` (the creation clock of
/// m2-tsp-identity D3), which may not be later than receipt `now`. `Ok(false)` when it does not
/// verify (a signature half fails, or the method is another party's).
///
/// # Errors
///
/// `Malformed` for a proof of the wrong shape, suite or purpose, or whose `created` is later than
/// receipt (`ProofCreatedInFuture`); `Unresolvable` when the method has no key at that time.
// @tg: implements:: [[openspec:identity-resolution#Credential proofs verify against the key valid at creation]] {note: "grants and presentations"}
pub fn verify_document(
    doc: &Value,
    controller: &str,
    purpose: &str,
    keys: &dyn KeyResolver,
    now: NodeTime,
) -> Result<Result<bool, ProofFailure>, IngestError> {
    let bad = |r: &str| Ok(Err(ProofFailure::Malformed(r.to_string())));
    let Some(Value::Object(proof)) = doc.get("proof") else {
        return bad("proof is not one object");
    };
    let field = |k: &str| proof.get(k).and_then(Value::as_str);
    if field("type") != Some("DataIntegrityProof") {
        return bad("proof type is not DataIntegrityProof");
    }
    if field("cryptosuite") != Some(COMPOSITE_SUITE) {
        return bad("ProofTooWeak");
    }
    if field("proofPurpose") != Some(purpose) {
        return bad("proof purpose");
    }
    let Some(vm) = field("verificationMethod") else {
        return bad("verificationMethod missing");
    };
    let Some(sig) = field("proofValue") else {
        return bad("proofValue missing");
    };
    // The creation clock (m2-tsp-identity D3): the key valid at `created`, which may not be later
    // than receipt (`ProofCreatedInFuture`, reported as the malformed-proof reason).
    let at = match proof.get("created") {
        Some(Value::String(c)) => match instant_ms(c).and_then(|t| i64::try_from(t).ok()) {
            Some(t) => match cz_identity::proof_time(timestamp(t), timestamp(now.0)) {
                Ok(_) => NodeTime(t),
                Err(_) => return bad(PROOF_CREATED_IN_FUTURE),
            },
            None => return bad("created is not an RFC 3339 instant"),
        },
        Some(_) => return bad("created is not a string"),
        None => now,
    };
    if vm.split('#').next() != Some(controller) {
        return Ok(Ok(false));
    }
    let key = match keys.key_at(vm, at)? {
        Some(PublicKey::Composite(k)) => k,
        Some(PublicKey::Ed25519(_)) => return Ok(Ok(false)),
        None => return Ok(Err(ProofFailure::Unresolvable)),
    };
    let mut config = proof.clone();
    config.remove("proofValue");
    let ok =
        cz_crypto::composite::check(&key, &payload(&config, doc), sig).is_ok_and(accept_composite);
    Ok(Ok(ok))
}

/// The issuer-proof result of a grant credential (`proofOk`), checked under the issuer's key valid
/// at the proof's `created` time and no later than receipt (design D9).
///
/// # Errors
///
/// `issuer-unresolvable` when the issuer has no verification method at that time, `grant-malformed`
/// for a proof of the wrong shape, or a store failure.
pub fn issuer_proof_ok(
    credential: &Value,
    issuer: &str,
    keys: &dyn KeyResolver,
    now: NodeTime,
) -> Result<bool, GrantError> {
    match verify_document(credential, issuer, ASSERTION, keys, now)? {
        Ok(ok) => Ok(ok),
        Err(ProofFailure::Malformed(r)) => Err(GrantRefusal::malformed(r).into()),
        Err(ProofFailure::Unresolvable) => Err(GrantRefusal::IssuerUnresolvable {
            issuer: issuer.to_string(),
        }
        .into()),
    }
}
