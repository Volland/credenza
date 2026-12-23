//! Data Integrity proofs on log entries and witness approvals: `eddsa-jcs-2022` for did:webvh
//! 1.0 and `credenza-composite-jcs-v1` for the adr:0023 extension.

use crate::LogMethod;
use crate::multi;
use crate::reason;
use alloc::string::String;
use alloc::vec::Vec;
use cz_crypto::accept::accept_composite;
use cz_crypto::composite::{CompositeSigningKey, check};
use cz_crypto::jcs::canonicalize_value;
use ed25519_dalek::Signer as _;
use rand_core::CryptoRng;
use serde_json::{Map, Value};
use sha2::{Digest as _, Sha256};

/// `eddsa-jcs-2022` (W3C VC Data Integrity EdDSA Cryptosuites v1.0).
pub const EDDSA_JCS_2022: &str = "eddsa-jcs-2022";
/// `credenza-composite-jcs-v1` (adr:0023): the composite signature over the JCS of
/// `{"proof": <proof configuration>, "entry": <document without proof>}`.
pub const COMPOSITE_JCS_V1: &str = "credenza-composite-jcs-v1";

impl LogMethod {
    /// The only cryptosuite the method admits, for entry and witness proofs alike.
    pub const fn cryptosuite(self) -> &'static str {
        match self {
            Self::Standard => EDDSA_JCS_2022,
            Self::Composite => COMPOSITE_JCS_V1,
        }
    }

    /// Whether `multikey` is a key this method's cryptosuite can verify with.
    pub fn accepts_key(self, multikey: &str) -> bool {
        match self {
            Self::Standard => multi::ed25519_from_multikey(multikey).is_some(),
            Self::Composite => multi::composite_from_multikey(multikey).is_some(),
        }
    }
}

/// Verify one proof over `document` under `method`, returning the Multikey that signed it. The
/// caller decides whether that key was authorized.
pub fn verify(method: LogMethod, proof: &Value, document: &Value) -> Result<String, &'static str> {
    let proof = proof.as_object().ok_or(reason::PROOF)?;
    let field = |k: &str| proof.get(k).and_then(Value::as_str);
    if field("type") != Some("DataIntegrityProof") {
        return Err(reason::PROOF);
    }
    if field("cryptosuite") != Some(method.cryptosuite()) {
        return Err(reason::CRYPTOSUITE);
    }
    if field("proofPurpose") != Some("assertionMethod") {
        return Err(reason::PROOF);
    }
    let vm = field("verificationMethod").ok_or(reason::PROOF)?;
    let multikey = multi::did_key_vm(vm).ok_or(reason::PROOF)?;
    let proof_value = field("proofValue").ok_or(reason::PROOF)?;
    if let Some(created) = proof.get("created") {
        created
            .as_str()
            .and_then(crate::Timestamp::from_rfc3339)
            .ok_or(reason::PROOF)?;
    }
    let mut config = proof.clone();
    config.remove("proofValue");
    match method {
        LogMethod::Standard => {
            let key = multi::ed25519_from_multikey(multikey).ok_or(reason::PROOF)?;
            let data = eddsa_hash_data(config, document)?;
            let sig = proof_value
                .strip_prefix('z')
                .and_then(|b| bs58::decode(b).into_vec().ok())
                .and_then(|raw| <[u8; 64]>::try_from(raw).ok())
                .ok_or(reason::PROOF)?;
            key.verify_strict(&data, &ed25519_dalek::Signature::from_bytes(&sig))
                .map_err(|_| reason::PROOF)?;
        }
        LogMethod::Composite => {
            let key = multi::composite_from_multikey(multikey).ok_or(reason::COMPOSITE_PROOF)?;
            let payload = composite_payload(config, document)?;
            let halves = check(&key, &payload, proof_value).map_err(|_| reason::COMPOSITE_PROOF)?;
            if !accept_composite(halves) {
                return Err(reason::COMPOSITE_PROOF);
            }
        }
    }
    Ok(String::from(multikey))
}

/// `hashData = SHA-256(JCS(proofConfig)) ‖ SHA-256(JCS(document))`; the proof configuration takes
/// the document's `@context` when it has one.
fn eddsa_hash_data(
    mut config: Map<String, Value>,
    document: &Value,
) -> Result<Vec<u8>, &'static str> {
    if let Some(ctx) = document.get("@context") {
        config.insert(String::from("@context"), ctx.clone());
    }
    let c = canonicalize_value(&Value::Object(config)).map_err(|_| reason::JSON)?;
    let d = canonicalize_value(document).map_err(|_| reason::JSON)?;
    let mut data = Vec::with_capacity(64);
    data.extend_from_slice(&Sha256::digest(c));
    data.extend_from_slice(&Sha256::digest(d));
    Ok(data)
}

/// The JSON payload of a composite proof: `{"proof": config, "entry": document}`.
fn composite_payload(
    config: Map<String, Value>,
    document: &Value,
) -> Result<Vec<u8>, &'static str> {
    let mut m = Map::new();
    m.insert(String::from("proof"), Value::Object(config));
    m.insert(String::from("entry"), document.clone());
    canonicalize_value(&Value::Object(m)).map_err(|_| reason::JSON)
}

/// A key that signs log entries or witness approvals.
pub enum Signer<'a> {
    /// An Ed25519 key, for `eddsa-jcs-2022` (standard logs).
    Ed25519(&'a ed25519_dalek::SigningKey),
    /// A composite key, for `credenza-composite-jcs-v1` (owner logs, adr:0023).
    Composite(&'a CompositeSigningKey),
}

impl Signer<'_> {
    /// The Multikey of the public key.
    pub fn multikey(&self) -> String {
        match self {
            Self::Ed25519(k) => multi::ed25519_multikey(&k.verifying_key()),
            Self::Composite(k) => multi::composite_multikey(&k.public_key()),
        }
    }

    /// The method whose cryptosuite this key signs for.
    pub const fn method(&self) -> LogMethod {
        match self {
            Self::Ed25519(_) => LogMethod::Standard,
            Self::Composite(_) => LogMethod::Composite,
        }
    }

    /// A proof over `document` with `created`, referencing the key as `did:key:<mk>#<mk>`.
    pub fn prove<R: CryptoRng + ?Sized>(
        &self,
        document: &Value,
        created: &str,
        rng: &mut R,
    ) -> Result<Value, &'static str> {
        let mk = self.multikey();
        let mut vm = String::from("did:key:");
        vm.push_str(&mk);
        vm.push('#');
        vm.push_str(&mk);
        let mut config = Map::new();
        let s = |v: &str| Value::String(String::from(v));
        config.insert(String::from("type"), s("DataIntegrityProof"));
        config.insert(String::from("cryptosuite"), s(self.method().cryptosuite()));
        config.insert(String::from("verificationMethod"), Value::String(vm));
        config.insert(String::from("created"), s(created));
        config.insert(String::from("proofPurpose"), s("assertionMethod"));
        let value = match self {
            Self::Ed25519(k) => {
                let data = eddsa_hash_data(config.clone(), document)?;
                let mut v = String::from("z");
                v.push_str(&bs58::encode(k.sign(&data).to_bytes()).into_string());
                v
            }
            Self::Composite(k) => {
                let payload = composite_payload(config.clone(), document)?;
                k.sign(&payload, rng).map_err(|_| reason::COMPOSITE_PROOF)?
            }
        };
        config.insert(String::from("proofValue"), Value::String(value));
        Ok(Value::Object(config))
    }
}
