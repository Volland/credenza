//! Keys at a point in time (design D9, D14): the version whose valid time
//! `[versionTime, next versionTime)` holds the instant, and its verification methods.

use crate::multi;
use crate::{IdentityError, Timestamp, VerifiedLog, Version};
use alloc::string::String;
use cz_crypto::composite::CompositePublicKey;
use serde_json::Value;

/// The public key of a verification method.
#[derive(Debug, Clone, PartialEq)]
pub enum PublicKey {
    /// A classical Ed25519 key (`z6Mk…` Multikey); what a standard third-party log provides.
    Ed25519(ed25519_dalek::VerifyingKey),
    /// A composite ML-DSA-65 + Ed25519 key (adr:0016, adr:0023).
    Composite(CompositePublicKey),
}

/// A verification method of a DID document version, with an absolute `id`.
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationMethod {
    pub id: String,
    pub controller: String,
    pub key: PublicKey,
}

/// The version in force at `at`: `versionTime ≤ at < valid_until`. `None` before the first
/// version.
// @tg: implements:: [[openspec:identity-resolution#Resolved documents are stored with valid time]] {note: "valid-time intervals; storage is cz-ingest's"}
pub fn version_at(log: &VerifiedLog, at: Timestamp) -> Option<&Version> {
    log.versions().iter().rev().find(|v| v.version_time <= at)
}

/// The first usable `assertionMethod` of the version in force at `at` (the key an author signs
/// with). `None` before the DID existed, once it is deactivated, or when the version names no
/// Ed25519 or composite Multikey.
pub fn key_at(log: &VerifiedLog, at: Timestamp) -> Option<VerificationMethod> {
    let v = version_at(log, at).filter(|v| !v.deactivated())?;
    let did = v.did();
    v.document
        .get("assertionMethod")
        .and_then(Value::as_array)?
        .iter()
        .find_map(|m| resolve(&v.document, did, m))
}

/// The verification method `id` (absolute, or relative `#frag`) of the version in force at `at`,
/// or `KeyNotValidAtTime` when that version does not list it, is deactivated, or `at` precedes
/// the DID.
pub fn method_at(
    log: &VerifiedLog,
    at: Timestamp,
    id: &str,
) -> Result<VerificationMethod, IdentityError> {
    let v = version_at(log, at)
        .filter(|v| !v.deactivated())
        .ok_or(IdentityError::KeyNotValidAtTime)?;
    let did = v.did();
    let wanted = absolute(did, id);
    v.document
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| embedded(did, m))
        .find(|m| m.id == wanted)
        .ok_or(IdentityError::KeyNotValidAtTime)
}

/// The verification method `id` (absolute, or relative `#frag`) that a DID document lists under
/// `verificationMethod`: for documents without history (`did:web`, `did:peer:2`).
pub fn document_method(document: &Value, id: &str) -> Option<VerificationMethod> {
    let did = document.get("id")?.as_str()?;
    let wanted = absolute(did, id);
    document
        .get("verificationMethod")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(|m| embedded(did, m))
        .find(|m| m.id == wanted)
}

fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        let mut s = String::from(did);
        s.push_str(id);
        s
    } else {
        String::from(id)
    }
}

/// A relationship entry: a reference into `verificationMethod`, or an embedded method.
fn resolve(doc: &Value, did: &str, m: &Value) -> Option<VerificationMethod> {
    match m {
        Value::String(r) => {
            let wanted = absolute(did, r);
            doc.get("verificationMethod")
                .and_then(Value::as_array)?
                .iter()
                .filter_map(|x| embedded(did, x))
                .find(|x| x.id == wanted)
        }
        Value::Object(_) => embedded(did, m),
        _ => None,
    }
}

fn embedded(did: &str, m: &Value) -> Option<VerificationMethod> {
    let id = absolute(did, m.get("id")?.as_str()?);
    let controller = m
        .get("controller")
        .and_then(Value::as_str)
        .map_or_else(|| String::from(did), String::from);
    let mk = m.get("publicKeyMultibase")?.as_str()?;
    let key = if let Some(k) = multi::ed25519_from_multikey(mk) {
        PublicKey::Ed25519(k)
    } else {
        PublicKey::Composite(multi::composite_from_multikey(mk)?)
    };
    Some(VerificationMethod {
        id,
        controller,
        key,
    })
}
