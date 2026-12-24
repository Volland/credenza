//! What a TSP envelope needs from a DID document (m2-tsp-identity notes N8): the envelope
//! signature key, the sealing key and the TSP endpoint.
//!
//! `tsp_sdk` signs envelopes with ML-DSA-65 and seals with X-Wing (adr:0022). It holds those private
//! keys in its own secure area, so they cannot be the composite keys `cz-crypto` keeps (adr:0014).
//! A Credenza document therefore lists:
//! - `#key-1`, the composite author key, under `authentication` and `assertionMethod` (as in M1);
//! - `#key-2`, the X-Wing key under `keyAgreement`: the SDK's sealing key, the one key messages to
//!   the VID are sealed to;
//! - `#key-3`, an ML-DSA-65 Multikey under `authentication`: the SDK's envelope signature key;
//! - a `TSPTransport` service, `#tsp-transport`, whose `serviceEndpoint` is the TSP endpoint.
//!
//! [`tsp_methods`] reads them by type, not by fragment, so a `did:peer:2` (whose keys are
//! numbered by position) and a `did:webvh` document read alike.

use crate::{IdentityError, multi};
use alloc::string::String;
use alloc::vec::Vec;
use cz_crypto::seal::SealPublicKey;
use serde_json::{Value, json};

/// The service type of a TSP endpoint, as `tsp_sdk` publishes it.
pub const TSP_TRANSPORT: &str = "TSPTransport";
/// The fragment of the `TSPTransport` service in a Credenza-created document.
pub const TSP_TRANSPORT_FRAGMENT: &str = "#tsp-transport";
/// The fragment of the envelope key in a Credenza-created document.
pub const ENVELOPE_KEY_FRAGMENT: &str = "#key-3";

/// The TSP methods of a document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TspMethods {
    /// The envelope key's absolute id.
    pub envelope_key_id: String,
    /// The ML-DSA-65 envelope verifying key (1952 bytes).
    pub envelope_key: Vec<u8>,
    /// The sealing key's absolute id.
    pub seal_key_id: String,
    /// The X-Wing sealing public key.
    pub seal_key: SealPublicKey,
    /// The `serviceEndpoint` of the first `TSPTransport` service.
    pub endpoint: String,
}

fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        alloc::format!("{did}{id}")
    } else {
        String::from(id)
    }
}

/// The `(id, publicKeyMultibase)` of every method `relationship` lists, by reference or embedded.
fn listed<'a>(doc: &'a Value, did: &str, relationship: &str) -> Vec<(String, &'a str)> {
    let methods: Vec<(String, &str)> = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| {
            Some((
                absolute(did, m.get("id")?.as_str()?),
                m.get("publicKeyMultibase")?.as_str()?,
            ))
        })
        .collect();
    doc.get(relationship)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|r| match r {
            Value::String(id) => {
                let id = absolute(did, id);
                methods.iter().find(|(m, _)| *m == id).cloned()
            }
            Value::Object(_) => Some((
                absolute(did, r.get("id")?.as_str()?),
                r.get("publicKeyMultibase")?.as_str()?,
            )),
            _ => None,
        })
        .collect()
}

/// The endpoint of the first `TSPTransport` service whose `serviceEndpoint` is a string.
pub fn tsp_endpoint(document: &Value) -> Option<String> {
    document
        .get("service")
        .and_then(Value::as_array)?
        .iter()
        .filter(|s| s.get("type").and_then(Value::as_str) == Some(TSP_TRANSPORT))
        .find_map(|s| s.get("serviceEndpoint").and_then(Value::as_str))
        .map(String::from)
}

/// The TSP methods of `document`: its first ML-DSA-65 `authentication` key, its first X-Wing
/// `keyAgreement` key and its first `TSPTransport` endpoint; `NoTspMethods` when any is missing.
// @tg: implements:: [[openspec:identity-resolution#Verification methods are hybrid]] {note: "TSP envelope methods beside the hybrid ones (notes N8)"}
pub fn tsp_methods(document: &Value) -> Result<TspMethods, IdentityError> {
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .ok_or(IdentityError::NoTspMethods)?;
    let (envelope_key_id, envelope_key) = listed(document, did, "authentication")
        .into_iter()
        .find_map(|(id, mk)| multi::mldsa65_from_multikey(mk).map(|k| (id, k)))
        .ok_or(IdentityError::NoTspMethods)?;
    let (seal_key_id, seal_key) = listed(document, did, "keyAgreement")
        .into_iter()
        .find_map(|(id, mk)| multi::xwing_from_multikey(mk).map(|k| (id, k)))
        .ok_or(IdentityError::NoTspMethods)?;
    let endpoint = tsp_endpoint(document).ok_or(IdentityError::NoTspMethods)?;
    Ok(TspMethods {
        envelope_key_id,
        envelope_key,
        seal_key_id,
        seal_key,
        endpoint,
    })
}

/// The `TSPTransport` service of `did` at `endpoint`.
pub fn tsp_service(did: &str, endpoint: &str) -> Value {
    json!({
        "id": alloc::format!("{did}{TSP_TRANSPORT_FRAGMENT}"),
        "type": TSP_TRANSPORT,
        "serviceEndpoint": endpoint,
    })
}

/// Adds the envelope key (`#key-3`, under `authentication`) and the `TSPTransport` service to a
/// Credenza-created document, such as [`crate::hybrid_document`]'s, whose `#key-2` is already the
/// SDK's X-Wing key. An existing `TSPTransport` service is replaced.
///
/// # Errors
///
/// `NoTspMethods` when `envelope_key` is not an ML-DSA-65 verifying key or the document has no
/// `id`.
pub fn with_tsp(
    document: &mut Value,
    envelope_key: &[u8],
    endpoint: &str,
) -> Result<(), IdentityError> {
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or(IdentityError::NoTspMethods)?;
    let mk = multi::mldsa65_multikey(envelope_key).ok_or(IdentityError::NoTspMethods)?;
    let obj = document
        .as_object_mut()
        .ok_or(IdentityError::NoTspMethods)?;
    let key3 = alloc::format!("{did}{ENVELOPE_KEY_FRAGMENT}");
    let vm = json!({"id": key3, "type": "Multikey", "controller": did, "publicKeyMultibase": mk});
    push(obj, "verificationMethod", vm);
    push(obj, "authentication", Value::String(key3));
    let services = obj
        .entry("service")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(list) = services {
        list.retain(|s| s.get("type").and_then(Value::as_str) != Some(TSP_TRANSPORT));
        list.insert(0, tsp_service(&did, endpoint));
    }
    Ok(())
}

/// The TSP methods a party publishes: its X-Wing sealing key, its ML-DSA-65 envelope key and its
/// TSP endpoint (what [`set_tsp`] writes).
#[derive(Debug, Clone, Copy)]
pub struct TspPublication<'a> {
    pub seal_key: &'a SealPublicKey,
    pub envelope_key: &'a [u8],
    pub endpoint: &'a str,
}

/// The fragment of the sealing key in a Credenza-created document.
pub const SEAL_KEY_FRAGMENT: &str = "#key-2";

/// Sets a Credenza-created document's TSP methods to a party's (onboarding, notes N8 and N9):
/// `#key-2`, the SDK's X-Wing sealing key, first under `keyAgreement`; `#key-3`, the ML-DSA-65
/// envelope key, under `authentication`; and the `TSPTransport` endpoint. Methods of an earlier
/// onboarding (or the M1 `#key-2` that `cz-crypto` holds) are replaced; `#key-1` and other
/// services are kept.
///
/// # Errors
///
/// `NoTspMethods` when `envelope_key` is not an ML-DSA-65 verifying key or the document has no
/// `id`; the document is then unchanged.
pub fn set_tsp(
    document: &mut Value,
    seal_key: &SealPublicKey,
    envelope_key: &[u8],
    endpoint: &str,
) -> Result<(), IdentityError> {
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or(IdentityError::NoTspMethods)?;
    multi::mldsa65_multikey(envelope_key).ok_or(IdentityError::NoTspMethods)?;
    let obj = document
        .as_object_mut()
        .ok_or(IdentityError::NoTspMethods)?;
    let key2 = alloc::format!("{did}{SEAL_KEY_FRAGMENT}");
    let key3 = alloc::format!("{did}{ENVELOPE_KEY_FRAGMENT}");
    let replaced = |id: &str| {
        let abs = absolute(&did, id);
        abs == key2 || abs == key3
    };
    if let Some(Value::Array(list)) = obj.get_mut("verificationMethod") {
        list.retain(|m| !m.get("id").and_then(Value::as_str).is_some_and(replaced));
    }
    for rel in ["authentication", "assertionMethod", "keyAgreement"] {
        if let Some(Value::Array(list)) = obj.get_mut(rel) {
            list.retain(|r| {
                let id = r.as_str().or_else(|| r.get("id").and_then(Value::as_str));
                !id.is_some_and(replaced)
            });
        }
    }
    let vm = json!({"id": key2, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": multi::xwing_multikey(seal_key)});
    push(obj, "verificationMethod", vm);
    let agreement = obj
        .entry("keyAgreement")
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(list) = agreement {
        list.insert(0, Value::String(key2));
    }
    with_tsp(document, envelope_key, endpoint)
}

fn push(obj: &mut serde_json::Map<String, Value>, key: &str, v: Value) {
    let entry = obj.entry(key).or_insert_with(|| Value::Array(Vec::new()));
    if let Value::Array(list) = entry {
        list.push(v);
    }
}
