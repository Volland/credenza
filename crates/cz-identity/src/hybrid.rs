//! Hybrid verification methods (design D1, adr:0016): Credenza-created DID documents list one
//! composite Ed25519+ML-DSA-65 Multikey under `authentication` and `assertionMethod` and one
//! X-Wing Multikey under `keyAgreement`. A TSP relationship needs both ([`hybrid_keys`], else
//! `NoHybridKeys`); a classical-only document still yields classical keys for credential proofs.
//!
//! Suites stay verifiable once pinned ([`SuiteRegistry`]): a suite replaced by a later release is
//! marked retired, still verifies, and is never chosen for a new key or proof.

use crate::{IdentityError, PublicKey, VerificationMethod, multi};
use alloc::string::String;
use alloc::vec::Vec;
use cz_crypto::composite::CompositePublicKey;
use cz_crypto::seal::SealPublicKey;
use serde_json::{Value, json};

/// The keys a TSP relationship needs from a counterparty's document.
#[derive(Debug, Clone)]
pub struct HybridKeys {
    /// The composite authentication method (signs TSP envelopes' inner messages).
    pub authentication: VerificationMethod,
    /// The `keyAgreement` method's absolute id.
    pub key_agreement_id: String,
    /// Its X-Wing public key (receives sealed messages).
    pub key_agreement: SealPublicKey,
}

fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        alloc::format!("{did}{id}")
    } else {
        String::from(id)
    }
}

/// The `(id, publicKeyMultibase)` of every method a relationship (`authentication`,
/// `keyAgreement`, …) lists, by reference or embedded.
fn relationship<'a>(doc: &'a Value, did: &str, name: &str) -> Vec<(String, &'a str)> {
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
    doc.get(name)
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

/// The hybrid keys of a DID document: its first composite `authentication` method and its first
/// X-Wing `keyAgreement` method; `NoHybridKeys` when either is missing (a classical-only party
/// cannot form a TSP relationship).
// @tg: implements:: [[openspec:identity-resolution#Verification methods are hybrid]]
pub fn hybrid_keys(document: &Value) -> Result<HybridKeys, IdentityError> {
    let did = document
        .get("id")
        .and_then(Value::as_str)
        .ok_or(IdentityError::NoHybridKeys)?;
    let authentication = relationship(document, did, "authentication")
        .into_iter()
        .find_map(|(id, mk)| {
            multi::composite_from_multikey(mk).map(|k| VerificationMethod {
                id,
                controller: String::from(did),
                key: PublicKey::Composite(k),
            })
        })
        .ok_or(IdentityError::NoHybridKeys)?;
    let (key_agreement_id, key_agreement) = relationship(document, did, "keyAgreement")
        .into_iter()
        .find_map(|(id, mk)| multi::xwing_from_multikey(mk).map(|k| (id, k)))
        .ok_or(IdentityError::NoHybridKeys)?;
    Ok(HybridKeys {
        authentication,
        key_agreement_id,
        key_agreement,
    })
}

/// The classical (Ed25519) keys a document's `assertionMethod` lists: what a classical credential
/// proof of a party without hybrid keys verifies against.
pub fn classical_keys(document: &Value) -> Vec<VerificationMethod> {
    let Some(did) = document.get("id").and_then(Value::as_str) else {
        return Vec::new();
    };
    relationship(document, did, "assertionMethod")
        .into_iter()
        .filter_map(|(id, mk)| {
            multi::ed25519_from_multikey(mk).map(|k| VerificationMethod {
                id,
                controller: String::from(did),
                key: PublicKey::Ed25519(k),
            })
        })
        .collect()
}

/// The verification methods of a Credenza-created document for `did`: `#key-1`, the composite
/// key, under `authentication` and `assertionMethod`, and `#key-2`, the X-Wing key, under
/// `keyAgreement`.
pub fn hybrid_document(
    did: &str,
    signing: &CompositePublicKey,
    agreement: &SealPublicKey,
) -> Value {
    let key1 = alloc::format!("{did}#key-1");
    let key2 = alloc::format!("{did}#key-2");
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": [
            {"id": key1, "type": "Multikey", "controller": did,
             "publicKeyMultibase": multi::composite_multikey(signing)},
            {"id": key2, "type": "Multikey", "controller": did,
             "publicKeyMultibase": multi::xwing_multikey(agreement)},
        ],
        "authentication": [key1],
        "assertionMethod": [key1],
        "keyAgreement": [key2],
    })
}

/// What a suite's proofs prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteClass {
    /// Ed25519 only.
    Classical,
    /// ML-DSA-65 only.
    PostQuantum,
    /// Composite Ed25519 + ML-DSA-65, both halves required.
    Composite,
}

/// Whether a pinned suite is used for new proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SuiteStatus {
    /// Used for new keys and proofs.
    Current,
    /// Replaced by a later pin: still verifies, never chosen for anything new.
    Retired,
}

/// A suite id pinned by some release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuitePin {
    pub id: &'static str,
    pub class: SuiteClass,
    pub status: SuiteStatus,
    /// The change that pinned it.
    pub pinned_by: &'static str,
}

/// The suites Credenza has pinned, current and retired.
#[derive(Debug, Clone, Copy)]
pub struct SuiteRegistry<'a> {
    pins: &'a [SuitePin],
}

/// Every suite pinned so far. None is retired yet; a replacement adds a new entry and marks the
/// old one [`SuiteStatus::Retired`], never removes it.
pub const PINNED_SUITES: &[SuitePin] = &[
    SuitePin {
        id: crate::proof::EDDSA_JCS_2022,
        class: SuiteClass::Classical,
        status: SuiteStatus::Current,
        pinned_by: "m1-storage-ingest",
    },
    SuitePin {
        id: "eddsa-rdfc-2022",
        class: SuiteClass::Classical,
        status: SuiteStatus::Current,
        pinned_by: "m1-storage-ingest",
    },
    SuitePin {
        id: "mldsa65-rdfc-2024",
        class: SuiteClass::PostQuantum,
        status: SuiteStatus::Current,
        pinned_by: "m1-storage-ingest",
    },
    SuitePin {
        id: crate::proof::COMPOSITE_JCS_V1,
        class: SuiteClass::Composite,
        status: SuiteStatus::Current,
        pinned_by: "m1-storage-ingest",
    },
];

impl SuiteRegistry<'static> {
    /// The registry of [`PINNED_SUITES`].
    pub const fn pinned() -> Self {
        Self {
            pins: PINNED_SUITES,
        }
    }
}

impl<'a> SuiteRegistry<'a> {
    /// A registry of `pins` (tests and later releases).
    pub const fn new(pins: &'a [SuitePin]) -> Self {
        Self { pins }
    }

    /// The pin of suite `id` if any release pinned it, current or retired: a proof under it is
    /// verified as before.
    // @tg: implements:: [[openspec:identity-resolution#Verification methods are hybrid]] {note: "pinned suites stay verifiable"}
    pub fn verifiable(&self, id: &str) -> Option<&'a SuitePin> {
        self.pins.iter().find(|p| p.id == id)
    }

    /// The suite id new proofs of `class` use: the last current pin of that class.
    pub fn current(&self, class: SuiteClass) -> Option<&'static str> {
        self.pins
            .iter()
            .rev()
            .find(|p| p.class == class && p.status == SuiteStatus::Current)
            .map(|p| p.id)
    }
}
