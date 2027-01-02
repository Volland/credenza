//! Author and issuer DID documents (design D9, D10, D14): owner-seeded imports of `did:webvh` logs
//! and `did:peer:2` identifiers, stored as records under `credenza:dids` with valid time per
//! version, and key lookup at node time from those records.

use cz_crypto::accept::accept_composite;
use cz_crypto::composite::{CODES, decode_composite_key};
use cz_identity::{
    IdentityError, PublicKey, Timestamp, VerificationMethod, VerifyOptions, WebvhLog,
};
use cz_store::tiramemsu::{Valid, Value};
use cz_store::{
    AssertIn, Cid, ItemKind, ItemWrite, NodeTime, OwnerStore, PartGraph, Refusal as StoreRefusal,
    Retention,
};
use serde_json::{Value as Json, json};

use crate::read::{self, iri};
use crate::rules::{RefusalRule, stage_name};
use crate::{IngestError, vocab};

/// The `type` of an owner's DID import request.
pub const IMPORT_TYPE: &str = "credenza/import-did/v1";

/// What an owner imports: a `did:webvh` log (with its witness file when the log needs one), or a
/// `did:peer:2` identifier.
#[derive(Debug, Clone, Copy)]
pub enum DidSource<'a> {
    Webvh {
        log: &'a [u8],
        witness: Option<&'a [u8]>,
    },
    Peer(&'a str),
}

/// The signer of an import request and its composite signature over [`import_request`].
#[derive(Debug, Clone, Copy)]
pub struct OwnerSignature<'a> {
    pub signer: &'a str,
    pub signature: &'a str,
}

/// The result of [`import_did`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportOutcome {
    /// The DID's new versions were stored (none when the stored log was already complete).
    Imported { did: String, records: Vec<Cid> },
    /// The request was refused and a receipt written.
    Refused {
        stage: cz_model::Stage,
        rule: String,
        receipt: String,
    },
}

/// The request bytes the owner signs to import `source`: the JSON
/// `{"type":"credenza/import-did/v1","logCid":…,"witnessCid"?:…}` for a log, or
/// `{"type":…,"did":…}` for a `did:peer:2`.
pub fn import_request(source: &DidSource<'_>) -> Vec<u8> {
    let v = match source {
        DidSource::Webvh { log, witness } => {
            let mut m = serde_json::Map::new();
            m.insert("type".into(), Json::String(IMPORT_TYPE.into()));
            m.insert("logCid".into(), Json::String(Cid::of(log).to_string()));
            if let Some(w) = witness {
                m.insert("witnessCid".into(), Json::String(Cid::of(w).to_string()));
            }
            Json::Object(m)
        }
        DidSource::Peer(did) => json!({"type": IMPORT_TYPE, "did": did}),
    };
    serde_json::to_vec(&v).unwrap_or_default()
}

/// Node time (epoch ms) as a timestamp.
pub(crate) fn timestamp(t: NodeTime) -> Timestamp {
    let secs = t.0.div_euclid(1000);
    let nanos = u32::try_from(t.0.rem_euclid(1000) * 1_000_000).unwrap_or(0);
    Timestamp::from_unix(secs, nanos).unwrap_or(Timestamp::from_unix_secs(secs))
}

// --- keys ------------------------------------------------------------------------------------------

/// A strict Ed25519 Multikey (`z6Mk…`).
fn ed25519_multikey(s: &str) -> Option<ed25519_dalek::VerifyingKey> {
    // 0xed 0x01 ‖ 32 bytes is always 48 base58 characters starting `z6Mk`.
    if s.len() != 48 || !s.starts_with("z6Mk") {
        return None;
    }
    let body = s.strip_prefix('z')?;
    let raw = bs58::decode(body).into_vec().ok()?;
    if bs58::encode(&raw).into_string() != body {
        return None;
    }
    let key = raw.strip_prefix(&[0xed, 0x01])?;
    let key: [u8; 32] = key.try_into().ok()?;
    ed25519_dalek::VerifyingKey::from_bytes(&key).ok()
}

/// An Ed25519 or composite Multikey.
pub(crate) fn multikey(s: &str) -> Option<PublicKey> {
    if let Some(k) = ed25519_multikey(s) {
        return Some(PublicKey::Ed25519(k));
    }
    decode_composite_key(s, &CODES)
        .ok()
        .map(PublicKey::Composite)
}

fn absolute(did: &str, id: &str) -> String {
    if id.starts_with('#') {
        format!("{did}{id}")
    } else {
        id.to_string()
    }
}

fn embedded(did: &str, m: &Json) -> Option<VerificationMethod> {
    let id = absolute(did, m.get("id")?.as_str()?);
    let controller = m
        .get("controller")
        .and_then(Json::as_str)
        .map_or_else(|| did.to_string(), str::to_string);
    let key = multikey(m.get("publicKeyMultibase")?.as_str()?)?;
    Some(VerificationMethod {
        id,
        controller,
        key,
    })
}

fn listed(doc: &Json, did: &str) -> Vec<VerificationMethod> {
    doc.get("verificationMethod")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| embedded(did, m))
        .collect()
}

/// The usable `assertionMethod` entries of a DID document, in order.
pub(crate) fn assertion_methods(doc: &Json) -> Vec<VerificationMethod> {
    let Some(did) = doc.get("id").and_then(Json::as_str) else {
        return Vec::new();
    };
    let methods = listed(doc, did);
    doc.get("assertionMethod")
        .and_then(Json::as_array)
        .into_iter()
        .flatten()
        .filter_map(|m| match m {
            Json::String(r) => {
                let wanted = absolute(did, r);
                methods.iter().find(|x| x.id == wanted).cloned()
            }
            Json::Object(_) => embedded(did, m),
            _ => None,
        })
        .collect()
}

// --- did:peer:2 -----------------------------------------------------------------------------------

/// The DID document of a `did:peer:2` (numalgo 2): keys numbered `#key-1`, `#key-2`, … in order;
/// `A` (assertion) and `V` (verification) keys are assertion methods, except a `V` ML-DSA-65 key,
/// a TSP party's envelope key (authentication only); `E`, `I` and `D` keys are numbered but not
/// used for signatures, `S` services are skipped.
pub(crate) fn peer_document(did: &str) -> Result<Json, &'static str> {
    let rest = did.strip_prefix("did:peer:2").ok_or("not a did:peer:2")?;
    if rest.is_empty() || did.len() > 64 * 1024 {
        return Err("empty or oversized did:peer:2");
    }
    let body = rest
        .strip_prefix('.')
        .ok_or("did:peer:2 element without '.'")?;
    let mut vms = Vec::new();
    let mut assertion = Vec::new();
    let mut envelope = Vec::new();
    let mut n = 0usize;
    for el in body.split('.') {
        let mut chars = el.chars();
        let purpose = chars.next().ok_or("empty did:peer:2 element")?;
        let value = chars.as_str();
        match purpose {
            'A' | 'V' | 'E' | 'I' | 'D' => {
                if !value.starts_with('z') || value.len() < 2 {
                    return Err("did:peer:2 key is not multibase base58btc");
                }
                n += 1;
                let id = format!("{did}#key-{n}");
                if matches!(purpose, 'A' | 'V') {
                    if multikey(value).is_some() {
                        assertion.push(Json::String(id.clone()));
                    } else if purpose == 'V' && cz_identity::mldsa65_from_multikey(value).is_some()
                    {
                        // A TSP party's ML-DSA-65 envelope key (m2-tsp-identity notes N8): it
                        // authenticates envelopes, never a Credenza message.
                        envelope.push(Json::String(id.clone()));
                    } else {
                        return Err("did:peer:2 signing key is not Ed25519 or composite");
                    }
                }
                vms.push(json!({
                    "id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": value,
                }));
            }
            'S' => {
                crate::decode::decode_base64url(&format!("u{value}"))
                    .ok_or("did:peer:2 service is not base64url")?;
            }
            _ => return Err("did:peer:2 element with an unknown purpose"),
        }
    }
    if assertion.is_empty() {
        return Err("did:peer:2 without a signing key");
    }
    let mut authentication = assertion.clone();
    authentication.extend(envelope);
    Ok(json!({
        "id": did,
        "verificationMethod": vms,
        "assertionMethod": assertion,
        "authentication": authentication,
    }))
}

/// The `did:peer:2` identifier of signing keys (`A` elements), for tests and the facade.
pub fn peer_did(keys: &[PublicKey]) -> String {
    let mut s = String::from("did:peer:2");
    for k in keys {
        let mk = match k {
            PublicKey::Ed25519(k) => cz_identity::ed25519_multikey(k),
            PublicKey::Composite(k) => cz_identity::composite_multikey(k),
        };
        s.push_str(".A");
        s.push_str(&mk);
    }
    s
}

// --- stored versions ------------------------------------------------------------------------------

/// The document of `did` valid at node time `at`.
pub(crate) enum Stored {
    /// The store holds no version of the DID.
    Unknown,
    /// No version is valid at that time, or the DID is deactivated.
    NotValid,
    Document(Json),
}

pub(crate) fn version_document(did: &str, data: &[u8]) -> Result<Option<Json>, IngestError> {
    if did.starts_with("did:peer:2") {
        let did = core::str::from_utf8(data)
            .map_err(|_| IngestError::Inconsistent("stored did:peer:2 is not UTF-8".into()))?;
        return peer_document(did)
            .map(Some)
            .map_err(|e| IngestError::Inconsistent(e.into()));
    }
    let entry: Json = serde_json::from_slice(data)
        .map_err(|_| IngestError::Inconsistent("stored log entry is not JSON".into()))?;
    let deactivated = entry
        .get("parameters")
        .and_then(|p| p.get("deactivated"))
        .and_then(Json::as_bool)
        == Some(true);
    if deactivated {
        return Ok(None);
    }
    Ok(entry.get("state").cloned())
}

/// The stored document of `did` valid at node time `at` (a `valid_at` view, design D14).
pub(crate) fn document_at(
    store: &OwnerStore,
    did: &str,
    at: NodeTime,
) -> Result<Stored, IngestError> {
    let now = store.db().now();
    let Some(s) = read::id(&now, &iri(did))? else {
        return Ok(Stored::Unknown);
    };
    if read::objects(&now, s, vocab::DID_VERSION)?.is_empty() {
        return Ok(Stored::Unknown);
    }
    let valid = store.db().now().valid_at(at.0);
    let Some(record) = read::objects(&valid, s, vocab::DID_VERSION)?
        .into_iter()
        .find_map(|v| match v {
            Value::Iri(i) => Some(i),
            _ => None,
        })
    else {
        return Ok(Stored::NotValid);
    };
    let data = store
        .read_data(&record)?
        .ok_or_else(|| IngestError::Inconsistent("DID version without data".into()))?;
    Ok(match version_document(did, &data)? {
        Some(doc) => Stored::Document(doc),
        None => Stored::NotValid,
    })
}

/// The verification method `vm` (`did:…#frag`) valid at node time `at`: `did:key` methods from the
/// identifier itself, others from the stored DID document's methods.
pub(crate) fn method_at(
    store: &OwnerStore,
    vm: &str,
    at: NodeTime,
) -> Result<Option<VerificationMethod>, IngestError> {
    if let Some(rest) = vm.strip_prefix("did:key:") {
        let Some((body, frag)) = rest.split_once('#') else {
            return Ok(None);
        };
        if body != frag {
            return Ok(None);
        }
        return Ok(multikey(body).map(|key| VerificationMethod {
            id: vm.to_string(),
            controller: format!("did:key:{body}"),
            key,
        }));
    }
    let Some((did, _)) = vm.split_once('#') else {
        return Ok(None);
    };
    let Stored::Document(doc) = document_at(store, did, at)? else {
        return Ok(None);
    };
    let mut all = listed(&doc, did);
    all.extend(assertion_methods(&doc));
    Ok(all.into_iter().find(|m| m.id == vm))
}

/// The verification method `vm` (`did:…#frag`) valid at node time `at`: `did:key` methods from
/// the identifier, others from the DID versions stored in the owner store (identity-resolution).
///
/// # Errors
///
/// A store failure.
pub fn verification_method_at(
    store: &OwnerStore,
    vm: &str,
    at: NodeTime,
) -> Result<Option<VerificationMethod>, IngestError> {
    method_at(store, vm, at)
}

/// Whether the owner store holds any version of `did`.
///
/// # Errors
///
/// A store failure.
pub fn did_known(store: &OwnerStore, did: &str) -> Result<bool, IngestError> {
    let now = store.db().now();
    let Some(s) = read::id(&now, &iri(did))? else {
        return Ok(false);
    };
    Ok(!read::objects(&now, s, vocab::DID_VERSION)?.is_empty())
}

/// A stored version of a DID: its record, number, version time and log line.
struct StoredVersion {
    record: String,
    number: i64,
    version_time: Option<i64>,
    line: Vec<u8>,
}

fn stored_versions(store: &OwnerStore, did: &str) -> Result<Vec<StoredVersion>, IngestError> {
    let view = store.db().now();
    let Some(s) = read::id(&view, &iri(did))? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for v in read::objects(&view, s, vocab::DID_VERSION)? {
        let Value::Iri(record) = v else { continue };
        let Some(r) = read::id(&view, &iri(&record))? else {
            continue;
        };
        let number = read::int(read::one(&view, r, vocab::VERSION_NUMBER)?).unwrap_or(0);
        let version_time = read::int(read::one(&view, r, vocab::VERSION_TIME)?);
        let line = store.read_data(&record)?.unwrap_or_default();
        out.push(StoredVersion {
            record,
            number,
            version_time,
            line,
        });
    }
    out.sort_by_key(|v| v.number);
    out.dedup_by(|a, b| a.record == b.record);
    Ok(out)
}

// --- import ---------------------------------------------------------------------------------------

fn refuse_import(
    store: &OwnerStore,
    sender: &str,
    request: &[u8],
    rule: RefusalRule,
    now: NodeTime,
) -> Result<ImportOutcome, IngestError> {
    let receipt = store.write_refusal(&StoreRefusal {
        sender,
        payload: request,
        received_at: now,
        stage: stage_name(rule.stage()),
        rule: rule.as_str(),
    })?;
    Ok(ImportOutcome::Refused {
        stage: rule.stage(),
        rule: rule.as_str().to_string(),
        receipt,
    })
}

/// Whether `sig` is a valid composite signature over `payload` by one of `methods`.
fn signed_by(methods: &[VerificationMethod], payload: &[u8], sig: &str) -> bool {
    methods.iter().any(|m| match &m.key {
        PublicKey::Composite(k) => {
            cz_crypto::composite::check(k, payload, sig).is_ok_and(accept_composite)
        }
        PublicKey::Ed25519(_) => false,
    })
}

/// Imports an author's DID into the owner's store (record-ingest "Owners seed author DID
/// documents"): only the owner VID may, with a composite signature over [`import_request`]. A
/// `did:webvh` log is verified in full with `cz-identity`, must extend any stored log of the same
/// DID (else `LogForked` and a `did-log-forked` receipt), and each new version becomes a record
/// under `credenza:dids` with valid time `[versionTime, next versionTime)`, all in one transaction
/// at node time `now`. A `did:peer:2` is stored once, valid at all times.
///
/// The owner's own key comes from the stored owner DID; when the owner imports its own DID first,
/// from the imported document itself.
///
/// # Errors
///
/// `Identity(LogInvalid { .. })` and the other verifier errors (nothing is stored),
/// `Identity(LogForked { .. })`, `DidInvalid`, or a store failure.
// @tg: implements:: [[openspec:record-ingest#Owners seed author DID documents]]
// @tg: implements:: [[openspec:identity-resolution#Resolved documents are stored with valid time]]
pub fn import_did(
    store: &OwnerStore,
    owner_sig: &OwnerSignature<'_>,
    source: &DidSource<'_>,
    now: NodeTime,
) -> Result<ImportOutcome, IngestError> {
    let request = import_request(source);
    if owner_sig.signer != store.vid() {
        return refuse_import(
            store,
            owner_sig.signer,
            &request,
            RefusalRule::ImportNotOwner,
            now,
        );
    }
    let ts = timestamp(now);
    // Verify the source before anything is stored.
    let (did, fresh, own_doc) = match source {
        DidSource::Webvh { log, witness } => {
            let v = WebvhLog::verify(
                log,
                &VerifyOptions {
                    now: ts,
                    witness_proofs: *witness,
                    did: None,
                },
            )?;
            let doc = cz_identity::version_at(&v, ts)
                .filter(|x| !x.deactivated())
                .map(|x| x.document.clone());
            (v.did().to_string(), Some(v), doc)
        }
        DidSource::Peer(did) => {
            let doc = peer_document(did).map_err(|reason| IngestError::DidInvalid {
                reason: reason.to_string(),
            })?;
            ((*did).to_string(), None, Some(doc))
        }
    };
    // The owner's key at node time: stored, or (bootstrap) the imported own document.
    let methods = match document_at(store, owner_sig.signer, now)? {
        Stored::Document(doc) => assertion_methods(&doc),
        Stored::NotValid => Vec::new(),
        Stored::Unknown if did == owner_sig.signer => {
            own_doc.as_ref().map(assertion_methods).unwrap_or_default()
        }
        Stored::Unknown => Vec::new(),
    };
    if !signed_by(&methods, &request, owner_sig.signature) {
        return refuse_import(
            store,
            owner_sig.signer,
            &request,
            RefusalRule::AuthorSignature,
            now,
        );
    }
    let stored = stored_versions(store, &did)?;
    match fresh {
        None => {
            if !stored.is_empty() {
                return Ok(ImportOutcome::Imported {
                    did,
                    records: Vec::new(),
                });
            }
            let data = did.as_bytes().to_vec();
            let cid = Cid::of(&data);
            let rec = cz_store::vocab::record_iri(&cid);
            store.commit(
                &[ItemWrite {
                    kind: ItemKind::Record,
                    iri: rec.clone(),
                    data: Some(&data),
                    retention: Retention::Forever,
                    received_at: now,
                }],
                |tx| {
                    stage_version(tx, &rec, &did, 0, None, owner_sig.signer)?;
                    tx.create_in(
                        PartGraph::System,
                        iri(&did),
                        iri(vocab::DID_VERSION),
                        iri(&rec),
                        Valid::ALWAYS,
                    )?;
                    Ok(())
                },
            )?;
            Ok(ImportOutcome::Imported {
                did,
                records: vec![cid],
            })
        }
        Some(fresh) => {
            // Logs only grow (design D15): every stored entry unchanged, the log not shorter.
            for (i, old) in stored.iter().enumerate() {
                let same = match fresh.versions().get(i) {
                    Some(new) => {
                        cz_crypto::jcs::canonicalize(&old.line).is_ok_and(|c| c == new.canonical)
                    }
                    None => false,
                };
                if !same {
                    refuse_import(
                        store,
                        owner_sig.signer,
                        &request,
                        RefusalRule::DidLogForked,
                        now,
                    )?;
                    return Err(IngestError::Identity(IdentityError::LogForked {
                        entry: i + 1,
                    }));
                }
            }
            let new = fresh.versions().get(stored.len()..).unwrap_or_default();
            if new.is_empty() {
                return Ok(ImportOutcome::Imported {
                    did,
                    records: Vec::new(),
                });
            }
            let cids: Vec<Cid> = new.iter().map(|v| Cid::of(&v.line)).collect();
            let iris: Vec<String> = cids.iter().map(cz_store::vocab::record_iri).collect();
            let items: Vec<ItemWrite<'_>> = new
                .iter()
                .zip(&iris)
                .map(|(v, rec)| ItemWrite {
                    kind: ItemKind::Record,
                    iri: rec.clone(),
                    data: Some(&v.line),
                    retention: Retention::Forever,
                    received_at: now,
                })
                .collect();
            let first_new = new.first().map(|v| v.version_time.unix_millis());
            store.commit(&items, |tx| {
                // Close the previous last version at the first new entry's versionTime.
                if let (Some(last), Some(until)) = (stored.last(), first_new) {
                    let (s, p, o) = (
                        tx.encode(iri(&did))?,
                        tx.encode(iri(vocab::DID_VERSION))?,
                        tx.encode(iri(&last.record))?,
                    );
                    for e in tx.live_eids(s, p, o)? {
                        tx.retract(e)?;
                    }
                    let from = last.version_time.unwrap_or(i64::MIN);
                    tx.create_in(
                        PartGraph::System,
                        iri(&did),
                        iri(vocab::DID_VERSION),
                        iri(&last.record),
                        Valid::between(from, until),
                    )?;
                }
                for (v, rec) in new.iter().zip(&iris) {
                    let from = v.version_time.unix_millis();
                    stage_version(
                        tx,
                        rec,
                        &did,
                        i64::try_from(v.number).unwrap_or(i64::MAX),
                        Some(from),
                        owner_sig.signer,
                    )?;
                    let valid = match v.valid_until {
                        Some(u) => Valid::between(from, u.unix_millis()),
                        None => Valid::from(from),
                    };
                    tx.create_in(
                        PartGraph::System,
                        iri(&did),
                        iri(vocab::DID_VERSION),
                        iri(rec),
                        valid,
                    )?;
                }
                Ok(())
            })?;
            Ok(ImportOutcome::Imported { did, records: cids })
        }
    }
}

/// The record-node statements of a stored DID version.
fn stage_version(
    tx: &mut cz_store::tiramemsu::Tx<'_>,
    rec: &str,
    did: &str,
    number: i64,
    version_time: Option<i64>,
    owner: &str,
) -> cz_store::tiramemsu::Result<()> {
    let s = iri(rec);
    let a = Valid::ALWAYS;
    tx.assert_in(
        PartGraph::System,
        &s,
        iri(vocab::OP),
        Value::str("create"),
        a,
    )?;
    tx.assert_in(
        PartGraph::System,
        &s,
        iri(vocab::PROTOCOL_URI),
        Value::str(vocab::DIDS_PROTOCOL),
        a,
    )?;
    tx.assert_in(
        PartGraph::System,
        &s,
        iri(vocab::PROTOCOL_HASH),
        Value::str(vocab::DIDS_PROTOCOL),
        a,
    )?;
    tx.assert_in(
        PartGraph::System,
        &s,
        iri(vocab::PATH),
        Value::str(r#"["version"]"#),
        a,
    )?;
    tx.assert_in(
        PartGraph::System,
        &s,
        iri(vocab::AUTHOR),
        Value::str(did),
        a,
    )?;
    tx.assert_in(PartGraph::System, &s, iri(vocab::DID), Value::str(did), a)?;
    tx.assert_in(
        PartGraph::System,
        &s,
        iri(vocab::VERSION_NUMBER),
        Value::Int(number),
        a,
    )?;
    if let Some(t) = version_time {
        tx.assert_in(
            PartGraph::System,
            &s,
            iri(vocab::VERSION_TIME),
            Value::Int(t),
            a,
        )?;
    }
    tx.assert_in(
        PartGraph::System,
        &s,
        iri(vocab::ADMITTED_UNDER),
        Value::str(r#"{"t":"owner"}"#),
        a,
    )?;
    tx.assert_in(
        PartGraph::System,
        &s,
        iri(vocab::ADMITTED_PROTOCOL),
        Value::str(vocab::DIDS_PROTOCOL),
        a,
    )?;
    tx.assert_in(
        PartGraph::System,
        &s,
        iri(vocab::IMPORTED_BY),
        Value::str(owner),
        a,
    )?;
    Ok(())
}
