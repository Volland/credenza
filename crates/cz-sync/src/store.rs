//! The export over an owner store (m3-sync task 5.2): the relay partition and the owner partition
//! picked by graph, on tiramemsu's filtered export (`m0-tiramemsu-contract`), with closures that
//! span the boundary excluded and reported in `ChangeSet::excluded`.
//!
//! The graphs of `m3-part-graphs` make the partition exact: `urn:cz:part:system` and
//! `urn:cz:part:receipt`, and for each record its data graph and its item graph. Custody is a
//! property of the record's protocol type, so the caller classifies each record.

use std::borrow::ToOwned;
use std::format;
use std::string::{String, ToString};
use std::vec;
use std::vec::Vec;

use cz_ingest::inspect;
use cz_model::Custody;
use cz_store::tiramemsu::{ChangeSet, ExportFilter, ExportOptions};
use cz_store::{Cid, OwnerStore, RECEIPT_GRAPH, SYSTEM_GRAPH, StoreError};

/// The origin number of the owner's store, fixed by role (`m3-sync` origin decision).
pub const OWNER_ORIGIN: u16 = 1;
/// The origin number of a relay tenant store, fixed by role: one owner syncs with one relay store.
pub const RELAY_ORIGIN: u16 = 2;

/// Gives the store the origin number of its role if it has none; a store that already has it is
/// left alone.
///
/// # Errors
///
/// `Tiramemsu` when the store holds another number (a store is never re-numbered).
pub fn ensure_origin(
    store: &OwnerStore,
    role: cz_model::sync::Origin,
) -> Result<(), SyncStoreError> {
    let n = match role {
        cz_model::sync::Origin::Owner => OWNER_ORIGIN,
        cz_model::sync::Origin::Node => RELAY_ORIGIN,
    };
    store
        .db()
        .set_origin(n)
        .map_err(|e| SyncStoreError::Tiramemsu(e.to_string()))
}

/// What the export knows of a record when it asks for its custody.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordFacts {
    /// The record IRI (`urn:cz:record:<cid>`).
    pub iri: String,
    /// The protocol URI the record was admitted under.
    pub protocol: Option<String>,
    /// The record's path, as stored (a JSON array).
    pub path: Option<String>,
}

/// Why an export failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncStoreError {
    /// The owner store.
    #[error("store: {0}")]
    Store(#[from] StoreError),
    /// Reading a record.
    #[error("ingest: {0}")]
    Ingest(#[from] cz_ingest::IngestError),
    /// The tiramemsu export.
    #[error("tiramemsu: {0}")]
    Tiramemsu(String),
}

/// The record graphs (data graph and item graph) of the records `classify` gives `custody`.
///
/// # Errors
///
/// A store or read failure.
pub fn record_graphs(
    store: &OwnerStore,
    custody: Custody,
    classify: &dyn Fn(&RecordFacts) -> Custody,
) -> Result<Vec<String>, SyncStoreError> {
    let mut out = Vec::new();
    for iri in store.items()? {
        let Some(id) = cz_ingest::vocab::record_id(&iri) else {
            continue;
        };
        let Ok(cid) = id.parse::<Cid>() else {
            continue;
        };
        let Some(r) = inspect::record(store, &cid)? else {
            continue;
        };
        let facts = RecordFacts {
            iri: iri.clone(),
            protocol: r.protocol,
            path: r.path,
        };
        if classify(&facts) == custody {
            out.push(iri.clone());
            out.push(format!("urn:cz:item:{id}"));
        }
    }
    Ok(out)
}

fn export(
    store: &OwnerStore,
    since: u64,
    graphs: Vec<String>,
    peer: Option<&str>,
) -> Result<ChangeSet, SyncStoreError> {
    let opts = ExportOptions {
        filter: Some(ExportFilter {
            graphs,
            predicates: Vec::new(),
        }),
        peer: peer.map(str::to_owned),
        ..ExportOptions::default()
    };
    store
        .db()
        .export_changes(since, &opts)
        .map_err(|e| SyncStoreError::Tiramemsu(e.to_string()))
}

/// The owner's export to the relay after transaction `since`: the relay partition, which is the
/// system graph, the receipt graph and every node-custody record (`exportOwner`).
///
/// # Errors
///
/// A store or export failure.
// @tg: implements:: [[openspec:owner-sync#Owner export to the relay is exact]]
pub fn export_for_relay(
    store: &OwnerStore,
    since: u64,
    peer: Option<&str>,
    classify: &dyn Fn(&RecordFacts) -> Custody,
) -> Result<ChangeSet, SyncStoreError> {
    ensure_origin(store, cz_model::sync::Origin::Owner)?;
    let mut graphs = vec![SYSTEM_GRAPH.to_owned(), RECEIPT_GRAPH.to_owned()];
    graphs.extend(record_graphs(store, Custody::Node, classify)?);
    export(store, since, graphs, peer)
}

/// The relay's export to the owner after transaction `since`: receipts and node-custody records,
/// without the system graph (`exportRelay`).
///
/// # Errors
///
/// A store or export failure.
// @tg: implements:: [[openspec:owner-sync#Relay exports only node records and receipts]]
pub fn export_for_owner(
    store: &OwnerStore,
    since: u64,
    peer: Option<&str>,
    classify: &dyn Fn(&RecordFacts) -> Custody,
) -> Result<ChangeSet, SyncStoreError> {
    ensure_origin(store, cz_model::sync::Origin::Node)?;
    let mut graphs = vec![RECEIPT_GRAPH.to_owned()];
    graphs.extend(record_graphs(store, Custody::Node, classify)?);
    export(store, since, graphs, peer)
}

// ------------------------------------------------------------------------------------- import

use std::collections::BTreeMap;

use cz_model::sync::{Origin, Part};
use cz_store::tiramemsu::{CTerm, MergeOptions, MergeReport, Value};

use crate::import::SyncRefusal;
use crate::partition::allowed_from;

/// What an import needs from its caller, in the order the checks run.
pub struct ImportCtx<'a> {
    /// The receiver's role: a relay receives as `Node`, a device as `Owner`.
    pub role: Origin,
    /// `gateOpen`: the owner's node delegation chain is valid now.
    pub gate_open: bool,
    /// The sender, signer, key and signature checks (`sync/unknown-peer` and the others), made by
    /// the caller on the signed bundle before the statements are looked at.
    pub peer_check: Result<(), SyncRefusal>,
    /// The custody of a record, for the records this change set names.
    pub classify: &'a dyn Fn(&RecordFacts) -> Custody,
    /// D2: the receiver's ingest rules over the change set; false refuses it (`sync/ingest-check`).
    pub recheck: &'a dyn Fn(&ChangeSet) -> bool,
}

/// Why an import did not merge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportError {
    /// Refused by a rule of the model; nothing changed.
    Refused(SyncRefusal),
    /// A store or tiramemsu failure; the merge transaction did not commit.
    Failed(String),
    /// A blob that does not verify or that no statement of the change set references
    /// (`sync/blob-cid`); nothing was merged.
    BadBlob(String),
}

/// The part of a graph in a change set, by its name and the custody of its record.
fn part_of_graph(
    store: &OwnerStore,
    graph: &str,
    facts: &BTreeMap<String, RecordFacts>,
    classify: &dyn Fn(&RecordFacts) -> Custody,
) -> Option<Part> {
    if graph == SYSTEM_GRAPH {
        return Some(Part::System);
    }
    if graph == RECEIPT_GRAPH {
        return Some(Part::Receipt);
    }
    let id = graph
        .strip_prefix("urn:cz:record:")
        .or_else(|| graph.strip_prefix("urn:cz:item:"))?;
    let iri = format!("urn:cz:record:{id}");
    let known = facts.get(&iri).cloned().or_else(|| {
        let cid = id.parse::<Cid>().ok()?;
        let r = inspect::record(store, &cid).ok()??;
        Some(RecordFacts {
            iri: iri.clone(),
            protocol: r.protocol,
            path: r.path,
        })
    });
    // a record no one has described yet is node custody's default, as in the ingest rules
    let custody = known.map_or(Custody::Node, |f| classify(&f));
    Some(match custody {
        Custody::Node => Part::NodeRecord,
        Custody::Owner => Part::OwnerRecord,
    })
}

/// The parts of the graphs the change set writes into; `None` when a statement is in no graph.
fn parts_of(
    store: &OwnerStore,
    cs: &ChangeSet,
    classify: &dyn Fn(&RecordFacts) -> Custody,
) -> Option<Vec<Part>> {
    let in_graph = "urn:tiramemsu:sys:inGraph";
    let mut graph_of: BTreeMap<String, String> = BTreeMap::new();
    let mut facts: BTreeMap<String, RecordFacts> = BTreeMap::new();
    let mut by_subject: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();
    for st in &cs.statements {
        if let (CTerm::Stmt(id), Value::Iri(p), CTerm::Value(Value::Iri(g))) = (&st.s, &st.p, &st.o)
            && p.as_str() == in_graph
        {
            graph_of.insert(id.to_string(), g.to_string());
        }
        if let (CTerm::Value(Value::Iri(s)), Value::Iri(p), CTerm::Value(Value::Str(o))) =
            (&st.s, &st.p, &st.o)
        {
            let e = by_subject.entry(s.to_string()).or_default();
            if p.as_str() == "urn:cz:p:protocolUri" {
                e.0 = Some(o.to_string());
            } else if p.as_str() == "urn:cz:p:path" {
                e.1 = Some(o.to_string());
            }
        }
    }
    for (iri, (protocol, path)) in by_subject {
        if iri.starts_with("urn:cz:record:") {
            facts.insert(
                iri.clone(),
                RecordFacts {
                    iri,
                    protocol,
                    path,
                },
            );
        }
    }
    let mut parts = Vec::new();
    for st in &cs.statements {
        let is_membership = matches!(&st.p, Value::Iri(p) if p.as_str() == in_graph);
        if is_membership {
            continue;
        }
        let g = graph_of.get(&st.id.to_string())?;
        parts.push(part_of_graph(store, g, &facts, classify)?);
    }
    Some(parts)
}

/// Imports a change set into the owner store in the order of the Lean model: the delegation gate,
/// the peer and signature checks, the cursor, the partition, the ingest re-check, and then one
/// tiramemsu merge, whose transaction also advances the peer's cursor, so a crash mid-merge leaves
/// both unchanged.
///
/// # Errors
///
/// [`ImportError::Refused`] with the first failing rule, or [`ImportError::Failed`].
// @tg: implements:: [[openspec:owner-sync#Sync cursors advance only on committed merge]]
// @tg: implements:: [[openspec:owner-sync#Merged statements pass the ingest checks]]
pub fn import_change_set(
    store: &OwnerStore,
    cs: &ChangeSet,
    ctx: &ImportCtx<'_>,
) -> Result<MergeReport, ImportError> {
    admit(store, cs, ctx)?;
    store
        .db()
        .merge(cs, &MergeOptions::default())
        .map_err(|e| ImportError::Failed(e.to_string()))
}

/// The checks of an import, in the Lean order, before anything is written.
fn admit(store: &OwnerStore, cs: &ChangeSet, ctx: &ImportCtx<'_>) -> Result<(), ImportError> {
    ensure_origin(store, ctx.role).map_err(|e| ImportError::Failed(e.to_string()))?;
    let refuse = |r| Err(ImportError::Refused(r));
    if !ctx.gate_open {
        return refuse(SyncRefusal::DelegationRevoked);
    }
    if let Err(r) = ctx.peer_check {
        return refuse(r);
    }
    let received = store
        .db()
        .sync_peers()
        .map_err(|e| ImportError::Failed(e.to_string()))?
        .into_iter()
        .find(|p| p.uuid == cs.source_uuid)
        .map_or(0, |p| p.received_to_t);
    if received < cs.since_t {
        return refuse(SyncRefusal::CursorGap);
    }
    let Some(parts) = parts_of(store, cs, ctx.classify) else {
        return refuse(SyncRefusal::ForbiddenPart);
    };
    if ctx.role == Origin::Node && parts.contains(&Part::OwnerRecord) {
        return refuse(SyncRefusal::OwnerCustody);
    }
    let peer = peer_origin_of(ctx.role);
    if parts.iter().any(|p| !allowed_from(peer, *p)) {
        return refuse(SyncRefusal::ForbiddenPart);
    }
    if !(ctx.recheck)(cs) {
        return refuse(SyncRefusal::IngestCheck);
    }
    Ok(())
}

/// One blob on its way between two stores: CID, stored ciphertext and content key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobParts {
    /// The CID of the plaintext, and the associated data of the ciphertext.
    pub cid: String,
    /// The stored ciphertext.
    pub ciphertext: Vec<u8>,
    /// The content key.
    pub key: Vec<u8>,
}

/// The items of `cs` and the data CID each names, from its `dataCid` statements.
fn data_cids(cs: &ChangeSet) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for st in &cs.statements {
        if let (CTerm::Value(Value::Iri(s)), Value::Iri(p), CTerm::Value(Value::Str(o))) =
            (&st.s, &st.p, &st.o)
            && p.as_str() == "urn:cz:p:dataCid"
        {
            out.push((s.to_string(), o.to_string()));
        }
    }
    out
}

/// The blobs a change set references that this store can export, for the sender to offer next to
/// the change set; nothing else is offered, so an owner-custody blob never leaves.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:owner-sync#Owner-custody blobs are never offered]]
pub fn offer_blobs(store: &OwnerStore, cs: &ChangeSet) -> Result<Vec<BlobParts>, SyncStoreError> {
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for (_, cid) in data_cids(cs) {
        if !seen.insert(cid.clone()) {
            continue;
        }
        let Ok(parsed) = cid.parse::<Cid>() else {
            continue;
        };
        if let Some(b) = store.export_blob(&parsed)? {
            out.push(BlobParts {
                cid,
                ciphertext: b.ciphertext,
                key: b.key,
            });
        }
    }
    Ok(out)
}

/// [`import_change_set`] with the blobs that came with it: every blob is verified and stored first
/// (blob before graph), then the statements merge and the keys attach in one transaction. A blob
/// the change set does not reference, or that does not verify, refuses the import before any merge.
///
/// # Errors
///
/// As [`import_change_set`], plus [`ImportError::BadBlob`].
// @tg: implements:: [[openspec:owner-sync#Blobs travel with the change set that references them]]
pub fn import_with_blobs(
    store: &OwnerStore,
    cs: &ChangeSet,
    blobs: &[BlobParts],
    ctx: &ImportCtx<'_>,
) -> Result<MergeReport, ImportError> {
    admit(store, cs, ctx)?;
    let named = data_cids(cs);
    for b in blobs {
        if !named.iter().any(|(_, c)| *c == b.cid) {
            return Err(ImportError::BadBlob(b.cid.clone()));
        }
        let cid = b
            .cid
            .parse::<Cid>()
            .map_err(|_| ImportError::BadBlob(b.cid.clone()))?;
        store
            .import_blob(&cid, &b.ciphertext, &b.key)
            .map_err(|_| ImportError::BadBlob(b.cid.clone()))?;
    }
    let mut report = None;
    store
        .db()
        .transact(Default::default(), |tx| {
            report = Some(tx.merge(cs, &MergeOptions::default())?);
            for (item, cid) in &named {
                if let Some(b) = blobs.iter().find(|b| b.cid == *cid) {
                    cz_store::attach_content_key(tx, item, &b.key)?;
                }
            }
            Ok(())
        })
        .map_err(|e| ImportError::Failed(e.to_string()))?;
    report.ok_or_else(|| ImportError::Failed("the merge returned no report".to_owned()))
}

const fn peer_origin_of(role: Origin) -> Origin {
    match role {
        Origin::Owner => Origin::Node,
        Origin::Node => Origin::Owner,
    }
}

/// Applies the signed erasure requests that a merge brought into the store, so the relay's copy of
/// an erased record is shredded like the owner's: each `signedErasure` statement whose request
/// verifies, is the owner's and names a record not yet erased goes through `OwnerStore::erase`, which
/// destroys the content key (`m3-sync` D3, `m3-sync-blobs` D2). Returns how many records it erased.
///
/// # Errors
///
/// A store failure. A request that does not verify is skipped, never applied.
// @tg: implements:: [[openspec:owner-sync#Erasure reaches the relay's blob copy]]
pub fn apply_imported_erasures(
    store: &OwnerStore,
    verifier: &dyn cz_store::ErasureVerifier,
    now: cz_store::NodeTime,
) -> Result<u64, SyncStoreError> {
    let mut signed: Vec<Vec<u8>> = Vec::new();
    {
        let view = store.db().now();
        for t in view
            .triples(None, None, None)
            .map_err(|e| SyncStoreError::Tiramemsu(e.to_string()))?
        {
            let p = view
                .decode(t.p)
                .map_err(|e| SyncStoreError::Tiramemsu(e.to_string()))?;
            if matches!(&p, cz_store::tiramemsu::Value::Iri(i) if i.as_str() == cz_store::vocab::SIGNED_ERASURE)
                && let cz_store::tiramemsu::Value::Str(hex) = view
                    .decode(t.o)
                    .map_err(|e| SyncStoreError::Tiramemsu(e.to_string()))?
                && let Some(bytes) = decode_hex(hex.as_str())
            {
                signed.push(bytes);
            }
        }
    }
    let mut erased = 0;
    for bytes in signed {
        let Ok(v) = verifier.verify(&bytes) else {
            continue;
        };
        if v.author != store.vid() {
            continue;
        }
        let shredded = store.shred_merged_erasure(&v.record, &bytes, now);
        if matches!(shredded, Ok(true)) {
            erased += 1;
        }
    }
    Ok(erased)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|p| {
            let hi = char::from(*p.first()?).to_digit(16)?;
            let lo = char::from(*p.get(1)?).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

/// The plaintext of each blob that came with a change set, for [`recheck_records`]: a blob that
/// does not verify is left out.
#[must_use]
pub fn blob_plaintexts(blobs: &[BlobParts]) -> Vec<Vec<u8>> {
    blobs
        .iter()
        .filter_map(|b| {
            let cid = b.cid.parse::<Cid>().ok()?;
            OwnerStore::open_blob(&cid, &b.ciphertext, &b.key).ok()
        })
        .collect()
}

/// The D2 re-check over a change set: every record it carries with a signed message, an author and
/// a signature is verified again, against the author's stored DID document or one of the `extra`
/// documents that came with it. One record that does not verify fails the whole change set.
///
/// # Errors
///
/// A store failure reading a stored DID document.
// @tg: implements:: [[openspec:owner-sync#Merged statements pass the ingest checks]]
pub fn recheck_records(
    store: &OwnerStore,
    cs: &ChangeSet,
    extra: &[Vec<u8>],
    now: cz_store::NodeTime,
) -> Result<bool, SyncStoreError> {
    let mut by_subject: BTreeMap<String, [Option<String>; 3]> = BTreeMap::new();
    for st in &cs.statements {
        if let (CTerm::Value(Value::Iri(s)), Value::Iri(p), CTerm::Value(Value::Str(o))) =
            (&st.s, &st.p, &st.o)
        {
            let slot = match p.as_str() {
                "urn:cz:p:author" => 0,
                "urn:cz:p:signedMessage" => 1,
                "urn:cz:p:authorSig" => 2,
                _ => continue,
            };
            if let Some(e) = by_subject.entry(s.to_string()).or_default().get_mut(slot) {
                *e = Some(o.to_string());
            }
        }
    }
    for [author, message, sig] in by_subject.into_values() {
        let (Some(author), Some(message), Some(sig)) = (author, message, sig) else {
            continue;
        };
        let ev = cz_ingest::recheck::AuthorEvidence {
            author: &author,
            message_jcs: message.as_bytes(),
            author_sig: &sig,
        };
        if !cz_ingest::recheck::author_verifies(store, &ev, extra, now)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The conflicts of the store that come from two origins: a statement the peer merged disagrees
/// with one of this side's own, each with its origin, valid time, transaction and instant.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:owner-sync#Owner origin takes precedence in conflicts]]
pub fn conflicts(store: &OwnerStore) -> Result<Vec<cz_store::tiramemsu::Conflict>, SyncStoreError> {
    store
        .db()
        .now()
        .conflicts(&cz_store::tiramemsu::ConflictQuery {
            cross_origin: true,
            ..cz_store::tiramemsu::ConflictQuery::default()
        })
        .map_err(|e| SyncStoreError::Tiramemsu(e.to_string()))
}

/// The value of a conflict both sides resolve to: the one the owner's origin asserted, or `None`
/// when the owner asserted none of them (`resolve` of the model). Nothing is forgotten: the other
/// values stay as history and in [`conflicts`].
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:owner-sync#Owner origin takes precedence in conflicts]]
pub fn owner_value(
    store: &OwnerStore,
    conflict: &cz_store::tiramemsu::Conflict,
) -> Result<Option<Value>, SyncStoreError> {
    let Some(v) = conflict
        .values
        .iter()
        .find(|v| v.statements.iter().any(|s| s.origin == OWNER_ORIGIN))
    else {
        return Ok(None);
    };
    store
        .db()
        .now()
        .decode(v.o)
        .map(Some)
        .map_err(|e| SyncStoreError::Tiramemsu(e.to_string()))
}
