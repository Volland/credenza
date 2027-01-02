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
    store
        .db()
        .merge(cs, &MergeOptions::default())
        .map_err(|e| ImportError::Failed(e.to_string()))
}

const fn peer_origin_of(role: Origin) -> Origin {
    match role {
        Origin::Owner => Origin::Node,
        Origin::Node => Origin::Owner,
    }
}
