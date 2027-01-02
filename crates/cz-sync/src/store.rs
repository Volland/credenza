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
    let mut graphs = vec![RECEIPT_GRAPH.to_owned()];
    graphs.extend(record_graphs(store, Custody::Node, classify)?);
    export(store, since, graphs, peer)
}
