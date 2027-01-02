//! The owner core's side of owner-relay sync (m3-sync task 5.5): the custody of a record is a
//! property of its protocol type, which only the core's compiled inputs know, so the core builds
//! the classifier the sync [`Endpoint`](cz_sync::store::Endpoint) partitions by, and the device
//! and the relay host share that one endpoint.

use cz_ingest::CompiledInputs;
use cz_model::Custody;
use cz_sync::store::RecordFacts;

/// The custody of a record under `inputs`: that of its protocol type rule, or node custody when
/// the protocol or path is unknown, as the ingest rules default.
///
/// The record's `path` is the JSON array the ingest pipeline stored.
// @tg: implements:: [[openspec:owner-sync#Owner-custody content never reaches the relay]] {note: "core"}
#[must_use]
pub fn custody_of(inputs: &dyn CompiledInputs, facts: &RecordFacts) -> Custody {
    let (Some(protocol), Some(path)) = (&facts.protocol, &facts.path) else {
        return Custody::Node;
    };
    let Ok(path) = serde_json::from_str::<Vec<String>>(path) else {
        return Custody::Node;
    };
    inputs
        .type_rules(protocol, &path)
        .map_or(Custody::Node, |r| r.custody)
}
