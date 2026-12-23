//! Traceability (grant-lifecycle "Grant use is traceable"): "who let this in" is a record's
//! `admittedUnder` witness; "what did this grant admit" is every record whose `admittedGrant`
//! layers name the grant or one of its descendants, ordered by node time.

use cz_ingest::IngestError;
use cz_ingest::inspect::AdmittedRecord;
use cz_model::{Grant, Witness};
use cz_store::{Cid, OwnerStore};

use crate::check::subtree;

/// The witness a record was admitted under.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:grant-lifecycle#Grant use is traceable]]
pub fn who_let_in(store: &OwnerStore, record: &Cid) -> Result<Option<Witness>, IngestError> {
    Ok(cz_ingest::inspect::record(store, record)?
        .and_then(|r| r.admitted_under)
        .and_then(|w| serde_json::from_str(&w).ok()))
}

/// The records admitted under grant `id` or any of its descendants among `grants`, with author,
/// protocol, path and node time, ordered by node time.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:grant-lifecycle#Grant use is traceable]]
pub fn admitted_by(
    store: &OwnerStore,
    grants: &[Grant],
    id: &str,
) -> Result<Vec<AdmittedRecord>, IngestError> {
    cz_ingest::inspect::admitted_under(store, &subtree(grants, id))
}
