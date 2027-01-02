//! Owner-relay sync (m3-sync design "Rust shape"), refining the Lean model `Credenza.Sync`:
//!
//! - [`partition`]: `Part`, `part_of` and the part rules (`inRelayPartition`, `allowedFrom`,
//!   `peerOrigin`, `partition`), with the Lean names. Pure: no I/O, no clock.
//! - [`conflicts`]: `resolve`, `conflicts` and `content_readable`, with provenance on every merged
//!   statement.
//! - [`export`]: `export_owner`, `export_relay` and the local operations of the model.
//! - [`run`]: the step interpreter, `export_out` and `import_out` of the oracle kinds.
//! - [`import`]: the delegation gate, `import_cs` with its refusals in the Lean order, and `merge`.
//! - `wire` (feature `wire`, default): change sets and pull requests as TSP payloads
//!   (`credenza/sync/changeset/v1`, `credenza/sync/pull/v1`), strict and canonical, with the gate and
//!   the sender check.
//!
//! - `store` (feature `store`): the export over an owner store, on tiramemsu's filtered export.
//!
//! The model types are in `cz_model::sync`, with the JSON of the differential oracle.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(feature = "store")]
extern crate std;

pub mod conflicts;
pub mod export;
pub mod import;
pub mod partition;
pub mod run;
#[cfg(feature = "store")]
pub mod store;
#[cfg(feature = "wire")]
pub mod wire;

pub use conflicts::{
    conflict_of, conflicts, content_readable, entry_of, keys_of, newer, newest, resolve,
    shredded_in, sorted_keys, writes_of,
};
pub use cz_model::sync::{ChangeSet, Conflict, ErasureReq, Merged, Op, Origin, Part, Side, Stmt};
pub use export::{
    erase, export_gate, export_of, export_owner, export_relay, full_exchange, restore,
    return_erasures, write,
};
pub use import::{
    SyncRefusal, fresh_stmts, gate_open, import_cs, import_cs_state, ingest_ok, merge, merge_all,
    merge_log, revoke_delegation,
};
pub use partition::{GraphKind, allowed_from, in_relay_partition, part_of, partition, peer_origin};
pub use run::{World, export_out, import_out, run, step};
