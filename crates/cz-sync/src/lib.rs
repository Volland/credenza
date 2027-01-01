//! Owner-relay sync (m3-sync design "Rust shape"), refining the Lean model `Credenza.Sync`:
//!
//! - [`partition`]: `Part`, `part_of` and the part rules (`inRelayPartition`, `allowedFrom`,
//!   `peerOrigin`, `partition`), with the Lean names. Pure: no I/O, no clock.
//! - [`conflicts`]: `resolve`, `conflicts` and `content_readable`, with provenance on every merged
//!   statement.
//! - [`import`]: the delegation gate, `import_cs` with its refusals in the Lean order, and `merge`.
//! - `wire` (feature `wire`, default): change sets and pull requests as TSP payloads
//!   (`credenza/sync/changeset/v1`, `credenza/sync/pull/v1`), strict and canonical, with the gate and
//!   the sender check.
//!
//! The model types are in `cz_model::sync`, with the JSON of the differential oracle.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod conflicts;
pub mod import;
pub mod partition;
#[cfg(feature = "wire")]
pub mod wire;

pub use cz_model::sync::{
    ChangeSet, Conflict, ErasureReq, Merged, Op, Origin, Part, Side, Stmt,
};
pub use conflicts::{
    conflict_of, conflicts, content_readable, entry_of, keys_of, newer, newest, resolve, shredded_in,
    sorted_keys, writes_of,
};
pub use import::{
    fresh_stmts, gate_open, import_cs, import_cs_state, ingest_ok, merge, merge_all, merge_log,
    revoke_delegation, SyncRefusal,
};
pub use partition::{allowed_from, in_relay_partition, part_of, partition, peer_origin, GraphKind};
