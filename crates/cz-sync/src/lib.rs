//! Owner-relay sync (m3-sync design "Rust shape"), refining the Lean model `Credenza.Sync`:
//!
//! - [`partition`]: `Part`, `part_of` and the part rules (`inRelayPartition`, `allowedFrom`,
//!   `peerOrigin`, `partition`), with the Lean names. Pure: no I/O, no clock.
//!
//! The model types are in `cz_model::sync`, with the JSON of the differential oracle.
#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod partition;

pub use cz_model::sync::{
    ChangeSet, Conflict, ErasureReq, Merged, Op, Origin, Part, Side, Stmt,
};
pub use partition::{allowed_from, in_relay_partition, part_of, partition, peer_origin, GraphKind};
