//! Ingest crash points (feature `failpoints`), armed with `cz_store::failpoints::arm`: each
//! aborts the ingest transaction at that step, as if the process died there.

/// The ingest crash points, in the order the commit reaches them.
pub const POINTS: [&str; 4] = [
    "ingest:after-record-node",
    "ingest:after-layers",
    "ingest:after-cascade",
    "ingest:after-projection",
];

pub use cz_store::failpoints::{arm, armed, disarm};
