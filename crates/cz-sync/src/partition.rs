//! The partition by part (design D1): every statement belongs to one part, the relay partition is
//! every part except `ownerRecord`, and each end checks it. Mirrors `Credenza.Sync` ("Partition")
//! definition by definition.

use alloc::vec::Vec;
use cz_model::Custody;
use cz_model::sync::{Merged, Origin, Part, Side, Stmt};

/// What a graph is, as the protocol type rule and the system protocol registry classify it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GraphKind {
    /// An owner-authored system protocol record (protocols, grants, policy, the node delegation).
    System,
    /// A receipt of the relay host.
    Receipt,
    /// A record graph, with the custody its protocol type declares.
    Record(Custody),
}

/// The part of a graph of this kind.
// @tg: implements:: [[openspec:owner-sync#Owner-custody content never reaches the relay]]
#[must_use]
pub const fn part_of(kind: GraphKind) -> Part {
    match kind {
        GraphKind::System => Part::System,
        GraphKind::Receipt => Part::Receipt,
        GraphKind::Record(Custody::Node) => Part::NodeRecord,
        GraphKind::Record(Custody::Owner) => Part::OwnerRecord,
    }
}

/// `inRelayPartition`: every part but `ownerRecord`.
#[must_use]
pub fn in_relay_partition(st: &Stmt) -> bool {
    st.part != Part::OwnerRecord
}

/// `allowedFrom`: the parts a statement of this origin may be in. The owner writes anything but
/// owner-custody to the relay; the node writes only its own records and receipts.
#[must_use]
pub const fn allowed_from(origin: Origin, part: Part) -> bool {
    match origin {
        Origin::Owner => !matches!(part, Part::OwnerRecord),
        Origin::Node => matches!(part, Part::NodeRecord | Part::Receipt),
    }
}

/// `peerOrigin`: the role at the other end of the pair.
#[must_use]
pub const fn peer_origin(sd: &Side) -> Origin {
    match sd.role {
        Origin::Owner => Origin::Node,
        Origin::Node => Origin::Owner,
    }
}

/// `partition`: the statements a side holds that are in the relay partition.
#[must_use]
pub fn partition(sd: &Side) -> Vec<&Merged> {
    sd.stmts
        .iter()
        .filter(|m| in_relay_partition(&m.stmt))
        .collect()
}
