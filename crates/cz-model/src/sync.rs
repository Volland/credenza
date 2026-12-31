//! Serde types mirroring the Lean sync model (`lean/src/Credenza/Sync.lean` and
//! `lean/src/Credenza/Sync/Run.lean`, m3-sync design "Lean model"), with the JSON of
//! `lean/tools/Oracle/Json.lean`: enumerations without data are the constructor name as a string;
//! `Op`, `Step`, `StepOut` and `ImportOut` carry their constructor in `t` and their arguments under
//! their Lean names; structures use the Lean field names; an absent option is `null`; pairs are
//! two-element arrays. No logic: `cz-sync` applies them.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::{Hash, State, Time, Vid};

/// Who authored a statement, and the role of a side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Origin {
    Owner,
    Node,
}

/// The part of a file a statement belongs to; the relay partition is every part but `OwnerRecord`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Part {
    System,
    NodeRecord,
    Receipt,
    OwnerRecord,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Op {
    Assert {
        key: String,
        val: String,
    },
    Retract {
        key: String,
    },
    Shred,
}

/// A statement of a change set. `valid` is the valid-time interval, kept by merge.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Stmt {
    /// The content id of (graph, op, origin, originTx) (design D7).
    pub sid: Hash,
    pub graph: Hash,
    pub part: Part,
    pub op: Op,
    pub origin: Origin,
    pub origin_tx: Time,
    pub valid: (Option<u64>, Option<u64>),
}

/// A statement as the receiver holds it: its own transaction time and the `tm:mergedFrom` bundle.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Merged {
    pub stmt: Stmt,
    pub local_tx: Time,
    pub bundle: Hash,
}

/// A signed erasure request of the owner's erasure log: a request, never content (D3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ErasureReq {
    pub graph: Hash,
    pub tx: Time,
    pub sig: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Side {
    pub role: Origin,
    pub me: Vid,
    pub my_key: String,
    pub peer: Vid,
    pub peer_key: String,
    /// For the delegation gate.
    pub authz: State,
    /// Id of the owner's node delegation grant.
    pub delegation: Hash,
    pub stmts: Vec<Merged>,
    pub last: Time,
    pub cursor_in: Time,
    pub erasure_log: Vec<ErasureReq>,
    /// Graphs the receiver's compiled ingest rules would refuse.
    pub bad_graphs: Vec<Hash>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChangeSet {
    pub sender: Vid,
    pub signer: Vid,
    pub sig_ok: bool,
    /// The key that verified, valid at signing.
    pub key_at: String,
    pub since: Time,
    pub upto: Time,
    pub bundle: Hash,
    pub stmts: Vec<Stmt>,
    pub erasures: Vec<ErasureReq>,
}

/// A conflict with its evidence, as the oracle prints it (the Lean pair is flattened).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Conflict {
    pub graph: Hash,
    pub key: String,
    pub part: Part,
    pub owner_value: Option<String>,
    pub node_value: Option<String>,
    pub owner_bundle: Hash,
    pub owner_tx: Time,
    pub node_bundle: Hash,
    pub node_tx: Time,
}

/// One entry of a resolved partition: the value a key holds, `null` when retracted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Resolved {
    pub graph: Hash,
    pub key: String,
    pub value: Option<String>,
}

/// `contentReadable` of one graph.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Readable {
    pub graph: Hash,
    pub readable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Step {
    Write {
        side: Origin,
        stmt: Stmt,
        time: Time,
    },
    Erase {
        side: Origin,
        graph: Hash,
        part: Part,
        time: Time,
    },
    /// Export from `side` the change set after the peer's cursor `since`.
    Publish {
        side: Origin,
        since: Time,
        time: Time,
    },
    /// Import the `wire`-th exported change set into the side opposite its exporter.
    Deliver {
        wire: u64,
        time: Time,
    },
    /// Import a change set made by hand into side `to`.
    Inject {
        to: Origin,
        change_set: ChangeSet,
        time: Time,
    },
    Revoke {
        side: Origin,
        time: Time,
    },
    Snapshot {
        side: Origin,
    },
    Restore {
        snapshot: u64,
        source: Origin,
    },
    Exchange {
        time: Time,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum StepOut {
    Silent,
    Exported { ids: Vec<Hash> },
    Imported,
    Refused { rule: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SideObs {
    pub cursor_in: Time,
    pub last: Time,
    pub resolved: Vec<Resolved>,
    pub conflicts: Vec<Conflict>,
    pub readable: Vec<Readable>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Obs {
    pub out: StepOut,
    pub owner: SideObs,
    pub relay: SideObs,
    /// After a `restore`: `contentReadable` of the restored side for every graph.
    pub restored: Vec<Readable>,
}

/// The result of kind `sync-export`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExportOut {
    pub since: Time,
    pub upto: Time,
    /// Statement ids, sorted.
    pub ids: Vec<Hash>,
    pub erasures: Vec<ErasureReq>,
}

/// The result of kind `sync-import`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ImportOut {
    Ok {
        added: Vec<Merged>,
        cursor_in: Time,
        last: Time,
        conflicts: Vec<Conflict>,
        resolved: Vec<Resolved>,
    },
    /// The rule, and the cursor, which a refusal leaves as it was.
    Refused { rule: String, cursor_in: Time },
}
