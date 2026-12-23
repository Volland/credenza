//! Plain types of the storage API.

use std::time::Duration;

use crate::cid::Cid;

/// Node time: the node's own clock, in epoch milliseconds. Storage never reads a clock; every
/// operation that needs the time is given it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodeTime(pub i64);

impl NodeTime {
    /// Epoch milliseconds.
    pub fn ms(self) -> i64 {
        self.0
    }

    /// `self + d`, saturating.
    pub fn plus(self, d: Duration) -> NodeTime {
        NodeTime(
            self.0
                .saturating_add(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
        )
    }
}

/// How long an item's content is kept (its protocol type's retention).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    /// Kept until the owner erases it.
    Forever,
    /// Expires this long after `receivedAt`, in node time.
    Ttl(Duration),
    /// Expires when acknowledged ([`crate::OwnerStore::ack`]).
    UntilAck,
}

impl Retention {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Retention::Forever => "forever",
            Retention::Ttl(_) => "ttl",
            Retention::UntilAck => "until-ack",
        }
    }
}

/// How [`crate::OwnerStore::open`] opens a store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenMode {
    /// Read only: no lock, no orphan collection, every write refused with `ReadOnly`.
    Read,
    /// Read and write an existing store; fails with `OwnerNotFound` when there is none.
    Write,
    /// Like `Write`, creating the store when there is none.
    Create,
}

/// What an item is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemKind {
    /// A record node (an admitted message).
    Record,
    /// A receipt (admission or refusal).
    Receipt,
}

/// One record or receipt to commit with [`crate::OwnerStore::commit`].
#[derive(Clone, Debug)]
pub struct ItemWrite<'a> {
    /// Record or receipt.
    pub kind: ItemKind,
    /// Its IRI ([`crate::vocab::record_iri`], [`crate::vocab::receipt_iri`]).
    pub iri: String,
    /// The plaintext of its blob, if it has one.
    pub data: Option<&'a [u8]>,
    /// Its protocol type's retention.
    pub retention: Retention,
    /// Node time of receipt.
    pub received_at: NodeTime,
}

/// One committed item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedItem {
    /// Its IRI.
    pub iri: String,
    /// The CID of its blob.
    pub data_cid: Option<Cid>,
}

/// The result of [`crate::OwnerStore::commit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitReport {
    /// The transaction number of the commit.
    pub t: u64,
    /// The items, in the order given.
    pub items: Vec<CommittedItem>,
}

/// What opening a store for writing did before its first write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenReport {
    /// Orphan blobs deleted.
    pub orphans_collected: u64,
    /// Their total size at rest, in bytes.
    pub bytes: u64,
    /// Erasure-log entries applied because the store did not yet reflect them.
    pub erasures_replayed: u64,
}

/// The stored facts of one item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ItemInfo {
    /// Its IRI.
    pub iri: String,
    /// Record or receipt.
    pub kind: ItemKind,
    /// Node time of receipt.
    pub received_at: Option<NodeTime>,
    /// Retention label: `forever`, `ttl` or `until-ack`.
    pub retention: Option<String>,
    /// When a `ttl` item expires.
    pub expires_at: Option<NodeTime>,
    /// Its blob's CID.
    pub data_cid: Option<Cid>,
    /// When retention expired its content.
    pub expired_at: Option<NodeTime>,
    /// When an `until-ack` item was acknowledged.
    pub acked_at: Option<NodeTime>,
    /// When the owner erased it.
    pub erased_at: Option<NodeTime>,
    /// The CID of the erasure request.
    pub erasure_request: Option<Cid>,
}

/// A refusal to record as a receipt ([`crate::OwnerStore::write_refusal`]).
#[derive(Clone, Copy, Debug)]
pub struct Refusal<'a> {
    /// The sender VID.
    pub sender: &'a str,
    /// The refused payload (only its CID and size are kept).
    pub payload: &'a [u8],
    /// Node time of receipt.
    pub received_at: NodeTime,
    /// The stage that refused.
    pub stage: &'a str,
    /// The rule id.
    pub rule: &'a str,
}

/// An owner's request to erase a record ([`crate::OwnerStore::erase`]).
#[derive(Clone, Copy, Debug)]
pub struct ErasureRequest<'a> {
    /// The VID that signed the request (already verified by the caller).
    pub requester: &'a str,
    /// The record to erase.
    pub record: Cid,
    /// The signed request bytes, appended to the erasure log as they are.
    pub signed: &'a [u8],
}

/// The result of [`crate::OwnerStore::erase`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EraseOutcome {
    /// The record's key was shredded and its blob deleted.
    Erased {
        /// The erasing transaction.
        t: u64,
        /// The CID of the erasure request.
        request: Cid,
    },
    /// The record was already erased; nothing changed.
    AlreadyErased,
    /// The request was refused, and a refusal receipt written.
    Refused {
        /// The refusing stage (`admission`).
        stage: &'static str,
        /// The rule id (`erase-not-owner`).
        rule: &'static str,
        /// The receipt's IRI.
        receipt: String,
    },
}

/// What [`crate::OwnerStore::sweep_expired`] expired.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// The transaction that expired them (`None` when nothing was due).
    pub t: Option<u64>,
    /// The expired items' IRIs.
    pub expired: Vec<String>,
}
