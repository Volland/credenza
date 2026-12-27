//! Serde types mirroring the Lean mailbox model (`lean/src/Credenza/Mailbox/Types.lean`, m2-mailbox
//! design D1–D11), with the JSON of `lean/tools/Oracle/Json.lean`: `Kind`, `Retention`,
//! `AckTarget`, `Op` and `Reply` carry their constructor in `t` and their arguments under their Lean
//! names, except an operation's node time, which is `at`; structures use the Lean field names.
//! No logic: `cz-mailbox` applies them.

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::{Custody, Grant, Hash, Host, Outcome, Record, Stage, Time, Vid};

/// What an entry is: a message, or the timeout of the request with that hash.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Kind {
    Message,
    TimedOut { request: Hash },
}

/// How long the payload blob is kept (the entry and its receipt are kept forever).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Retention {
    Forever,
    /// Deleted by the first tick at node time `t ≥ expires_at`.
    Ttl {
        expires_at: Time,
    },
    UntilAck,
}

/// One mailbox entry: the receipt of an accepted arrival, or a timeout.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// The transaction number that wrote it (D1).
    pub seq: u64,
    pub hash: Hash,
    pub kind: Kind,
    pub sender: Vid,
    /// Protocol, path, author, recipient, parent; `added_at` is the arrival node time.
    pub record: Record,
    pub custody: Custody,
    /// Sealed payload with an envelope receipt only: owner custody on the relay.
    pub is_opaque: bool,
    pub retention: Retention,
    /// The reply deadline of a request, in node time.
    pub deadline: Option<Time>,
    pub acked: bool,
    /// The payload blob is still stored.
    pub blob: bool,
}

/// An entry lease: volatile, with the grant it was claimed under (`None` for the owner).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Lease {
    pub hash: Hash,
    pub holder: Vid,
    pub expires: Time,
    pub grant: Option<Hash>,
}

/// The pull filter (D5): at most one protocol and at most one sender; it only narrows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PullFilter {
    pub protocol: Option<Hash>,
    pub sender: Option<Vid>,
}

/// A refusal receipt, outside the sequence (D6).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Refusal {
    pub hash: Hash,
    pub stage: Stage,
    pub rule: String,
    pub at: Time,
}

/// The model of one owner's mailbox (Lean `Box`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MailBox {
    pub owner: Vid,
    pub host: Host,
    /// The last transaction number the box wrote.
    pub last: u64,
    /// The node time of that write.
    pub last_at: Time,
    /// The policy cap on lease durations.
    pub max_lease: Time,
    /// The relay setting after which unacked opaque payloads are deleted (D11).
    pub unfetched_ttl: Time,
    /// In sequence order.
    pub entries: Vec<Entry>,
    /// Volatile: never part of history.
    pub leases: Vec<Lease>,
    /// Refusal receipts, outside the sequence.
    pub refused: Vec<Refusal>,
}

/// An arrival as ingest routed it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Arrival {
    pub hash: Hash,
    pub sender: Vid,
    pub record: Record,
    pub custody: Custody,
    pub retention: Retention,
    pub deadline: Option<Time>,
    /// The request this message replies to (its parent record), if it is a reply.
    pub reply_to: Option<Hash>,
    pub outcome: Outcome,
}

/// What an ack covers: one entry, or every entry up to a sequence number.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum AckTarget {
    One { h: Hash },
    UpTo { seq: u64 },
}

/// A mailbox operation at node time `at`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Op {
    Arrive {
        tx: u64,
        at: Time,
        a: Arrival,
    },
    Pull {
        who: Vid,
        g: Option<Grant>,
        cursor: u64,
        f: PullFilter,
        limit: u64,
        at: Time,
    },
    Ack {
        who: Vid,
        g: Option<Grant>,
        target: AckTarget,
        at: Time,
    },
    Claim {
        who: Vid,
        g: Option<Grant>,
        h: Hash,
        dur: Time,
        at: Time,
    },
    Release {
        who: Vid,
        h: Hash,
        at: Time,
    },
    /// Expires ttl and unfetched opaque payloads, then times out the earliest expired, unanswered
    /// request, if any.
    Tick {
        tx: u64,
        at: Time,
    },
}

/// The reply to an operation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Reply {
    Appended { seq: u64 },
    Existing { seq: u64 },
    Refused { stage: Stage, rule: String },
    Entries { es: Vec<Entry> },
    Acked { n: u64 },
    Leased { expires: Time },
    Released,
    Idle,
    Error { rule: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_match_lean() {
        let op = Op::Tick { tx: 2, at: 60000 };
        assert_eq!(
            serde_json::to_string(&op).unwrap(),
            r#"{"t":"tick","tx":2,"at":60000}"#
        );
        let r = Retention::Ttl { expires_at: 100 };
        assert_eq!(
            serde_json::to_string(&r).unwrap(),
            r#"{"t":"ttl","expiresAt":100}"#
        );
        let k = Kind::TimedOut {
            request: "req".into(),
        };
        assert_eq!(
            serde_json::to_string(&k).unwrap(),
            r#"{"t":"timedOut","request":"req"}"#
        );
        assert_eq!(
            serde_json::to_string(&Reply::Released).unwrap(),
            r#"{"t":"released"}"#
        );
        let f: PullFilter = serde_json::from_str("{}").unwrap();
        assert_eq!(f, PullFilter::default());
    }
}
