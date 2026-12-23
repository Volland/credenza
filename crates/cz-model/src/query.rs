//! Serde types mirroring the record-queries model (`lean/src/Credenza/Query/Types.lean`,
//! m1-records-api design D9) in the oracle encoding of `lean/tools/Oracle/Json.lean`: triples are
//! three-element arrays, pairs two-element arrays, `NamedQuery.budget` is
//! `{"rows","steps","bindings"}`, an order key is `{"addedAt","id"}`. No logic.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::{Grant, Hash, Record, State, Time, Vid};

/// Valid time (content), seconds since the epoch. Never node time.
pub type ValidTime = u64;

/// A term of a named-query pattern.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Term {
    Var { x: String },
    Param { x: String },
    Iri { v: String },
    Lit { v: String },
}

/// A named query's budget: rows, evaluation steps, intermediate bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Budget {
    pub rows: u64,
    pub steps: u64,
    pub bindings: u64,
}

/// A declared named query (its language and evaluation belong to `m3-named-queries`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NamedQuery {
    pub hash: Hash,
    pub protocol: Hash,
    pub params: Vec<String>,
    pub pattern: Vec<(Term, Term, Term)>,
    /// Equality filters.
    pub filters: Vec<(Term, Term)>,
    pub project: Vec<String>,
    pub order_by: Vec<String>,
    pub limit: u64,
    pub budget: Budget,
}

/// A record as seen by queries (Lean `Entry`; its first field is `record`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// `Authz.Record`: id, protocol, path, author, recipient, parent, addedAt.
    pub record: Record,
    /// Node time of the retraction.
    pub retracted_at: Option<Time>,
    pub valid_from: Option<ValidTime>,
    /// The valid interval is `[validFrom, validUntil)`; an absent bound is unbounded.
    pub valid_until: Option<ValidTime>,
    /// Filterable projected attributes.
    pub attrs: Vec<(String, String)>,
    /// The record's named graph (projected triples).
    pub graph: Vec<(String, String, String)>,
}

/// The owner file as queries see it: the authorization state, the entries, the approved protocols
/// and the declared named queries.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QState {
    pub authz: State,
    pub entries: Vec<Entry>,
    pub approved: Vec<Hash>,
    /// Declared named queries, by protocol hash.
    pub named_queries: Vec<(Hash, NamedQuery)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)] // a mirror of the model; values are short-lived
pub enum Principal {
    Owner,
    Grantee { g: Grant },
}

/// The closed filter language of `query`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum QFilter {
    Any,
    ProtocolIs { h: Hash },
    PathUnder { p: Vec<String> },
    AuthorIn { vs: Vec<Vid> },
    RecipientIn { vs: Vec<Vid> },
    AttrEq { k: String, v: String },
    Not { f: Box<QFilter> },
    And { a: Box<QFilter>, b: Box<QFilter> },
    Or { a: Box<QFilter>, b: Box<QFilter> },
}

/// The order key of a row: node time, then record id. The derived order is lexicographic in
/// declaration order, `addedAt` then `id` (bytewise), as Lean's `Key` order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Key {
    pub added_at: Time,
    pub id: Hash,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Request {
    pub filter: QFilter,
    pub as_of: Option<ValidTime>,
    pub as_at: Option<Time>,
    pub limit: u64,
    pub cursor: Option<Key>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Req {
    Query {
        q: Request,
    },
    Read {
        id: Hash,
    },
    Named {
        proto: Hash,
        qid: Hash,
        args: Vec<(String, String)>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Limit {
    Rows,
    Steps,
    Bindings,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Err {
    NotFound,
    InvalidQuery { field: String },
    BudgetExceeded { l: Limit },
    UnknownQuery,
    NoAuthority,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Page {
    pub rows: Vec<Entry>,
    /// Every matching row of the view, whatever the cursor and limit.
    pub total: u64,
    /// The key of the last row, when more rows follow.
    pub next: Option<Key>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)] // a mirror of the model; values are short-lived
pub enum Response {
    Page { p: Page },
    Row { e: Entry },
    Bindings { bs: Vec<Vec<(String, String)>> },
    Error { e: Err },
}

/// A subscription trace event: an admission (the entry carries its node time) or a revocation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
#[allow(clippy::large_enum_variant)] // a mirror of the model; values are short-lived
pub enum Ev {
    Admit { e: Entry },
    Revoke { gid: Hash, tr: Time },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Out {
    Deliver { id: Hash },
    Ended { reason: String },
}

/// A request cursor as it arrives on the oracle wire: an order key, or a token that does not
/// decode to one (`{"invalid": token}`), which the decoder answers with
/// `InvalidQuery { field: "cursor" }` before any record is read.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WireCursor {
    Key(Key),
    Invalid { invalid: String },
}

/// A query request as it arrives on the oracle wire (Lean `Oracle.Wire`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireRequest {
    pub filter: QFilter,
    pub as_of: Option<ValidTime>,
    pub as_at: Option<Time>,
    pub limit: u64,
    pub cursor: Option<WireCursor>,
}

/// A record request as it arrives on the oracle wire.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "camelCase")]
pub enum Wire {
    Query {
        q: WireRequest,
    },
    Read {
        id: Hash,
    },
    Named {
        proto: Hash,
        qid: Hash,
        args: Vec<(String, String)>,
    },
}

impl Wire {
    /// The decoded request, or `InvalidQuery { field: "cursor" }` for a cursor token that does not
    /// decode to an order key.
    pub fn decode(&self) -> Result<Req, Err> {
        Ok(match self {
            Wire::Query { q } => Req::Query {
                q: Request {
                    filter: q.filter.clone(),
                    as_of: q.as_of,
                    as_at: q.as_at,
                    limit: q.limit,
                    cursor: match &q.cursor {
                        None => None,
                        Some(WireCursor::Key(k)) => Some(k.clone()),
                        Some(WireCursor::Invalid { .. }) => {
                            return Err(Err::InvalidQuery {
                                field: String::from("cursor"),
                            });
                        }
                    },
                },
            },
            Wire::Read { id } => Req::Read { id: id.clone() },
            Wire::Named { proto, qid, args } => Req::Named {
                proto: proto.clone(),
                qid: qid.clone(),
                args: args.clone(),
            },
        })
    }
}

impl From<Req> for Wire {
    fn from(r: Req) -> Self {
        match r {
            Req::Query { q } => Wire::Query {
                q: WireRequest {
                    filter: q.filter,
                    as_of: q.as_of,
                    as_at: q.as_at,
                    limit: q.limit,
                    cursor: q.cursor.map(WireCursor::Key),
                },
            },
            Req::Read { id } => Wire::Read { id },
            Req::Named { proto, qid, args } => Wire::Named { proto, qid, args },
        }
    }
}
