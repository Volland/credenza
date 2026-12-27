//! The records API (m1-records-api task 7.1): [`Store::write_record`], [`Store::read`],
//! [`Store::query`] and [`Store::subscribe`] over `cz-query`, for the owner or a grantee.
//!
//! - Requests and responses are JSON strings in the forms of `cz_query::api` (responses in JCS):
//!   a query `{"filter"?, "asOf"?, "asAt"?, "limit"?, "cursor"?}` answers
//!   `{"rows": [..], "total": n, "next": token | null}`, a read `{"row": entry}`, and every
//!   refusal is a result, not an error: `{"error": "NotFound"}` (the same bytes whether the
//!   record is missing, invisible, retracted or outside the grant's window),
//!   `{"error": "InvalidQuery", "field": f}`, `{"error": "NoAuthority"}` for a grant the store
//!   does not hold.
//! - The caller is the owner (`grant` `None`) or the grantee of `grant`; visibility is judged
//!   under the store's grants, revocations and policy over the optional [`Inputs`] base, at node
//!   time `now_ms`.
//! - Subscriptions are pull-based: [`Store::subscribe`] returns a [`Subscription`] handle and
//!   [`Store::poll`] returns the events admitted since the last poll (`{"t":"deliver","id":..}`,
//!   ending with `{"t":"ended","reason":"grant-revoked"}` at the first revocation of a link of the
//!   grant's chain). No callback crosses the FFI and nothing runs between polls; a host polls
//!   after its writes or on its own schedule.
//! - A query the watchdog stops is `InternalError` naming the operator incident.

use std::sync::Mutex;

use cz_ingest::CompiledInputs;
use cz_model::query::QFilter;
use cz_query::store::{StoreSubscription, authz_state, principal_of};
use cz_store::NodeTime;

use crate::store::{IngestResult, Inputs, Store, data_cid, rfc3339};
use crate::{CompositeKey, CredenzaError};

/// The operation of a [`RecordWrite`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordOp {
    /// A new record (`parent`, when given, is the record it replies to).
    Create,
    /// A new version of record `parent`, which it supersedes.
    Update,
    /// The retraction of record `parent` (no data).
    Delete,
}

/// A record write for [`Store::write_record`]: a message by `author` under the protocol
/// (`protocol_uri`, `protocol_hash`) at `path`, carrying `data` as `data_format`, acting under
/// `grant` when the author is not the owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordWrite {
    pub op: RecordOp,
    pub author: String,
    pub protocol_uri: String,
    pub protocol_hash: String,
    pub path: Vec<String>,
    pub parent: Option<String>,
    pub recipient: Option<String>,
    pub grant: Option<String>,
    pub data: Option<Vec<u8>>,
    pub data_format: Option<String>,
}

/// An open (or ended) local subscription of one store, polled with [`Store::poll`].
#[derive(Debug)]
pub struct Subscription {
    owner: String,
    state: Mutex<SubState>,
}

#[derive(Debug)]
enum SubState {
    Open(Box<StoreSubscription>),
    /// Opened under a grant the store does not hold: the first poll answers `NoAuthority`.
    NoAuthority {
        reported: bool,
    },
}

impl Subscription {
    /// Whether the subscription has ended: no later poll delivers anything.
    pub fn is_ended(&self) -> bool {
        match &*self.lock() {
            SubState::Open(s) => s.is_ended(),
            SubState::NoAuthority { .. } => true,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, SubState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn node_ms(now_ms: i64) -> Result<u64, CredenzaError> {
    u64::try_from(now_ms)
        .map_err(|_| CredenzaError::DecodeError(format!("{now_ms} is not a node time")))
}

impl Store {
    /// The authorization state at `now_ms` (the mailbox's decision state too).
    pub(crate) fn authz_state(
        &self,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<cz_model::State, CredenzaError> {
        self.authz(inputs, now_ms)
    }

    /// The authorization state queries judge visibility in at `now_ms`: the store's composed
    /// inputs over `inputs`.
    fn authz(
        &self,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<cz_model::State, CredenzaError> {
        let empty = cz_core::Base::new();
        let base: &dyn CompiledInputs = match inputs {
            Some(i) => i.compiled(),
            None => &empty,
        };
        let owner = self.owner_vid();
        Ok(cz_core::with_inputs(
            self.owner_store(),
            base,
            None,
            NodeTime(now_ms),
            |i| authz_state(&owner, i),
        )?)
    }

    /// Write a record: `write` signed by `author_key` and ingested at node time `now_ms` under the
    /// store's protocols, grants and policy over `inputs`. A write the author may not make is a
    /// refusal (`no-authority`, `unknown-type`, ...), returned as a result.
    // @tg: implements:: [[openspec:language-bindings#Same API in every language]] {note: "write_record (m1-records-api 7.1)"}
    pub fn write_record(
        &self,
        author_key: &CompositeKey,
        write: &RecordWrite,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<IngestResult, CredenzaError> {
        let op = match write.op {
            RecordOp::Create => "create",
            RecordOp::Update => "update",
            RecordOp::Delete => "delete",
        };
        let mut m = serde_json::Map::new();
        m.insert("op".into(), op.into());
        m.insert("author".into(), write.author.clone().into());
        m.insert(
            "protocol".into(),
            serde_json::json!({"uri": write.protocol_uri, "hash": write.protocol_hash}),
        );
        m.insert("path".into(), write.path.clone().into());
        m.insert("dateCreated".into(), rfc3339(now_ms)?.into());
        for (k, v) in [
            ("recipient", &write.recipient),
            ("parent", &write.parent),
            ("grant", &write.grant),
            ("dataFormat", &write.data_format),
        ] {
            if let Some(v) = v {
                m.insert(k.into(), v.clone().into());
            }
        }
        if let Some(d) = &write.data {
            m.insert("dataCid".into(), data_cid(d).into());
        }
        let message = serde_json::Value::Object(m);
        let sig = author_key.sign_message(&message.to_string())?;
        let signed = cz_ingest::signed_form(&message, &sig, write.data.as_deref());
        self.ingest_signed(signed, inputs, now_ms)
    }

    /// Answer the records-API query `request_json` for the owner (`grant` `None`) or the grantee
    /// of `grant`, at node time `now_ms`: a JCS page, or a refusal as a JSON result.
    // @tg: implements:: [[openspec:record-queries#Every visible match is returned]] {note: "facade query (task 7.1)"}
    pub fn query(
        &self,
        request_json: &str,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<String, CredenzaError> {
        let authz = self.authz(inputs, now_ms)?;
        Ok(cz_query::store::query_json(
            self.owner_store(),
            &authz,
            grant,
            request_json,
            node_ms(now_ms)?,
        )?)
    }

    /// Read record `record_id` (its CID) as the owner or the grantee of `grant`: `{"row": entry}`,
    /// or `{"error":"NotFound"}` whenever the caller cannot see it.
    // @tg: implements:: [[openspec:record-queries#Read hides existence]] {note: "facade read (task 7.1)"}
    pub fn read(
        &self,
        record_id: &str,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<String, CredenzaError> {
        let authz = self.authz(inputs, now_ms)?;
        Ok(cz_query::store::read_json(
            self.owner_store(),
            &authz,
            grant,
            record_id,
            node_ms(now_ms)?,
        )?)
    }

    /// Open a subscription at node time `now_ms` for the owner or the grantee of `grant`, with
    /// `filter_json` (a filter in the query encoding; empty or `null` for every record). Records
    /// admitted after `now_ms` are delivered by [`Store::poll`].
    // @tg: implements:: [[openspec:record-queries#Subscriptions deliver exactly the visible admissions]] {note: "facade subscribe, pull-based (task 7.1)"}
    pub fn subscribe(
        &self,
        filter_json: &str,
        grant: Option<&str>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<Subscription, CredenzaError> {
        let filter: QFilter = match filter_json.trim() {
            "" | "null" => QFilter::Any,
            f => serde_json::from_str(f)
                .map_err(|e| CredenzaError::DecodeError(format!("filter: {e}")))?,
        };
        let authz = self.authz(inputs, now_ms)?;
        let state = match principal_of(&authz, grant) {
            None => SubState::NoAuthority { reported: false },
            Some(p) => SubState::Open(Box::new(StoreSubscription::open(
                &authz,
                p,
                node_ms(now_ms)?,
                filter,
            ))),
        };
        Ok(Subscription {
            owner: self.owner_vid(),
            state: Mutex::new(state),
        })
    }

    /// The events of `subscription` since its last poll, as JSON: `{"id":..,"t":"deliver"}` for
    /// each delivered record, in admission order, then `{"reason":"grant-revoked","t":"ended"}`
    /// when the grant's chain lost a link; nothing once it has ended. A subscription opened under
    /// an unknown grant answers `{"error":"NoAuthority"}` once.
    pub fn poll(
        &self,
        subscription: &Subscription,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<Vec<String>, CredenzaError> {
        if subscription.owner != self.owner_vid() {
            return Err(CredenzaError::DecodeError(
                "the subscription belongs to another store".into(),
            ));
        }
        let mut state = subscription.lock();
        match &mut *state {
            SubState::NoAuthority { reported } => {
                let first = !*reported;
                *reported = true;
                Ok(if first {
                    vec![r#"{"error":"NoAuthority"}"#.to_string()]
                } else {
                    Vec::new()
                })
            }
            SubState::Open(sub) => {
                if sub.is_ended() {
                    return Ok(Vec::new());
                }
                let authz = self.authz(inputs, now_ms)?;
                let outs = sub.poll(self.owner_store(), &authz)?;
                Ok(outs.iter().map(cz_query::api::event_string).collect())
            }
        }
    }
}
