//! The owner file read from an owner store (design D10, "Rust shape / Storage"): the records
//! ingest wrote, as model entries, and the store-backed view and subscription stream.
//!
//! An entry's parts come from the store as follows.
//! - `record`: the record node (`cz_ingest::inspect::model_record`), `addedAt` its `receivedAt`.
//!   Every admitted record is an entry (grants, revocations and policies included) except `delete`
//!   records, which only retract.
//! - `retractedAt`: the `receivedAt` of the first record that retracts (`delete`) or supersedes
//!   (`update`) it.
//! - `validFrom`/`validUntil`: the top-level `validFrom`/`validUntil` of the record's JSON content
//!   (RFC 3339), in seconds; none when the content has none, is not JSON or was erased.
//! - `graph`: the record's named graph `urn:cz:record:<cid>` as admitted (its members in the
//!   history view; an `update` or `delete` retracts them later), literal handles replaced by their
//!   lexical values; erased literals are left out. `attrs`: the `(predicate, object)` pairs of the
//!   graph, first occurrence first.
//!
//! The store-backed view reads headers (record and retraction) of every record, selects the
//! present and visible ones, and only then reads content and named graphs, of those records
//! only: the named-graph allowlist is the graphs of visible records, so the default graph and
//! system graphs are never read for a view.
// The store loader names the owner store and the owner file.
#![allow(clippy::disallowed_types)]

use std::collections::{BTreeMap, BTreeSet};

use cz_core::watchdog::{Guard, Overrun, Watchdog};
use cz_ingest::CompiledInputs;
use cz_model::query::{Entry, Ev, Out, Principal, QFilter, Req, Response};
use cz_model::{Hash, State, Time};
use cz_store::tiramemsu::{Eid, ObjectId, Value, View};
use cz_store::{Cid, OwnerStore, StoreError};

use crate::filter::{can_see, present_at};
use crate::subscribe::Subscription;
use crate::view::GranteeView;
use crate::{InternalError, OwnerFile, records, request, watchdog_limit};

/// Why a store-backed query could not answer.
#[derive(Debug, thiserror::Error)]
pub enum QueryError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("ingest: {0}")]
    Ingest(#[from] cz_ingest::IngestError),
    /// The watchdog fired (design D4, D11).
    #[error(transparent)]
    Internal(#[from] InternalError),
}

impl From<cz_store::tiramemsu::Error> for QueryError {
    fn from(e: cz_store::tiramemsu::Error) -> Self {
        QueryError::Store(StoreError::from(e))
    }
}

/// The authorization state queries judge visibility in: the owner of the store and the compiled
/// inputs' protocols, grants, revocations, relationships, facts and `maxDepth`.
pub fn authz_state(owner: &str, inputs: &dyn CompiledInputs) -> State {
    State {
        owner: owner.to_string(),
        protocols: inputs.protocols().to_vec(),
        grants: inputs.grants().to_vec(),
        revoked: inputs.revoked().to_vec(),
        records: Vec::new(),
        relationships: inputs.relationships().to_vec(),
        facts: inputs.facts().to_vec(),
        max_depth: inputs.max_depth(),
    }
}

fn subjects(
    view: &View<'_>,
    p: &str,
    o: Option<&Value>,
) -> Result<Vec<(ObjectId, ObjectId)>, QueryError> {
    let Some(p) = view.encode(&Value::iri(p))? else {
        return Ok(Vec::new());
    };
    let o = match o {
        None => None,
        Some(v) => match view.encode(v)? {
            None => return Ok(Vec::new()),
            Some(id) => Some(id),
        },
    };
    Ok(view
        .triples(None, Some(p), o)?
        .into_iter()
        .map(|t| (t.s, t.o))
        .collect())
}

fn received_at(view: &View<'_>, s: ObjectId) -> Result<Option<Time>, QueryError> {
    let Some(p) = view.encode(&Value::iri(cz_store::vocab::RECEIVED_AT))? else {
        return Ok(None);
    };
    for t in view.triples(Some(s), Some(p), None)? {
        if let Value::Int(n) = view.decode(t.o)? {
            return Ok(u64::try_from(n).ok());
        }
    }
    Ok(None)
}

/// Every record of the store with its retraction, content and graph not yet read. A `delete`
/// record is a retraction, not an entry: it is left out.
fn headers(store: &OwnerStore) -> Result<Vec<Entry>, QueryError> {
    let view = store.db().now();
    // retracted record IRI -> node time of the first record retracting or superseding it
    let mut retracted: BTreeMap<String, Time> = BTreeMap::new();
    let mut deletes: BTreeSet<String> = BTreeSet::new();
    for p in [cz_ingest::vocab::RETRACTS, cz_ingest::vocab::SUPERSEDES] {
        for (s, o) in subjects(&view, p, None)? {
            if p == cz_ingest::vocab::RETRACTS
                && let Value::Iri(d) = view.decode(s)?
            {
                deletes.insert(d);
            }
            let (Value::Iri(target), Some(at)) = (view.decode(o)?, received_at(&view, s)?) else {
                continue;
            };
            retracted
                .entry(target)
                .and_modify(|t| *t = (*t).min(at))
                .or_insert(at);
        }
    }
    let mut out = Vec::new();
    for item in store.items()? {
        if deletes.contains(&item) {
            continue;
        }
        let Some(cid) = cz_ingest::vocab::record_id(&item).and_then(|c| Cid::parse(c).ok()) else {
            continue;
        };
        let Some(record) = cz_ingest::inspect::model_record(store, &cid)? else {
            continue;
        };
        out.push(Entry {
            record,
            retracted_at: retracted.get(&item).copied(),
            valid_from: None,
            valid_until: None,
            attrs: Vec::new(),
            graph: Vec::new(),
        });
    }
    Ok(out)
}

/// The valid-time bounds of a record's content, in seconds.
fn valid_bounds(store: &OwnerStore, item: &str) -> Result<(Option<u64>, Option<u64>), QueryError> {
    let data = match store.read_data(item) {
        Ok(Some(d)) => d,
        Ok(None) | Err(StoreError::ContentErased) => return Ok((None, None)),
        Err(e) => return Err(e.into()),
    };
    let Ok(serde_json::Value::Object(doc)) = serde_json::from_slice::<serde_json::Value>(&data)
    else {
        return Ok((None, None));
    };
    let bound = |k: &str| {
        doc.get(k)
            .and_then(serde_json::Value::as_str)
            .and_then(cz_identity::Timestamp::from_rfc3339)
            .and_then(|t| u64::try_from(t.unix_millis().div_euclid(1000)).ok())
    };
    Ok((bound("validFrom"), bound("validUntil")))
}

/// The text of a graph term; `None` for terms a graph triple does not carry (erased values,
/// statements).
fn term_text(v: &Value) -> Option<String> {
    match v {
        Value::Iri(s) | Value::Str(s) => Some(s.clone()),
        Value::Int(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::LangStr { lex, .. } => Some(lex.clone()),
        _ => None,
    }
}

/// The admitted graphs of `items` (record IRIs), each as `(graph, attrs)`, read in one pass over
/// the history view.
#[allow(clippy::type_complexity)]
fn graphs(
    store: &OwnerStore,
    items: &[String],
) -> Result<Vec<(Vec<(String, String, String)>, Vec<(String, String)>)>, QueryError> {
    let mut out = vec![(Vec::new(), Vec::new()); items.len()];
    if items.is_empty() {
        return Ok(out);
    }
    let view = store.db().history();
    let mut owner_of: BTreeMap<Eid, usize> = BTreeMap::new();
    for (i, item) in items.iter().enumerate() {
        if let Some(g) = view.encode(&Value::iri(item))? {
            for e in view.graph_members(g)? {
                owner_of.insert(e, i);
            }
        }
    }
    if owner_of.is_empty() {
        return Ok(out);
    }
    let literal = view.encode(&Value::iri(cz_ingest::vocab::LITERAL))?;
    let literal_value = view.encode(&Value::iri(cz_ingest::vocab::LITERAL_VALUE))?;
    let mut rows: Vec<_> = view
        .triples(None, None, None)?
        .into_iter()
        .filter(|t| owner_of.contains_key(&t.eid))
        .collect();
    rows.sort_by_key(|t| t.eid);
    rows.dedup_by_key(|t| t.eid);
    // literal statement eid -> handle IRI; literal statement eid -> lexical value
    let mut handle_of: BTreeMap<Eid, String> = BTreeMap::new();
    let mut lex_of: BTreeMap<Eid, String> = BTreeMap::new();
    for t in &rows {
        if Some(t.p) == literal {
            if let Value::Iri(h) = view.decode(t.o)? {
                handle_of.insert(t.eid, h);
            }
        } else if Some(t.p) == literal_value
            && let Value::Stmt(e) = view.decode(t.s)?
            && let Value::Str(json) = view.decode(t.o)?
            && let Ok(serde_json::Value::Array(parts)) = serde_json::from_str(&json)
            && let Some(serde_json::Value::String(lex)) = parts.first()
        {
            lex_of.insert(e, lex.clone());
        }
    }
    let lexical: BTreeMap<String, String> = handle_of
        .into_iter()
        .filter_map(|(e, h)| lex_of.remove(&e).map(|l| (h, l)))
        .collect();
    let handles: BTreeSet<String> = rows
        .iter()
        .filter(|t| Some(t.p) == literal)
        .filter_map(|t| match view.decode(t.o) {
            Ok(Value::Iri(h)) => Some(h),
            _ => None,
        })
        .collect();
    for t in &rows {
        if Some(t.p) == literal || Some(t.p) == literal_value {
            continue;
        }
        let s = view.decode(t.s)?;
        if matches!(s, Value::Stmt(_)) {
            continue;
        }
        let (Some(s), Some(p)) = (term_text(&s), term_text(&view.decode(t.p)?)) else {
            continue;
        };
        let o = match view.decode(t.o)? {
            Value::Iri(h) if handles.contains(&h) => match lexical.get(&h) {
                Some(l) => l.clone(),
                // an erased literal
                None => continue,
            },
            v => match term_text(&v) {
                Some(o) => o,
                None => continue,
            },
        };
        let Some(i) = owner_of.get(&t.eid).copied() else {
            continue;
        };
        if let Some((graph, attrs)) = out.get_mut(i) {
            let attr = (p.clone(), o.clone());
            if !attrs.contains(&attr) {
                attrs.push(attr);
            }
            graph.push((s, p, o));
        }
    }
    Ok(out)
}

/// Reads the content and graph parts of `entries`.
fn fill(store: &OwnerStore, entries: &mut [Entry]) -> Result<(), QueryError> {
    let items: Vec<String> = entries
        .iter()
        .map(|e| format!("urn:cz:record:{}", e.record.id))
        .collect();
    let parts = graphs(store, &items)?;
    for ((e, item), (graph, attrs)) in entries.iter_mut().zip(&items).zip(parts) {
        let (from, until) = valid_bounds(store, item)?;
        e.valid_from = from;
        e.valid_until = until;
        e.graph = graph;
        e.attrs = attrs;
    }
    Ok(())
}

/// The whole owner file of `store` under `authz`: every record, fully read.
///
/// # Errors
///
/// A store failure.
pub fn load_file(store: &OwnerStore, authz: &State) -> Result<OwnerFile, QueryError> {
    let mut entries = headers(store)?;
    fill(store, &mut entries)?;
    let (approved, named_queries) = named_inputs(store)?;
    Ok(OwnerFile {
        authz: authz.clone(),
        entries,
        approved,
        named_queries,
    })
}

/// The approved query hashes and the declared queries by protocol hash.
pub type NamedInputs = (
    Vec<cz_model::Hash>,
    Vec<(cz_model::Hash, crate::NamedQuery)>,
);

/// What the named-query gate reads from `store`: the hashes the owner approved and the queries
/// the current installed protocols declare, by protocol hash (m3-named-queries D2).
///
/// # Errors
///
/// A store failure.
pub fn named_inputs(store: &OwnerStore) -> Result<NamedInputs, QueryError> {
    let installed = cz_protocol::Installed::load(store)?;
    let declared = installed
        .protocols
        .iter()
        .filter(|p| p.record.is_some() && !installed.is_retired(&p.compiled.hash))
        .flat_map(|p| {
            p.compiled
                .queries
                .iter()
                .map(|q| (p.compiled.hash.clone(), q.query.clone()))
        })
        .collect();
    let approved = cz_protocol::approved_queries(store)?
        .into_iter()
        .map(|(_, _, hash)| hash)
        .collect();
    Ok((approved, declared))
}

/// The store-backed `viewSet store p t as_at`: headers of every record, then content and graphs
/// of the selected ones only. Polls `guard` once per record.
///
/// # Errors
///
/// A store failure; `Ok(Err(Overrun))` when the watchdog stops the build.
pub fn view(
    store: &OwnerStore,
    authz: &State,
    p: &Principal,
    t: Time,
    as_at: Time,
    guard: &Guard<'_>,
) -> Result<Result<GranteeView, Overrun>, QueryError> {
    let mut selected = Vec::new();
    for e in headers(store)? {
        if guard.check().is_err() {
            return Ok(Err(Overrun));
        }
        if present_at(&e, as_at) && can_see(authz, p, &e, t) {
            selected.push(e);
        }
    }
    fill(store, &mut selected)?;
    Ok(Ok(GranteeView::of_selected(selected)))
}

/// `respond` over an owner store under the default watchdog ([`crate::respond`]).
///
/// # Errors
///
/// A store failure, or [`QueryError::Internal`] when the watchdog fires.
pub fn respond(
    store: &OwnerStore,
    authz: &State,
    p: &Principal,
    r: &Req,
    t: Time,
) -> Result<Response, QueryError> {
    let w = Watchdog::new(
        crate::default_clock(),
        cz_core::watchdog::operator_log(),
        watchdog_limit(r),
    );
    respond_under(store, authz, p, r, t, &w)
}

/// `respond` over an owner store: validate, gate, then evaluate over the store-backed view.
///
/// # Errors
///
/// A store failure, or [`QueryError::Internal`] when the watchdog fires.
pub fn respond_under(
    store: &OwnerStore,
    authz: &State,
    p: &Principal,
    r: &Req,
    t: Time,
    watchdog: &Watchdog<'_>,
) -> Result<Response, QueryError> {
    if let Err(e) = request::validate(r, t) {
        return Ok(Response::Error { e });
    }
    let (approved, declared) = match r {
        Req::Named { .. } => named_inputs(store)?,
        _ => (Vec::new(), Vec::new()),
    };
    let named = match request::gate_named(&approved, &declared, p, r) {
        Err(e) => return Ok(Response::Error { e }),
        Ok(n) => n,
    };
    let as_at = request::as_at_of(r, t);
    let out = watchdog.run("respond", |guard| {
        let v = match view(store, authz, p, t, as_at, guard) {
            Err(e) => return Ok(Err(e)),
            Ok(v) => v?,
        };
        records::eval(&v, named.as_ref(), r, guard).map(Ok)
    });
    match out {
        Err(incident) => Err(InternalError::from(incident).into()),
        Ok(r) => r,
    }
}

/// A subscription fed from an owner store: each [`StoreSubscription::poll`] streams the records
/// admitted and the revocations recorded since the last poll, in node-time order (a revocation
/// before an admission at the same node time), into the [`Subscription`].
#[derive(Debug, Clone)]
pub struct StoreSubscription {
    sub: Subscription,
    /// Record ids already streamed (or never deliverable: added at or before `t0`).
    seen: BTreeSet<Hash>,
    /// Revocations already streamed, or recorded before the subscription opened.
    revocations: BTreeSet<(Hash, Time)>,
}

impl StoreSubscription {
    /// Opens a subscription at node time `t0` over the authorization state `authz` at opening.
    pub fn open(
        authz: &State,
        principal: Principal,
        t0: Time,
        filter: QFilter,
    ) -> StoreSubscription {
        StoreSubscription {
            sub: Subscription::open(authz, principal, t0, filter),
            seen: BTreeSet::new(),
            revocations: authz.revoked.iter().cloned().collect(),
        }
    }

    /// Whether the subscription has ended.
    pub fn is_ended(&self) -> bool {
        self.sub.is_ended()
    }

    /// The events since the last poll: admissions in `store` not streamed yet and revocations in
    /// `authz` (the current state) not streamed yet.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub fn poll(&mut self, store: &OwnerStore, authz: &State) -> Result<Vec<Out>, QueryError> {
        if self.sub.is_ended() {
            return Ok(Vec::new());
        }
        let t0 = self.sub.t0();
        let mut admitted: Vec<Entry> = Vec::new();
        for e in headers(store)? {
            if self.seen.contains(&e.record.id) {
                continue;
            }
            if e.record.added_at <= t0 {
                self.seen.insert(e.record.id.clone());
            } else {
                admitted.push(e);
            }
        }
        fill(store, &mut admitted)?;
        let mut revoked: Vec<(Hash, Time)> = authz
            .revoked
            .iter()
            .filter(|r| !self.revocations.contains(*r))
            .cloned()
            .collect();
        revoked.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
        revoked.dedup();
        // (node time, 0 for a revocation | 1 for an admission, position)
        let mut order: Vec<(Time, u8, usize)> = revoked
            .iter()
            .enumerate()
            .map(|(i, r)| (r.1, 0, i))
            .chain(
                admitted
                    .iter()
                    .enumerate()
                    .map(|(i, e)| (e.record.added_at, 1, i)),
            )
            .collect();
        order.sort_by(|a, b| {
            let ka = (a.0, a.1, key(a, &revoked, &admitted));
            let kb = (b.0, b.1, key(b, &revoked, &admitted));
            ka.cmp(&kb)
        });
        let mut out = Vec::new();
        for (_, kind, i) in order {
            let ev = if kind == 0 {
                let Some((gid, tr)) = revoked.get(i) else {
                    continue;
                };
                self.revocations.insert((gid.clone(), *tr));
                Ev::Revoke {
                    gid: gid.clone(),
                    tr: *tr,
                }
            } else {
                let Some(e) = admitted.get(i) else {
                    continue;
                };
                self.seen.insert(e.record.id.clone());
                Ev::Admit { e: e.clone() }
            };
            if let Some(o) = self.sub.push(&ev) {
                out.push(o);
            }
            if self.sub.is_ended() {
                break;
            }
        }
        Ok(out)
    }
}

/// The tiebreak of a stream position: the record id or the revoked grant id.
fn key<'a>(x: &(Time, u8, usize), revoked: &'a [(Hash, Time)], admitted: &'a [Entry]) -> &'a str {
    if x.1 == 0 {
        revoked.get(x.2).map_or("", |r| r.0.as_str())
    } else {
        admitted.get(x.2).map_or("", |e| e.record.id.as_str())
    }
}

/// The principal a caller acts as: the owner without a grant, the grantee of `grant` when the
/// authorization state holds it; `None` for a grant id it does not hold.
pub fn principal_of(authz: &State, grant: Option<&str>) -> Option<Principal> {
    match grant {
        None => Some(Principal::Owner),
        Some(id) => authz
            .grants
            .iter()
            .find(|g| g.id == id)
            .map(|g| Principal::Grantee { g: g.clone() }),
    }
}

/// The records API's `query` (JSON in, JCS out, [`crate::api`]): the request decoded, answered
/// over the store for the owner (`grant` `None`) or the grantee of `grant` at node time `t`. An
/// unknown grant answers `{"error":"NoAuthority"}`.
///
/// # Errors
///
/// A store failure, or [`QueryError::Internal`] when the watchdog fires.
pub fn query_json(
    store: &OwnerStore,
    authz: &State,
    grant: Option<&str>,
    request: &str,
    t: Time,
) -> Result<String, QueryError> {
    let r = match crate::api::decode_query(request) {
        Err(e) => Response::Error { e },
        Ok(q) => answer(store, authz, grant, &Req::Query { q }, t)?,
    };
    Ok(crate::api::response_string(&r))
}

/// The records API's `read` of record `id` (its CID), as [`query_json`].
///
/// # Errors
///
/// As [`query_json`].
pub fn read_json(
    store: &OwnerStore,
    authz: &State,
    grant: Option<&str>,
    id: &str,
    t: Time,
) -> Result<String, QueryError> {
    let r = answer(store, authz, grant, &Req::Read { id: id.to_string() }, t)?;
    Ok(crate::api::response_string(&r))
}

fn answer(
    store: &OwnerStore,
    authz: &State,
    grant: Option<&str>,
    r: &Req,
    t: Time,
) -> Result<Response, QueryError> {
    match principal_of(authz, grant) {
        None => Ok(Response::Error {
            e: cz_model::query::Err::NoAuthority,
        }),
        Some(p) => respond(store, authz, &p, r, t),
    }
}
