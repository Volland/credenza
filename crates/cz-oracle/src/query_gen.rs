//! Generators of the record-queries kinds (m1-records-api design "Capability model / Oracle",
//! task 6.1), deterministic in `(seed, index)` like the authorization generators:
//!
//! - `query-view`: states of 0–40 entries over 1–3 protocols, one or two grant chains of depth
//!   0–3 (the authorization generator's chains) with revocations and windows, filters of depth up
//!   to 4, `asOf`/`asAt` drawn on, and one either side of, every entry's interval bounds, evaluation
//!   times at window edges and revocation times, limits 1–7 (and the bounds 0, 1000, 1001), key
//!   and tampered cursors, reads of present and missing ids, named requests.
//! - `query-noninterference`: a `query-view` case plus 1–20 additions outside the view (another
//!   protocol, paths outside the grant, records before the grant start, invisible graphs reusing
//!   IRIs of visible ones, grants for other grantees); an addition that would enter the view is
//!   dropped, so the two views are equal by construction.
//! - `query-subscribe`: traces of up to 12 admissions (re-admissions included) and revocations
//!   (of chain links and of other grants) under one link of a chain.
//! - [`paging_trace`]: a `query-view` case expanded into the pages of a query, following `next`,
//!   with up to 10 admissions appended between pages.

use crate::generate::{OWNER, build_chain, chain_spec, time_near};
use cz_model::query::{
    Entry, Ev, Key, Principal, QFilter, QState, Response, Wire, WireCursor, WireRequest,
};
use cz_model::{CaseBody, Grant, GrantKind, Record, State, Time};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::strategy::BoxedStrategy;

const VIDS: [&str; 4] = [OWNER, "did:a", "did:b", "did:c"];
const ATTRS: [(&str, &str); 3] = [("k", "x"), ("k", "y"), ("j", "x")];
const PROTOS: [&str; 3] = ["P0", "P1", "P2"];

fn st(x: &str) -> String {
    x.to_string()
}

fn paths() -> Vec<Vec<String>> {
    vec![
        vec![st("a")],
        vec![st("a"), st("b")],
        vec![st("a"), st("b"), st("c")],
        vec![st("d")],
    ]
}

fn prefixes() -> Vec<Vec<String>> {
    vec![vec![st("a")], vec![st("a"), st("b")], vec![st("d")], vec![]]
}

/// The raw choices of one entry.
#[derive(Debug, Clone)]
struct EntrySpec {
    protocol: u8,
    path: u8,
    author: u8,
    recipient: Option<u8>,
    added: u64,
    retract: Option<u64>,
    valid_from: Option<u64>,
    valid_len: Option<u64>,
    attrs: u8,
}

fn entry_spec() -> BoxedStrategy<EntrySpec> {
    (
        prop_oneof![6 => Just(0u8), 3 => Just(1u8), 1 => Just(2u8)],
        0u8..4,
        0u8..4,
        prop::option::weighted(0.3, 0u8..4),
        0u64..60,
        prop::option::weighted(0.2, 1u64..30),
        prop::option::weighted(0.4, 0u64..30),
        prop::option::weighted(0.4, 1u64..20),
        any::<u8>(),
    )
        .prop_map(
            |(protocol, path, author, recipient, added, retract, valid_from, valid_len, attrs)| {
                EntrySpec {
                    protocol,
                    path,
                    author,
                    recipient,
                    added,
                    retract,
                    valid_from,
                    valid_len,
                    attrs,
                }
            },
        )
        .boxed()
}

fn pick<T: Clone>(xs: &[T], i: usize) -> Option<T> {
    if xs.is_empty() {
        None
    } else {
        xs.get(i % xs.len()).cloned()
    }
}

fn entry_of(i: usize, s: &EntrySpec) -> Entry {
    let id = format!("r{i:02}");
    let valid_until = s.valid_len.map(|l| s.valid_from.unwrap_or(0) + l);
    Entry {
        record: Record {
            id: id.clone(),
            protocol: pick(&PROTOS, usize::from(s.protocol))
                .map(st)
                .unwrap_or_default(),
            path: pick(&paths(), usize::from(s.path)).unwrap_or_default(),
            author: pick(&VIDS, usize::from(s.author))
                .map(st)
                .unwrap_or_default(),
            recipient: s
                .recipient
                .and_then(|r| pick(&VIDS, usize::from(r)).map(st)),
            parent: None,
            added_at: s.added,
        },
        retracted_at: s.retract.map(|d| s.added + d),
        valid_from: s.valid_from,
        valid_until,
        attrs: ATTRS
            .iter()
            .enumerate()
            .filter(|(k, _)| s.attrs & (1 << k) != 0)
            .map(|(_, (a, b))| (st(a), st(b)))
            .collect(),
        graph: vec![(id, st("p"), format!("o{}", i % 3))],
    }
}

/// A filter of depth up to 4 over every constructor.
pub fn qfilter() -> BoxedStrategy<QFilter> {
    let leaf = prop_oneof![
        3 => Just(QFilter::Any),
        1 => prop::sample::select(PROTOS.to_vec()).prop_map(|h| QFilter::ProtocolIs { h: st(h) }),
        2 => prop::sample::select(prefixes()).prop_map(|p| QFilter::PathUnder { p }),
        1 => prop::collection::vec(prop::sample::select(VIDS.to_vec()), 0..3)
            .prop_map(|vs| QFilter::AuthorIn { vs: vs.into_iter().map(st).collect() }),
        1 => prop::collection::vec(prop::sample::select(VIDS.to_vec()), 0..3)
            .prop_map(|vs| QFilter::RecipientIn { vs: vs.into_iter().map(st).collect() }),
        2 => prop::sample::select(vec![("k", "x"), ("k", "y"), ("j", "x"), ("k", "z")])
            .prop_map(|(k, v)| QFilter::AttrEq { k: st(k), v: st(v) }),
    ];
    leaf.prop_recursive(4, 16, 2, |inner| {
        prop_oneof![
            inner.clone().prop_map(|f| QFilter::Not { f: Box::new(f) }),
            (inner.clone(), inner.clone()).prop_map(|(a, b)| QFilter::And {
                a: Box::new(a),
                b: Box::new(b)
            }),
            (inner.clone(), inner).prop_map(|(a, b)| QFilter::Or {
                a: Box::new(a),
                b: Box::new(b)
            }),
        ]
    })
    .boxed()
}

/// The raw choices of a world: entries, chains, revocations, facts.
#[derive(Debug, Clone)]
struct WorldSpec {
    entries: Vec<EntrySpec>,
    chains: Vec<crate::generate::ChainSpec>,
    read_all: bool,
    revocations: Vec<(Index, u64)>,
    facts: u8,
}

fn world_spec() -> BoxedStrategy<WorldSpec> {
    (
        prop_oneof![
            1 => prop::collection::vec(entry_spec(), 0..=3),
            4 => prop::collection::vec(entry_spec(), 4..=16),
            1 => prop::collection::vec(entry_spec(), 17..=40),
        ],
        prop::collection::vec(chain_spec(), 1..=2),
        prop::bool::weighted(0.85),
        prop::collection::vec((any::<Index>(), 0u64..90), 0..=3),
        any::<u8>(),
    )
        .prop_map(
            |(entries, chains, read_all, revocations, facts)| WorldSpec {
                entries,
                chains,
                read_all,
                revocations,
                facts,
            },
        )
        .boxed()
}

fn world_of(w: &WorldSpec) -> QState {
    let entries: Vec<Entry> = w
        .entries
        .iter()
        .enumerate()
        .map(|(i, s)| entry_of(i, s))
        .collect();
    let mut grants: Vec<Grant> = Vec::new();
    let mut next = 0usize;
    for c in &w.chains {
        build_chain(c, &mut next, &mut grants);
    }
    if w.read_all {
        for g in &mut grants {
            if !g.scope.actions.contains(&cz_model::Action::Read) {
                g.scope.actions.push(cz_model::Action::Read);
            }
        }
    }
    let revoked: Vec<(String, Time)> = w
        .revocations
        .iter()
        .filter_map(|(ix, t)| pick(&grants, ix.index(usize::MAX)).map(|g| (g.id, *t)))
        .collect();
    let facts: Vec<(String, String)> = [("kyc", "did:a"), ("kyc", "did:b"), ("ban", "did:c")]
        .iter()
        .enumerate()
        .filter(|(k, _)| w.facts & (1 << k) != 0)
        .map(|(_, (p, v))| (st(p), st(v)))
        .collect();
    QState {
        authz: State {
            owner: st(OWNER),
            protocols: Vec::new(),
            grants,
            revoked,
            records: Vec::new(),
            relationships: Vec::new(),
            facts,
            max_depth: 3,
        },
        entries,
        approved: PROTOS.iter().map(|p| st(p)).collect(),
        named_queries: Vec::new(),
    }
}

/// The raw choices of a request and its evaluation time.
#[derive(Debug, Clone)]
struct ReqSpec {
    kind: u8,
    owner: bool,
    grant: Index,
    at_bias: u8,
    at_raw: u64,
    filter: QFilter,
    as_of: (u8, Index, u64),
    as_at: (u8, Index, u64),
    limit: (u8, u64),
    cursor: (u8, Index, bool),
    read: (bool, Index),
}

fn req_spec() -> BoxedStrategy<ReqSpec> {
    (
        (
            prop_oneof![14 => Just(0u8), 5 => Just(1u8), 1 => Just(2u8)],
            prop::bool::weighted(0.15),
            any::<Index>(),
            any::<u8>(),
            0u64..90,
            qfilter(),
        ),
        (
            (0u8..5, any::<Index>(), 0u64..40),
            (0u8..6, any::<Index>(), 1u64..10),
            (any::<u8>(), 1u64..8),
            (0u8..10, any::<Index>(), any::<bool>()),
            (prop::bool::weighted(0.8), any::<Index>()),
        ),
    )
        .prop_map(
            |(
                (kind, owner, grant, at_bias, at_raw, filter),
                (as_of, as_at, limit, cursor, read),
            )| {
                ReqSpec {
                    kind,
                    owner,
                    grant,
                    at_bias,
                    at_raw,
                    filter,
                    as_of,
                    as_at,
                    limit,
                    cursor,
                    read,
                }
            },
        )
        .boxed()
}

/// A bound, or one either side of it.
fn near(bounds: &[u64], ix: &Index, side: u8, raw: u64) -> u64 {
    match pick(bounds, ix.index(usize::MAX)) {
        None => raw,
        Some(b) => match side % 3 {
            0 => b,
            1 => b.saturating_sub(1),
            _ => b + 1,
        },
    }
}

fn key_of(e: &Entry) -> Key {
    Key {
        added_at: e.record.added_at,
        id: e.record.id.clone(),
    }
}

/// The principal, request and evaluation time of a request spec over a state.
fn request_of(s: &QState, r: &ReqSpec) -> (Principal, Wire, Time) {
    let grant = pick(&s.authz.grants, r.grant.index(usize::MAX));
    let principal = match (&grant, r.owner) {
        (Some(g), false) => Principal::Grantee { g: g.clone() },
        _ => Principal::Owner,
    };
    // evaluation time: an edge of the grant's window, a revocation time, or raw
    let revocations: Vec<u64> = s.authz.revoked.iter().map(|(_, t)| *t).collect();
    let at = match (&grant, r.at_bias % 4) {
        (_, 0) if !revocations.is_empty() => near(&revocations, &r.grant, r.at_bias / 4, r.at_raw),
        (Some(g), 1 | 2) => time_near(&g.scope.window, r.at_bias / 4, r.at_raw),
        _ => r.at_raw,
    };
    let wire = match r.kind {
        1 => {
            let id = if r.read.0 {
                pick(&s.entries, r.read.1.index(usize::MAX)).map(|e| e.record.id)
            } else {
                None
            };
            Wire::Read {
                id: id.unwrap_or_else(|| st("rMissing")),
            }
        }
        2 => Wire::Named {
            proto: st("P0"),
            qid: st("q1"),
            args: vec![(st("x"), st("1"))],
        },
        _ => {
            let valid: Vec<u64> = s
                .entries
                .iter()
                .flat_map(|e| e.valid_from.into_iter().chain(e.valid_until))
                .collect();
            let tx: Vec<u64> = s
                .entries
                .iter()
                .flat_map(|e| std::iter::once(e.record.added_at).chain(e.retracted_at))
                .collect();
            let as_of = match r.as_of.0 {
                0 | 1 => None,
                2 => Some(r.as_of.2),
                n => Some(near(&valid, &r.as_of.1, n, r.as_of.2)),
            };
            let as_at = match r.as_at.0 {
                0 | 1 => None,
                2 => Some(at + r.as_at.2),
                n => Some(near(&tx, &r.as_at.1, n, at).min(at.max(1))),
            };
            let limit = match r.limit.0 % 40 {
                0 => 0,
                1 => 1001,
                2 => 1000,
                3..=6 => 8 + r.limit.1 * 5,
                _ => r.limit.1,
            };
            let cursor = match r.cursor.0 {
                0 => Some(WireCursor::Invalid {
                    invalid: st("not-a-cursor"),
                }),
                1..=3 => pick(&s.entries, r.cursor.1.index(usize::MAX)).map(|e| {
                    let mut k = key_of(&e);
                    if r.cursor.2 {
                        k.id.push('~');
                    }
                    WireCursor::Key(k)
                }),
                _ => None,
            };
            Wire::Query {
                q: WireRequest {
                    filter: r.filter.clone(),
                    as_of,
                    as_at,
                    limit,
                    cursor,
                },
            }
        }
    };
    (principal, wire, at)
}

/// `query-view` cases.
pub fn view_body() -> BoxedStrategy<CaseBody> {
    (world_spec(), req_spec())
        .prop_map(|(w, r)| {
            let state = world_of(&w);
            let (principal, request, at) = request_of(&state, &r);
            CaseBody::QueryView {
                state,
                principal,
                request,
                at,
            }
        })
        .boxed()
}

/// One addition outside the view.
#[derive(Debug, Clone)]
struct ExtraSpec {
    kind: u8,
    entry: EntrySpec,
    reuse: Index,
}

fn extra_spec() -> BoxedStrategy<ExtraSpec> {
    (0u8..5, entry_spec(), any::<Index>())
        .prop_map(|(kind, entry, reuse)| ExtraSpec { kind, entry, reuse })
        .boxed()
}

/// `query-noninterference` cases.
pub fn noninterference_body() -> BoxedStrategy<CaseBody> {
    (
        world_spec(),
        req_spec(),
        prop::collection::vec(extra_spec(), 1..=20),
        prop::bool::weighted(0.5),
        any::<Index>(),
    )
        .prop_map(|(w, r, extras, read_added, which)| {
            let state_a = world_of(&w);
            let (principal, request, at) = request_of(&state_a, &r);
            let as_at = match request.decode() {
                Ok(req) => cz_query::request::as_at_of(&req, at),
                Err(_) => at,
            };
            let view = crate::runner::view_entries(&state_a, &principal, at, as_at);
            let mut state_b = state_a.clone();
            let base = state_a.entries.len();
            for (n, x) in extras.iter().enumerate() {
                let mut e = entry_of(base + n, &x.entry);
                match (x.kind, &principal) {
                    (4, _) => {
                        let mut g: Grant = Grant {
                            id: format!("gx{n}"),
                            kind: GrantKind::Delegation,
                            issuer: st(OWNER),
                            grantee: st("did:z"),
                            scope: state_a
                                .authz
                                .grants
                                .first()
                                .map_or_else(default_scope, |g| g.scope.clone()),
                            parent: None,
                            proof_ok: true,
                        };
                        g.scope.history = true;
                        state_b.authz.grants.push(g);
                        continue;
                    }
                    (_, Principal::Owner) => {
                        // the owner sees every present entry: add one not present at asAt
                        e.record.added_at = as_at + 1 + x.entry.added % 5;
                        e.retracted_at = None;
                    }
                    (0, Principal::Grantee { .. }) => e.record.protocol = st("PX"),
                    (1, Principal::Grantee { .. }) => {
                        e.record.path = vec![st("z"), st("y")];
                    }
                    (2, Principal::Grantee { g }) => {
                        e.record.added_at =
                            g.scope.window.start.saturating_sub(1 + x.entry.added % 3);
                    }
                    _ => {
                        e.record.protocol = st("PX");
                        if let Some(v) = pick(&view, x.reuse.index(usize::MAX)) {
                            e.graph = vec![(v.record.id.clone(), st("p"), st("o0"))];
                        }
                    }
                }
                let inside = cz_query::filter::present_at(&e, as_at)
                    && cz_query::filter::can_see(&state_b.authz, &principal, &e, at);
                if !inside {
                    state_b.entries.push(e);
                }
            }
            // read the id of an invisible addition: invisible versus nonexistent
            let request = match (&request, read_added) {
                (Wire::Read { .. }, true) => {
                    let added: Vec<&Entry> = state_b.entries.iter().skip(base).collect();
                    match pick(&added, which.index(usize::MAX)) {
                        Some(e) => Wire::Read {
                            id: e.record.id.clone(),
                        },
                        None => request.clone(),
                    }
                }
                _ => request,
            };
            CaseBody::QueryNoninterference {
                state_a,
                state_b,
                principal,
                request,
                at,
            }
        })
        .boxed()
}

/// A read scope on all of `P0`, for an extra grant when the world has no grant to copy.
fn default_scope() -> cz_model::Scope {
    cz_model::Scope {
        protocol: st("P0"),
        path: Vec::new(),
        actions: vec![cz_model::Action::Read],
        window: cz_model::Window {
            start: 0,
            stop: None,
        },
        depth: 1,
        history: true,
        condition: cz_model::Cond::Always,
        filter: cz_model::Filter::Any,
    }
}

/// One event of a subscription trace.
#[derive(Debug, Clone)]
enum EvSpec {
    Admit(Index),
    Readmit(Index),
    RevokeChain(Index, u64),
    RevokeOther(u64),
}

fn ev_spec() -> BoxedStrategy<EvSpec> {
    prop_oneof![
        8 => any::<Index>().prop_map(EvSpec::Admit),
        1 => any::<Index>().prop_map(EvSpec::Readmit),
        1 => (any::<Index>(), 0u64..90).prop_map(|(i, t)| EvSpec::RevokeChain(i, t)),
        1 => (0u64..90).prop_map(EvSpec::RevokeOther),
    ]
    .boxed()
}

/// `query-subscribe` cases.
pub fn subscribe_body() -> BoxedStrategy<CaseBody> {
    (
        world_spec(),
        any::<Index>(),
        0u64..40,
        qfilter(),
        prop::collection::vec(ev_spec(), 0..=12),
    )
        .prop_map(|(w, gi, t0, filter, evs)| {
            let mut state = world_of(&w);
            // revocations come from the trace; those before it stay in the state
            let grant = pick(&state.authz.grants, gi.index(usize::MAX)).unwrap_or_else(|| Grant {
                id: st("g-none"),
                kind: GrantKind::Delegation,
                issuer: st(OWNER),
                grantee: st("did:a"),
                scope: default_scope(),
                parent: None,
                proof_ok: true,
            });
            let chain = cz_query::subscribe::chain_ids(&state.authz, &grant);
            state.authz.revoked.retain(|(_, t)| *t < t0);
            let pool = std::mem::take(&mut state.entries);
            let mut admitted: Vec<Entry> = Vec::new();
            let mut events = Vec::new();
            for ev in &evs {
                match ev {
                    EvSpec::Admit(i) => {
                        if let Some(e) = pick(&pool, i.index(usize::MAX)) {
                            admitted.push(e.clone());
                            events.push(Ev::Admit { e });
                        }
                    }
                    EvSpec::Readmit(i) => {
                        if let Some(e) = pick(&admitted, i.index(usize::MAX)) {
                            events.push(Ev::Admit { e });
                        }
                    }
                    EvSpec::RevokeChain(i, t) => {
                        if let Some(gid) = pick(&chain, i.index(usize::MAX)) {
                            events.push(Ev::Revoke { gid, tr: *t });
                        }
                    }
                    EvSpec::RevokeOther(t) => events.push(Ev::Revoke {
                        gid: st("g-other"),
                        tr: *t,
                    }),
                }
            }
            CaseBody::QuerySubscribe {
                state,
                grant,
                t0,
                filter,
                events,
            }
        })
        .boxed()
}

/// A `query-view` case with a query request expanded into the pages of that query: each page
/// resumes from the previous page's `next` (computed by the Rust side), and between pages up to
/// 10 entries in all are admitted at node times after every existing entry, the evaluation time
/// moving with them. Other cases are returned as they are.
pub fn paging_trace(body: CaseBody) -> Vec<CaseBody> {
    let CaseBody::QueryView {
        mut state,
        principal,
        request: Wire::Query { q },
        mut at,
    } = body.clone()
    else {
        return vec![body];
    };
    let mut q = q;
    q.cursor = None;
    q.limit = q.limit.clamp(1, 3);
    q.as_at = q.as_at.filter(|a| *a <= at);
    let mut out = Vec::new();
    let mut appended = 0usize;
    for step in 0..8usize {
        let case = CaseBody::QueryView {
            state: state.clone(),
            principal: principal.clone(),
            request: Wire::Query { q: q.clone() },
            at,
        };
        out.push(case.clone());
        let next = match crate::runner::rust_result(&cz_model::Case {
            id: String::new(),
            expect: None,
            body: case,
        }) {
            cz_model::CaseResult::Response {
                response: Response::Page { p },
            } => p.next,
            _ => None,
        };
        let Some(k) = next else { break };
        q.cursor = Some(WireCursor::Key(k));
        // admissions after every existing entry
        let top = state
            .entries
            .iter()
            .map(|e| e.record.added_at)
            .max()
            .unwrap_or(0);
        for j in 0..(step % 3) {
            if appended >= 10 {
                break;
            }
            let n = state.entries.len();
            let mut e = entry_of(
                n,
                &EntrySpec {
                    protocol: 0,
                    path: u8::try_from(j % 4).unwrap_or(0),
                    author: 0,
                    recipient: None,
                    added: top + 1 + u64::try_from(j).unwrap_or(0),
                    retract: None,
                    valid_from: None,
                    valid_len: None,
                    attrs: u8::try_from(step).unwrap_or(0),
                },
            );
            e.record.id = format!("r{n:02}a");
            at = at.max(e.record.added_at);
            if let Some(a) = q.as_at.as_mut() {
                *a = (*a).max(e.record.added_at);
            }
            state.entries.push(e);
            appended += 1;
        }
    }
    out
}
