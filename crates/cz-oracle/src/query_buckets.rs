//! Coverage buckets of the record-queries kinds (`lean/oracle/kinds.toml`, m1-records-api task
//! 4.1): what a case and its agreed result fall into, as the registry's comments define them.

use cz_authz::chain::resolve;
use cz_model::query::{
    Entry, Err, Ev, Out, Principal, QFilter, QState, Response, Wire, WireCursor,
};
use cz_model::{Grant, State, Time};
use std::collections::BTreeSet;

/// Every constructor of a filter, at any depth.
pub fn filter_ctors(f: &QFilter, out: &mut BTreeSet<&'static str>) {
    match f {
        QFilter::Any => {
            out.insert("any");
        }
        QFilter::ProtocolIs { .. } => {
            out.insert("protocolIs");
        }
        QFilter::PathUnder { .. } => {
            out.insert("pathUnder");
        }
        QFilter::AuthorIn { .. } => {
            out.insert("authorIn");
        }
        QFilter::RecipientIn { .. } => {
            out.insert("recipientIn");
        }
        QFilter::AttrEq { .. } => {
            out.insert("attrEq");
        }
        QFilter::Not { f } => {
            out.insert("not");
            filter_ctors(f, out);
        }
        QFilter::And { a, b } => {
            out.insert("and");
            filter_ctors(a, out);
            filter_ctors(b, out);
        }
        QFilter::Or { a, b } => {
            out.insert("or");
            filter_ctors(a, out);
            filter_ctors(b, out);
        }
    }
}

fn principal(p: &Principal) -> String {
    match p {
        Principal::Owner => "principal:owner".into(),
        Principal::Grantee { .. } => "principal:grantee".into(),
    }
}

fn request_kind(w: &Wire) -> String {
    match w {
        Wire::Query { .. } => "request:query".into(),
        Wire::Read { .. } => "request:read".into(),
        Wire::Named { .. } => "request:named".into(),
    }
}

fn err_name(e: &Err) -> &'static str {
    match e {
        Err::NotFound => "notFound",
        Err::InvalidQuery { .. } => "invalidQuery",
        Err::BudgetExceeded { .. } => "budgetExceeded",
        Err::UnknownQuery => "unknownQuery",
        Err::NoAuthority => "noAuthority",
    }
}

/// The node times a request may sit on: every entry's `addedAt` and `retractedAt`.
fn tx_bounds(entries: &[Entry]) -> BTreeSet<Time> {
    entries
        .iter()
        .flat_map(|e| std::iter::once(e.record.added_at).chain(e.retracted_at))
        .collect()
}

/// The valid times a request may sit on: every entry's `validFrom` and `validUntil`.
fn valid_bounds(entries: &[Entry]) -> BTreeSet<u64> {
    entries
        .iter()
        .flat_map(|e| e.valid_from.into_iter().chain(e.valid_until))
        .collect()
}

/// The revocation buckets of a grantee's chain at `at`.
fn revocation(authz: &State, g: &Grant, at: Time, out: &mut Vec<String>) {
    let chain: Vec<&Grant> = resolve(authz, &g.id).unwrap_or_default();
    let revoked_at = |id: &str| -> Vec<Time> {
        authz
            .revoked
            .iter()
            .filter(|(r, _)| r == id)
            .map(|(_, t)| *t)
            .collect()
    };
    let mut any = false;
    let mut before = false;
    let n = chain.len();
    for (i, l) in chain.iter().enumerate() {
        let ts = revoked_at(&l.id);
        any |= !ts.is_empty();
        if ts.iter().any(|t| *t <= at) {
            before = true;
            if i == 0 {
                out.push("revocation:leaf".into());
            } else if i + 1 == n {
                out.push("revocation:root".into());
            } else {
                out.push("revocation:middle".into());
            }
        }
    }
    out.push(
        if !any {
            "revocation:none"
        } else if before {
            "revocation:before"
        } else {
            "revocation:after"
        }
        .into(),
    );
}

/// Buckets of a `query-view` case.
pub fn view(state: &QState, p: &Principal, w: &Wire, at: Time, r: &Response) -> Vec<String> {
    let mut out = vec![principal(p), request_kind(w)];
    if let Wire::Query { q } = w {
        let mut ctors = BTreeSet::new();
        filter_ctors(&q.filter, &mut ctors);
        out.extend(ctors.iter().map(|c| format!("filter:{c}")));
        out.push(
            match q.as_of {
                None => "asOf:none",
                Some(v) if valid_bounds(&state.entries).contains(&v) => "asOf:on-bound",
                Some(_) => "asOf:off-bound",
            }
            .into(),
        );
        out.push(
            match q.as_at {
                None => "asAt:none",
                Some(a) if a > at => "asAt:future",
                Some(a) if tx_bounds(&state.entries).contains(&a) => "asAt:on-bound",
                Some(_) => "asAt:off-bound",
            }
            .into(),
        );
        out.push(
            match &q.cursor {
                None => "cursor:none",
                Some(WireCursor::Key(_)) => "cursor:key",
                Some(WireCursor::Invalid { .. }) => "cursor:invalid",
            }
            .into(),
        );
    }
    match r {
        Response::Page { p } => {
            out.push("response:page".into());
            out.push(
                if p.next.is_some() {
                    "next:key"
                } else {
                    "next:none"
                }
                .into(),
            );
        }
        Response::Row { .. } => out.push("response:row".into()),
        Response::Bindings { .. } => out.push("response:bindings".into()),
        Response::Error { e } => out.push(format!("response:error:{}", err_name(e))),
    }
    if state.entries.iter().any(|e| e.retracted_at.is_some()) {
        out.push("retracted:present".into());
    }
    if let Principal::Grantee { g } = p {
        revocation(&state.authz, g, at, &mut out);
        out.push(format!("history:{}", g.scope.history));
        if !g.scope.history
            && state
                .entries
                .iter()
                .any(|e| e.record.added_at < g.scope.window.start)
        {
            out.push("clipped:yes".into());
        }
    }
    out
}

/// The subjects and objects of an entry's graph.
fn iris(e: &Entry) -> BTreeSet<&str> {
    e.graph
        .iter()
        .flat_map(|(s, _, o)| [s.as_str(), o.as_str()])
        .collect()
}

/// Buckets of a `query-noninterference` case: what `stateB` adds outside the view.
pub fn noninterference(
    a: &QState,
    b: &QState,
    p: &Principal,
    w: &Wire,
    at: Time,
    r: &Response,
) -> Vec<String> {
    let mut out = vec![principal(p), request_kind(w)];
    match r {
        Response::Page { p } => {
            out.push("response:page".into());
            if p.next.is_some() {
                out.push("next:key".into());
            }
        }
        Response::Row { .. } => out.push("response:row".into()),
        Response::Bindings { .. } => out.push("response:bindings".into()),
        Response::Error { .. } => out.push("response:error".into()),
    }
    if let Wire::Query { q } = w
        && matches!(q.cursor, Some(WireCursor::Key(_)))
    {
        out.push("cursor:key".into());
    }
    let old: BTreeSet<&str> = a.entries.iter().map(|e| e.record.id.as_str()).collect();
    let added: Vec<&Entry> = b
        .entries
        .iter()
        .filter(|e| !old.contains(e.record.id.as_str()))
        .collect();
    let as_at = match w.decode() {
        Ok(r) => cz_query::request::as_at_of(&r, at),
        Err(_) => at,
    };
    let view: Vec<Entry> = crate::runner::view_entries(a, p, at, as_at);
    let view_iris: BTreeSet<&str> = view.iter().flat_map(iris).collect();
    for e in &added {
        match p {
            Principal::Grantee { g } => {
                if e.record.protocol != g.scope.protocol {
                    out.push("extra:protocol".into());
                } else if !e.record.path.starts_with(&g.scope.path) {
                    out.push("extra:path".into());
                }
                if !g.scope.history && e.record.added_at < g.scope.window.start {
                    out.push("extra:before-start".into());
                }
            }
            Principal::Owner => {
                if !a
                    .entries
                    .iter()
                    .any(|x| x.record.protocol == e.record.protocol)
                {
                    out.push("extra:protocol".into());
                }
            }
        }
        if iris(e).iter().any(|i| view_iris.contains(i)) {
            out.push("extra:graph".into());
        }
    }
    let old_grants: BTreeSet<&str> = a.authz.grants.iter().map(|g| g.id.as_str()).collect();
    if b.authz
        .grants
        .iter()
        .any(|g| !old_grants.contains(g.id.as_str()))
    {
        out.push("extra:grant".into());
    }
    out.sort();
    out.dedup();
    out
}

/// Buckets of a `query-subscribe` case: each admission classified as the model judges it, each
/// revocation, and whether the output ends.
pub fn subscribe(
    state: &QState,
    g: &Grant,
    t0: Time,
    f: &QFilter,
    evs: &[Ev],
    outs: &[Out],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut ctors = BTreeSet::new();
    filter_ctors(f, &mut ctors);
    out.extend(ctors.iter().map(|c| format!("filter:{c}")));
    let chain = cz_query::subscribe::chain_ids(&state.authz, g);
    let mut authz = state.authz.clone();
    let mut sent: BTreeSet<&str> = BTreeSet::new();
    for ev in evs {
        match ev {
            Ev::Admit { e } => {
                let why = if t0 >= e.record.added_at {
                    "admit:before-t0"
                } else if !cz_authz::visible(&authz, g, &e.record, e.record.added_at) {
                    "admit:invisible"
                } else if !cz_query::filter::matches(e, f) {
                    "admit:filtered"
                } else if !sent.insert(e.record.id.as_str()) {
                    "admit:duplicate"
                } else {
                    "admit:delivered"
                };
                out.push(why.into());
            }
            Ev::Revoke { gid, tr } => {
                if chain.contains(gid) {
                    out.push("revoke:chain".into());
                    break;
                }
                out.push("revoke:other".into());
                authz.revoked.push((gid.clone(), *tr));
            }
        }
    }
    out.push(
        if matches!(outs.last(), Some(Out::Ended { .. })) {
            "out:ended"
        } else {
            "out:open"
        }
        .into(),
    );
    out.sort();
    out.dedup();
    out
}

/// Buckets of a `query-named` case (`kinds.toml`): the gate's verdict, the limit reached, whether
/// an invisible entry reuses an IRI of the view, and where the case's budget sits against the cost.
pub fn named(
    a: &QState,
    b: Option<&QState>,
    p: &Principal,
    call: (&str, &str, &[(String, String)]),
    at: Time,
    r: &Response,
) -> Vec<String> {
    use cz_model::query::Limit;
    let (proto, qid, args) = call;
    let mut out = vec![principal(p)];
    out.push(
        match r {
            Response::Error {
                e: Err::UnknownQuery,
            } => "gate:unknown",
            Response::Error {
                e: Err::NoAuthority,
            } => "gate:no-authority",
            Response::Error {
                e: Err::InvalidQuery { field },
            } if field == "args" => "gate:invalid-args",
            _ => "gate:ok",
        }
        .into(),
    );
    out.push(
        match r {
            Response::Error {
                e: Err::BudgetExceeded { l: Limit::Rows },
            } => "limit:rows",
            Response::Error {
                e: Err::BudgetExceeded { l: Limit::Steps },
            } => "limit:steps",
            Response::Error {
                e: Err::BudgetExceeded { l: Limit::Bindings },
            } => "limit:bindings",
            _ => "limit:none",
        }
        .into(),
    );
    let view: Vec<Entry> = crate::runner::view_entries(a, p, at, at);
    let view_iris: BTreeSet<&str> = view.iter().flat_map(iris).collect();
    let view_ids: BTreeSet<&str> = view.iter().map(|e| e.record.id.as_str()).collect();
    let shared = a
        .entries
        .iter()
        .chain(b.iter().flat_map(|s| s.entries.iter()))
        .filter(|e| !view_ids.contains(e.record.id.as_str()))
        .any(|e| iris(e).iter().any(|i| view_iris.contains(i)));
    out.push(
        if shared {
            "dataset:shared-iri"
        } else {
            "dataset:disjoint"
        }
        .into(),
    );
    if let Some((_, q)) = a
        .named_queries
        .iter()
        .find(|(h, q)| h == proto && q.hash == qid)
    {
        let dataset: Vec<(String, String, String)> =
            view.iter().flat_map(|e| e.graph.iter().cloned()).collect();
        let mut open = q.clone();
        open.budget = cz_model::query::Budget {
            rows: u64::MAX,
            steps: u64::MAX,
            bindings: u64::MAX,
        };
        let (cost, rows) = cz_query::named::run_named(&dataset, &open, args);
        let rows = rows.map_or(0, |r| r.len() as u64);
        for (budget, cost) in [(q.budget.steps, cost), (q.budget.rows, rows)] {
            if cost == 0 || budget == u64::MAX {
                continue;
            }
            if budget + 1 == cost {
                out.push("budget:below".into());
            } else if budget == cost {
                out.push("budget:at".into());
            } else if budget == cost + 1 {
                out.push("budget:above".into());
            }
        }
    }
    out
}
