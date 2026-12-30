//! The model-level records API against the recorded record-queries corpus
//! (`lean/oracle/cases/query/`, results from the Lean model): `respond` and `subscribe` over the
//! owner file give each case's expected result.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::disallowed_types
)]

use cz_model::query::{Out, Response};
use cz_model::{Case, CaseBody, CaseResult};
use cz_query::GRANT_REVOKED;

const VIEW: &str = include_str!("../../../lean/oracle/cases/query/query-view.jsonl");
const NONINTERFERENCE: &str =
    include_str!("../../../lean/oracle/cases/query/query-noninterference.jsonl");
#[cfg(not(target_family = "wasm"))]
const NAMED: &str = include_str!("../../../lean/oracle/cases/query/named-smoke.jsonl");
const SUBSCRIBE: &str = include_str!("../../../lean/oracle/cases/query/query-subscribe.jsonl");

fn cases(text: &str) -> Vec<(Case, CaseResult)> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let c: Case = serde_json::from_str(l).unwrap();
            let want: CaseResult = serde_json::from_value(c.expect.clone().unwrap()).unwrap();
            (c, want)
        })
        .collect()
}

fn respond(c: &Case) -> Response {
    let CaseBody::QueryView {
        state,
        principal,
        request,
        at,
    } = &c.body
    else {
        panic!("{}", c.id)
    };
    match request.decode() {
        Err(e) => Response::Error { e },
        Ok(r) => cz_query::respond(state, principal, &r, *at).unwrap(),
    }
}

/// Every recorded `query-view` case: pages (with key cursors, `total`, `next`), reads and
/// errors as the Lean model answers them.
#[test]
fn paging_matches_recorded_corpus() {
    let all = cases(VIEW);
    assert!(all.len() >= 40);
    let mut pages = 0;
    for (c, want) in &all {
        let got = CaseResult::Response {
            response: respond(c),
        };
        assert_eq!(&got, want, "{}", c.id);
        if matches!(
            got,
            CaseResult::Response {
                response: Response::Page { .. }
            }
        ) {
            pages += 1;
        }
    }
    assert!(pages > 10);
}

/// The recorded `NotFound` answers serialize to the same bytes, whatever made the record
/// unreadable.
#[test]
fn read_notfound_matches_recorded_corpus() {
    let mut seen = std::collections::BTreeSet::new();
    for (c, _) in cases(VIEW).iter().chain(cases(NONINTERFERENCE).iter()) {
        let responses: Vec<Response> = match &c.body {
            CaseBody::QueryView { .. } => vec![respond(c)],
            CaseBody::QueryNoninterference {
                state_a,
                state_b,
                principal,
                request,
                at,
            } => [state_a, state_b]
                .iter()
                .map(|s| match request.decode() {
                    Err(e) => Response::Error { e },
                    Ok(r) => cz_query::respond(s, principal, &r, *at).unwrap(),
                })
                .collect(),
            _ => vec![],
        };
        for r in responses {
            if matches!(
                r,
                Response::Error {
                    e: cz_model::query::Err::NotFound
                }
            ) {
                seen.insert(cz_query::api::response_string(&r));
            }
        }
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        [r#"{"error":"NotFound"}"#]
    );
}

/// Every recorded `query-subscribe` trace: the delivered events, ending with
/// `ended { reason: "grant-revoked" }` where a chain link is revoked.
#[test]
fn subscribe_matches_recorded_corpus() {
    let all = cases(SUBSCRIBE);
    assert!(!all.is_empty());
    let mut ended = 0;
    for (c, want) in &all {
        let CaseBody::QuerySubscribe {
            state,
            grant,
            t0,
            filter,
            events,
        } = &c.body
        else {
            panic!("{}", c.id)
        };
        let outs = cz_query::subscribe(&state.authz, grant, *t0, filter, events);
        if let Some(Out::Ended { reason }) = outs.last() {
            assert_eq!(reason, GRANT_REVOKED);
            ended += 1;
        }
        assert_eq!(&CaseResult::Outs { outs }, want, "{}", c.id);
    }
    assert!(ended >= 1);
}

/// Every recorded `query-named` case: the gate, the budgets and the restricted dataset give the
/// Lean model's result, alone or over two states with equal datasets.
// @tg: verifies:: [[openspec:record-queries#Named queries see only the grantee view]]
// @tg: verifies:: [[openspec:record-queries#Named queries see only the grantee view#Differential restricted dataset]]
#[cfg(not(target_family = "wasm"))] // cz-oracle is native-only
#[test]
fn named_matches_recorded_corpus() {
    let all = cases(NAMED);
    assert!(all.len() >= 30, "{} cases", all.len());
    for (c, want) in &all {
        assert_eq!(&cz_oracle::runner::rust_result(c), want, "{}", c.id);
    }
}

/// Budgets at cost − 1, cost and cost + 1 on steps and rows, over every recorded named case and
/// its paired state: Rust and the Lean model agree on each.
// @tg: verifies:: [[openspec:record-queries#Query budgets are deterministic]]
// @tg: verifies:: [[openspec:record-queries#Query budgets are deterministic#Differential budgets]]
#[cfg(not(target_family = "wasm"))] // cz-oracle is native-only
#[test]
fn named_budgets_agree_lean_oracle() {
    use cz_model::query::Budget;
    let mut lines = Vec::new();
    let mut bodies = Vec::new();
    for (c, _) in cases(NAMED) {
        let CaseBody::QueryNamed {
            state,
            state_b,
            principal,
            protocol,
            query_id,
            args,
            at,
        } = &c.body
        else {
            panic!("{}", c.id)
        };
        let Some((_, q)) = state
            .named_queries
            .iter()
            .find(|(h, q)| h == protocol && &q.hash == query_id)
        else {
            continue;
        };
        let dataset: Vec<(String, String, String)> =
            cz_oracle::runner::view_entries(state, principal, *at, *at)
                .iter()
                .flat_map(|e| e.graph.iter().cloned())
                .collect();
        let mut open = q.clone();
        open.budget = Budget {
            rows: u64::MAX,
            steps: u64::MAX,
            bindings: u64::MAX,
        };
        let (steps, rows) = cz_query::named::run_named(&dataset, &open, args);
        let rows = rows.map_or(0, |r| r.len() as u64);
        for (on_steps, cost) in [(true, steps), (false, rows)] {
            for cost in [cost.saturating_sub(1), cost, cost + 1] {
                let set = |s: &cz_model::query::QState| {
                    let mut s = s.clone();
                    for (_, nq) in &mut s.named_queries {
                        if nq.hash == *query_id {
                            if on_steps {
                                nq.budget.steps = cost;
                            } else {
                                nq.budget.rows = cost;
                            }
                        }
                    }
                    s
                };
                bodies.push(CaseBody::QueryNamed {
                    state: set(state),
                    state_b: state_b.as_ref().map(set),
                    principal: principal.clone(),
                    protocol: protocol.clone(),
                    query_id: query_id.clone(),
                    args: args.clone(),
                    at: *at,
                });
            }
        }
    }
    assert!(bodies.len() >= 100, "{} variants", bodies.len());
    for (i, b) in bodies.iter().enumerate() {
        lines.push(cz_oracle::runner::case_line(&format!("cz-query/named/{i}"), b).unwrap());
    }
    let lean = cz_oracle::lean::LeanRunner::locate().expect("set CZ_ORACLE_LEAN");
    let out = lean.run(&lines).unwrap();
    assert_eq!(out.len(), lines.len());
    for (i, (l, b)) in out.iter().zip(&bodies).enumerate() {
        let c = Case {
            id: format!("cz-query/named/{i}"),
            expect: None,
            body: b.clone(),
        };
        let rust = serde_json::to_value(cz_oracle::runner::rust_result(&c)).unwrap();
        assert_eq!(l["result"], rust, "variant {i}");
    }
}
