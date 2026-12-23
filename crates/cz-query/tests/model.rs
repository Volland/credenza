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
