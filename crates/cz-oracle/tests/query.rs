//! The record-queries kinds, generated (m1-records-api task 6.1): `query-view`,
//! `query-noninterference` and `query-subscribe` cases from the generators of design "Capability
//! model", run through `cz-query` and the Lean model (`Credenza.Query`); every result must agree
//! (JCS) and every registered bucket of the three kinds must be filled.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)

mod common;

use common::oracle;
use cz_model::query::Response;
use cz_model::{CaseBody, CaseResult};
use cz_oracle::buckets::{empty_buckets, load_kinds};
use cz_oracle::generate::Gen;
use cz_oracle::query_gen::paging_trace;
use cz_oracle::runner::RunReport;
use cz_oracle::{env_count, oracle_dir};
use std::collections::BTreeSet;

/// Cases per record-queries kind: `ORACLE_QUERY_CASES`, default 3,000.
fn cases() -> usize {
    env_count("ORACLE_QUERY_CASES", 3_000)
}

fn run(generator: &Gen, n: usize, make: &dyn Fn(CaseBody) -> Vec<CaseBody>) -> RunReport {
    let mut o = oracle();
    o.keep_rust = true;
    let r = o.run_generated(generator, n, make).expect("oracle run");
    eprintln!("{}", r.summary());
    for (kind, m) in &r.seen {
        eprintln!("{kind}: {m:?}");
    }
    assert!(r.ok(), "{}", r.summary());
    assert!(r.cases >= n.min(1), "no cases ran");
    r
}

fn assert_filled(r: &RunReport, kind: &str) {
    let kinds = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    let only: BTreeSet<String> = [kind.to_string()].into();
    let empty = empty_buckets(&kinds, &r.seen, &only);
    assert!(empty.is_empty(), "empty coverage buckets: {empty:?}");
}

/// Generated `query-view` cases, a fifth of them expanded into paging traces (each page resuming
/// from the previous page's `next`, with admissions between pages): Rust and Lean agree on every
/// response and every `query-view` bucket is filled.
// @tg: verifies:: [[openspec:record-queries#Query results are visible to the caller#Differential soundness]]
// @tg: verifies:: [[openspec:record-queries#Every visible match is returned#Differential completeness]]
// @tg: verifies:: [[openspec:record-queries#Owner queries see every present record#Differential owner view]]
// @tg: verifies:: [[openspec:record-queries#Read hides existence#Differential not-found shape]]
// @tg: verifies:: [[openspec:record-queries#Pagination is stable under appends#Differential pagination under appends]]
// @tg: verifies:: [[openspec:record-queries#Valid time selects with asOf#Differential valid-time filter]]
// @tg: verifies:: [[openspec:record-queries#Transaction-time travel never revives access#Differential transaction-time travel]]
// @tg: verifies:: [[openspec:record-queries#Grant start clips query results#Differential clipping]]
// @tg: verifies:: [[openspec:record-queries#Revocation ends query access#Differential revocation]]
// @tg: verifies:: [[openspec:record-queries#Invalid requests are rejected before evaluation#Differential request validation]]
#[test]
fn query_view_agrees() {
    let g = Gen::query_view(Gen::env_seed());
    let n = std::sync::atomic::AtomicUsize::new(0);
    let r = run(&g, cases(), &|b| {
        if n.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .is_multiple_of(5)
        {
            paging_trace(b)
        } else {
            vec![b]
        }
    });
    assert_filled(&r, "query-view");
}

/// Generated `query-noninterference` cases: both implementations agree, and every Rust result has
/// equal views and equal responses (the additions lie outside the view by construction).
// @tg: verifies:: [[openspec:record-queries#Responses depend only on the grantee view#Differential noninterference]]
#[test]
fn query_noninterference_agrees() {
    let g = Gen::query_noninterference(Gen::env_seed());
    let r = run(&g, cases(), &|b| vec![b]);
    let mut checked = 0usize;
    for (id, res) in &r.rust {
        let Some((
            _,
            CaseResult::Responses {
                response_a,
                response_b,
                equal,
                view_equal,
            },
        )) = res
        else {
            continue;
        };
        assert!(view_equal, "{id}: the additions entered the view");
        assert!(equal, "{id}: {response_a:?} != {response_b:?}");
        checked += 1;
    }
    assert!(checked >= cases().min(1));
    assert_filled(&r, "query-noninterference");
}

/// Generated `query-subscribe` traces: both implementations agree on the outputs and every
/// `query-subscribe` bucket is filled.
// @tg: verifies:: [[openspec:record-queries#Subscriptions deliver exactly the visible admissions#Differential subscription]]
#[test]
fn query_subscribe_agrees() {
    let g = Gen::query_subscribe(Gen::env_seed());
    let r = run(&g, cases(), &|b| vec![b]);
    assert_filled(&r, "query-subscribe");
}

/// A paging trace follows `next`: every page but the last has a `next`, and the pages hold each
/// row once, in key order (admissions between pages come after every key already paged).
#[test]
fn paging_trace_follows_next() {
    let g = Gen::query_view(Gen::env_seed());
    let mut traces = 0usize;
    for i in 0..1_000u64 {
        let pages = paging_trace(g.case(i).unwrap());
        if pages.len() < 3 {
            continue;
        }
        traces += 1;
        let results: Vec<Response> = pages
            .iter()
            .map(|b| {
                match cz_oracle::runner::rust_result(&cz_model::Case {
                    id: String::new(),
                    expect: None,
                    body: b.clone(),
                }) {
                    CaseResult::Response { response } => response,
                    other => panic!("{other:?}"),
                }
            })
            .collect();
        let mut keys = Vec::new();
        for (k, r) in results.iter().enumerate() {
            let Response::Page { p } = r else {
                panic!("trace {i} page {k}: {r:?}")
            };
            if k + 1 < results.len() {
                assert!(p.next.is_some(), "trace {i} page {k}");
            }
            keys.extend(
                p.rows
                    .iter()
                    .map(|e| (e.record.added_at, e.record.id.clone())),
            );
        }
        let mut sorted = keys.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(keys, sorted, "trace {i}: rows repeated or out of order");
    }
    assert!(traces >= 10, "only {traces} multi-page traces");
}
