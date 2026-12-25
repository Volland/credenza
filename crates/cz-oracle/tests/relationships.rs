//! The relationship kinds, generated (m2-relay-relationships task 6.1): `relationship-step`,
//! `relationship-trace` and `relationship-admission` cases from the generators of design
//! "Capability model", run through `cz-relationship` and the Lean model (`Credenza.Relationship`);
//! every result must agree (JCS) and every registered bucket of the three kinds must be filled.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)

mod common;

use common::oracle;
use cz_model::CaseBody;
use cz_oracle::buckets::{empty_buckets, load_kinds};
use cz_oracle::generate::Gen;
use cz_oracle::rel_gen::duplicated;
use cz_oracle::runner::RunReport;
use cz_oracle::{env_count, oracle_dir};
use std::collections::BTreeSet;

/// Cases per relationship kind: `ORACLE_RELATIONSHIP_CASES`, default 6,000.
fn cases() -> usize {
    env_count("ORACLE_RELATIONSHIP_CASES", 6_000)
}

fn run(generator: &Gen, n: usize, make: &dyn Fn(CaseBody) -> Vec<CaseBody>) -> RunReport {
    let r = oracle()
        .run_generated(generator, n, make)
        .expect("oracle run");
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

/// Single steps over every mode, both hosts, `authOk` and `vpOk` every way, approvals by owner and
/// node over every state, and node times on both sides of `declinedAt + cooldown`.
// @tg: verifies:: [[openspec:relationships#Relationship state is a closed machine per peer#Differential single steps]]
// @tg: verifies:: [[openspec:relationships#Control messages must be authenticated#Differential authentication]]
// @tg: verifies:: [[openspec:relationships#Inbound requests follow the acceptance mode#Differential acceptance modes]]
// @tg: verifies:: [[openspec:relationships#VP-gated acceptance requires a verified presentation#Differential VP gate]]
// @tg: verifies:: [[openspec:relationships#Pending requests are approved or declined#Differential approvals]]
// @tg: verifies:: [[openspec:relationships#Declined peers wait out a cooldown#Differential cooldown]]
#[test]
fn relationship_step_agrees() {
    let g = Gen::relationship_step(Gen::env_seed());
    let r = run(&g, cases(), &|b| vec![b]);
    assert_filled(&r, "relationship-step");
}

/// Traces over four peers and two nested pairwise VIDs, each also replayed with every event
/// delivered twice.
// @tg: verifies:: [[openspec:relationships#An event moves only its own peer#Differential locality]]
// @tg: verifies:: [[openspec:relationships#Outbound requests complete only on the peer's accept#Differential outbound handshake]]
// @tg: verifies:: [[openspec:relationships#Cancel ends a relationship immediately#Differential cancel]]
// @tg: verifies:: [[openspec:relationships#Blocked VIDs never reach accepted#Differential blocking]]
// @tg: verifies:: [[openspec:relationships#Duplicate control messages are idempotent#Differential duplicates]]
// @tg: verifies:: [[openspec:relationships#Nested relationships require an accepted outer relationship#Differential nesting]]
// @tg: verifies:: [[openspec:relationships#Every relationship event is recorded at node time#Differential receipts]]
#[test]
fn relationship_trace_agrees() {
    let g = Gen::relationship_trace(Gen::env_seed());
    let r = run(&g, cases(), &|b| vec![b.clone(), duplicated(b)]);
    assert_filled(&r, "relationship-trace");
}

/// `decide` over `withRelationships state book` for generated books and senders.
// @tg: verifies:: [[openspec:relationships#Accepted peers are exactly the admission relationships#Differential admission over books]]
#[test]
fn relationship_admission_agrees() {
    let g = Gen::relationship_admission(Gen::env_seed());
    let r = run(&g, cases(), &|b| vec![b]);
    assert_filled(&r, "relationship-admission");
}
