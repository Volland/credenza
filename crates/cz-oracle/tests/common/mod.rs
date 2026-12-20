//! Shared by the differential and metamorphic suites.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)
#![allow(dead_code)] // each suite uses part of it

use cz_model::{CaseBody, Grant, Message, State};
use cz_oracle::generate::Gen;
use cz_oracle::runner::{Oracle, RunReport};

pub fn oracle() -> Oracle {
    Oracle::from_repo().expect("oracle (run `cd lean && lake build cz-oracle`)")
}

/// Cases per focused suite: `ORACLE_FOCUSED`, default 5,000.
pub fn focused() -> usize {
    cz_oracle::env_count("ORACLE_FOCUSED", 5_000)
}

/// Run `n` generated cases through `make` and both implementations; fail on any disagreement.
pub fn run(n: usize, make: &dyn Fn(CaseBody) -> Vec<CaseBody>) -> RunReport {
    let o = oracle();
    let r = o
        .run_generated(&Gen::from_env(), n, make)
        .expect("oracle run");
    eprintln!("{}", r.summary());
    assert!(r.ok(), "{}", r.summary());
    assert!(r.cases >= n.min(1), "no cases ran");
    r
}

pub fn decide_like(b: &CaseBody) -> bool {
    matches!(b, CaseBody::Decide { .. } | CaseBody::Route { .. })
}

/// The grant the message references, if it is in the state.
pub fn message_grant<'a>(s: &'a State, m: &Message) -> Option<&'a Grant> {
    let gid = m.grant.as_deref()?;
    s.grants.iter().find(|g| g.id == gid)
}

/// The state of a generated authorization case (the authorization generator makes no `accept` case).
pub fn st(b: &CaseBody) -> &State {
    cz_oracle::mutators::state_of(b).expect("authorization case")
}

pub fn st_mut(b: &mut CaseBody) -> &mut State {
    cz_oracle::mutators::state_mut(b).expect("authorization case")
}
