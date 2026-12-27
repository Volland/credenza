//! The mailbox kind, generated (m2-mailbox task 6.1): `mailbox-trace` cases from the generators of
//! design "Capability model", run through `cz-mailbox` and the Lean model (`Credenza.Mailbox`);
//! every reply and the final box must agree (JCS) and every registered bucket must be filled.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)

mod common;

use common::oracle;
use cz_oracle::buckets::{empty_buckets, load_kinds};
use cz_oracle::generate::Gen;
use cz_oracle::mb_gen::replayed;
use cz_oracle::{env_count, oracle_dir};
use std::collections::BTreeSet;

/// Cases: `ORACLE_MAILBOX_CASES`, default 6,000.
fn cases() -> usize {
    env_count("ORACLE_MAILBOX_CASES", 6_000)
}

/// Generated traces, each also replayed with every arrival delivered twice.
// @tg: verifies:: [[openspec:mailbox#The mailbox sequence is the transaction number#Differential sequence]]
// @tg: verifies:: [[openspec:mailbox#Every accepted arrival has exactly one entry#Differential no loss]]
// @tg: verifies:: [[openspec:mailbox#Duplicate arrivals are idempotent#Differential duplicates]]
// @tg: verifies:: [[openspec:mailbox#Order is FIFO per sender only#Differential order]]
// @tg: verifies:: [[openspec:mailbox#Pull returns visible entries after the cursor#Differential pull]]
// @tg: verifies:: [[openspec:mailbox#Paging from the last sequence loses nothing#Differential paging]]
// @tg: verifies:: [[openspec:mailbox#Ack keeps the receipt and applies retention#Differential ack]]
// @tg: verifies:: [[openspec:mailbox#Ack up to a cursor covers only what the acker may ack#Differential bounded ack]]
// @tg: verifies:: [[openspec:mailbox#Leases are exclusive and expire at node time#Differential leases]]
// @tg: verifies:: [[openspec:mailbox#Leases end when their grant is revoked#Differential leases under revocation]]
// @tg: verifies:: [[openspec:mailbox#Requests time out at their deadline#Differential timeouts]]
// @tg: verifies:: [[openspec:mailbox#Late and unmatched replies are refused#Differential late replies]]
// @tg: verifies:: [[openspec:mailbox#Refused arrivals get a receipt but no entry#Differential refusals]]
// @tg: verifies:: [[openspec:mailbox#Subscriptions end when their grant is revoked#Differential revocation]]
// @tg: verifies:: [[openspec:mailbox#Owner-custody entries stay opaque on the relay#Differential opacity]]
// @tg: verifies:: [[openspec:mailbox#Unfetched owner-custody payloads expire on the relay#Differential unfetched expiry]]
#[test]
fn mailbox_trace_agrees() {
    let g = Gen::mailbox_trace(Gen::env_seed());
    let n = cases();
    let r = oracle()
        .run_generated(&g, n, &|b| vec![b.clone(), replayed(b)])
        .expect("oracle run");
    eprintln!("{}", r.summary());
    for (kind, m) in &r.seen {
        eprintln!("{kind}: {m:?}");
    }
    assert!(r.ok(), "{}", r.summary());
    assert!(r.cases >= n.min(1), "no cases ran");
    let kinds = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    let only: BTreeSet<String> = ["mailbox-trace".to_string()].into();
    let empty = empty_buckets(&kinds, &r.seen, &only);
    assert!(empty.is_empty(), "empty coverage buckets: {empty:?}");
}
