//! The sync kinds, generated (m3-sync task 5.6): `sync-export`, `sync-import` and `sync-trace`
//! cases from the generators of design "Oracle", run through `cz-sync` and the Lean model
//! (`Credenza.Sync`); every result must agree (JCS) and every registered bucket must be filled.
//! The recorded corpus `lean/oracle/cases/sync` runs in `corpus_all_pass`.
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
use cz_oracle::{env_count, oracle_dir};
use std::collections::BTreeSet;

/// Cases per kind: `ORACLE_SYNC_CASES`, default 3,000.
fn cases() -> usize {
    env_count("ORACLE_SYNC_CASES", 3_000)
}

fn agree(kind: &str, g: &Gen) {
    let n = cases();
    let r = oracle()
        .run_generated(g, n, &|b| vec![b.clone()])
        .expect("oracle run");
    eprintln!("{}", r.summary());
    for (k, m) in &r.seen {
        eprintln!("{k}: {m:?}");
    }
    assert!(r.ok(), "{}", r.summary());
    assert!(r.cases >= n.min(1), "no cases ran");
    let kinds = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    let only: BTreeSet<String> = [kind.to_string()].into();
    let empty = empty_buckets(&kinds, &r.seen, &only);
    assert!(empty.is_empty(), "empty coverage buckets: {empty:?}");
}

// @tg: verifies:: [[openspec:owner-sync#Owner-custody content never reaches the relay#Differential partition safety]]
// @tg: verifies:: [[openspec:owner-sync#Owner export to the relay is exact#Differential exact export]]
// @tg: verifies:: [[openspec:owner-sync#Relay exports only node records and receipts#Differential relay export parts]]
#[test]
fn sync_export_agrees() {
    agree("sync-export", &Gen::sync_export(Gen::env_seed()));
}

// @tg: verifies:: [[openspec:owner-sync#Change sets travel only between owner and node VIDs over TSP#Differential peer binding]]
// @tg: verifies:: [[openspec:owner-sync#Import trusts exactly the peer's key#Differential trust policy]]
// @tg: verifies:: [[openspec:owner-sync#Sync cursors advance only on committed merge#Differential cursor discipline]]
// @tg: verifies:: [[openspec:owner-sync#Sync replays are idempotent#Differential idempotence]]
// @tg: verifies:: [[openspec:owner-sync#Merge preserves valid time and origin#Differential provenance]]
// @tg: verifies:: [[openspec:owner-sync#Merged statements pass the ingest checks#Differential merge re-check]]
#[test]
fn sync_import_agrees() {
    agree("sync-import", &Gen::sync_import(Gen::env_seed()));
}

// @tg: verifies:: [[openspec:owner-sync#Conflicts arise only on node-custody records#Differential conflict scope]]
// @tg: verifies:: [[openspec:owner-sync#Owner origin takes precedence in conflicts#Differential owner precedence]]
// @tg: verifies:: [[openspec:owner-sync#Owner and relay converge#Differential convergence]]
// @tg: verifies:: [[openspec:owner-sync#Erasure propagates through sync#Differential erasure propagation]]
// @tg: verifies:: [[openspec:owner-sync#Revoked node delegation stops sync#Differential revocation gate]]
// @tg: verifies:: [[openspec:owner-sync#The erasure log reaches the relay#Differential erasure log]]
#[test]
fn sync_trace_agrees() {
    agree("sync-trace", &Gen::sync_trace(Gen::env_seed()));
}
