//! Task 5.3: `import_cs` refines `Credenza.Sync.importCS`: the recorded `sync-import` cases of the
//! Lean corpus agree on the refusal, the statements added, the cursor and the last time, and each
//! refusal leaves the side unchanged and the merge is idempotent.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_model::sync::{ChangeSet, ImportOut, Side};
use cz_sync::{SyncRefusal, import_cs, import_cs_state, merge, merge_all, revoke_delegation};
use serde_json::Value;

fn cases() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lean/oracle/cases/sync/sync.jsonl"
    );
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|c| c["kind"] == "sync-import")
        .collect()
}

fn read<T: serde::de::DeserializeOwned>(v: &Value) -> T {
    serde_json::from_value(v.clone()).unwrap()
}

#[test]
fn import_agrees_with_the_lean_corpus() {
    let cs = cases();
    assert!(cs.len() >= 8, "one case per refusal rule at least");
    let mut refusals = std::collections::BTreeSet::new();
    for c in &cs {
        let id = c["id"].as_str().unwrap();
        let sd: Side = read(&c["side"]);
        let change: ChangeSet = read(&c["changeSet"]);
        let at = c["at"].as_u64().unwrap();
        let want: ImportOut = read(&c["expect"]["import"]);
        match (import_cs(&sd, &change, at), want) {
            (
                Ok(got),
                ImportOut::Ok {
                    added,
                    cursor_in,
                    last,
                    ..
                },
            ) => {
                assert_eq!(got.cursor_in, cursor_in, "{id}: cursor");
                assert_eq!(got.last, last, "{id}: last");
                assert_eq!(got.stmts[sd.stmts.len()..], added[..], "{id}: added");
            }
            (Err(e), ImportOut::Refused { rule, cursor_in }) => {
                assert_eq!(e.rule(), rule, "{id}: rule");
                assert_eq!(sd.cursor_in, cursor_in, "{id}: cursor after a refusal");
                assert_eq!(import_cs_state(&sd, &change, at), sd, "{id}: unchanged");
                refusals.insert(rule);
            }
            (got, want) => panic!("{id}: {got:?} against {want:?}"),
        }
    }
    // The other two rules arise in traces (a closed gate, a gap after a drop); see the next test.
    assert_eq!(
        refusals.len(),
        6,
        "refusal rules in the single-import cases: {refusals:?}"
    );
}

#[test]
fn import_gate_and_cursor_gap_refuse() {
    let c = cases()
        .into_iter()
        .find(|c| c["expect"]["import"]["t"] == "ok")
        .unwrap();
    let sd: Side = read(&c["side"]);
    let change: ChangeSet = read(&c["changeSet"]);
    let at = c["at"].as_u64().unwrap();
    assert!(import_cs(&sd, &change, at).is_ok());
    // The receiver recorded the revocation at or before `at`: the gate is closed, before any other check.
    let revoked = revoke_delegation(&sd, at);
    assert_eq!(
        import_cs(&revoked, &change, at),
        Err(SyncRefusal::DelegationRevoked)
    );
    assert_eq!(import_cs_state(&revoked, &change, at), revoked);
    // A change set starting after the cursor leaves a gap.
    let gap = ChangeSet {
        since: sd.cursor_in + 1,
        ..change
    };
    assert_eq!(import_cs(&sd, &gap, at), Err(SyncRefusal::CursorGap));
    assert_eq!(import_cs_state(&sd, &gap, at), sd);
}

#[test]
fn import_rule_ids_are_the_lean_ones() {
    let rules = [
        (SyncRefusal::DelegationRevoked, "sync/delegation-revoked"),
        (SyncRefusal::UnknownPeer, "sync/unknown-peer"),
        (SyncRefusal::UntrustedSigner, "sync/untrusted-signer"),
        (SyncRefusal::BundleSignature, "sync/bundle-signature"),
        (SyncRefusal::CursorGap, "sync/cursor-gap"),
        (SyncRefusal::OwnerCustody, "sync/owner-custody"),
        (SyncRefusal::ForbiddenPart, "sync/forbidden-part"),
        (SyncRefusal::IngestCheck, "sync/ingest-check"),
    ];
    for (r, id) in rules {
        assert_eq!(r.rule(), id);
    }
}

#[test]
fn import_merge_is_idempotent_and_overlap_is_accepted() {
    for c in cases() {
        let sd: Side = read(&c["side"]);
        let change: ChangeSet = read(&c["changeSet"]);
        let at = c["at"].as_u64().unwrap();
        let Ok(once) = import_cs(&sd, &change, at) else {
            continue;
        };
        let twice = import_cs(&once, &change, at).unwrap();
        assert_eq!(twice.stmts, once.stmts, "{}: no statement twice", c["id"]);
        assert_eq!(twice.cursor_in, once.cursor_in);
        assert_eq!(
            merge_all(&sd, at, &[change.clone(), change.clone()]),
            merge(&merge(&sd, &change, at), &change, at)
        );
    }
}
