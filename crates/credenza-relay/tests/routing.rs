//! Custody routing implements route (m2-relay-relationships task 5.9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{NOW, hosted};
use credenza_relay::quota::Arrival;
use credenza_relay::router::{Held, InMemoryTenant, route};
use cz_ingest::IngestOutcome;
use cz_model::{CaseBody, CaseResult, Host, Witness};
use cz_oracle::generate::Gen;
use cz_oracle::runner::Oracle;
use cz_store::NodeTime;
use cz_store::tiramemsu::Value;

fn objects(store: &cz_store::OwnerStore, s: &str, p: &str) -> Vec<String> {
    let view = store.db().now();
    let (Some(s), Some(p)) = (
        view.encode(&Value::iri(s)).unwrap(),
        view.encode(&Value::iri(p)).unwrap(),
    ) else {
        return Vec::new();
    };
    view.triples(Some(s), Some(p), None)
        .unwrap()
        .into_iter()
        .map(|t| match view.decode(t.o).unwrap() {
            Value::Str(x) | Value::Iri(x) => x,
            v => format!("{v:?}"),
        })
        .collect()
}

// @tg: verifies:: [[openspec:relay-host#Custody routing implements route#Owner-custody message]]
#[test]
fn routing_owner_custody_is_held_as_receipt_only() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let inner = b"opaque inner TSP message sealed to the owner";
    let envelope = [b"outer:".as_slice(), inner.as_slice()].concat();
    let out = h
        .relay
        .hold_for_owner(
            &Arrival {
                receiver: &h.owner,
                sender: &h.sender,
                envelope: &envelope,
                at: NodeTime(NOW + 1_000),
            },
            inner,
        )
        .unwrap();
    let Held::ReceiptOnly { receipt } = out else {
        panic!("{out:?}")
    };
    let t = h.relay.tenant(&h.owner).unwrap();
    assert_eq!(
        objects(t.store(), &receipt, cz_ingest::vocab::OUTCOME),
        ["held"],
        "a receiptOnly owner-custody message is held in the mailbox"
    );
    // the opaque message is held for the owner: the receipt's blob is the inner bytes
    assert_eq!(
        t.store().read_data(&receipt).unwrap().as_deref(),
        Some(inner.as_slice())
    );
}

// @tg: verifies:: [[openspec:relay-host#Custody routing implements route#Node-custody message admitted]]
#[test]
fn routing_node_custody_is_projected_under_its_witness() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let out = h
        .relay
        .receive(
            &h.owner,
            h.sender_message("thread", r#"{"hello":1}"#),
            NodeTime(NOW + 1_000),
        )
        .unwrap();
    let IngestOutcome::Admitted { record, witness } = out else {
        panic!("{out:?}")
    };
    assert!(
        matches!(witness, Witness::ProtocolAction { .. }),
        "{witness:?}"
    );
    let t = h.relay.tenant(&h.owner).unwrap();
    let iri = cz_store::vocab::record_iri(&record);
    let under = objects(t.store(), &iri, cz_ingest::vocab::ADMITTED_UNDER);
    let jcs = String::from_utf8(
        cz_crypto::jcs::canonicalize_value(&serde_json::to_value(&witness).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(under, [jcs], "admittedUnder names w");
    assert_eq!(
        t.store().read_data(&iri).unwrap().as_deref(),
        Some(br#"{"hello":1}"#.as_slice()),
        "the record is written"
    );
}

/// Cases for the differential: `ORACLE_ROUTE_CASES`, default 3,000.
fn cases() -> usize {
    cz_oracle::env_count("ORACLE_ROUTE_CASES", 3_000)
}

// @tg: verifies:: [[openspec:relay-host#Custody routing implements route#Differential with the model]]
#[test]
fn routing_lean_oracle_differential_with_the_model() {
    let mut oracle = Oracle::from_repo().expect("oracle (run `cd lean && lake build cz-oracle`)");
    oracle.keep_rust = true;
    // every generated route and decide case, replayed as `route relay`
    let make = |b: CaseBody| -> Vec<CaseBody> {
        match b {
            CaseBody::Route {
                state,
                policy,
                message,
                ..
            }
            | CaseBody::Decide {
                state,
                policy,
                message,
            } => vec![CaseBody::Route {
                host: Host::Relay,
                state,
                policy,
                message,
            }],
            _ => Vec::new(),
        }
    };
    let report = oracle
        .run_generated(&Gen::from_env(), cases(), &make)
        .expect("oracle run");
    eprintln!("{}", report.summary());
    assert!(
        report.ok(),
        "Rust model and Lean disagree: {}",
        report.summary()
    );
    // the hand-written route corpus too
    let corpus =
        std::fs::read_to_string(cz_oracle::oracle_dir().join("cases/authorization-model.jsonl"))
            .unwrap();
    let lines: Vec<String> = corpus
        .lines()
        .filter(|l| l.contains(r#""kind":"route""#))
        .map(str::to_string)
        .collect();
    assert!(!lines.is_empty());
    let hand = oracle.run_lines(&lines).expect("corpus run");
    assert!(hand.ok(), "{}", hand.summary());
    let mut compared = 0usize;
    for (id, decoded) in report.rust.iter().chain(hand.rust.iter()) {
        let Some((case, CaseResult::Outcome { outcome })) = decoded else {
            continue;
        };
        let CaseBody::Route {
            host: Host::Relay,
            state,
            policy,
            message,
        } = &case.body
        else {
            continue;
        };
        let t = InMemoryTenant {
            state: state.clone(),
            policy: policy.clone(),
        };
        assert_eq!(
            &route(&t, message),
            outcome,
            "case {id}: the relay router differs from the model"
        );
        compared += 1;
    }
    assert!(compared >= cases().min(1), "only {compared} cases compared");
    eprintln!("relay router: {compared} route cases equal the model's (Lean-checked)");
}
