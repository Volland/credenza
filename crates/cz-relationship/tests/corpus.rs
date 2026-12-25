//! The hand-written relationships corpus (`lean/oracle/cases/relationships`, m2-relay-relationships
//! task 4.1) through the Rust machine: every case's result must be its `expect`, the result the
//! spec and the transition table require. `cz-oracle` runs the same cases against the Lean model.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

use cz_model::relationship::{Actor, Book, Event};
use cz_model::{Message, Policy, State, Time};
use cz_relationship::machine::{accepted, run, step, with_relationships};
use serde_json::{Value, json};

fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lean/oracle/cases/relationships")
}

fn field<T: serde::de::DeserializeOwned>(c: &Value, k: &str) -> T {
    serde_json::from_value(c[k].clone()).unwrap_or_else(|e| panic!("{k}: {e}"))
}

fn result_of(c: &Value) -> Value {
    match c["kind"].as_str() {
        Some("relationship-step") => {
            let (b, r) = step(
                &field::<Book>(c, "book"),
                field::<Actor>(c, "host"),
                field::<Time>(c, "now"),
                &field::<Event>(c, "event"),
            );
            json!({"book": b, "receipt": r})
        }
        Some("relationship-trace") => {
            let es: Vec<(Time, Event)> = field(c, "events");
            let (b, rs) = run(&field::<Book>(c, "book"), field::<Actor>(c, "host"), &es);
            json!({"book": b, "receipts": rs, "accepted": accepted(&b)})
        }
        Some("relationship-admission") => {
            let s = with_relationships(&field::<State>(c, "state"), &field::<Book>(c, "book"));
            let d = cz_authz::decide(
                &s,
                &field::<Policy>(c, "policy"),
                &field::<Message>(c, "message"),
            );
            json!({"decision": d})
        }
        k => panic!("unexpected kind {k:?}"),
    }
}

// @tg: verifies:: [[openspec:relationships#Relationship state is a closed machine per peer#Only listed transitions change state]]
#[test]
fn rust_machine_gives_every_expected_result() {
    let mut files: Vec<PathBuf> = std::fs::read_dir(corpus_dir())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    let mut n = 0;
    let mut failed = Vec::new();
    for f in &files {
        for line in std::fs::read_to_string(f)
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
        {
            let c: Value = serde_json::from_str(line).unwrap();
            n += 1;
            let got = result_of(&c);
            if got != c["expect"] {
                failed.push(format!("{}: expected {}, got {got}", c["id"], c["expect"]));
            }
        }
    }
    assert!(n >= 62, "{n} cases");
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}
