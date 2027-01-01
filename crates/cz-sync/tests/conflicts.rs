//! Task 5.4: `resolve` and `conflicts` refine the Lean model: the recorded `sync-import` and
//! `sync-trace` cases agree on the resolved partition, the conflicts with their bundle evidence and
//! `contentReadable`, and the owner's value wins.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_model::sync::{ImportOut, Merged, Obs, Op, Origin, Part, Side, Stmt};
use cz_sync::{conflicts, content_readable, import_cs, partition, resolve};
use serde_json::Value;

fn corpus() -> Vec<Value> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lean/oracle/cases/sync/sync.jsonl"
    );
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn read<T: serde::de::DeserializeOwned>(v: &Value) -> T {
    serde_json::from_value(v.clone()).unwrap()
}

fn part_of(sd: &Side) -> Vec<Merged> {
    partition(sd).into_iter().cloned().collect()
}

#[test]
fn conflicts_agree_with_the_lean_import_cases() {
    // The recorded single imports leave no conflict; conflicting traces replay in task 5.6.
    let mut n = 0;
    for c in corpus().iter().filter(|c| c["kind"] == "sync-import") {
        let id = c["id"].as_str().unwrap();
        let sd: Side = read(&c["side"]);
        let want: ImportOut = read(&c["expect"]["import"]);
        let ImportOut::Ok {
            conflicts: wc,
            resolved: wr,
            ..
        } = want
        else {
            continue;
        };
        let got = import_cs(&sd, &read(&c["changeSet"]), c["at"].as_u64().unwrap()).unwrap();
        let ms = part_of(&got);
        assert_eq!(resolve(&ms), wr, "{id}: resolved");
        assert_eq!(conflicts(&ms), wc, "{id}: conflicts");
        n += 1;
    }
    assert!(n >= 3, "{n} ok cases");
}

#[test]
fn conflicts_agree_with_logged_erasures() {
    // The observed `readable` list covers every graph of the world, so the final state of each
    // trace pins `content_readable` for both sides once the steps have replayed (task 5.6 replays
    // them); here the recorded sides are checked for the facts that need no steps.
    for c in corpus().iter().filter(|c| c["kind"] == "sync-trace") {
        let id = c["id"].as_str().unwrap();
        let o: Side = read(&c["owner"]);
        let _: Vec<Obs> = read(&c["expect"]["observations"]);
        for sd in [o, read(&c["relay"])] {
            for e in &sd.erasure_log {
                assert!(
                    !content_readable(&sd, &e.graph),
                    "{id}: a logged erasure hides its graph"
                );
            }
        }
    }
}

fn w(sid: &str, origin: Origin, tx: u64, val: Option<&str>, bundle: &str) -> Merged {
    Merged {
        stmt: Stmt {
            sid: sid.into(),
            graph: "g".into(),
            part: Part::NodeRecord,
            op: val.map_or(Op::Retract { key: "k".into() }, |v| Op::Assert {
                key: "k".into(),
                val: v.into(),
            }),
            origin,
            origin_tx: tx,
            valid: (None, None),
        },
        local_tx: tx,
        bundle: bundle.into(),
    }
}

#[test]
fn conflicts_owner_wins_and_the_evidence_names_both_bundles() {
    let ms = [
        w("n", Origin::Node, 20, Some("node"), "bn"),
        w("o", Origin::Owner, 10, Some("owner"), "bo"),
    ];
    let r = resolve(&ms);
    assert_eq!(r.len(), 1);
    assert_eq!(
        r[0].value.as_deref(),
        Some("owner"),
        "the owner's value wins although the node's is newer"
    );
    let cs = conflicts(&ms);
    assert_eq!(cs.len(), 1);
    let c = &cs[0];
    assert_eq!(
        (
            c.owner_bundle.as_str(),
            c.owner_tx,
            c.node_bundle.as_str(),
            c.node_tx
        ),
        ("bo", 10, "bn", 20)
    );
    assert_eq!(
        (c.owner_value.as_deref(), c.node_value.as_deref()),
        (Some("owner"), Some("node"))
    );
}

#[test]
fn conflicts_none_when_values_agree_or_one_side_wrote() {
    assert!(
        conflicts(&[
            w("n", Origin::Node, 20, Some("x"), "bn"),
            w("o", Origin::Owner, 10, Some("x"), "bo")
        ])
        .is_empty()
    );
    assert!(conflicts(&[w("n", Origin::Node, 20, Some("x"), "bn")]).is_empty());
    // A retraction against a value is a conflict: the owner's absent value is kept and listed.
    let ms = [
        w("n", Origin::Node, 20, Some("x"), "bn"),
        w("o", Origin::Owner, 10, None, "bo"),
    ];
    assert_eq!(conflicts(&ms).len(), 1);
    assert_eq!(resolve(&ms)[0].value, None);
}

#[test]
fn conflicts_a_shredded_graph_resolves_and_conflicts_to_nothing() {
    let mut ms = vec![
        w("n", Origin::Node, 20, Some("node"), "bn"),
        w("o", Origin::Owner, 10, Some("owner"), "bo"),
    ];
    let mut s = w("s", Origin::Owner, 30, None, "bs");
    s.stmt.op = Op::Shred;
    ms.push(s);
    assert!(resolve(&ms).is_empty());
    assert!(conflicts(&ms).is_empty());
}
