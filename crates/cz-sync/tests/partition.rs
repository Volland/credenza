//! Task 5.1: the partition equals the Lean one, and the model types read and write the Lean JSON
//! of the recorded `owner-sync` corpus unchanged.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_model::Custody;
use cz_model::sync::{ChangeSet, ExportOut, ImportOut, Obs, Origin, Part, Side, Step};
use cz_sync::{GraphKind, allowed_from, in_relay_partition, part_of, partition, peer_origin};
use serde::de::DeserializeOwned;
use serde_json::Value;

const ORIGINS: [Origin; 2] = [Origin::Owner, Origin::Node];
const PARTS: [Part; 4] = [
    Part::System,
    Part::NodeRecord,
    Part::Receipt,
    Part::OwnerRecord,
];

#[test]
fn partition_part_of_follows_the_type_rule_and_registry() {
    assert_eq!(part_of(GraphKind::System), Part::System);
    assert_eq!(part_of(GraphKind::Receipt), Part::Receipt);
    assert_eq!(part_of(GraphKind::Record(Custody::Node)), Part::NodeRecord);
    assert_eq!(
        part_of(GraphKind::Record(Custody::Owner)),
        Part::OwnerRecord
    );
}

#[test]
fn partition_allowed_from_is_the_lean_table() {
    for p in PARTS {
        assert_eq!(
            allowed_from(Origin::Owner, p),
            p != Part::OwnerRecord,
            "owner, {p:?}"
        );
        assert_eq!(
            allowed_from(Origin::Node, p),
            matches!(p, Part::NodeRecord | Part::Receipt),
            "node, {p:?}"
        );
    }
}

#[test]
fn partition_only_owner_records_stay_off_the_relay() {
    let mut off = 0;
    for p in PARTS {
        let st = stmt(p);
        if !in_relay_partition(&st) {
            off += 1;
            assert_eq!(p, Part::OwnerRecord);
        }
    }
    assert_eq!(off, 1);
}

#[test]
fn partition_filters_a_side_and_peers_are_opposite() {
    let mut sd = side(Origin::Owner);
    sd.stmts = PARTS
        .iter()
        .enumerate()
        .map(|(i, p)| cz_model::sync::Merged {
            stmt: stmt(*p),
            local_tx: i as u64,
            bundle: "b".into(),
        })
        .collect();
    let kept: Vec<Part> = partition(&sd).iter().map(|m| m.stmt.part).collect();
    assert_eq!(kept, [Part::System, Part::NodeRecord, Part::Receipt]);
    for o in ORIGINS {
        let s = side(o);
        assert_ne!(peer_origin(&s), s.role);
        assert_eq!(peer_origin(&side(peer_origin(&s))), s.role);
    }
}

fn stmt(part: Part) -> cz_model::sync::Stmt {
    cz_model::sync::Stmt {
        sid: "s".into(),
        graph: "g".into(),
        part,
        op: cz_model::sync::Op::Shred,
        origin: Origin::Owner,
        origin_tx: 1,
        valid: (None, None),
    }
}

fn side(role: Origin) -> Side {
    let j = serde_json::json!({
        "role": role, "me": "m", "myKey": "k", "peer": "p", "peerKey": "pk",
        "authz": { "owner": "o", "protocols": [], "grants": [], "revoked": [], "records": [],
                   "relationships": [], "facts": [], "maxDepth": 4 },
        "delegation": "d", "stmts": [], "last": 0, "cursorIn": 0, "erasureLog": [], "badGraphs": []
    });
    serde_json::from_value(j).unwrap()
}

/// Reads `v` as `T` and writes it back: the Lean JSON must come out as it went in.
fn round<T: DeserializeOwned + serde::Serialize>(v: &Value, what: &str) -> T {
    let t: T = serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert_eq!(&serde_json::to_value(&t).unwrap(), v, "{what}: round trip");
    t
}

#[test]
fn partition_model_types_round_trip_the_lean_corpus() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../lean/oracle/cases/sync/sync.jsonl"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let mut n = 0;
    for line in text.lines() {
        let c: Value = serde_json::from_str(line).unwrap();
        let id = c["id"].as_str().unwrap().to_owned();
        let key = |k: &str| &c[k];
        match c["kind"].as_str().unwrap() {
            "sync-export" => {
                round::<Side>(key("side"), &id);
                round::<ExportOut>(key("expect"), &id);
            }
            "sync-import" => {
                round::<Side>(key("side"), &id);
                round::<ChangeSet>(key("changeSet"), &id);
                round::<ImportOut>(&key("expect")["import"], &id);
            }
            "sync-trace" => {
                round::<Side>(key("owner"), &id);
                round::<Side>(key("relay"), &id);
                for s in key("steps").as_array().unwrap() {
                    round::<Step>(s, &id);
                }
                for o in key("expect")["observations"].as_array().unwrap() {
                    round::<Obs>(o, &id);
                }
            }
            k => panic!("{id}: unexpected kind {k}"),
        }
        n += 1;
    }
    assert_eq!(n, 41);
}
