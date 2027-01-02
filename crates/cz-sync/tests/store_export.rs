//! The export over an owner store (m3-sync task 5.2): exact by partition, on the part graphs.
#![cfg(feature = "store")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::sync::Arc;

use cz_model::Custody;
use cz_store::tiramemsu::{ChangeSet, Valid, Value};
use cz_store::{
    AssertIn, Cid, ItemKind, ItemWrite, NodeTime, OpenMode, OwnerStore, PartGraph, Refusal,
    Retention, SYSTEM_GRAPH, StoreHost, vocab,
};
use cz_store_native::NativeHost;
use cz_sync::store::{RecordFacts, export_for_owner, export_for_relay};

const OWNER: &str = "did:webvh:owner.example";
const T0: NodeTime = NodeTime(1_700_000_000_000);

fn classify(f: &RecordFacts) -> Custody {
    if f.path.as_deref() == Some(r#"["secret"]"#) {
        Custody::Owner
    } else {
        Custody::Node
    }
}

/// A record the way the ingest pipeline writes it: item metadata plus `op`, `protocolUri`, `path`.
fn put(store: &OwnerStore, n: u8, path: &str) -> String {
    let cid = Cid::of(&[n]);
    let iri = vocab::record_iri(&cid);
    let s = Value::iri(iri.clone());
    store
        .commit(
            &[ItemWrite {
                kind: ItemKind::Record,
                iri: iri.clone(),
                data: None,
                retention: Retention::Forever,
                received_at: T0,
            }],
            |tx| {
                let part = PartGraph::ItemOf(&iri);
                for (p, o) in [
                    ("urn:cz:p:op", Value::str("create")),
                    ("urn:cz:p:protocolUri", Value::str("urn:example:proto")),
                    ("urn:cz:p:path", Value::str(path)),
                ] {
                    tx.assert_in(part, &s, Value::iri(p), o, Valid::ALWAYS)?;
                }
                Ok(())
            },
        )
        .unwrap();
    iri
}

fn subjects(cs: &ChangeSet) -> BTreeSet<String> {
    cs.statements.iter().map(|s| format!("{:?}", s.s)).collect()
}

fn store() -> (tempfile::TempDir, OwnerStore) {
    let dir = tempfile::tempdir().unwrap();
    let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(dir.path().join("stores")));
    let store = OwnerStore::open(host, OWNER, OpenMode::Create).unwrap();
    // tiramemsu needs an origin number to export; the pair registry is task 5.3's.
    store.db().set_origin(1).unwrap();
    (dir, store)
}

// @tg: verifies:: [[openspec:owner-sync#Owner-custody content never reaches the relay#Differential partition safety]] {level: integration}
#[test]
fn owner_export_to_the_relay_holds_no_owner_custody_graph() {
    let (_d, st) = store();
    let node = put(&st, 1, r#"["note"]"#);
    let owner = put(&st, 2, r#"["secret"]"#);
    st.write_refusal(&Refusal {
        sender: "did:example:bob",
        payload: b"refused",
        received_at: T0,
        stage: "admit",
        rule: "admit/unknown",
    })
    .unwrap();
    st.commit(&[], |tx| {
        tx.assert_in(
            PartGraph::System,
            Value::iri("urn:cz:grant:g1"),
            Value::iri("urn:cz:p:grantee"),
            Value::str("did:example:node"),
            Valid::ALWAYS,
        )?;
        Ok(())
    })
    .unwrap();
    let cs = export_for_relay(&st, 0, None, &classify).unwrap();
    let got = subjects(&cs);
    assert!(
        got.iter().any(|s| s.contains(&node)),
        "the node-custody record travels: {got:?}"
    );
    assert!(
        !got.iter().any(|s| s.contains(&owner)),
        "no statement of the owner-custody record: {got:?}"
    );
    assert!(
        got.iter().any(|s| s.contains("urn:cz:grant:g1")),
        "the system graph travels ({SYSTEM_GRAPH})"
    );
    assert!(
        got.iter().any(|s| s.contains("urn:cz:receipt:")),
        "the receipt travels"
    );
}

// @tg: verifies:: [[openspec:owner-sync#Relay exports only node records and receipts#Differential relay export parts]] {level: integration}
#[test]
fn relay_export_to_the_owner_holds_no_system_statement() {
    let (_d, st) = store();
    let node = put(&st, 1, r#"["note"]"#);
    st.commit(&[], |tx| {
        tx.assert_in(
            PartGraph::System,
            Value::iri("urn:cz:grant:g1"),
            Value::iri("urn:cz:p:grantee"),
            Value::str("did:example:node"),
            Valid::ALWAYS,
        )?;
        Ok(())
    })
    .unwrap();
    let cs = export_for_owner(&st, 0, None, &classify).unwrap();
    let got = subjects(&cs);
    assert!(got.iter().any(|s| s.contains(&node)));
    assert!(!got.iter().any(|s| s.contains("urn:cz:grant:")));
}

// @tg: verifies:: [[openspec:owner-sync#The erasure log reaches the relay#Differential erasure log]] {level: integration}
#[test]
fn the_erasure_log_is_in_the_export() {
    let (_d, st) = store();
    let node = put(&st, 1, r#"["note"]"#);
    let cid = Cid::of(&[1]);
    st.erase(
        &cz_store::ErasureRequest {
            requester: OWNER,
            record: cid,
            signed: b"signed-erasure",
        },
        T0,
    )
    .unwrap();
    let cs = export_for_relay(&st, 0, None, &classify).unwrap();
    let got = subjects(&cs);
    assert!(
        got.iter().any(|s| s.contains("urn:cz:erasure:")),
        "the signed request travels: {got:?}"
    );
    assert!(got.iter().any(|s| s.contains(&node)), "structure stays");
}
