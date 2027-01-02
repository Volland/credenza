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

// ------------------------------------------------------------------------------------- import

use cz_model::sync::Origin;
use cz_store::tiramemsu::{ExportFilter, ExportOptions};
use cz_sync::SyncRefusal;
use cz_sync::store::{ImportCtx, ImportError, import_change_set};

fn store_with(origin: u16, vid: &str) -> (tempfile::TempDir, OwnerStore) {
    let dir = tempfile::tempdir().unwrap();
    let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(dir.path().join("stores")));
    let store = OwnerStore::open(host, vid, OpenMode::Create).unwrap();
    store.db().set_origin(origin).unwrap();
    (dir, store)
}

fn seeded_owner() -> (tempfile::TempDir, OwnerStore) {
    let (d, st) = store_with(1, OWNER);
    put(&st, 1, r#"["note"]"#);
    put(&st, 2, r#"["secret"]"#);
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
    (d, st)
}

fn ctx<'a>(
    role: Origin,
    gate_open: bool,
    recheck: &'a dyn Fn(&ChangeSet) -> bool,
) -> ImportCtx<'a> {
    ImportCtx {
        role,
        gate_open,
        peer_check: Ok(()),
        classify: &classify,
        recheck,
    }
}

fn holds(st: &OwnerStore, needle: &str) -> bool {
    let view = st.db().now();
    view.triples(None, None, None)
        .unwrap()
        .into_iter()
        .any(|t| format!("{:?}", view.decode(t.s).unwrap()).contains(needle))
}

// @tg: verifies:: [[openspec:owner-sync#Sync replays are idempotent#Differential idempotence]] {level: integration}
#[test]
fn the_relay_merges_the_relay_partition_and_replays_are_idempotent() {
    let (_a, owner) = seeded_owner();
    let (_b, relay) = store_with(2, "did:webvh:relay.example");
    let cs = export_for_relay(&owner, 0, None, &classify).unwrap();
    let ok = |_: &ChangeSet| true;
    let r = import_change_set(&relay, &cs, &ctx(Origin::Node, true, &ok)).unwrap();
    assert!(!r.inserted.is_empty());
    assert!(holds(&relay, &cz_store::vocab::record_iri(&Cid::of(&[1]))));
    assert!(holds(&relay, "urn:cz:grant:g1"));
    assert!(
        !holds(&relay, &cz_store::vocab::record_iri(&Cid::of(&[2]))),
        "owner custody never reaches the relay"
    );
    let again = import_change_set(&relay, &cs, &ctx(Origin::Node, true, &ok)).unwrap();
    assert!(again.inserted.is_empty(), "a replay inserts nothing");
    assert_eq!(again.received_to_t, r.received_to_t);
}

// @tg: verifies:: [[openspec:owner-sync#Owner-custody content never reaches the relay#Forged change set with owner content]] {level: integration}
#[test]
fn the_relay_refuses_a_change_set_with_an_owner_custody_graph() {
    let (_a, owner) = seeded_owner();
    let (_b, relay) = store_with(2, "did:webvh:relay.example");
    let mut graphs = vec![SYSTEM_GRAPH.to_owned()];
    graphs.extend(cz_sync::store::record_graphs(&owner, Custody::Owner, &classify).unwrap());
    let forged = owner
        .db()
        .export_changes(
            0,
            &ExportOptions {
                filter: Some(ExportFilter {
                    graphs,
                    predicates: vec![],
                }),
                ..ExportOptions::default()
            },
        )
        .unwrap();
    let before = relay.last_t().unwrap();
    let ok = |_: &ChangeSet| true;
    let e = import_change_set(&relay, &forged, &ctx(Origin::Node, true, &ok)).unwrap_err();
    assert_eq!(e, ImportError::Refused(SyncRefusal::OwnerCustody));
    assert_eq!(relay.last_t().unwrap(), before, "a refusal changes nothing");
}

// @tg: verifies:: [[openspec:owner-sync#Revoked node delegation stops sync#Differential revocation gate]] {level: integration}
#[test]
fn a_closed_gate_and_a_failed_recheck_refuse_before_any_write() {
    let (_a, owner) = seeded_owner();
    let (_b, relay) = store_with(2, "did:webvh:relay.example");
    let cs = export_for_relay(&owner, 0, None, &classify).unwrap();
    let before = relay.last_t().unwrap();
    let ok = |_: &ChangeSet| true;
    let no = |_: &ChangeSet| false;
    assert_eq!(
        import_change_set(&relay, &cs, &ctx(Origin::Node, false, &ok)).unwrap_err(),
        ImportError::Refused(SyncRefusal::DelegationRevoked)
    );
    assert_eq!(
        import_change_set(&relay, &cs, &ctx(Origin::Node, true, &no)).unwrap_err(),
        ImportError::Refused(SyncRefusal::IngestCheck)
    );
    assert_eq!(relay.last_t().unwrap(), before);
}

// @tg: verifies:: [[openspec:owner-sync#Sync cursors advance only on committed merge#Differential cursor discipline]] {level: integration}
#[test]
fn a_gap_in_the_cursor_is_refused_and_the_cursor_advances_with_the_merge() {
    let (_a, owner) = seeded_owner();
    let (_b, relay) = store_with(2, "did:webvh:relay.example");
    let last = owner.last_t().unwrap();
    let later = export_for_relay(&owner, last - 1, None, &classify).unwrap();
    let ok = |_: &ChangeSet| true;
    assert_eq!(
        import_change_set(&relay, &later, &ctx(Origin::Node, true, &ok)).unwrap_err(),
        ImportError::Refused(SyncRefusal::CursorGap),
        "a range that starts after the cursor is refused"
    );
    let full = export_for_relay(&owner, 0, None, &classify).unwrap();
    let r = import_change_set(&relay, &full, &ctx(Origin::Node, true, &ok)).unwrap();
    assert_eq!(
        r.received_to_t, full.to_t,
        "the cursor moved with the merge"
    );
    import_change_set(&relay, &later, &ctx(Origin::Node, true, &ok)).unwrap();
}

// @tg: verifies:: [[openspec:owner-sync#Sync cursors advance only on committed merge#Crash during merge]] {level: integration}
#[test]
fn a_crash_inside_the_merge_transaction_leaves_statements_and_cursor_unchanged() {
    let (_a, owner) = seeded_owner();
    let (_b, relay) = store_with(2, "did:webvh:relay.example");
    let cs = export_for_relay(&owner, 0, None, &classify).unwrap();
    let before = relay.last_t().unwrap();
    let crashed = relay.db().transact(Default::default(), |tx| {
        tx.merge(&cs, &Default::default())?;
        Err(cz_store::tiramemsu::Error::custom("injected crash"))
    });
    assert!(crashed.is_err());
    assert_eq!(
        relay.last_t().unwrap(),
        before,
        "no transaction was committed"
    );
    assert!(
        !holds(&relay, "urn:cz:grant:g1"),
        "no statement of the half merge"
    );
    let received = relay
        .db()
        .sync_peers()
        .unwrap()
        .into_iter()
        .map(|p| p.received_to_t)
        .max()
        .unwrap_or(0);
    assert_eq!(received, 0, "the cursor did not move");
    let ok = |_: &ChangeSet| true;
    import_change_set(&relay, &cs, &ctx(Origin::Node, true, &ok)).unwrap();
    assert!(
        holds(&relay, "urn:cz:grant:g1"),
        "the retry merges everything"
    );
}
