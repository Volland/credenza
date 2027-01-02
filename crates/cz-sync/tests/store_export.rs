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

fn store_with(_origin: u16, vid: &str) -> (tempfile::TempDir, OwnerStore) {
    let dir = tempfile::tempdir().unwrap();
    let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(dir.path().join("stores")));
    let store = OwnerStore::open(host, vid, OpenMode::Create).unwrap();
    // origins are fixed by role and set by the first export or import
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
    cz_sync::store::ensure_origin(&owner, Origin::Owner).unwrap();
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

/// [`put`] with data behind the record.
fn put_data(store: &OwnerStore, n: u8, path: &str, data: &[u8]) -> String {
    let cid = Cid::of(&[n]);
    let iri = vocab::record_iri(&cid);
    let s = Value::iri(iri.clone());
    store
        .commit(
            &[ItemWrite {
                kind: ItemKind::Record,
                iri: iri.clone(),
                data: Some(data),
                retention: Retention::Forever,
                received_at: T0,
            }],
            |tx| {
                for (p, o) in [
                    ("urn:cz:p:op", "create"),
                    ("urn:cz:p:protocolUri", "urn:example:proto"),
                    ("urn:cz:p:path", path),
                ] {
                    tx.assert_in(
                        PartGraph::ItemOf(&iri),
                        &s,
                        Value::iri(p),
                        Value::str(o),
                        Valid::ALWAYS,
                    )?;
                }
                Ok(())
            },
        )
        .unwrap();
    iri
}

use cz_sync::store::{BlobParts, import_with_blobs, offer_blobs};

// @tg: verifies:: [[openspec:owner-sync#Blobs travel with the change set that references them#Blob before merge]] {level: integration}
#[test]
fn a_blob_travels_with_its_key_and_the_relay_reads_it() {
    let (_a, owner) = store_with(1, OWNER);
    let node = put_data(&owner, 1, r#"["note"]"#, b"hello blob");
    let (_b, relay) = store_with(2, "did:webvh:relay.example");
    let cs = export_for_relay(&owner, 0, None, &classify).unwrap();
    let blobs = offer_blobs(&owner, &cs).unwrap();
    assert_eq!(blobs.len(), 1);
    let ok = |_: &ChangeSet| true;
    import_with_blobs(&relay, &cs, &blobs, &ctx(Origin::Node, true, &ok)).unwrap();
    assert_eq!(
        relay.read_data(&node).unwrap().as_deref(),
        Some(&b"hello blob"[..])
    );
    // a replay with the same blob changes nothing and still reads
    import_with_blobs(&relay, &cs, &blobs, &ctx(Origin::Node, true, &ok)).unwrap();
    assert_eq!(
        relay.read_data(&node).unwrap().as_deref(),
        Some(&b"hello blob"[..])
    );
}

// @tg: verifies:: [[openspec:owner-sync#Blobs travel with the change set that references them#Blob fails its CID]] {level: integration}
#[test]
fn a_blob_that_does_not_verify_or_is_not_referenced_refuses_the_import() {
    let (_a, owner) = store_with(1, OWNER);
    put_data(&owner, 1, r#"["note"]"#, b"hello blob");
    let (_b, relay) = store_with(2, "did:webvh:relay.example");
    let cs = export_for_relay(&owner, 0, None, &classify).unwrap();
    let good = offer_blobs(&owner, &cs).unwrap();
    let ok = |_: &ChangeSet| true;
    let before = relay.last_t().unwrap();
    let mut tampered: Vec<BlobParts> = good.clone();
    tampered[0].ciphertext[20] ^= 1;
    assert!(matches!(
        import_with_blobs(&relay, &cs, &tampered, &ctx(Origin::Node, true, &ok)),
        Err(ImportError::BadBlob(_))
    ));
    let mut stray = good;
    stray[0].cid = Cid::of(b"not in the change set").to_string();
    assert!(matches!(
        import_with_blobs(&relay, &cs, &stray, &ctx(Origin::Node, true, &ok)),
        Err(ImportError::BadBlob(_))
    ));
    assert_eq!(relay.last_t().unwrap(), before, "nothing was merged");
}

// @tg: verifies:: [[openspec:owner-sync#Owner-custody blobs are never offered#Owner-custody blob is not sent]] {level: integration}
#[test]
fn an_owner_custody_blob_is_not_offered() {
    let (_a, owner) = store_with(1, OWNER);
    put_data(&owner, 1, r#"["note"]"#, b"node data");
    put_data(&owner, 2, r#"["secret"]"#, b"owner data");
    let cs = export_for_relay(&owner, 0, None, &classify).unwrap();
    let blobs = offer_blobs(&owner, &cs).unwrap();
    assert_eq!(blobs.len(), 1, "only the node-custody blob is offered");
    assert_eq!(blobs[0].cid, Cid::of(b"node data").to_string());
}

use cz_sync::store::apply_imported_erasures;

// @tg: verifies:: [[openspec:owner-sync#Erasure reaches the relay's blob copy#Erased blob is unreadable on the relay]] {level: integration}
#[test]
fn an_erasure_destroys_the_relays_copy_of_the_blob() {
    let (_a, owner) = store_with(1, OWNER);
    let node = put_data(&owner, 1, r#"["note"]"#, b"hello blob");
    // the relay tenant store is named by the owner's VID, as in the relay host
    let dir = tempfile::tempdir().unwrap();
    let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(dir.path().join("stores")));
    let relay = OwnerStore::open(host, OWNER, OpenMode::Create).unwrap();
    let ok = |_: &ChangeSet| true;
    let cs = export_for_relay(&owner, 0, None, &classify).unwrap();
    let blobs = offer_blobs(&owner, &cs).unwrap();
    import_with_blobs(&relay, &cs, &blobs, &ctx(Origin::Node, true, &ok)).unwrap();
    assert!(relay.read_data(&node).unwrap().is_some());

    assert!(
        relay
            .export_blob(&Cid::of(b"hello blob"))
            .unwrap()
            .is_some(),
        "the relay holds the key before the erasure"
    );
    let cid = Cid::of(&[1]);
    let signed = format!("erase:{cid}").into_bytes();
    owner
        .erase(
            &cz_store::ErasureRequest {
                requester: OWNER,
                record: cid,
                signed: &signed,
            },
            T0,
        )
        .unwrap();
    let next = export_for_relay(&owner, cs.to_t, None, &classify).unwrap();
    import_change_set(&relay, &next, &ctx(Origin::Node, true, &ok)).unwrap();
    let verifier = |b: &[u8]| -> Result<cz_store::VerifiedErasure, String> {
        let s = std::str::from_utf8(b).map_err(|e| e.to_string())?;
        let id = s.strip_prefix("erase:").ok_or("not an erasure")?;
        Ok(cz_store::VerifiedErasure {
            author: OWNER.to_owned(),
            record: id.parse().map_err(|_| "bad cid".to_owned())?,
        })
    };
    assert_eq!(apply_imported_erasures(&relay, &verifier, T0).unwrap(), 1);
    assert_eq!(
        relay.read_data(&node).unwrap_err(),
        cz_store::StoreError::ContentErased,
        "the relay's copy no longer decrypts"
    );
    assert_eq!(
        apply_imported_erasures(&relay, &verifier, T0).unwrap(),
        0,
        "a replay erases nothing"
    );
}

use chacha20::ChaCha20Rng;
use cz_crypto::composite::{CTX, CompositeSigningKey};
use cz_identity::PublicKey;
use cz_sync::store::{blob_plaintexts, recheck_records};
use rand_core::SeedableRng;

/// A record the way ingest stores it, with a real author signature over `message`.
fn signed_record(store: &OwnerStore, n: u8, did: &str, key: &CompositeSigningKey, message: &str) {
    let jcs = message.as_bytes();
    let m = cz_ingest::signing_input(jcs).unwrap();
    let sig = key
        .sign_rfc10073(&m, CTX, &mut ChaCha20Rng::from_seed([5; 32]))
        .unwrap()
        .encode();
    let iri = vocab::record_iri(&Cid::of(&[n]));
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
                for (p, o) in [
                    ("urn:cz:p:op", "create"),
                    ("urn:cz:p:path", r#"["note"]"#),
                    ("urn:cz:p:author", did),
                    ("urn:cz:p:signedMessage", message),
                    ("urn:cz:p:authorSig", sig.as_str()),
                ] {
                    tx.assert_in(
                        PartGraph::ItemOf(&iri),
                        &s,
                        Value::iri(p),
                        Value::str(o),
                        Valid::ALWAYS,
                    )?;
                }
                Ok(())
            },
        )
        .unwrap();
}

// @tg: verifies:: [[openspec:owner-sync#Merged statements pass the ingest checks#Differential merge re-check]] {level: integration}
#[test]
fn the_recheck_verifies_the_author_signature_against_the_documents_it_has() {
    let key = CompositeSigningKey::from_seeds(&[1; 32], &[101; 32]);
    let did = cz_ingest::peer_did(&[PublicKey::Composite(key.public_key())]);
    let (_a, owner) = store_with(1, OWNER);
    signed_record(&owner, 1, &did, &key, r#"{"op":"create"}"#);
    let cs = export_for_relay(&owner, 0, None, &classify).unwrap();
    let (_b, relay) = store_with(2, "did:webvh:relay.example");
    let docs = vec![did.clone().into_bytes()];
    assert!(
        recheck_records(&relay, &cs, &docs, T0).unwrap(),
        "a real signature verifies"
    );
    assert!(
        !recheck_records(&relay, &cs, &[], T0).unwrap(),
        "no document of the author: nothing to verify against"
    );
    let other = CompositeSigningKey::from_seeds(&[2; 32], &[102; 32]);
    let other_did = cz_ingest::peer_did(&[PublicKey::Composite(other.public_key())]);
    assert!(
        !recheck_records(&relay, &cs, &[other_did.into_bytes()], T0).unwrap(),
        "another key's document does not verify it"
    );
    let (_c, forged) = store_with(1, OWNER);
    signed_record(&forged, 2, &did, &other, r#"{"op":"create"}"#);
    let cs2 = export_for_relay(&forged, 0, None, &classify).unwrap();
    assert!(
        !recheck_records(&relay, &cs2, &docs, T0).unwrap(),
        "a forged signature fails"
    );
    // the blob plaintexts helper tolerates an empty offer
    assert!(blob_plaintexts(&[]).is_empty());
}

use cz_sync::store::{conflicts, owner_value};

// @tg: verifies:: [[openspec:owner-sync#Owner origin takes precedence in conflicts#Concurrent edit of a public profile]] {level: integration}
#[test]
fn concurrent_edits_make_conflicts_and_both_sides_resolve_to_the_owner() {
    let (_a, owner) = store_with(1, OWNER);
    let node = put(&owner, 1, r#"["profile"]"#);
    let title = Value::iri("urn:cz:p:title");
    let subject = Value::iri(node.clone());
    let set = |st: &OwnerStore, v: &str| {
        st.commit(&[], |tx| {
            tx.assert_in(
                PartGraph::ItemOf(&node),
                &subject,
                &title,
                Value::str(v),
                Valid::ALWAYS,
            )?;
            Ok(())
        })
        .unwrap();
    };
    set(&owner, "owner title");
    let (_b, relay) = store_with(2, "did:webvh:relay.example");
    let ok = |_: &ChangeSet| true;
    let first = export_for_relay(&owner, 0, None, &classify).unwrap();
    import_change_set(&relay, &first, &ctx(Origin::Node, true, &ok)).unwrap();
    set(&relay, "relay title");
    let back = export_for_owner(&relay, 0, Some(&first.source_uuid), &classify).unwrap();
    import_change_set(&owner, &back, &ctx(Origin::Owner, true, &ok)).unwrap();
    for (name, st) in [("owner", &owner), ("relay", &relay)] {
        let cs = conflicts(st).unwrap();
        assert_eq!(cs.len(), 1, "{name}: one conflict");
        assert_eq!(cs[0].values.len(), 2, "{name}: both values kept as history");
        assert_eq!(
            owner_value(st, &cs[0]).unwrap(),
            Some(Value::str("owner title")),
            "{name} resolves to the owner's value"
        );
    }
}

// ------------------------------------------------------------------------------------- endpoint

use cz_sync::store::{Endpoint, EndpointError};
use cz_sync::wire::{WireRefusal, encode_pull};

const RELAY: &str = "did:webvh:relay.example";

fn no_erasures(_: &[u8]) -> Result<cz_store::VerifiedErasure, String> {
    Err("none".to_owned())
}

struct Pair {
    owner_key: CompositeSigningKey,
    relay_key: CompositeSigningKey,
}

fn pair() -> Pair {
    Pair {
        owner_key: CompositeSigningKey::from_seeds(&[1; 32], &[101; 32]),
        relay_key: CompositeSigningKey::from_seeds(&[2; 32], &[102; 32]),
    }
}

// @tg: verifies:: [[openspec:owner-sync#Change sets travel only between owner and node VIDs over TSP#Differential peer binding]] {level: integration}
#[test]
fn the_endpoints_sync_over_payloads_and_refuse_a_wrong_sender_key_or_gate() {
    let p = pair();
    let (_a, owner) = store_with(1, OWNER);
    let node = put_data(&owner, 1, r#"["note"]"#, b"hello blob");
    put_data(&owner, 2, r#"["secret"]"#, b"owner data");
    let (_b, relay) = store_with(2, RELAY);
    let open = |_: i64| true;
    let closed = |_: i64| false;
    let peer_relay_key = p.relay_key.public_key();
    let peer_owner_key = p.owner_key.public_key();
    let owner_side = Endpoint {
        role: Origin::Owner,
        peer_vid: RELAY,
        peer_key: &peer_relay_key,
        key: &p.owner_key,
        gate_open: &open,
        classify: &classify,
        erasures: &no_erasures,
    };
    let relay_side = Endpoint {
        role: Origin::Node,
        peer_vid: OWNER,
        peer_key: &peer_owner_key,
        key: &p.relay_key,
        gate_open: &open,
        classify: &classify,
        erasures: &no_erasures,
    };
    let mut rng = ChaCha20Rng::from_seed([9; 32]);
    // the relay asks, the owner answers with a signed change set and the blob, the relay merges
    let reply = owner_side
        .answer_pull(&owner, RELAY, &encode_pull(0), T0, &mut rng)
        .unwrap();
    assert!(reply.len() >= 2, "a change set and the node-custody blob");
    relay_side.accept(&relay, OWNER, &reply, T0).unwrap();
    assert_eq!(
        relay.read_data(&node).unwrap().as_deref(),
        Some(&b"hello blob"[..])
    );
    assert!(!holds(&relay, &cz_store::vocab::record_iri(&Cid::of(&[2]))));
    // a replay is harmless
    relay_side.accept(&relay, OWNER, &reply, T0).unwrap();

    // any other TSP sender is refused
    let e = relay_side
        .accept(&relay, "did:webvh:mallory.example", &reply, T0)
        .unwrap_err();
    assert_eq!(e.rule(), Some("sync/unknown-peer"));
    let e = owner_side
        .answer_pull(
            &owner,
            "did:webvh:mallory.example",
            &encode_pull(0),
            T0,
            &mut rng,
        )
        .unwrap_err();
    assert_eq!(e.rule(), Some("sync/unknown-peer"));
    // a change set signed by another key is refused with the untrusted-signer rule
    let other = CompositeSigningKey::from_seeds(&[3; 32], &[103; 32]);
    let forger = Endpoint {
        key: &other,
        ..Endpoint {
            role: Origin::Owner,
            peer_vid: RELAY,
            peer_key: &peer_relay_key,
            key: &p.owner_key,
            gate_open: &open,
            classify: &classify,
            erasures: &no_erasures,
        }
    };
    let forged = forger
        .answer_pull(&owner, RELAY, &encode_pull(0), T0, &mut rng)
        .unwrap();
    let fresh = store_with(2, RELAY);
    assert_eq!(
        relay_side
            .accept(&fresh.1, OWNER, &forged, T0)
            .unwrap_err()
            .rule(),
        Some("sync/untrusted-signer")
    );
    // a changed bundle fails its signature
    let mut tampered = reply.clone();
    let text = String::from_utf8(tampered[0].clone())
        .unwrap()
        .replace("hello", "jello");
    if text.as_bytes() != tampered[0].as_slice() {
        tampered[0] = text.into_bytes();
        assert!(relay_side.accept(&fresh.1, OWNER, &tampered, T0).is_err());
    }
    // a revoked delegation stops both directions, before the file is looked at
    let shut = Endpoint {
        gate_open: &closed,
        ..Endpoint {
            role: Origin::Node,
            peer_vid: OWNER,
            peer_key: &peer_owner_key,
            key: &p.relay_key,
            gate_open: &open,
            classify: &classify,
            erasures: &no_erasures,
        }
    };
    assert_eq!(
        shut.accept(&fresh.1, OWNER, &reply, T0).unwrap_err().rule(),
        Some("sync/delegation-revoked")
    );
    assert!(matches!(
        shut.answer_pull(&fresh.1, OWNER, &encode_pull(0), T0, &mut rng)
            .unwrap_err(),
        EndpointError::Refused(WireRefusal::Sync(_))
    ));
}
