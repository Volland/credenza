//! Export and offboarding with a 30-day grace period (m2-relay-relationships task 5.15).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{Hosted, NODE, NOW, hosted};
use credenza::signed_revocation_write;
use credenza_relay::backup::BackupKey;
use credenza_relay::keystore::NodeKeystore;
use credenza_relay::offboard::{
    ExportBundle, GRACE_MS, OFFBOARD_INVALID, OffboardOutcome, OffboardRequest, verify_export,
};
use credenza_relay::quota::{Arrival, EnvelopeOutcome};
use cz_ingest::IngestOutcome;
use cz_model::Stage;
use cz_store::tiramemsu::{Backend, Db, MergeOptions, OpenOptions, Value};
use cz_store::{Cid, NodeTime, StoreName};

const ENDPOINT: &str = "https://relay.example/tsp";

fn keys() -> NodeKeystore {
    NodeKeystore::generate(NODE, ENDPOINT).unwrap()
}

fn admit(h: &Hosted, body: &str, at: i64) -> Cid {
    match h
        .relay
        .receive(&h.owner, h.sender_message("thread", body), NodeTime(at))
        .unwrap()
    {
        IngestOutcome::Admitted { record, .. } => record,
        other => panic!("{other:?}"),
    }
}

fn has_subject(db: &Db, iri: &str) -> bool {
    let view = db.now();
    view.encode(&Value::iri(iri))
        .unwrap()
        .is_some_and(|s| !view.triples(Some(s), None, None).unwrap().is_empty())
}

/// The owner's signed revocation of the delegation it onboarded with.
fn revocation(h: &Hosted, at: i64) -> Vec<u8> {
    let grant = h
        .relay
        .system()
        .registration(&h.owner)
        .unwrap()
        .unwrap()
        .grant_id;
    signed_revocation_write(&h.owner, &h.key, &grant, at).unwrap()
}

fn offboard(h: &Hosted, at: i64) -> i64 {
    let out = h
        .relay
        .offboard(
            &OffboardRequest {
                sender: &h.owner,
                revocation_write: revocation(h, at),
            },
            NodeTime(at),
        )
        .unwrap();
    let OffboardOutcome::Offboarded { at, delete_after } = out else {
        panic!("{out:?}")
    };
    assert_eq!(delete_after, at + GRACE_MS);
    at
}

fn envelope(h: &Hosted, at: i64) -> EnvelopeOutcome {
    h.relay
        .envelope(&Arrival {
            receiver: &h.owner,
            sender: &h.sender,
            envelope: b"an envelope",
            at: NodeTime(at),
        })
        .unwrap()
}

// @tg: verifies:: [[openspec:relay-host#Owners can export and leave#Export]]
#[test]
fn offboarding_export_is_signed_and_importable() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = keys();
    let record = admit(&h, r#"{"n":1}"#, NOW + 200);
    let bundle = h
        .relay
        .export_owner(&h.owner, &keys, NodeTime(NOW + 300))
        .unwrap();
    // over the wire and back
    let bundle = ExportBundle::from_bytes(&bundle.to_bytes().unwrap()).unwrap();
    let v = verify_export(&bundle, &keys.author_public(), &h.owner, NODE).unwrap();
    assert_eq!(
        v.change_set.since_t, 0,
        "every change set since transaction 0"
    );
    assert!(!v.change_set.statements.is_empty());
    // the owner's core merges it
    let core_dir = tempfile::tempdir().unwrap();
    let core = Db::create(
        core_dir.path().join("core.tm"),
        Backend::Sqlite,
        OpenOptions::default(),
    )
    .unwrap();
    core.set_origin(credenza_relay::tenants::OWNER_ORIGIN)
        .unwrap();
    core.merge(&v.change_set, &MergeOptions::default()).unwrap();
    assert!(has_subject(&core, &cz_store::vocab::record_iri(&record)));

    // a changed payload, another node's key, or another owner do not verify
    let mut forged = bundle.clone();
    forged.payload = String::from_utf8(forged.payload)
        .unwrap()
        .replacen(r#""exportedAt":"#, r#""exportedAt":1,"x":"#, 1)
        .into_bytes();
    assert!(verify_export(&forged, &keys.author_public(), &h.owner, NODE).is_err());
    assert!(verify_export(&bundle, &self::keys().author_public(), &h.owner, NODE).is_err());
    assert!(verify_export(&bundle, &keys.author_public(), &h.sender, NODE).is_err());
}

// @tg: verifies:: [[openspec:relay-host#Owners can export and leave#Offboarding grace period]]
#[test]
fn offboarding_grace_period_then_deletion() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let keys = keys();
    admit(&h, r#"{"n":1}"#, NOW + 200);
    h.relay
        .backup_owner(&h.owner, "nightly", &BackupKey::generate().unwrap())
        .unwrap();
    let t = offboard(&h, NOW + 1_000);
    // during the grace period: refused exactly as a VID never hosted
    let never = h
        .relay
        .envelope(&Arrival {
            receiver: "did:webvh:QmNever:never.example.org",
            sender: &h.sender,
            envelope: b"an envelope",
            at: NodeTime(t + 1),
        })
        .unwrap();
    let during = envelope(&h, t + 1);
    assert_eq!(during, EnvelopeOutcome::UnknownOwner);
    assert_eq!(during.reply(), never.reply());
    assert!(
        h.relay
            .receive(&h.owner, h.sender_message("thread", "{}"), NodeTime(t + 2))
            .is_err()
    );
    // the owner still gets its receipts: the export works until the grace period ends
    let late = h
        .relay
        .export_owner(&h.owner, &keys, NodeTime(t + GRACE_MS - 1))
        .unwrap();
    verify_export(&late, &keys.author_public(), &h.owner, NODE).unwrap();
    assert!(
        h.relay
            .sweep_offboarded(&keys, NodeTime(t + GRACE_MS - 1))
            .unwrap()
            .is_empty()
    );

    // after 30 days: files, blobs, erasure log and backups deleted, registry and routes removed
    let name = StoreName::for_vid(&h.owner);
    let host = h.relay.tenants().host();
    assert!(host.graph_path(&name).exists());
    let deleted = h
        .relay
        .sweep_offboarded(&keys, NodeTime(t + GRACE_MS))
        .unwrap();
    assert_eq!(deleted, std::slice::from_ref(&h.owner));
    assert!(!host.graph_path(&name).exists());
    assert!(!host.blob_dir(&name).exists());
    assert!(!host.erasure_log_path(&name).exists());
    assert!(!h.relay.backup_dir(&h.owner).exists());
    assert!(h.relay.system().registration(&h.owner).unwrap().is_none());
    assert!(h.relay.system().route(&h.owner).unwrap().is_none());
    let store_hex = name.as_hex();
    let dump = format!("{:?}", h.relay.system().dump().unwrap());
    assert_eq!(
        h.relay.system().tombstones().unwrap().len(),
        1,
        "a tombstone stays"
    );
    assert!(!dump.contains(&h.owner), "the system file names the owner");
    assert!(
        !dump.contains(&store_hex),
        "the system file names the owner store"
    );
    assert!(
        h.relay
            .export_owner(&h.owner, &keys, NodeTime(t + GRACE_MS))
            .is_err()
    );
    // and still refused exactly as a VID never hosted
    assert_eq!(envelope(&h, t + GRACE_MS + 1).reply(), never.reply());
}

#[test]
fn offboarding_needs_the_owner_revoking_its_delegation() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let refused = OffboardOutcome::Refused {
        stage: Stage::Admission,
        reason: OFFBOARD_INVALID.into(),
    };
    // from anyone but the owner
    let out = h
        .relay
        .offboard(
            &OffboardRequest {
                sender: &h.sender,
                revocation_write: revocation(&h, NOW + 500),
            },
            NodeTime(NOW + 500),
        )
        .unwrap();
    assert_eq!(out, refused);
    // a revocation of another grant
    let other =
        signed_revocation_write(&h.owner, &h.key, "urn:uuid:another-grant", NOW + 500).unwrap();
    let out = h
        .relay
        .offboard(
            &OffboardRequest {
                sender: &h.owner,
                revocation_write: other,
            },
            NodeTime(NOW + 500),
        )
        .unwrap();
    assert_eq!(out, refused);
    assert_eq!(
        envelope(&h, NOW + 600),
        EnvelopeOutcome::Passed,
        "still hosted"
    );
}
