//! Tenant isolation (m2-relay-relationships task 5.11).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{NOW, hosted, onboard_owner};
use credenza_relay::isolation::UNKNOWN_OWNER;
use credenza_relay::quota::{Arrival, EnvelopeOutcome};
use credenza_relay::router::Held;
use credenza_relay::serve::ReadOutcome;
use credenza_relay::system::Registration;
use cz_ingest::IngestOutcome;
use cz_store::{Cid, NodeTime, StoreName};

const NEVER: &str = "did:webvh:QmNever:never.example.org";
const GONE: &str = "did:webvh:QmGone:gone.example.org";

// @tg: verifies:: [[openspec:relay-host#Tenants are isolated#Unknown owner]]
#[test]
fn isolation_unknown_owner_is_identical_for_never_hosted_and_offboarded() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    // an owner that onboarded and then left
    h.relay
        .system()
        .register(&Registration {
            owner_vid: GONE.into(),
            grant_id: "urn:uuid:gone".into(),
            onboarded_at: NOW,
            offboarded_at: Some(NOW + 1000),
        })
        .unwrap();
    let open_before = h.relay.tenants().open_count();
    let at = NodeTime(NOW + 5000);
    let envelope = b"opaque envelope bytes".as_slice();
    let refuse = |receiver: &str| {
        h.relay
            .envelope(&Arrival {
                receiver,
                sender: &h.sender,
                envelope,
                at,
            })
            .unwrap()
    };
    let (never, gone) = (refuse(NEVER), refuse(GONE));
    assert_eq!(never, EnvelopeOutcome::UnknownOwner);
    assert_eq!(never, gone);
    let reply = never.reply().unwrap();
    assert_eq!(reply, gone.reply().unwrap(), "byte-identical refusals");
    assert_eq!(
        reply,
        format!(r#"{{"rule":"{UNKNOWN_OWNER}","stage":"envelope"}}"#).into_bytes()
    );
    // the owner-custody path refuses the same way
    for receiver in [NEVER, GONE] {
        let held = h
            .relay
            .hold_for_owner(
                &Arrival {
                    receiver,
                    sender: &h.sender,
                    envelope,
                    at,
                },
                b"inner",
            )
            .unwrap();
        assert_eq!(held, Held::UnknownOwner);
    }
    // no owner file opened or created, so no receipt anywhere
    assert_eq!(h.relay.tenants().open_count(), open_before);
    for vid in [NEVER, GONE] {
        assert!(!h.relay.tenants().is_open(vid));
        let graph = h
            .relay
            .tenants()
            .host()
            .graph_path(&StoreName::for_vid(vid));
        assert!(!graph.exists(), "{vid}: owner file exists");
    }
    // logged in the system file, without the payload or the receiver
    assert_eq!(h.relay.system().unknown_owner_in_day(at.0).unwrap(), 4);
    let dump = format!("{:?}", h.relay.system().dump().unwrap());
    assert!(!dump.contains(NEVER), "the log names the receiver");
    assert!(
        !dump.contains("opaque envelope"),
        "the log holds the payload"
    );
}

// @tg: verifies:: [[openspec:relay-host#Tenants are isolated#Cross-tenant query is impossible]]
#[test]
fn isolation_cross_tenant_query_is_impossible() {
    let dir = tempfile::tempdir().unwrap();
    let a = hosted(dir.path());
    let b = onboard_owner(&a.relay, "bob.example.org");
    // a record that exists only in owner B's file
    let out = a
        .relay
        .receive(
            &b.owner,
            b.sender_message("thread", r#"{"for":"bob"}"#),
            NodeTime(NOW + 200),
        )
        .unwrap();
    let IngestOutcome::Admitted { record: in_b, .. } = out else {
        panic!("{out:?}")
    };
    let nowhere = Cid::of(b"a record that exists nowhere");
    let read = |cid: &Cid| {
        a.relay
            .serve_read(
                &a.owner,
                &a.sender,
                "urn:uuid:any-grant",
                cid,
                NodeTime(NOW + 300),
            )
            .unwrap()
    };
    assert_eq!(read(&in_b), ReadOutcome::NotFound);
    assert_eq!(read(&in_b), read(&nowhere));
    // and B's reader still sees its own record's absence in A, not B's data
    let mine = a
        .relay
        .receive(
            &a.owner,
            a.sender_message("thread", r#"{"for":"alice"}"#),
            NodeTime(NOW + 210),
        )
        .unwrap();
    let IngestOutcome::Admitted { record: in_a, .. } = mine else {
        panic!("{mine:?}")
    };
    let from_b = a
        .relay
        .serve_read(
            &b.owner,
            &b.sender,
            "urn:uuid:any-grant",
            &in_a,
            NodeTime(NOW + 300),
        )
        .unwrap();
    assert_eq!(from_b, ReadOutcome::NotFound);
}
