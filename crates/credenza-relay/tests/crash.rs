//! Crash recovery keeps write order (m2-relay-relationships task 5.14): kill-and-restart tests.
//!
//! Each test sets up a relay, then runs this test binary again as a child process that reopens
//! the relay, arms one store failpoint and receives a message. When the point fires the child
//! calls `std::process::abort()` at once: no destructor, flush or rollback runs, as when the
//! process is killed there. The parent then restarts the relay on the same directory.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::path::Path;

use common::{NODE, NOW, from, hosted};
use credenza_relay::Relay;
use credenza_relay::quota::Arrival;
use credenza_relay::router::Held;
use cz_ingest::IngestOutcome;
use cz_store::tiramemsu::Value;
use cz_store::{NodeTime, StoreName};

const ENDPOINT: &str = "https://relay.example/tsp";
const CRASH_AT: i64 = NOW + 500;

/// The child: does nothing unless the parent set `CZ_CRASH_POINT`.
#[test]
fn crash_child_process() {
    let (Ok(point), Ok(dir)) = (
        std::env::var("CZ_CRASH_POINT"),
        std::env::var("CZ_CRASH_DIR"),
    ) else {
        return;
    };
    let dir = Path::new(&dir);
    let read = |f: &str| std::fs::read(dir.join(f)).unwrap();
    let owner = String::from_utf8(read("crash-owner")).unwrap();
    let sender = String::from_utf8(read("crash-sender")).unwrap();
    let relay = Relay::open(dir, NODE, ENDPOINT).unwrap();
    let point: &'static str = Box::leak(point.into_boxed_str());
    cz_store::failpoints::arm(point);
    let out = relay.receive(
        &owner,
        from(&sender, read("crash-message")),
        NodeTime(CRASH_AT),
    );
    if out.is_err() && cz_store::failpoints::armed().is_none() {
        // killed at the point
        std::process::abort();
    }
    // the point was not reached: report it with an exit code the parent rejects
    eprintln!("crash point {point} not reached: {out:?}");
    std::process::exit(3);
}

/// Runs the child with `point` armed against the relay under `dir`, and checks it died there.
fn kill_at(dir: &Path, point: &str) {
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "crash_child_process",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CZ_CRASH_POINT", point)
        .env("CZ_CRASH_DIR", dir)
        .status()
        .unwrap();
    assert!(!status.success(), "{point}: the child was not killed");
    assert_ne!(status.code(), Some(3), "{point}: the point was not reached");
}

struct Setup {
    owner: String,
    sender: String,
    message: Vec<u8>,
    /// Node times of the messages held in the mailbox before the crash.
    held: Vec<i64>,
}

/// A hosted owner with two messages held in its mailbox, and a signed node-custody message saved
/// for the child; the relay is closed on return.
fn setup(dir: &Path) -> Setup {
    let h = hosted(dir);
    let mut held = Vec::new();
    for (i, at) in [NOW + 200, NOW + 210].into_iter().enumerate() {
        let out = h
            .relay
            .hold_for_owner(
                &Arrival {
                    receiver: &h.owner,
                    sender: &h.sender,
                    envelope: format!("envelope {i}").as_bytes(),
                    at: NodeTime(at),
                },
                format!("sealed inner {i}").as_bytes(),
            )
            .unwrap();
        assert!(matches!(out, Held::ReceiptOnly { .. }), "{out:?}");
        held.push(at);
    }
    let message = h
        .sender_message("thread", r#"{"body":"written as the process dies"}"#)
        .payload;
    std::fs::write(dir.join("crash-owner"), &h.owner).unwrap();
    std::fs::write(dir.join("crash-sender"), &h.sender).unwrap();
    std::fs::write(dir.join("crash-message"), &message).unwrap();
    Setup {
        owner: h.owner.clone(),
        sender: h.sender.clone(),
        message,
        held,
    }
}

fn blob_files(relay: &Relay, owner: &str) -> usize {
    let dir = relay.tenants().host().blob_dir(&StoreName::for_vid(owner));
    walk(&dir)
}

fn walk(dir: &Path) -> usize {
    std::fs::read_dir(dir).map_or(0, |entries| {
        entries
            .map(|e| e.unwrap().path())
            .map(|p| if p.is_dir() { walk(&p) } else { 1 })
            .sum()
    })
}

/// The node time of every held mailbox receipt, ascending.
fn mailbox(relay: &Relay, owner: &str) -> Vec<i64> {
    let t = relay.tenant(owner).unwrap();
    let view = t.store().db().now();
    let enc = |v: &str| view.encode(&Value::iri(v)).unwrap();
    let (Some(outcome), Some(received)) = (
        enc(cz_ingest::vocab::OUTCOME),
        enc(cz_store::vocab::RECEIVED_AT),
    ) else {
        return Vec::new();
    };
    let Some(held) = view.encode(&Value::str(cz_ingest::vocab::HELD)).unwrap() else {
        return Vec::new();
    };
    let mut out: Vec<i64> = view
        .triples(None, Some(outcome), Some(held))
        .unwrap()
        .into_iter()
        .flat_map(|r| view.triples(Some(r.s), Some(received), None).unwrap())
        .filter_map(|t| match view.decode(t.o).unwrap() {
            Value::Int(n) => Some(n),
            _ => None,
        })
        .collect();
    out.sort_unstable();
    out
}

/// After a restart the next held message gets a node time above every earlier one, even when
/// the clock reads earlier, so the mailbox order continues.
fn mailbox_continues(relay: &Relay, s: &Setup, floor: i64) {
    let before = mailbox(relay, &s.owner);
    assert_eq!(
        &before[..s.held.len()],
        s.held.as_slice(),
        "held messages survive"
    );
    let out = relay
        .hold_for_owner(
            &Arrival {
                receiver: &s.owner,
                sender: &s.sender,
                envelope: b"envelope after restart",
                at: NodeTime(NOW + 1),
            },
            b"sealed inner after restart",
        )
        .unwrap();
    assert!(matches!(out, Held::ReceiptOnly { .. }), "{out:?}");
    let after = mailbox(relay, &s.owner);
    assert_eq!(after.len(), before.len() + 1);
    let newest = *after.last().unwrap();
    assert!(
        newest > floor,
        "node time {newest} after restart <= {floor}"
    );
}

// @tg: verifies:: [[openspec:relay-host#Crash recovery keeps write order#Crash between blob and commit]]
#[test]
fn crash_between_blob_and_commit_leaves_no_record_and_no_orphan() {
    for point in ["commit:after-blob", "commit:before-graph-commit"] {
        let dir = tempfile::tempdir().unwrap();
        let s = setup(dir.path());
        let relay = Relay::open(dir.path(), NODE, ENDPOINT).unwrap();
        let blobs_before = blob_files(&relay, &s.owner);
        drop(relay);
        kill_at(dir.path(), point);
        let relay = Relay::open(dir.path(), NODE, ENDPOINT).unwrap();
        assert_eq!(
            blob_files(&relay, &s.owner),
            blobs_before + 1,
            "{point}: the orphan blob is on disk before the owner file reopens"
        );
        let tenant = relay.tenant(&s.owner).unwrap();
        assert_eq!(
            tenant.store().open_report().orphans_collected,
            1,
            "{point}: the orphan is collected on open"
        );
        drop(tenant);
        assert_eq!(blob_files(&relay, &s.owner), blobs_before, "{point}");
        // the message is absent, so its redelivery is admitted normally
        let out = relay
            .receive(
                &s.owner,
                from(&s.sender, s.message.clone()),
                NodeTime(NOW + 1),
            )
            .unwrap();
        assert!(
            matches!(out, IngestOutcome::Admitted { .. }),
            "{point}: {out:?}"
        );
        mailbox_continues(&relay, &s, NOW + 210);
    }
}

// @tg: verifies:: [[openspec:relay-host#Crash recovery keeps write order#Crash after commit]]
#[test]
fn crash_after_commit_keeps_the_record_and_redelivery_is_a_duplicate() {
    let dir = tempfile::tempdir().unwrap();
    let s = setup(dir.path());
    kill_at(dir.path(), "commit:after-graph-commit");
    let relay = Relay::open(dir.path(), NODE, ENDPOINT).unwrap();
    let tenant = relay.tenant(&s.owner).unwrap();
    assert_eq!(tenant.store().open_report().orphans_collected, 0);
    drop(tenant);
    let out = relay
        .receive(
            &s.owner,
            from(&s.sender, s.message.clone()),
            NodeTime(NOW + 1),
        )
        .unwrap();
    assert!(matches!(out, IngestOutcome::Existing { .. }), "{out:?}");
    // the committed message's node time is the floor for everything after the restart
    mailbox_continues(&relay, &s, CRASH_AT);
}
