//! Per-owner backups (m2-relay-relationships task 5.13).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{NOW, hosted, onboard_owner};
use credenza_relay::Relay;
use credenza_relay::backup::BackupKey;
use cz_ingest::IngestOutcome;
use cz_store::{Cid, NodeTime, StoreName, VerifiedErasure};

/// No erasure was ever logged in these tests, so any entry is a failure.
fn no_erasures(_: &[u8]) -> Result<VerifiedErasure, String> {
    Err("no erasure expected".into())
}

fn admit(relay: &Relay, receiver: &str, m: cz_ingest::SignedMessage, at: i64) -> Cid {
    match relay.receive(receiver, m, NodeTime(at)).unwrap() {
        IngestOutcome::Admitted { record, .. } => record,
        other => panic!("{other:?}"),
    }
}

fn present(relay: &Relay, owner: &str, cid: &Cid) -> bool {
    let t = relay.tenant(owner).unwrap();
    cz_ingest::inspect::model_record(t.store(), cid)
        .unwrap()
        .is_some()
}

// @tg: verifies:: [[openspec:relay-host#Per-owner backups are consistent#Backup under load]]
#[test]
fn backups_under_load_are_one_node_time() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let key = BackupKey::generate().unwrap();
    // the writer admits 20 messages, then keeps writing 20 more while the backup runs
    let barrier = std::sync::Barrier::new(2);
    let (info, admitted) = std::thread::scope(|s| {
        let writer = s.spawn(|| {
            let mut out = Vec::new();
            for i in 0..40 {
                if i == 20 {
                    barrier.wait();
                }
                let at = NOW + 1000 + i;
                let body = format!(r#"{{"n":{i},"pad":"{}"}}"#, "x".repeat(64));
                out.push((
                    admit(&h.relay, &h.owner, h.sender_message("thread", &body), at),
                    at,
                ));
            }
            out
        });
        barrier.wait();
        let info = h.relay.backup_owner(&h.owner, "under-load", &key).unwrap();
        (info, writer.join().unwrap())
    });
    assert!(
        info.node_time >= NOW + 1019,
        "the backup holds at least the first 20 messages"
    );
    assert!(
        !info.blobs.is_empty(),
        "the backup holds the records' blobs"
    );
    // restoring rewinds the owner to exactly the backup's node time: every record up to it, with
    // its blobs (a missing one fails the restore), and none after it
    let restored = h
        .relay
        .restore_owner(&h.owner, "under-load", &key, &no_erasures)
        .unwrap();
    assert_eq!(restored, info);
    for (cid, at) in &admitted {
        assert_eq!(
            present(&h.relay, &h.owner, cid),
            *at <= info.node_time,
            "record at {at}, backup at {}",
            info.node_time
        );
    }
}

// @tg: verifies:: [[openspec:relay-host#Per-owner backups are consistent#Restore one owner]]
#[test]
fn backups_restore_one_owner() {
    let dir = tempfile::tempdir().unwrap();
    let a = hosted(dir.path());
    let b = onboard_owner(&a.relay, "bob.example.org");
    let relay = &a.relay;
    let key = BackupKey::generate().unwrap();
    let in_b = admit(
        relay,
        &b.owner,
        b.sender_message("thread", r#"{"b":1}"#),
        NOW + 200,
    );
    let kept = admit(
        relay,
        &a.owner,
        a.sender_message("thread", r#"{"a":1}"#),
        NOW + 210,
    );
    relay.system().set_sync_cursor(&a.owner, 42).unwrap();
    let info = relay.backup_owner(&a.owner, "nightly", &key).unwrap();
    assert_eq!(info.sync_cursor, 42);
    // after the backup: more writes and sync progress, then A's file is corrupted
    let lost = admit(
        relay,
        &a.owner,
        a.sender_message("thread", r#"{"a":2}"#),
        NOW + 300,
    );
    relay.system().set_sync_cursor(&a.owner, 99).unwrap();
    relay.tenants().close(&a.owner).unwrap();
    let graph = |vid: &str| relay.tenants().host().graph_path(&StoreName::for_vid(vid));
    std::fs::write(graph(&a.owner), b"not a graph file").unwrap();
    assert!(relay.tenant(&a.owner).is_err(), "A's file is corrupted");
    let b_before = std::fs::read(graph(&b.owner)).unwrap();
    let b_mtime = std::fs::metadata(graph(&b.owner))
        .unwrap()
        .modified()
        .unwrap();

    relay
        .restore_owner(&a.owner, "nightly", &key, &no_erasures)
        .unwrap();
    assert!(present(relay, &a.owner, &kept));
    assert!(!present(relay, &a.owner, &lost), "written after the backup");
    // the sync cursor is rewound, so the owner re-sends what the relay lost
    assert_eq!(relay.system().sync_cursor(&a.owner).unwrap(), 42);
    // no other owner's file touched
    assert_eq!(std::fs::read(graph(&b.owner)).unwrap(), b_before);
    assert_eq!(
        std::fs::metadata(graph(&b.owner))
            .unwrap()
            .modified()
            .unwrap(),
        b_mtime
    );
    assert!(present(relay, &b.owner, &in_b));
}

#[test]
fn backups_are_sealed_under_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let key = BackupKey::generate().unwrap();
    let secret = "a-body-that-must-not-appear-in-clear";
    let cid = admit(
        &h.relay,
        &h.owner,
        h.sender_message("thread", &format!(r#"{{"s":"{secret}"}}"#)),
        NOW + 200,
    );
    h.relay.backup_owner(&h.owner, "sealed", &key).unwrap();
    let root = h.relay.backup_dir(&h.owner).join("sealed");
    let mut files = vec![root.join("graph"), root.join("manifest")];
    files.extend(
        std::fs::read_dir(root.join("blobs"))
            .unwrap()
            .map(|e| e.unwrap().path()),
    );
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        assert!(
            !bytes.windows(secret.len()).any(|w| w == secret.as_bytes()),
            "{} holds the body in clear",
            f.display()
        );
        assert!(
            !bytes.windows(15).any(|w| w == b"SQLite format 3"),
            "{} is a plain SQLite file",
            f.display()
        );
    }
    // a wrong key opens nothing and changes nothing
    let wrong = BackupKey::generate().unwrap();
    assert!(h.relay.backup_info(&h.owner, "sealed", &wrong).is_err());
    assert!(
        h.relay
            .restore_owner(&h.owner, "sealed", &wrong, &no_erasures)
            .is_err()
    );
    assert!(present(&h.relay, &h.owner, &cid));
    // a backup of one owner does not open as another's
    let other = onboard_owner(&h.relay, "carol.example.org");
    let theirs = h.relay.backup_dir(&other.owner).join("sealed");
    std::fs::create_dir_all(theirs.parent().unwrap()).unwrap();
    copy_dir(&root, &theirs);
    assert!(h.relay.backup_info(&other.owner, "sealed", &key).is_err());
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dest = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dest);
        } else {
            std::fs::copy(e.path(), dest).unwrap();
        }
    }
}
