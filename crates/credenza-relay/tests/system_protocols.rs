//! System protocols are owner-authored only (m2-relay-relationships task 5.12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{NOW, from, hosted, write};
use cz_ingest::IngestOutcome;
use cz_model::{Stage, Witness};
use cz_protocol::system::{POLICY_HASH, POLICY_URI, SYSTEM_DOCS};
use cz_store::NodeTime;

fn refused_rule(out: &IngestOutcome) -> Option<(Stage, &str)> {
    match out {
        IngestOutcome::Refused { stage, rule, .. } => Some((*stage, rule.as_str())),
        _ => None,
    }
}

// @tg: verifies:: [[openspec:relay-host#System protocols are owner-authored only#Agent tries to install a protocol]]
#[test]
fn system_protocols_refuse_every_author_but_the_owner() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    // the sender is an accepted peer, and P lets anyone create `thread`: it may write there
    let out = h
        .relay
        .receive(
            &h.owner,
            h.sender_message("thread", r#"{"n":1}"#),
            NodeTime(NOW + 200),
        )
        .unwrap();
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
    // the check runs before `route` and before any grant is looked at, so no grant, however
    // broad, lets another author write a system protocol
    for (i, (uri, hash, _)) in SYSTEM_DOCS.iter().enumerate() {
        let m = write(
            &h.sender_key,
            &h.sender,
            (uri, hash),
            "protocol",
            format!(r#"{{"by":"agent","i":{i}}}"#).as_bytes(),
            "application/json",
        );
        let at = NodeTime(NOW + 300 + i64::try_from(i).unwrap());
        let out = h.relay.receive(&h.owner, from(&h.sender, m), at).unwrap();
        assert_eq!(
            refused_rule(&out),
            Some((Stage::Admission, "system-protocol")),
            "{uri}: {out:?}"
        );
    }
}

// @tg: verifies:: [[openspec:relay-host#System protocols are owner-authored only#Owner installs a policy]]
#[test]
fn system_protocols_owner_installs_a_policy() {
    let dir = tempfile::tempdir().unwrap();
    let h = hosted(dir.path());
    let before = h
        .relay
        .receive(
            &h.owner,
            h.sender_message("thread", r#"{"n":1}"#),
            NodeTime(NOW + 200),
        )
        .unwrap();
    assert!(
        matches!(before, IngestOutcome::Admitted { .. }),
        "{before:?}"
    );
    let doc = serde_json::json!({
        "@context": cz_policy::POLICY_CONTEXT,
        "type": "PolicyDocument",
        "rules": [{"id": "no-sender", "stage": "admission", "deny": {"senderIn": [h.sender]}}],
    });
    let install = write(
        &h.key,
        &h.owner,
        (POLICY_URI, POLICY_HASH),
        cz_policy::POLICY_PATH,
        &serde_json::to_vec(&doc).unwrap(),
        cz_policy::POLICY_MEDIA_TYPE,
    );
    let out = h
        .relay
        .receive(&h.owner, from(&h.owner, install), NodeTime(NOW + 300))
        .unwrap();
    let IngestOutcome::Admitted { witness, .. } = out else {
        panic!("{out:?}")
    };
    assert_eq!(witness, Witness::Owner);
    // the new policy applies to messages with a greater node time
    let after = h
        .relay
        .receive(
            &h.owner,
            h.sender_message("thread", r#"{"n":2}"#),
            NodeTime(NOW + 400),
        )
        .unwrap();
    assert_eq!(
        refused_rule(&after),
        Some((Stage::Admission, "no-sender")),
        "{after:?}"
    );
}
