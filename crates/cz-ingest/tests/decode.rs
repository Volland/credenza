//! Strict decoding of the signed form (record-ingest "Messages are strict and bounded"; task 5.1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_ingest::{IngestOutcome, MAX_MESSAGE_BYTES, decode_message};
use cz_model::Stage;
use serde_json::json;

/// Every golden fixture in `tests/malformed/` is refused by the decoder.
#[test]
fn decode_malformed_fixtures_are_refused() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/malformed");
    let mut n = 0;
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let bytes = std::fs::read(&path).unwrap();
        assert!(
            decode_message(&bytes).is_err(),
            "{} decoded",
            path.display()
        );
        n += 1;
    }
    assert!(n >= 18, "only {n} fixtures");
}

#[test]
fn decode_accepts_a_well_formed_message() {
    let o = owner();
    let m = msg(&o.did, "create", &["thread"]);
    let s = signed(&o, &m, None);
    let d = decode_message(&s.payload).unwrap();
    assert_eq!(d.message.author, o.did);
    assert_eq!(d.message.path, vec!["thread".to_string()]);
    assert_eq!(d.message.protocol.hash, P1);
    assert!(d.data.is_none());
}

#[test]
fn decode_record_id_ignores_key_order_and_whitespace() {
    let o = owner();
    let m = msg(&o.did, "create", &["thread"]);
    let s = signed(&o, &m, None);
    let v: serde_json::Value = serde_json::from_slice(&s.payload).unwrap();
    let pretty = serde_json::to_vec_pretty(&v).unwrap();
    assert_eq!(
        decode_message(&pretty).unwrap().signed_cid,
        decode_message(&s.payload).unwrap().signed_cid
    );
}

#[test]
fn decode_message_of_exactly_16_kib_is_accepted() {
    let o = owner();
    let base = msg(&o.did, "create", &["thread"]);
    let len = serde_json::to_vec(&base).unwrap().len();
    let pad = "x".repeat(MAX_MESSAGE_BYTES - len - r#","parent":"""#.len());
    let m = set(base, "parent", pad);
    assert_eq!(serde_json::to_vec(&m).unwrap().len(), MAX_MESSAGE_BYTES);
    assert!(decode_message(&signed(&o, &m, None).payload).is_ok());
}

// @tg: verifies:: [[openspec:record-ingest#Messages are strict and bounded#Unknown field]]
#[test]
fn decode_unknown_field_is_refused_with_a_receipt() {
    let env = Env::new();
    let o = &env.owner;
    let m = set(msg(&o.did, "create", &["thread"]), "priority", 1);
    match env.ingest(signed(o, &m, None), &open_inputs()) {
        IngestOutcome::Refused {
            stage,
            rule,
            receipt,
            ..
        } => {
            assert_eq!(
                (stage, rule.as_str()),
                (Stage::Admission, "malformed-message")
            );
            assert!(env.store.item(&receipt).unwrap().is_some());
        }
        other => panic!("{other:?}"),
    }
}

// @tg: verifies:: [[openspec:record-ingest#Messages are strict and bounded#Duplicate key]]
#[test]
fn decode_duplicate_key_is_refused_whichever_value_wins() {
    let env = Env::new();
    let o = &env.owner;
    // Signed over the message with `path` ["thread"]; the payload repeats `path` either way round.
    let m = msg(&o.did, "create", &["thread"]);
    let sig = sign_with(&o.key, &m, 1);
    let body = serde_json::to_string(&m).unwrap();
    for dup in [r#","path":["doc"]}"#, r#","path":["thread"]}"#] {
        let inner = format!("{}{dup}", &body[..body.len() - 1]);
        let payload =
            format!(r#"{{"type":"credenza/message/v1","message":{inner},"authorSig":"{sig}"}}"#);
        assert!(decode_message(payload.as_bytes()).is_err());
        let o = env.ingest(
            cz_ingest::SignedMessage::local(payload.into_bytes()),
            &open_inputs(),
        );
        assert_eq!(refused_rule(&o), "malformed-message");
    }
}

// @tg: verifies:: [[openspec:record-ingest#Messages are strict and bounded#Oversized message]]
#[test]
fn decode_oversized_message_is_refused_before_the_signature() {
    let env = Env::new();
    let o = &env.owner;
    let base = msg(&o.did, "create", &["thread"]);
    let len = serde_json::to_vec(&base).unwrap().len();
    let pad = "x".repeat(MAX_MESSAGE_BYTES + 1 - len - r#","parent":"""#.len());
    let m = set(base, "parent", pad);
    assert_eq!(serde_json::to_vec(&m).unwrap().len(), MAX_MESSAGE_BYTES + 1);
    // Signed by a stranger with no DID document: a signature check would say author-unresolvable.
    let s = signed(&mallory(), &set(m, "author", mallory().did), None);
    assert_eq!(
        refused_rule(&env.ingest(s, &open_inputs())),
        "malformed-message"
    );
}

#[test]
fn decode_null_optional_and_deep_path_are_refused() {
    let o = owner();
    for m in [
        set(msg(&o.did, "create", &["thread"]), "recipient", json!(null)),
        msg(
            &o.did,
            "create",
            &["a", "b", "c", "d", "e", "f", "g", "h", "i"],
        ),
        msg(&o.did, "create", &["a/b"]),
    ] {
        assert!(
            decode_message(&signed(&o, &m, None).payload).is_err(),
            "{m}"
        );
    }
    let eight = msg(&o.did, "create", &["a", "b", "c", "d", "e", "f", "g", "h"]);
    assert!(decode_message(&signed(&o, &eight, None).payload).is_ok());
}

#[test]
fn decode_never_panics_on_truncations() {
    let o = owner();
    let data = b"hello";
    let s = data_msg(&o, &["doc"], "application/json", data);
    for i in 0..s.payload.len() {
        let _ = decode_message(&s.payload[..i]);
    }
}
