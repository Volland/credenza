//! Protocol documents without a store: identity (task 2.1), validation (2.3), compilation of
//! structure and `$actions` (2.4), custody defaults (2.5), retention bounds (2.6), and
//! deterministic compilation on every target (3.1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::{Action, Custody, Who};
use cz_protocol::{ProtocolError, Retention, compile, parse_protocol_doc, protocol_hash};
use serde_json::{Value, json};
use wasm_bindgen_test::wasm_bindgen_test;

const CHAT: &str = include_str!("fixtures/chat.json");
const WALLET: &str = include_str!("fixtures/wallet.json");
const SOCIAL: &str = include_str!("fixtures/social.json");
const INVALID: &str = include_str!("fixtures/invalid.json");

fn json_of(s: &str) -> Value {
    serde_json::from_str(s).unwrap()
}

fn invalid_parts(e: &ProtocolError) -> (String, String) {
    match e {
        ProtocolError::Invalid(i) => (i.pointer.clone(), i.reason.clone()),
        other => panic!("expected InvalidProtocol, got {other:?}"),
    }
}

// --- 2.1 identity ------------------------------------------------------------------------------

// @tg: verifies:: [[openspec:protocol-definitions#Protocol identity is URI plus hash#Hash ignores the proof]]
#[test]
fn identity_hash_ignores_the_proof() {
    let d = json_of(CHAT);
    let mut a = d.clone();
    a["proof"] = json!({"type": "DataIntegrityProof", "proofValue": "z1111"});
    let mut b = d.clone();
    b["proof"] = json!({"type": "DataIntegrityProof", "proofValue": "z2222", "created": "2027-01-01T00:00:00Z"});
    let h = protocol_hash(&d).unwrap();
    assert_eq!(protocol_hash(&a).unwrap(), h);
    assert_eq!(protocol_hash(&b).unwrap(), h);
    assert!(
        h.starts_with("zQm"),
        "multibase base58btc sha2-256 multihash: {h}"
    );
    // The compiled protocol carries the same hash.
    assert_eq!(compiled(&a).hash, h);
}

// @tg: verifies:: [[openspec:protocol-definitions#Protocol identity is URI plus hash#Whitespace does not change identity]]
#[test]
fn identity_whitespace_and_key_order_do_not_change_it() {
    let d = json_of(CHAT);
    let compact = serde_json::to_string(&d).unwrap();
    let pretty = serde_json::to_string_pretty(&d).unwrap();
    // Reverse the top-level key order by hand.
    let mut reordered = String::from("{");
    let o = d.as_object().unwrap();
    let keys: Vec<&String> = o.keys().rev().collect();
    for (i, k) in keys.iter().enumerate() {
        if i > 0 {
            reordered.push_str(" ,\n ");
        }
        reordered.push_str(&format!("{}: {}", json!(k), o[*k]));
    }
    reordered.push('}');
    // The hash of the document as parsed from its bytes.
    let h = |s: &str| parse_protocol_doc(s.as_bytes()).unwrap();
    let base = protocol_hash(&h(&compact).value).unwrap();
    for s in [pretty.as_str(), reordered.as_str(), CHAT] {
        assert_eq!(protocol_hash(&h(s).value).unwrap(), base);
    }
    // A different document is a different version.
    let mut other = d.clone();
    other["structure"]["thread"]["dataFormats"] = json!(["application/ld+json"]);
    assert_ne!(protocol_hash(&other).unwrap(), base);
}

/// Known vector: the release hash of the built-in `credenza:protocols` document.
#[test]
fn identity_hash_vector() {
    let d: Value = serde_json::from_slice(include_bytes!("../builtin/protocols.jsonld")).unwrap();
    assert_eq!(protocol_hash(&d).unwrap(), cz_protocol::PROTOCOLS_HASH);
}

// --- 2.3 validate ------------------------------------------------------------------------------

/// One invalid fixture per reason: each fails with `InvalidProtocol` at its pointer with a reason
/// that names the problem.
#[test]
fn validate_rejects_every_invalid_fixture() {
    let cases: Vec<Value> = serde_json::from_str(INVALID).unwrap();
    assert!(cases.len() >= 20);
    let mut wrong = Vec::new();
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let e = rejected(&c["document"]);
        assert_eq!(e.rule(), "invalid-protocol", "{name}: {e:?}");
        let (pointer, reason) = invalid_parts(&e);
        let want = c["reason"].as_str().unwrap();
        let pointer_ok = c["pointer"].as_str().is_none_or(|p| p == pointer);
        if !pointer_ok || !reason.contains(want) {
            wrong.push(format!("{name}: got ({pointer:?}, {reason:?})"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn validate_rejects_a_document_over_256_kib() {
    let mut d = doc("https://example.org/big", json!({"post": ty(json!([]))}));
    d["uri"] = json!(format!("https://example.org/{}", "a".repeat(256 * 1024)));
    let (pointer, reason) = invalid_parts(&rejected(&d));
    assert_eq!(pointer, "");
    assert!(reason.contains("262144"), "{reason}");
}

// @tg: verifies:: [[openspec:protocol-definitions#Protocol documents are validated at install#Action rule names a non-ancestor]]
#[test]
fn validate_action_rule_naming_a_non_ancestor() {
    let d = doc(
        "https://example.org/chat",
        json!({
            "profile": ty(json!([])),
            "thread": {
                "$actions": [],
                "dataFormats": ["application/json"],
                "reply": ty(json!([{"who": "author", "of": "profile", "can": ["create"]}])),
            },
        }),
    );
    let (pointer, reason) = invalid_parts(&rejected(&d));
    assert_eq!(pointer, "/structure/thread/reply/$actions/0");
    assert!(reason.contains("profile"), "{reason}");
}

// @tg: verifies:: [[openspec:protocol-definitions#Protocol documents are validated at install#Unknown keyword]]
#[test]
fn validate_unknown_keyword() {
    let mut post = ty(json!([]));
    post["$admin"] = json!(["did:example:me"]);
    let d = doc("https://example.org/x", json!({ "post": post }));
    let (pointer, reason) = invalid_parts(&rejected(&d));
    assert!(reason.contains("$admin"), "{reason}");
    assert_eq!(pointer, "/structure/post/$admin");
}

// @tg: verifies:: [[openspec:protocol-definitions#Protocol documents are validated at install#Type without data formats]]
#[test]
fn validate_type_without_data_formats() {
    let d = doc("https://example.org/x", json!({"post": {"$actions": []}}));
    let (pointer, reason) = invalid_parts(&rejected(&d));
    assert_eq!(pointer, "/structure/post");
    assert!(reason.contains("dataFormats"), "{reason}");
}

#[test]
fn validate_accepts_the_fixture_corpus() {
    for f in [CHAT, WALLET, SOCIAL] {
        compiled(&json_of(f));
    }
}

// --- 2.4 structure and $actions -----------------------------------------------------------------

#[test]
fn actions_compile_to_m0_rules_in_order() {
    let c = compiled(&json_of(CHAT));
    let p = &c.protocol;
    assert_eq!(p.hash, c.hash);
    let paths: Vec<Vec<&str>> = p
        .rules
        .iter()
        .map(|t| t.path.iter().map(String::as_str).collect())
        .collect();
    assert_eq!(
        paths,
        vec![
            vec!["thread"],
            vec!["thread", "participant"],
            vec!["thread", "reply"],
        ]
    );
    let reply = &p.rules[2];
    assert_eq!(reply.actions.len(), 2);
    assert_eq!(
        reply.actions[0].who,
        Who::Author {
            anc: vec!["thread".into()]
        }
    );
    assert_eq!(reply.actions[0].can, vec![Action::Create]);
    assert_eq!(
        reply.actions[1].who,
        Who::Role {
            path: vec!["thread".into(), "participant".into()]
        }
    );
    assert_eq!(reply.actions[1].can, vec![Action::Create, Action::Read]);
}

// --- 2.5 custody (compile) ----------------------------------------------------------------------

// @tg: verifies:: [[openspec:protocol-definitions#Custody is declared per type#Default custody]]
#[test]
fn custody_defaults_to_owner() {
    let c = compiled(&json_of(WALLET));
    let custody = |path: &[&str]| {
        c.protocol
            .rules
            .iter()
            .find(|t| t.path == path)
            .unwrap()
            .custody
    };
    assert_eq!(custody(&["request"]), Custody::Owner);
    assert_eq!(custody(&["credential", "presentation"]), Custody::Owner);
    assert_eq!(custody(&["credential"]), Custody::Node);
}

// --- 2.6 retention --------------------------------------------------------------------------------

fn with_retention(r: Value) -> Value {
    doc(
        "https://example.org/r",
        json!({"post": {
            "$actions": [{"who": "anyone", "can": ["create"]}],
            "dataFormats": ["application/json"],
            "retention": r,
        }}),
    )
}

#[test]
fn retention_boundaries() {
    let ttl = |s: &str| compiled(&with_retention(json!({ "ttl": s })));
    let at = |c: &cz_protocol::Compiled| c.type_spec(&["post".to_string()]).unwrap().retention;
    assert_eq!(at(&ttl("PT1M")), Retention::Ttl(60_000));
    assert_eq!(at(&ttl("P100Y")), Retention::Ttl(100 * 365 * 86_400_000));
    for bad in ["PT59S", "P101Y", "P100YT1S", "1h", "PT"] {
        let (pointer, _) = invalid_parts(&rejected(&with_retention(json!({ "ttl": bad }))));
        assert_eq!(pointer, "/structure/post/retention", "{bad}");
    }
    assert_eq!(
        at(&compiled(&with_retention(json!("forever")))),
        Retention::Forever
    );
    assert_eq!(
        at(&compiled(&with_retention(json!("until-ack")))),
        Retention::UntilAck
    );
    // Absent means forever.
    let d = doc("https://example.org/r", json!({"post": ty(json!([]))}));
    assert_eq!(at(&compiled(&d)), Retention::Forever);
}

// @tg: verifies:: [[openspec:protocol-definitions#Retention is declared per type#TTL too short]]
#[test]
fn retention_ttl_too_short() {
    let (pointer, reason) = invalid_parts(&rejected(&with_retention(json!({"ttl": "PT10S"}))));
    assert!(pointer.contains("retention"), "{pointer}");
    assert!(reason.contains("retention"), "{reason}");
}

// @tg: verifies:: [[openspec:protocol-definitions#Retention is declared per type#Until-ack on an owner-only type]]
#[test]
fn retention_until_ack_on_an_owner_only_type() {
    let d = doc(
        "https://example.org/r",
        json!({"diary": {
            "$actions": [{"who": "anyone", "can": ["read"]}],
            "dataFormats": ["application/json"],
            "retention": "until-ack",
        }}),
    );
    let (pointer, _) = invalid_parts(&rejected(&d));
    assert_eq!(pointer, "/structure/diary/retention");
    // An open inbox lets others create, so until-ack is accepted there.
    let ok = doc(
        "https://example.org/r",
        json!({"inbox": {
            "$actions": [],
            "inbox": "open",
            "dataFormats": ["application/json"],
            "retention": "until-ack",
        }}),
    );
    compiled(&ok);
}

// --- 3.1 determinism ------------------------------------------------------------------------------

/// SHA-256 over the JCS of every fixture's compiled protocol, in order; frozen below.
fn compiled_digest() -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for f in [CHAT, WALLET, SOCIAL] {
        let d = parse_protocol_doc(f.as_bytes()).unwrap();
        let p = compile(&d);
        let v = serde_json::to_value(&p).unwrap();
        h.update(cz_crypto::jcs::canonicalize_value(&v).unwrap());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

const COMPILED_DIGEST: &str = "08974cadaa7d28c4db916430d900c717d503823e3506afc0c88d67811588e4c3";

// @tg: verifies:: [[openspec:protocol-definitions#Compilation to the Lean protocol model#Deterministic compilation]]
#[wasm_bindgen_test]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn determinism_compiling_100_times_is_jcs_identical() {
    let first = compiled_digest();
    for _ in 0..99 {
        assert_eq!(compiled_digest(), first);
    }
    // The same digest native and on wasm32.
    assert_eq!(first, COMPILED_DIGEST);
}
