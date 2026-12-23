//! Post-stage effects at compile time (tasks 5.9, 5.10): v1 has only retention overrides and
//! content-free notifications, and an override may only shorten the protocol's retention.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_policy::{
    Catalogue, Effect, Keep, Reason, RetentionLookup, TypeRetention, compile, compile_with,
    parse_duration,
};
use serde_json::json;

const DAY: u64 = 86_400_000;

/// Protocol `P30` keeps everything 30 days, `PF` forever, `PA` until acknowledged.
struct Lookup;

impl RetentionLookup for Lookup {
    fn retentions(&self, protocol: &str, _path: Option<&[String]>) -> Vec<TypeRetention> {
        match protocol {
            "P30" => vec![TypeRetention::Ttl { ms: 30 * DAY }],
            "PF" => vec![TypeRetention::Forever],
            "PA" => vec![TypeRetention::UntilAck],
            _ => vec![],
        }
    }
}

fn override_doc(protocol: &str, keep: serde_json::Value) -> cz_policy::PolicyDocument {
    let mut r = json!({"protocol": protocol});
    for (k, v) in keep.as_object().unwrap() {
        r[k] = v.clone();
    }
    doc(
        json!([{"id": "keep-less", "stage": "post", "when": {"senderIn": ["did:x"]}, "effect": {"retention": r}}]),
    )
}

// @tg: verifies:: [[openspec:policy-records#Post-admission effects never refuse#Forwarding rule]]
#[test]
fn post_forwarding_rule() {
    let d = doc(
        json!([{"id": "fwd", "stage": "post", "when": "always", "effect": {"forward": {"to": "did:x"}}}]),
    );
    let e = compile(&d, &Catalogue::builtin()).unwrap_err();
    assert_eq!(
        (e.rule.as_str(), e.reason),
        ("fwd", Reason::UnsupportedEffect)
    );
    assert_eq!(e.reason.as_str(), "unsupported-effect");
    // A deny rule has no effect at all.
    let d =
        doc(json!([{"id": "x", "stage": "admission", "deny": "always", "effect": {"notify": {}}}]));
    assert_eq!(
        compile(&d, &Catalogue::builtin()).unwrap_err().reason,
        Reason::UnsupportedEffect
    );
}

#[test]
fn post_rules_compile_to_effects_and_never_refusing_model_rules() {
    let d = doc(json!([
        {"id": "wake", "stage": "post", "when": "always", "effect": {"notify": {}}},
        {"id": "short", "stage": "post", "when": {"senderIn": ["did:x"]}, "effect": {"retention": {"protocol": "P30", "path": ["msg"], "ttl": "P7D"}}},
    ]));
    let p = compile_with(&d, &Catalogue::builtin(), &Lookup).unwrap();
    assert_eq!(p.post.len(), 2);
    assert_eq!(p.post[0].effect, Effect::Notify);
    assert!(matches!(&p.post[1].effect, Effect::Retention(o)
        if o.protocol == "P30" && o.path == Some(vec!["msg".to_string()]) && o.keep == Keep::Ttl { ms: 7 * DAY }));
    assert!(p.policy.iter().all(|r| r.stage == cz_model::Stage::Post));
}

// @tg: verifies:: [[openspec:policy-records#Retention overrides only shorten#Longer TTL]]
#[test]
fn retention_override_longer_ttl() {
    let e = compile_with(
        &override_doc("P30", json!({"ttl": "P90D"})),
        &Catalogue::builtin(),
        &Lookup,
    )
    .unwrap_err();
    assert_eq!(
        (e.rule.as_str(), e.reason),
        ("keep-less", Reason::RetentionLengthened)
    );
    assert_eq!(e.reason.as_str(), "retention-lengthened");
}

#[test]
fn retention_override_boundaries() {
    let cat = Catalogue::builtin();
    let ok = |p: &str, keep| compile_with(&override_doc(p, keep), &cat, &Lookup).is_ok();
    // TTL: shorter and equal are fine, one second longer is not.
    assert!(ok("P30", json!({"ttl": "P7D"})));
    assert!(ok("P30", json!({"ttl": "P30D"})));
    assert!(!ok("P30", json!({"ttl": "P30DT1S"})));
    assert!(!ok("P30", json!({"untilAck": true})));
    // forever: anything shortens it.
    assert!(ok("PF", json!({"ttl": "P3650D"})));
    assert!(ok("PF", json!({"untilAck": true})));
    // until-ack: only until-ack.
    assert!(ok("PA", json!({"untilAck": true})));
    assert!(!ok("PA", json!({"ttl": "PT1M"})));
    // Unknown protocol: accepted here, applied only where it shortens.
    assert!(ok("P?", json!({"ttl": "P1D"})));
    // Malformed durations and shapes.
    for keep in [
        json!({"ttl": "P1Y"}),
        json!({"ttl": "P1M"}),
        json!({"ttl": "PT0S"}),
        json!({"ttl": "7 days"}),
        json!({"ttl": "P7D", "untilAck": true}),
        json!({}),
    ] {
        let e = compile_with(&override_doc("PF", keep.clone()), &cat, &Lookup).unwrap_err();
        assert_eq!(e.reason, Reason::Malformed, "{keep}");
    }
}

#[test]
fn retention_override_durations() {
    assert_eq!(parse_duration("P7D"), Some(7 * DAY));
    assert_eq!(parse_duration("P1W"), Some(7 * DAY));
    assert_eq!(parse_duration("PT1H30M"), Some(5_400_000));
    assert_eq!(parse_duration("P1DT1S"), Some(DAY + 1000));
    for bad in [
        "P",
        "PT",
        "P1H",
        "PT1D",
        "P1D1W",
        "-P1D",
        "P1.5D",
        "P99999999999999999999D",
    ] {
        assert_eq!(parse_duration(bad), None, "{bad}");
    }
}
