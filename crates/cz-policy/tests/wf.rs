//! `wf` (task 5.4, design D26): the Rust refinement of `Policy.wf`. Every compiled policy is
//! well-formed; envelope rules that look inside the sealed payload fail with
//! `not-envelope-observable`; and on every compiled and seeded policy the Rust `Policy.wf` agrees
//! with Lean's through the `wf` field of the `decide` kind.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_policy::{Catalogue, PolicyDocument, Reason, compile, lower, wf, wf_in};
use proptest::prelude::*;
use serde_json::{Value, json};

// @tg: verifies:: [[openspec:policy-records#Envelope rules must be envelope-observable#Protocol test at the envelope]]
#[test]
fn wf_protocol_test_at_the_envelope() {
    let d = doc(json!([{"id": "e", "stage": "envelope", "deny": {"protocolIs": "h"}}]));
    let e = compile(&d, &Catalogue::builtin()).unwrap_err();
    assert_eq!(
        (e.rule.as_str(), e.reason),
        ("e", Reason::NotEnvelopeObservable)
    );
    assert_eq!(e.reason.as_str(), "not-envelope-observable");
    // The same condition at admission is fine.
    let d = doc(json!([{"id": "a", "stage": "admission", "deny": {"protocolIs": "h"}}]));
    assert!(compile(&d, &Catalogue::builtin()).is_ok());
}

// @tg: verifies:: [[openspec:policy-records#Envelope rules must be envelope-observable#Payload predicate at the envelope]]
#[test]
fn wf_payload_predicate_at_the_envelope() {
    for deny in [
        json!({"fact": {"pred": "issuer-untrusted", "who": "author"}}),
        // About the sender, but an admission predicate: still not observable at the envelope.
        json!({"fact": {"pred": "issuer-untrusted", "who": "sender"}}),
        json!({"fact": {"pred": "blocked", "who": "author"}}),
        json!({"and": ["always", {"actionIs": "create"}]}),
    ] {
        let d = doc(json!([{"id": "e", "stage": "envelope", "deny": deny.clone()}]));
        let e = compile(&d, &Catalogue::builtin()).unwrap_err();
        assert_eq!(e.reason, Reason::NotEnvelopeObservable, "{deny}");
    }
}

/// Envelope-observable condition atoms, and atoms that are not.
fn atom() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(json!("always")),
        Just(json!({"senderIn": ["did:a"]})),
        Just(json!({"protocolIs": "P1"})),
        Just(json!({"actionIs": "create"})),
        Just(json!({"fact": {"pred": "blocked", "who": "sender"}})),
        Just(json!({"fact": {"pred": "rate-exceeded", "who": "sender"}})),
        Just(json!({"fact": {"pred": "blocked", "who": "author"}})),
        Just(json!({"fact": {"pred": "issuer-untrusted", "who": "author"}})),
        Just(json!({"fact": {"pred": "proof-below-hybrid", "who": "sender"}})),
    ]
}

fn cond() -> impl Strategy<Value = Value> {
    atom().prop_recursive(3, 12, 3, |inner| {
        prop_oneof![
            inner.clone().prop_map(|c| json!({"not": c})),
            prop::collection::vec(inner.clone(), 1..=3).prop_map(|cs| json!({"and": cs})),
            prop::collection::vec(inner, 1..=3).prop_map(|cs| json!({"or": cs})),
        ]
    })
}

fn rules() -> impl Strategy<Value = Value> {
    prop::collection::vec(
        (prop_oneof![Just("envelope"), Just("admission")], cond()),
        0..=4,
    )
    .prop_map(|rs| {
        Value::Array(
            rs.into_iter()
                .enumerate()
                .map(|(i, (stage, deny))| json!({"id": format!("r{i}"), "stage": stage, "deny": deny}))
                .collect(),
        )
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// `wf(compile(doc))` for every accepted document; a refused one is refused only for
    /// observability, and exactly when its lowering is not wf.
    #[test]
    fn wf_of_compiled_documents(rs in rules()) {
        let d = doc(rs);
        let cat = Catalogue::builtin();
        let lowered = lower(&d, &cat).unwrap();
        match compile(&d, &cat) {
            Ok(p) => {
                prop_assert!(wf(&p.policy));
                prop_assert!(cz_authz::cond::policy_wf(&p.policy));
                prop_assert_eq!(&p.policy, &lowered);
            }
            Err(e) => {
                prop_assert_eq!(e.reason, Reason::NotEnvelopeObservable);
                prop_assert!(!wf_in(&lowered, &cat));
            }
        }
        // The refinement: wf implies the Lean Policy.wf.
        prop_assert!(!wf_in(&lowered, &cat) || cz_authz::cond::policy_wf(&lowered));
    }
}

#[test]
fn wf_agrees_with_lean_oracle() {
    // Seeded non-wf documents (lowered without the check) and compiled ones: Lean's `Policy.wf`,
    // returned by `decide`, must equal the Rust one on each.
    let seeded = [
        json!([{"id": "e", "stage": "envelope", "deny": {"protocolIs": "h"}}]),
        json!([{"id": "e", "stage": "envelope", "deny": {"fact": {"pred": "issuer-untrusted", "who": "author"}}}]),
        json!([{"id": "e", "stage": "envelope", "deny": {"or": [{"senderIn": ["x"]}, {"actionIs": "read"}]}}]),
        json!([{"id": "e", "stage": "envelope", "deny": {"fact": {"pred": "issuer-untrusted", "who": "sender"}}}]),
    ];
    let mut lines = Vec::new();
    let mut not_wf = 0;
    for (i, rs) in seeded.iter().enumerate() {
        let d: PolicyDocument = doc(rs.clone());
        let p = lower(&d, &Catalogue::builtin()).unwrap();
        assert!(!wf(&p));
        if !cz_authz::cond::policy_wf(&p) {
            not_wf += 1;
        }
        lines.extend(
            decide_lines(&format!("seeded-{i}"), &p)
                .into_iter()
                .take(10),
        );
    }
    assert_eq!(not_wf, 3, "three seeds break Policy.wf itself");
    for (name, p) in compiled_corpus() {
        lines.extend(decide_lines(&name, &p.policy).into_iter().take(10));
    }
    assert!(lean_agrees(&lines) >= 80);
}
