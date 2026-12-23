//! Deny-only (task 5.5, design D18): `allow`, `grant` and `override` are refused with
//! `allow-not-supported`, and adding one compiled rule to a policy never turns a refusal into an
//! admission (in Rust over generated states and messages, and in Lean over the M0 corpus).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::{CaseBody, Decision};
use cz_policy::{Catalogue, PolicyDocument, Reason, compile};
use proptest::prelude::*;
use serde_json::{Value, json};

// @tg: verifies:: [[openspec:policy-records#Policy has no allow rules#Attempted allow]]
#[test]
fn restrict_only_attempted_allow() {
    let d = doc(
        json!([{"id": "let-x-in", "stage": "admission", "allow": {"senderIn": ["did:peer:2.x"]}}]),
    );
    let e = compile(&d, &Catalogue::builtin()).unwrap_err();
    assert_eq!(
        (e.rule.as_str(), e.reason),
        ("let-x-in", Reason::AllowNotSupported)
    );
    assert_eq!(e.reason.as_str(), "allow-not-supported");
    for construct in ["grant", "override"] {
        let d = doc(json!([{"id": "r", "stage": "admission", construct: "always"}]));
        assert_eq!(
            compile(&d, &Catalogue::builtin()).unwrap_err().reason,
            Reason::AllowNotSupported
        );
    }
    // At the document level and nested inside a condition.
    let top = PolicyDocument::from_value(&json!({
        "@context": "urn:credenza:context:policy:v1",
        "type": "PolicyDocument",
        "allow": {"senderIn": ["did:peer:2.x"]},
    }))
    .unwrap();
    assert_eq!(
        compile(&top, &Catalogue::builtin()).unwrap_err().reason,
        Reason::AllowNotSupported
    );
    let nested = doc(
        json!([{"id": "r", "stage": "admission", "deny": {"not": {"allow": {"senderIn": ["x"]}}}}]),
    );
    assert_eq!(
        compile(&nested, &Catalogue::builtin()).unwrap_err().reason,
        Reason::AllowNotSupported
    );
}

static CORPUS: std::sync::LazyLock<Vec<(String, cz_policy::CompiledPolicy)>> =
    std::sync::LazyLock::new(compiled_corpus);

/// One deny rule over every condition form the corpus states can satisfy.
fn extra_rule() -> impl Strategy<Value = Value> {
    let atom = prop_oneof![
        Just(json!("always")),
        Just(json!({"actionIs": "create"})),
        Just(json!({"actionIs": "read"})),
        Just(json!({"fact": {"pred": "blocked", "who": "sender"}})),
        Just(json!({"fact": {"pred": "issuer-untrusted", "who": "author"}})),
        Just(json!({"fact": {"pred": "no-presented-vc", "who": "author"}})),
    ];
    let cond = atom.prop_recursive(2, 6, 2, |inner| {
        prop_oneof![
            inner.clone().prop_map(|c| json!({"not": c})),
            prop::collection::vec(inner.clone(), 1..=2).prop_map(|cs| json!({"and": cs})),
            prop::collection::vec(inner, 1..=2).prop_map(|cs| json!({"or": cs})),
        ]
    });
    (prop_oneof![Just("admission"), Just("post")], cond).prop_map(|(stage, c)| {
        if stage == "post" {
            json!({"id": "extra", "stage": stage, "when": c, "effect": {"notify": {}}})
        } else {
            json!({"id": "extra", "stage": stage, "deny": c})
        }
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Adding a rule never admits a message the smaller policy refused (M0 "Policy only
    /// restricts"), over the generated decide cases of the differential harness.
    #[test]
    fn restrict_only_adding_a_rule_never_admits(
        body in cz_oracle::generate::case_body(),
        corpus_ix in 0usize..5,
        extra in extra_rule(),
    ) {
        let CaseBody::Decide { state, message, .. } = body else {
            return Ok(());
        };
        let compiled = &*CORPUS;
        let (_, base) = &compiled[corpus_ix % compiled.len()];
        let extra_rule = compile(&doc(json!([extra])), &Catalogue::builtin()).unwrap();
        let small = base.policy.clone();
        let mut big = small.clone();
        big.extend(extra_rule.policy);
        let state = with_policy_facts(&state, &message, &big, corpus_ix);
        let d_small = cz_authz::decide(&state, &small, &message);
        let d_big = cz_authz::decide(&state, &big, &message);
        if matches!(d_big, Decision::Admit { .. }) {
            prop_assert_eq!(d_small, d_big);
        }
    }
}

// @tg: verifies:: [[openspec:policy-records#Policy has no allow rules#Monotone in rules]]
#[test]
fn restrict_only_monotone_in_rules_lean_oracle() {
    let extras = [
        json!({"id": "extra", "stage": "admission", "deny": {"fact": {"pred": "issuer-untrusted", "who": "author"}}}),
        json!({"id": "extra", "stage": "envelope", "deny": {"fact": {"pred": "blocked", "who": "sender"}}}),
        json!({"id": "extra", "stage": "admission", "deny": {"not": {"actionIs": "read"}}}),
    ];
    let mut lines = Vec::new();
    let mut pairs = Vec::new();
    for (name, base) in compiled_corpus() {
        for (k, extra) in extras.iter().enumerate() {
            let x = compile(&doc(json!([extra])), &Catalogue::builtin()).unwrap();
            let mut big = base.policy.clone();
            big.extend(x.policy);
            for (i, (id, state, message)) in m0_decide_cases().into_iter().enumerate() {
                let state = with_policy_facts(&state, &message, &big, i);
                for (tag, p) in [("small", &base.policy), ("big", &big)] {
                    lines.push(
                        cz_oracle::runner::case_line(
                            &format!("{name}/{k}/{tag}/{id}"),
                            &CaseBody::Decide {
                                state: state.clone(),
                                policy: p.clone(),
                                message: message.clone(),
                            },
                        )
                        .unwrap(),
                    );
                }
                pairs.push((
                    cz_authz::decide(&state, &base.policy, &message),
                    cz_authz::decide(&state, &big, &message),
                ));
            }
        }
    }
    // Lean agrees with Rust on both sides of every pair ...
    assert!(lean_agrees(&lines) >= 600);
    // ... and no message admitted under the larger policy was refused under the smaller one.
    let mut admitted = 0;
    for (small, big) in pairs {
        if matches!(big, Decision::Admit { .. }) {
            admitted += 1;
            assert_eq!(small, big);
        }
    }
    assert!(admitted > 0);
}
