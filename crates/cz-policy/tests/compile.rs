//! The policy compiler (task 5.3): the corpus `tests/corpus/*.json` compiles to its expected M0
//! `Policy` and settings or fails with its named error, and every compiled policy agrees with the
//! Lean model on the M0 decide corpus.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_policy::{Catalogue, PolicyCompileError, PolicyDocument, Reason, compile};
use serde_json::{Value, json};

fn compile_value(v: &Value) -> Result<cz_policy::CompiledPolicy, PolicyCompileError> {
    let doc = PolicyDocument::from_value(v)?;
    compile(&doc, &Catalogue::builtin())
}

#[test]
fn compile_corpus_matches_expected() {
    let cases = corpus();
    assert!(cases.len() >= 12, "corpus has {} cases", cases.len());
    for c in cases {
        let got = compile_value(&c.document);
        match c.expect.get("error") {
            Some(e) => {
                let err = got.expect_err(&c.name);
                assert_eq!(json!(err.rule), e["rule"], "{}: {err}", c.name);
                assert_eq!(json!(err.reason), e["reason"], "{}: {err}", c.name);
            }
            None => {
                let p = got.unwrap_or_else(|e| panic!("{}: {e}", c.name));
                assert_eq!(
                    serde_json::to_value(&p.policy).unwrap(),
                    c.expect["policy"],
                    "{}",
                    c.name
                );
                assert_eq!(
                    serde_json::to_value(&p.settings).unwrap(),
                    c.expect["settings"],
                    "{}",
                    c.name
                );
                assert!(cz_policy::wf(&p.policy), "{}", c.name);
            }
        }
    }
}

// @tg: verifies:: [[openspec:policy-records#Policy compiles to the model policy#Compiled form in the oracle]]
#[test]
fn compile_corpus_agrees_with_lean_oracle() {
    let mut n = 0;
    for (name, p) in compiled_corpus() {
        let lines = decide_lines(&name, &p.policy);
        assert!(!lines.is_empty());
        // The compiled policy is accepted by the case format as is.
        for l in &lines {
            cz_model::decode_case(l.as_bytes()).unwrap();
        }
        n += lean_agrees(&lines);
    }
    assert!(n >= 300, "only {n} cases compared");
}

// @tg: verifies:: [[openspec:policy-records#Policy compiles to the model policy#Duplicate rule id]]
#[test]
fn compile_duplicate_rule_id() {
    let d = doc(json!([
        {"id": "no-strangers", "stage": "envelope", "deny": {"fact": {"pred": "blocked", "who": "sender"}}},
        {"id": "no-strangers", "stage": "admission", "deny": "always"},
    ]));
    let e = compile(&d, &Catalogue::builtin()).unwrap_err();
    assert_eq!(
        (e.rule.as_str(), e.reason),
        ("no-strangers", Reason::DuplicateId)
    );
    assert_eq!(e.reason.as_str(), "duplicate-id");
}

// @tg: verifies:: [[openspec:policy-records#Policy compiles to the model policy#Unknown predicate]]
#[test]
fn compile_unknown_predicate() {
    let d = doc(json!([
        {"id": "friendly", "stage": "admission", "deny": {"fact": {"pred": "is-friendly", "who": "author"}}},
    ]));
    let e = compile(&d, &Catalogue::builtin()).unwrap_err();
    assert_eq!(
        (e.rule.as_str(), e.reason),
        ("friendly", Reason::UnknownPredicate)
    );
    // ... and in a vpGated mode.
    let mut d = PolicyDocument::empty();
    d.relationships = Some(cz_policy::RelationshipsDoc {
        mode: Some(json!({"vpGated": "is-friendly"})),
        node_may_accept: None,
        cooldown: None,
    });
    assert_eq!(
        compile(&d, &Catalogue::builtin()).unwrap_err().reason,
        Reason::UnknownPredicate
    );
}

#[test]
fn compile_unknown_stage_and_malformed() {
    let e = compile(
        &doc(json!([{"id": "x", "stage": "commit", "deny": "always"}])),
        &Catalogue::builtin(),
    )
    .unwrap_err();
    assert_eq!(e.reason, Reason::UnknownStage);
    for bad in [
        json!([{"id": "", "stage": "admission", "deny": "always"}]),
        json!([{"id": "x", "stage": "admission"}]),
        json!([{"id": "x", "stage": "admission", "deny": {"senderIn": "did:x"}}]),
        json!([{"id": "x", "stage": "admission", "deny": {"and": []}}]),
        json!([{"id": "x", "stage": "admission", "deny": {"fact": {"pred": "blocked"}}}]),
        json!([{"id": "x", "stage": "admission", "deny": {"maybe": true}}]),
        json!([{"id": "x", "stage": "post", "deny": "always", "effect": {"notify": {}}}]),
        json!([{"id": "x", "stage": "post", "when": "always"}]),
        json!([{"id": "x", "stage": "post", "when": "always", "effect": {"notify": {"body": "hi"}}}]),
    ] {
        let e = compile(&doc(bad.clone()), &Catalogue::builtin()).unwrap_err();
        assert_eq!(e.reason, Reason::Malformed, "{bad}: {e}");
    }
    // Closed document: an unknown field is malformed.
    let e = compile_value(&json!({
        "@context": "urn:credenza:context:policy:v1",
        "type": "PolicyDocument",
        "colour": "blue",
    }))
    .unwrap_err();
    assert_eq!(e.reason, Reason::Malformed);
}

#[test]
fn compile_folds_n_ary_conditions_to_the_right_in_document_order() {
    let d = doc(json!([
        {"id": "a", "stage": "admission", "deny": {"or": [{"senderIn": ["x"]}, {"senderIn": ["y"]}, {"senderIn": ["z"]}]}},
        {"id": "b", "stage": "envelope", "deny": {"not": {"senderIn": ["x"]}}},
    ]));
    let p = compile(&d, &Catalogue::builtin()).unwrap();
    assert_eq!(
        serde_json::to_value(&p.policy).unwrap(),
        json!([
            {"id": "a", "stage": "admission", "deny": {"t": "or", "a": {"t": "senderIn", "vs": ["x"]},
                "b": {"t": "or", "a": {"t": "senderIn", "vs": ["y"]}, "b": {"t": "senderIn", "vs": ["z"]}}}},
            {"id": "b", "stage": "envelope", "deny": {"t": "not", "c": {"t": "senderIn", "vs": ["x"]}}},
        ])
    );
}
