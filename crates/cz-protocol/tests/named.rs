//! Named-query declarations at install (m3-named-queries task 5.2): budgets present and within
//! the ceilings (D4), `LIMIT` within `maxRows` (D3), declared parameters equal the template's, and
//! a template that reads only the protocol's own vocabulary.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_protocol::{ProtocolError, parse_protocol_doc, validate};
use serde_json::{Value, json};

const NAME: &str = "https://schema.org/name";
const CITY: &str = "https://schema.org/city";
const PERSON: &str = "https://schema.org/Person";

fn base(queries: Value) -> Value {
    let mut d = doc(
        "https://example.org/contacts",
        json!({"contact": {
            "$actions": [{"who": "anyone", "can": ["read", "query"]}],
            "dataFormats": ["application/ld+json"],
            "shapes": [{
                "id": "https://example.org/contact-shape",
                "sh:targetClass": PERSON,
                "sh:property": [{"sh:path": NAME}, {"sh:path": CITY}],
            }],
        }}),
    );
    d["queries"] = queries;
    d
}

fn query(template: &str) -> Value {
    json!({"template": template, "maxRows": 100, "maxSteps": 10000, "maxBindings": 1000})
}

fn reason(d: &Value) -> (String, String) {
    let bytes = serde_json::to_vec(d).unwrap();
    let parsed = parse_protocol_doc(&bytes).and_then(|p| validate(&p).map(|()| p));
    match parsed {
        Err(ProtocolError::Invalid(i)) => (i.pointer, i.reason),
        other => panic!("expected InvalidProtocol, got {other:?}"),
    }
}

fn accepted(d: &Value) {
    let bytes = serde_json::to_vec(d).unwrap();
    validate(&parse_protocol_doc(&bytes).unwrap()).unwrap();
}

#[test]
fn named_a_declared_query_installs() {
    let mut q = query(&format!(
        "SELECT ?s WHERE {{ ?s <{CITY}> $c . ?s <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <{PERSON}> }} LIMIT 10"
    ));
    q["params"] = json!(["c"]);
    accepted(&base(json!({"byCity": q})));
}

// @tg: verifies:: [[openspec:protocol-definitions#Named queries are declared with budgets#Budget missing]]
#[test]
fn named_budget_missing() {
    for key in ["maxRows", "maxSteps", "maxBindings"] {
        let mut q = query(&format!("SELECT ?s WHERE {{ ?s <{NAME}> ?n }}"));
        q.as_object_mut().unwrap().remove(key);
        let (ptr, why) = reason(&base(json!({"names": q})));
        assert_eq!(ptr, format!("/queries/names/{key}"));
        assert!(why.contains("names") && why.contains(key), "{why}");
    }
}

// @tg: verifies:: [[openspec:protocol-definitions#Named queries are declared with budgets#Query reads another protocol]]
#[test]
fn named_query_reads_another_protocol() {
    let t = "SELECT ?s WHERE { ?s <https://other.example/secret> ?v }";
    let (ptr, why) = reason(&base(json!({"leak": query(t)})));
    assert_eq!(ptr, "/queries/leak/template");
    assert!(
        why.contains("leak") && why.contains("https://other.example/secret"),
        "{why}"
    );
    let t = "SELECT ?s WHERE { ?s <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://other.example/Thing> }";
    let (_, why) = reason(&base(json!({"leak": query(t)})));
    assert!(why.contains("https://other.example/Thing"), "{why}");
}

#[test]
fn named_budgets_above_the_ceilings_are_refused() {
    for (key, over) in [
        ("maxRows", 10_001),
        ("maxSteps", 1_000_001),
        ("maxBindings", 100_001),
    ] {
        let mut q = query(&format!("SELECT ?s WHERE {{ ?s <{NAME}> ?n }}"));
        q[key] = json!(over);
        let (ptr, _) = reason(&base(json!({"names": q})));
        assert_eq!(ptr, format!("/queries/names/{key}"));
        q[key] = json!(over - 1);
        accepted(&base(json!({"names": q})));
    }
}

#[test]
fn named_limit_must_fit_max_rows() {
    let t = |l: u32| format!("SELECT ?s WHERE {{ ?s <{NAME}> ?n }} LIMIT {l}");
    let (ptr, why) = reason(&base(json!({"names": query(&t(101))})));
    assert_eq!(ptr, "/queries/names/template");
    assert!(why.contains("LIMIT 101"), "{why}");
    accepted(&base(json!({"names": query(&t(100))})));
    // No LIMIT is fine: an oversized result is BudgetExceeded rows, never a silent cut.
    accepted(&base(
        json!({"names": query(&format!("SELECT ?s WHERE {{ ?s <{NAME}> ?n }}"))}),
    ));
}

#[test]
fn named_params_must_match_the_template() {
    let t = format!("SELECT ?s WHERE {{ ?s <{CITY}> $c }}");
    let (ptr, _) = reason(&base(json!({"q": query(&t)})));
    assert_eq!(ptr, "/queries/q/params");
    let mut q = query(&t);
    q["params"] = json!(["c", "d"]);
    reason(&base(json!({"q": q})));
    q["params"] = json!(["c", "c"]);
    reason(&base(json!({"q": q})));
    q["params"] = json!(["c"]);
    accepted(&base(json!({"q": q})));
}

#[test]
fn named_a_template_outside_the_subset_is_refused_naming_the_query() {
    let (ptr, why) = reason(&base(
        json!({"opt": query("SELECT ?s WHERE { OPTIONAL { ?s <x> ?o } }")}),
    ));
    assert_eq!(ptr, "/queries/opt/template");
    assert!(why.contains("opt"), "{why}");
}

#[test]
fn named_declaration_members_are_closed() {
    let mut q = query(&format!("SELECT ?s WHERE {{ ?s <{NAME}> ?n }}"));
    q["timeout"] = json!(5);
    assert_eq!(reason(&base(json!({"q": q}))).0, "/queries/q/timeout");
    let mut q = query(&format!("SELECT ?s WHERE {{ ?s <{NAME}> ?n }}"));
    q["maxRows"] = json!("many");
    assert_eq!(reason(&base(json!({"q": q}))).0, "/queries/q/maxRows");
}
