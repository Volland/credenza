//! The facade is a pass-through (m0-bindings task 2.1): every recorded oracle case, and generated
//! cases of every kind, give through the facade the JCS result `cz-oracle` computes from the core.
//! A binding conformance runner does exactly what `facade_result` does, in its own language.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

use serde_json::{Value, json};

/// Run one oracle case through the facade the way a binding runner does: build the opaque objects
/// from the case's JSON parts, call the facade, assemble the result JSON, JCS it.
fn facade_result(case: &Value) -> String {
    let part = |k: &str| case[k].to_string();
    let result = match case["kind"].as_str().unwrap() {
        "decide" => {
            let s = credenza::State::from_json(&part("state")).unwrap();
            let p = credenza::Policy::from_json(&part("policy")).unwrap();
            let m = credenza::Message::from_json(&part("message")).unwrap();
            let d = credenza::decide(&s, &p, &m);
            format!(
                r#"{{"decision":{},"wf":{}}}"#,
                d.to_json(),
                credenza::policy_wf(&p)
            )
        }
        "route" => {
            let host: credenza::Host = serde_json::from_value(case["host"].clone()).unwrap();
            let s = credenza::State::from_json(&part("state")).unwrap();
            let p = credenza::Policy::from_json(&part("policy")).unwrap();
            let m = credenza::Message::from_json(&part("message")).unwrap();
            format!(
                r#"{{"outcome":{}}}"#,
                credenza::route(host, &s, &p, &m).to_json()
            )
        }
        "visible" => {
            let s = credenza::State::from_json(&part("state")).unwrap();
            let g = credenza::Grant::from_json(&part("grant")).unwrap();
            let r = credenza::Record::from_json(&part("record")).unwrap();
            let v = credenza::visible(&s, &g, &r, case["at"].as_u64().unwrap());
            format!(r#"{{"visible":{v}}}"#)
        }
        "accept" if case.get("composite").is_some() => {
            let c = &case["composite"];
            let a = credenza::accept_composite(
                c["ed25519"].as_bool().unwrap(),
                c["mlDsa65"].as_bool().unwrap(),
            );
            format!(r#"{{"accepted":{a}}}"#)
        }
        "accept" => {
            let req: credenza::Strength = serde_json::from_value(case["required"].clone()).unwrap();
            let inbound = match credenza::accept_inbound(req, &part("proofs")) {
                Ok(s) => json!({ "ok": s }),
                Err(e) => json!({ "error": lower_first(e.code()) }),
            };
            json!({ "inbound": inbound }).to_string()
        }
        k => panic!("unknown kind {k}"),
    };
    credenza::jcs(&result).unwrap()
}

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map(|f| f.to_lowercase().collect::<String>() + c.as_str())
        .unwrap_or_default()
}

fn core_result(case: &Value) -> String {
    let c = cz_model::decode_case(case.to_string().as_bytes()).unwrap();
    let r = serde_json::to_string(&cz_oracle::runner::rust_result(&c)).unwrap();
    credenza::jcs(&r).unwrap()
}

// @tg: [[openspec:language-bindings#Bindings return what the core returns]]
#[test]
fn corpus_through_facade_equals_core() {
    let root = cz_oracle::repo_root();
    let files = cz_oracle::corpus::recorded_files(&root.join("lean/oracle/cases"));
    // The kinds the bindings answer (language-bindings "Bindings return what the core returns").
    let lines: Vec<String> = cz_oracle::corpus::load_lines(&files)
        .unwrap()
        .into_iter()
        .filter(|l| cz_oracle::corpus::is_binding_case(l))
        .collect();
    assert!(!lines.is_empty());
    let mut ran = 0usize;
    for line in &lines {
        let case: Value = serde_json::from_str(line).unwrap();
        assert_eq!(facade_result(&case), core_result(&case), "{}", case["id"]);
        ran += 1;
    }
    assert_eq!(ran, lines.len());
    println!(
        "corpus_passthrough: ran={ran} corpus={} mismatches=0",
        lines.len()
    );
}

#[test]
fn generated_cases_through_facade_equal_core() {
    use proptest::strategy::ValueTree as _;
    for g in [
        cz_oracle::generate::Gen::new(7),
        cz_oracle::generate::Gen::accept(7),
    ] {
        for i in 0..1_000 {
            let body = g.tree(i).unwrap().current();
            let case = serde_json::to_value(cz_model::Case {
                id: format!("gen/{i}"),
                expect: None,
                body,
            })
            .unwrap();
            assert_eq!(facade_result(&case), core_result(&case), "seed 7 case {i}");
        }
    }
}
