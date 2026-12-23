//! Differential compilation (m1-protocols-grants-policy task 3.1): protocol documents compiled by
//! `cz-protocol` and run as `decide`/`route` cases through `cz-authz` and the Lean model, which
//! must agree on every decision and witness.
//!
//! Two sources: generated documents (a proptest strategy over the generator's type tree `a`,
//! `a/b`, `a/b/c`, `d`) substituted for the generated cases' protocols, and the
//! protocol-definitions fixture corpus (chat, credential wallet, social graph) with the
//! generator's paths mapped onto the fixture's types.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)

mod common;

use common::{decide_like, oracle};
use cz_model::{CaseBody, CaseResult, Decision, Outcome, Protocol, Witness};
use cz_oracle::generate::{Gen, all_paths};
use cz_oracle::runner::RunReport;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use serde_json::{Map, Value, json};

const PROTOCOLS: [&str; 3] = ["P0", "P1", "P2"];

/// A type's `$actions`, whether it is an open inbox, and its custody.
type TypeDecl = (Vec<Value>, bool, Option<&'static str>);

// --- a generator of protocol documents ---------------------------------------------------------

fn action() -> BoxedStrategy<&'static str> {
    prop::sample::select(vec![
        "create",
        "read",
        "update",
        "delete",
        "query",
        "subscribe",
        "process",
    ])
    .boxed()
}

fn can() -> BoxedStrategy<Vec<&'static str>> {
    prop::collection::btree_set(action(), 1..4)
        .prop_map(|s| s.into_iter().collect())
        .boxed()
}

/// One action rule of type `path`, among the declared `types`.
fn rule(path: Vec<String>, types: Vec<Vec<String>>) -> BoxedStrategy<Value> {
    let ancestors: Vec<String> = (1..path.len()).map(|n| path[..n].join("/")).collect();
    let roles: Vec<String> = types.iter().map(|t| t.join("/")).collect();
    let anyone = can()
        .prop_map(|c| json!({"who": "anyone", "can": c}))
        .boxed();
    let role = (prop::sample::select(roles), can())
        .prop_map(|(r, c)| json!({"role": r, "can": c}))
        .boxed();
    if ancestors.is_empty() {
        prop_oneof![3 => anyone, 1 => role].boxed()
    } else {
        let rel = (
            prop::sample::select(vec!["author", "recipient"]),
            prop::sample::select(ancestors),
            can(),
        )
            .prop_map(|(w, of, c)| json!({"who": w, "of": of, "can": c}))
            .boxed();
        prop_oneof![2 => anyone, 3 => rel, 1 => role].boxed()
    }
}

/// A valid protocol document over a subset of the generator's types.
fn document() -> BoxedStrategy<Value> {
    (any::<bool>(), any::<bool>(), any::<bool>())
        .prop_flat_map(|(ab, abc, d)| {
            let mut types: Vec<Vec<String>> = vec![vec!["a".into()]];
            if ab {
                types.push(vec!["a".into(), "b".into()]);
                if abc {
                    types.push(vec!["a".into(), "b".into(), "c".into()]);
                }
            }
            if d {
                types.push(vec!["d".into()]);
            }
            let per_type: Vec<BoxedStrategy<TypeDecl>> = types
                .iter()
                .map(|t| {
                    (
                        prop::collection::vec(rule(t.clone(), types.clone()), 0..4),
                        prop::bool::weighted(0.2),
                        prop::option::of(prop::sample::select(vec!["node", "owner"])),
                    )
                        .boxed()
                })
                .collect();
            (Just(types), per_type)
        })
        .prop_map(|(types, decls)| {
            let mut structure = Map::new();
            for (t, (actions, inbox, custody)) in types.iter().zip(decls) {
                let mut ty = json!({"$actions": actions, "dataFormats": ["application/json"]});
                if inbox {
                    ty["inbox"] = json!("open");
                }
                if let Some(c) = custody {
                    ty["custody"] = json!(c);
                }
                insert(&mut structure, t, ty);
            }
            json!({
                "@context": cz_jsonld::PROTOCOL_CONTEXT_V1,
                "type": "CredenzaProtocol",
                "uri": "https://example.org/generated",
                "structure": structure,
            })
        })
        .boxed()
}

/// Puts type `ty` at `path` in a nested structure (parents first).
fn insert(structure: &mut Map<String, Value>, path: &[String], ty: Value) {
    let (last, parents) = path.split_last().unwrap();
    let mut cur = structure;
    for p in parents {
        cur = cur.get_mut(p).unwrap().as_object_mut().unwrap();
    }
    cur.insert(last.clone(), ty);
}

fn document_from(seed: u64) -> Value {
    let mut bytes = [0u8; 32];
    bytes[..8].copy_from_slice(&seed.to_le_bytes());
    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &bytes),
    );
    document().new_tree(&mut runner).unwrap().current()
}

fn compiled(doc: &Value) -> Protocol {
    let bytes = serde_json::to_vec(doc).unwrap();
    cz_protocol::check(&bytes, &cz_jsonld::PinManifest::builtin())
        .unwrap_or_else(|e| panic!("generated document does not compile: {e}\n{doc}"))
        .protocol
}

/// The admissions whose witness is a compiled action rule.
fn protocol_actions(r: &RunReport) -> usize {
    r.rust
        .iter()
        .filter(|(_, x)| {
            matches!(
                x,
                Some((
                    _,
                    CaseResult::Decision {
                        decision: Decision::Admit {
                            w: Witness::ProtocolAction { .. }
                        },
                        ..
                    } | CaseResult::Outcome {
                        outcome: Outcome::Projected {
                            w: Witness::ProtocolAction { .. }
                        }
                    }
                ))
            )
        })
        .count()
}

// --- substitution into generated cases ---------------------------------------------------------

fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// Every string equal to a key of `names` becomes its value.
fn rename(v: &mut Value, names: &[(String, String)]) {
    match v {
        Value::String(s) => {
            if let Some((_, to)) = names.iter().find(|(from, _)| from == s) {
                *s = to.clone();
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|x| rename(x, names)),
        Value::Object(o) => o.values_mut().for_each(|x| rename(x, names)),
        _ => {}
    }
}

/// Every array that is one of the generator's paths (or a prefix of one) becomes `map(path)`.
fn remap_paths(v: &mut Value, map: &dyn Fn(&[String]) -> Vec<String>) {
    match v {
        Value::Array(a) => {
            let segs: Option<Vec<String>> =
                a.iter().map(|x| x.as_str().map(str::to_string)).collect();
            if let Some(segs) = segs
                && !segs.is_empty()
                && all_paths().contains(&segs)
            {
                *v = json!(map(&segs));
                return;
            }
            a.iter_mut().for_each(|x| remap_paths(x, map));
        }
        Value::Object(o) => o.values_mut().for_each(|x| remap_paths(x, map)),
        _ => {}
    }
}

/// `body` with protocol `name` replaced by `p`, every reference to `name` renamed to `p.hash`.
fn substitute(body: &CaseBody, compiled: &[(&str, Protocol)]) -> CaseBody {
    let mut v = serde_json::to_value(body).unwrap();
    let names: Vec<(String, String)> = compiled
        .iter()
        .map(|(n, p)| ((*n).to_string(), p.hash.clone()))
        .collect();
    rename(&mut v, &names);
    let mut b: CaseBody = serde_json::from_value(v).unwrap();
    if let Some(s) = cz_oracle::mutators::state_mut(&mut b) {
        for (_, p) in compiled {
            for q in &mut s.protocols {
                if q.hash == p.hash {
                    *q = p.clone();
                }
            }
        }
    }
    b
}

/// Generated decide/route cases whose protocols are compiled generated documents.
#[test]
fn protocol_compile_generated_documents_agree() {
    let n = cz_oracle::env_count("ORACLE_PROTOCOL", 3_000);
    let make = |b: CaseBody| -> Vec<CaseBody> {
        if !decide_like(&b) {
            return vec![];
        }
        let seed = fnv(serde_json::to_string(&b).unwrap().as_bytes());
        let compiled: Vec<(&str, Protocol)> = PROTOCOLS
            .iter()
            .enumerate()
            .map(|(k, name)| (*name, compiled(&document_from(seed ^ (k as u64 + 1)))))
            .collect();
        // Distinct generated documents with equal hashes would merge two protocols.
        let mut hashes: Vec<&str> = compiled.iter().map(|(_, p)| p.hash.as_str()).collect();
        hashes.sort_unstable();
        hashes.dedup();
        if hashes.len() < compiled.len() {
            return vec![];
        }
        vec![substitute(&b, &compiled)]
    };
    let mut o = oracle();
    o.keep_rust = true;
    let r = o
        .run_generated(&Gen::from_env(), n, &make)
        .expect("oracle run");
    eprintln!("{}", r.summary());
    assert!(r.ok(), "{}", r.summary());
    assert!(r.cases >= n, "only {} cases ran", r.cases);
    eprintln!(
        "admissions {}, under a compiled action rule {}",
        r.admissions(),
        protocol_actions(&r)
    );
    assert!(
        protocol_actions(&r) > 0,
        "the compiled rules never admitted"
    );
}

// --- the fixture corpus ------------------------------------------------------------------------

fn fixture(name: &str) -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../cz-protocol/tests/fixtures")
        .join(format!("{name}.json"));
    serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
}

/// The generator's tree mapped onto a fixture: `a` → a top-level type with a child, `a/b` → that
/// child, `a/b/c` → its first child (or an undeclared path), `d` → another top-level type.
fn path_map(p: &Protocol) -> impl Fn(&[String]) -> Vec<String> + use<> {
    let paths: Vec<Vec<String>> = p.rules.iter().map(|t| t.path.clone()).collect();
    let child_of = |parent: &[String]| {
        paths
            .iter()
            .find(|q| q.len() == parent.len() + 1 && q.starts_with(parent))
            .cloned()
    };
    let a = paths
        .iter()
        .find(|q| q.len() == 1 && child_of(q).is_some())
        .cloned()
        .unwrap();
    let ab = child_of(&a).unwrap();
    let abc = child_of(&ab).unwrap_or_else(|| [ab.clone(), vec!["undeclared".into()]].concat());
    let d = paths
        .iter()
        .find(|q| q.len() == 1 && **q != a)
        .cloned()
        .unwrap_or_else(|| vec!["undeclared".into()]);
    move |segs: &[String]| match segs.len() {
        1 if segs[0] == "a" => a.clone(),
        1 => d.clone(),
        2 => ab.clone(),
        _ => abc.clone(),
    }
}

// @tg: verifies:: [[openspec:protocol-definitions#Compilation to the Lean protocol model#Compiled protocols in the oracle]]
#[test]
fn protocol_compile_fixture_corpus_agrees() {
    let per_fixture = cz_oracle::env_count("ORACLE_PROTOCOL_FIXTURE", 1_500);
    let mut o = oracle();
    o.keep_rust = true;
    let generator = Gen::from_env();
    for name in ["chat", "wallet", "social"] {
        let p = compiled(&fixture(name));
        let map = path_map(&p);
        let make = |b: CaseBody| -> Vec<CaseBody> {
            if !decide_like(&b) {
                return vec![];
            }
            let mut v = serde_json::to_value(&b).unwrap();
            remap_paths(&mut v, &map);
            let mapped: CaseBody = serde_json::from_value(v).unwrap();
            vec![substitute(&mapped, &[("P0", p.clone())])]
        };
        let r = o
            .run_generated(&generator, per_fixture, &make)
            .expect("oracle run");
        eprintln!("{name}: {}", r.summary());
        assert!(r.ok(), "{name}: {}", r.summary());
        assert!(r.cases >= per_fixture, "{name}: only {} cases ran", r.cases);
        eprintln!(
            "{name}: admissions {}, under a compiled action rule {}",
            r.admissions(),
            protocol_actions(&r)
        );
        assert!(
            protocol_actions(&r) > 0,
            "{name}: the compiled rules never admitted"
        );
    }
}
