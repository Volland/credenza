//! The harness's own behaviour, each on a seeded fixture (differential-oracle scenarios), and
//! the recorded corpus.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)

use cz_model::{CaseBody, CaseResult, Decision, Stage};
use cz_oracle::buckets::{empty_buckets, load_kinds};
use cz_oracle::corpus::{
    load_lines, missing_scenarios, missing_scenarios_of, recorded_files, spec_path,
};
use cz_oracle::deviations::{self, FixedClock, SystemClock};
use cz_oracle::generate::Gen;
use cz_oracle::lean::LeanRunner;
use cz_oracle::runner::{FailureKind, Oracle};
use cz_oracle::{env_count, oracle_dir, repo_root};
use std::collections::BTreeSet;

fn oracle() -> Oracle {
    Oracle::from_repo().expect("oracle (run `cd lean && lake build cz-oracle`)")
}

fn scratch(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("cz-oracle-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

// @tg: verifies:: [[openspec:differential-oracle#Shared case format#Unknown kind]]
#[test]
fn unknown_kind_is_an_error_result() {
    let fixture =
        std::fs::read_to_string(oracle_dir().join("fixtures/unknown-kind.jsonl")).unwrap();
    let mut lines: Vec<String> = fixture.lines().map(str::to_string).collect();
    let corpus = load_lines(&recorded_files(&oracle_dir().join("cases"))).unwrap();
    lines.push(corpus[0].clone());
    let out = LeanRunner::locate().unwrap().run(&lines).unwrap();
    assert_eq!(out.len(), 2, "the runner continues after the unknown kind");
    assert_eq!(out[0]["id"], "unknown-kind");
    assert!(
        out[0]["error"]
            .as_str()
            .unwrap()
            .contains("unknown kind 'foo'")
    );
    assert!(out[1].get("result").is_some());
    assert!(
        cz_model::decode_case(lines[0].as_bytes()).is_err(),
        "Rust rejects it too"
    );
}

// @tg: verifies:: [[openspec:differential-oracle#Shared case format#Registered kinds]]
#[test]
fn kinds_registry_has_buckets() {
    let k = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    let names: Vec<&str> = k.kinds.keys().map(String::as_str).collect();
    assert_eq!(
        names,
        [
            "accept",
            "decide",
            "mailbox-trace",
            "query-named",
            "query-noninterference",
            "query-subscribe",
            "query-view",
            "relationship-admission",
            "relationship-step",
            "relationship-trace",
            "route",
            "sync-export",
            "sync-import",
            "sync-trace",
            "visible"
        ]
    );
    assert!(k.kinds.values().all(|e| !e.buckets.is_empty()));
    for authz in ["decide", "route", "visible"] {
        assert_eq!(k.kinds[authz].spec, "authorization-model");
    }
    for query in [
        "query-view",
        "query-noninterference",
        "query-named",
        "query-subscribe",
    ] {
        assert_eq!(k.kinds[query].spec, "record-queries");
    }
    let accept = &k.kinds["accept"];
    assert_eq!(accept.spec, "hybrid-signatures");
    assert_eq!(accept.buckets.len(), 10, "{:?}", accept.buckets);
    assert_eq!(accept.requirements.len(), 4);
}

// @tg: verifies:: [[openspec:differential-oracle#Lean runner#Batch run]]
#[test]
fn batch_of_ten_thousand() {
    let corpus = load_lines(&recorded_files(&oracle_dir().join("cases"))).unwrap();
    let lines: Vec<String> = (0..10_000)
        .map(|i| {
            let mut v: serde_json::Value = serde_json::from_str(&corpus[i % corpus.len()]).unwrap();
            v["id"] = format!("batch/{i}").into();
            v.to_string()
        })
        .collect();
    let out = LeanRunner::locate().unwrap().run(&lines).unwrap();
    assert_eq!(out.len(), 10_000);
    assert!(
        out.iter()
            .enumerate()
            .all(|(i, r)| r["id"] == format!("batch/{i}").as_str())
    );
}

// @tg: verifies:: [[openspec:differential-oracle#Results compared canonically#Both sides error]]
#[test]
fn both_sides_error_fails() {
    let o = oracle();
    let line = r#"{"id":"both-error","kind":"decide","state":{}}"#.to_string();
    let r = o.run_lines(std::slice::from_ref(&line)).unwrap();
    assert!(!r.ok());
    assert_eq!(r.failures[0].id, "both-error");
    assert_eq!(r.failures[0].kind, FailureKind::Error);
    // with `expect: "error"` the same case passes
    let expected = r#"{"id":"both-error","kind":"decide","state":{},"expect":"error"}"#.to_string();
    assert!(o.run_lines(&[expected]).unwrap().ok());
}

// @tg: verifies:: [[openspec:differential-oracle#Generated coverage#Empty bucket]]
#[test]
fn empty_bucket_fails() {
    let o = oracle();
    let g = Gen::from_env();
    let no_binding = |b: CaseBody| -> Vec<CaseBody> {
        if let CaseBody::Decide {
            state,
            policy,
            message,
        } = &b
        {
            let d = cz_authz::decide(state, policy, message);
            if d == (Decision::Refuse {
                stage: Stage::Admission,
                rule: "author-binding".into(),
            }) {
                return vec![];
            }
        }
        vec![b]
    };
    let r = o.run_generated(&g, 20_000, &no_binding).unwrap();
    assert!(r.ok(), "{}", r.summary());
    let k = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    let empty = empty_buckets(&k, &r.seen, &BTreeSet::from(["decide".to_string()]));
    assert!(
        empty
            .iter()
            .any(|b| b == "decide/refuse:admission:author-binding"),
        "{empty:?}"
    );
}

// @tg: verifies:: [[openspec:differential-oracle#Scenario corpus#Scenario without a case]]
#[test]
fn scenario_without_case_fails() {
    let spec =
        std::fs::read_to_string(oracle_dir().join("fixtures/extra-differential-spec.md")).unwrap();
    let ids = BTreeSet::from([
        "authorization-model/Relationship required before admission/Stranger refused".to_string(),
    ]);
    let missing = missing_scenarios("authorization-model", &spec, &ids);
    assert_eq!(
        missing,
        [
            "authorization-model/Relationship required before admission/Differential stranger with no case"
        ]
    );
}

/// Every recorded case agrees, and every scenario of every critical-path spec has a case.
// @tg: verifies:: [[openspec:differential-oracle#Scenario corpus]]
#[test]
fn corpus_all_pass() {
    let o = oracle();
    let lines = load_lines(&recorded_files(&oracle_dir().join("cases"))).unwrap();
    let r = o.run_lines(&lines).unwrap();
    assert!(r.ok(), "{}", r.summary());
    assert!(r.cases >= 82);
    let ids: BTreeSet<String> = lines
        .iter()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let k = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    for e in k.kinds.values() {
        let path = spec_path(&repo_root(), &e.spec).expect("spec of a critical-path capability");
        let spec = std::fs::read_to_string(path).unwrap();
        let missing = missing_scenarios_of(&e.spec, &spec, &ids, &e.requirements);
        assert!(
            missing.is_empty(),
            "scenarios without a corpus case: {missing:?}"
        );
    }
}

/// Every scenario of the critical-path requirements of hybrid-signatures has a corpus case, and the
/// requirements outside the critical path (primitives, checked by vectors) need none.
// Scenario coverage of the accept kind.
// @tg: verifies:: [[openspec:hybrid-signatures#Acceptance cases in the oracle]]
#[test]
fn scenario_coverage_hybrid_signatures() {
    let lines = load_lines(&[oracle_dir().join("cases/hybrid-signatures.jsonl")]).unwrap();
    let ids: BTreeSet<String> = lines
        .iter()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).unwrap()["id"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let k = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    let reqs = &k.kinds["accept"].requirements;
    let spec =
        std::fs::read_to_string(spec_path(&repo_root(), "hybrid-signatures").unwrap()).unwrap();
    assert_eq!(
        missing_scenarios_of("hybrid-signatures", &spec, &ids, reqs),
        Vec::<String>::new()
    );
    let all = missing_scenarios("hybrid-signatures", &spec, &ids);
    assert!(
        all.iter().any(|m| m.ends_with("/X-Wing seal/Round trip")),
        "{all:?}"
    );
}

// @tg: verifies:: [[openspec:differential-oracle#Disagreements become regression cases#Fixed bug stays fixed]]
#[test]
fn fixed_regression_runs_and_passes() {
    let o = oracle();
    let dir = scratch("fixed");
    std::fs::create_dir_all(dir.join("regressions")).unwrap();
    let body = Gen::new(3).case(11).unwrap();
    let mut scratch_oracle = oracle();
    scratch_oracle.regressions = dir.join("regressions");
    let path = scratch_oracle.record_regression(&body).unwrap();
    let files = recorded_files(&dir);
    assert_eq!(files, [path]);
    let r = o.run_lines(&load_lines(&files).unwrap()).unwrap();
    assert_eq!(r.cases, 1);
    assert!(r.ok(), "{}", r.summary());
}

// @tg: verifies:: [[openspec:differential-oracle#Deviations expire#Expired deviation]]
#[test]
fn expired_deviation_fails() {
    let d = deviations::load(&oracle_dir().join("fixtures/deviation-expired.toml")).unwrap();
    let err = deviations::check(&d, &FixedClock((2026, 12, 20))).unwrap_err();
    assert!(
        err.contains("Relationship required before admission/Owner needs no relationship"),
        "{err}"
    );
    assert!(deviations::check(&d, &FixedClock((1999, 12, 31))).is_ok());
}

/// The repository's deviations are all current.
#[test]
fn deviations_current() {
    let d = deviations::load(&oracle_dir().join("deviations.toml")).unwrap();
    for line in deviations::check(&d, &SystemClock).unwrap() {
        eprintln!("{line}");
    }
}

#[test]
fn generator_stats() {
    let o = oracle();
    let n = env_count("ORACLE_STATS_CASES", 10_000);
    let mut k = o;
    k.keep_rust = true;
    let g = Gen::from_env();
    let decides = |b: CaseBody| match b {
        CaseBody::Decide { .. } => vec![b],
        _ => vec![],
    };
    let r = k.run_generated(&g, n, &decides).unwrap();
    assert!(r.ok(), "{}", r.summary());
    let rate = r.admissions() as f64 / r.cases as f64;
    eprintln!("decide cases: {}, admission rate {rate:.3}", r.cases);
    for (kind, m) in &r.seen {
        eprintln!("{kind}: {m:?}");
    }
    let wf = r
        .rust
        .iter()
        .filter(|(_, x)| matches!(x, Some((_, CaseResult::Decision { wf: true, .. }))))
        .count();
    eprintln!("well-formed policies: {wf}");
    assert!(rate >= 0.30, "admission rate {rate}");
}
