//! Shared fixtures of the policy suites: the compiler corpus, document builders, and decide cases
//! of the M0 corpus re-run under compiled policies through the Lean oracle.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use cz_model::{CaseBody, Message, Policy, State, Subject, decode_case};
use cz_policy::{Catalogue, CompiledPolicy, PolicyDocument, collect_facts, compile};
use serde_json::{Value, json};

/// One corpus file: a document and either its compiled policy and settings, or its error.
pub struct CorpusCase {
    pub name: String,
    pub document: Value,
    pub expect: Value,
}

pub fn corpus() -> Vec<CorpusCase> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
        .into_iter()
        .map(|p| {
            let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            CorpusCase {
                name: p.file_stem().unwrap().to_string_lossy().to_string(),
                document: v["document"].clone(),
                expect: v,
            }
        })
        .collect()
}

/// The compiled policies of every corpus document that compiles.
pub fn compiled_corpus() -> Vec<(String, CompiledPolicy)> {
    corpus()
        .into_iter()
        .filter(|c| c.expect.get("error").is_none())
        .map(|c| {
            let doc = PolicyDocument::from_value(&c.document).unwrap();
            (c.name, compile(&doc, &Catalogue::builtin()).unwrap())
        })
        .collect()
}

/// A policy document with these rules.
pub fn doc(rules: Value) -> PolicyDocument {
    PolicyDocument::from_value(&json!({
        "@context": "urn:credenza:context:policy:v1",
        "type": "PolicyDocument",
        "rules": rules,
    }))
    .unwrap()
}

/// The decide cases of the recorded M0 corpus.
pub fn m0_decide_cases() -> Vec<(String, State, Message)> {
    let dir = cz_oracle::oracle_dir();
    let files = cz_oracle::corpus::recorded_files(&dir.join("cases"));
    let lines = cz_oracle::corpus::load_lines(&files).unwrap();
    lines
        .iter()
        .filter_map(|l| {
            let c = decode_case(l.as_bytes()).ok()?;
            match c.body {
                CaseBody::Decide { state, message, .. } => Some((c.id, state, message)),
                _ => None,
            }
        })
        .collect()
}

/// The facts a policy's conditions name, made true for the message's sender or author on every
/// other case (so that each fact both holds and fails somewhere in the corpus).
pub fn with_policy_facts(state: &State, m: &Message, policy: &Policy, i: usize) -> State {
    let mut s = state.clone();
    let mut used = Vec::new();
    for r in policy {
        collect_facts(&r.deny, &mut used);
    }
    for (k, (pred, who)) in used.into_iter().enumerate() {
        if (i + k).is_multiple_of(2) {
            let vid = match who {
                Subject::Sender => m.sender.clone(),
                Subject::Author => m.author.clone(),
            };
            s.facts.push((pred, vid));
        }
    }
    s
}

/// The decide case lines of every M0 corpus message under `policy`.
pub fn decide_lines(tag: &str, policy: &Policy) -> Vec<String> {
    m0_decide_cases()
        .into_iter()
        .enumerate()
        .map(|(i, (id, state, message))| {
            let state = with_policy_facts(&state, &message, policy, i);
            cz_oracle::runner::case_line(
                &format!("{tag}/{id}"),
                &CaseBody::Decide {
                    state,
                    policy: policy.clone(),
                    message,
                },
            )
            .unwrap()
        })
        .collect()
}

/// Runs case lines through Rust and the Lean oracle; panics with the summary on disagreement.
pub fn lean_agrees(lines: &[String]) -> usize {
    let oracle = cz_oracle::runner::Oracle::from_repo()
        .expect("set CZ_ORACLE_LEAN to the built Lean oracle (lake build cz-oracle)");
    let report = oracle.run_lines(lines).unwrap();
    assert!(report.ok(), "{}", report.summary());
    report.cases
}
