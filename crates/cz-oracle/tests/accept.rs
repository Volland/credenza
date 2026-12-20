//! Differential scenarios of hybrid-signatures: generated `accept` cases, run through
//! `cz-crypto::accept` and the Lean model (`Credenza.Crypto.Accept`); every result must agree (JCS)
//! and every `accept` coverage bucket must fill.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)

mod common;

use common::oracle;
use cz_model::{AcceptCase, CaseBody, Check, CompositeCheck, PqClass, Strength};
use cz_oracle::buckets::{empty_buckets, load_kinds};
use cz_oracle::generate::Gen;
use cz_oracle::runner::{RunReport, rust_result};
use cz_oracle::{env_count, oracle_dir};
use std::collections::BTreeSet;

fn run_accept(n: usize, make: &dyn Fn(CaseBody) -> Vec<CaseBody>) -> RunReport {
    let r = oracle()
        .run_generated(&Gen::accept(Gen::env_seed()), n, make)
        .expect("oracle run");
    eprintln!("{}", r.summary());
    assert!(r.ok(), "{}", r.summary());
    assert!(r.cases >= n.min(1), "no cases ran");
    r
}

fn accept_only() -> BTreeSet<String> {
    BTreeSet::from(["accept".to_string()])
}

fn inbound(b: &CaseBody) -> Option<(Strength, &[cz_model::Proof])> {
    match b {
        CaseBody::Accept(AcceptCase::Inbound { required, proofs }) => Some((*required, proofs)),
        _ => None,
    }
}

/// The main `accept` run: `ORACLE_CASES` cases (100,000 by default); every `accept` bucket fills.
#[test]
fn differential_accept() {
    let n = env_count("ORACLE_CASES", 100_000);
    let r = run_accept(n, &|b| vec![b]);
    eprintln!("accept: {:?}", r.seen.get("accept"));
    let kinds = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    let empty = empty_buckets(&kinds, &r.seen, &accept_only());
    assert!(empty.is_empty(), "empty accept buckets: {empty:?}");
}

/// All four combinations of halves, each repeated over the generated cases.
// @tg: verifies:: [[openspec:hybrid-signatures#Both halves must verify#Differential composite acceptance]]
#[test]
fn differential_accept_composite() {
    let r = run_accept(common::focused().min(2_000), &|_| {
        [(true, true), (true, false), (false, true), (false, false)]
            .map(|(ed25519, ml_dsa_65)| {
                CaseBody::Accept(AcceptCase::Composite {
                    composite: CompositeCheck { ed25519, ml_dsa_65 },
                })
            })
            .into()
    });
    let seen = &r.seen["accept"];
    for b in [
        "composite:both",
        "composite:ed25519Only",
        "composite:mlDsa65Only",
        "composite:neither",
    ] {
        assert!(seen.get(b).copied().unwrap_or(0) > 0, "{b}");
    }
}

/// Generated proof sets with random mixes of verified, failed and unsupported proofs; each also
/// with one proof turned `failed` and with an unsupported proof added.
// @tg: verifies:: [[openspec:hybrid-signatures#Failing proofs reject the set#Differential failing proofs]]
#[test]
fn differential_accept_failing_proofs() {
    run_accept(common::focused(), &|b| {
        let Some((req, ps)) = inbound(&b) else {
            return vec![];
        };
        let mut out = vec![b.clone()];
        if !ps.is_empty() {
            let mut broken = ps.to_vec();
            let i = broken.len() / 2;
            broken[i].check = Check::Failed;
            out.push(CaseBody::Accept(AcceptCase::Inbound {
                required: req,
                proofs: broken,
            }));
        }
        let mut more = ps.to_vec();
        more.insert(
            0,
            cz_model::Proof {
                suite: "x-unknown-suite".into(),
                cls: PqClass::PostQuantum,
                check: Check::Unsupported,
            },
        );
        out.push(CaseBody::Accept(AcceptCase::Inbound {
            required: req,
            proofs: more,
        }));
        out
    });
}

/// Proof sets of verified proofs only, of both classes, under every required strength.
// @tg: verifies:: [[openspec:hybrid-signatures#Proof strength of inbound proofs#Differential strength classification]]
#[test]
fn differential_accept_strength() {
    run_accept(common::focused(), &|b| {
        let Some((_, ps)) = inbound(&b) else {
            return vec![];
        };
        let verified: Vec<_> = ps
            .iter()
            .cloned()
            .map(|mut p| {
                p.check = Check::Verified;
                p
            })
            .collect();
        [Strength::Classical, Strength::PostQuantum, Strength::Hybrid]
            .map(|required| {
                CaseBody::Accept(AcceptCase::Inbound {
                    required,
                    proofs: verified.clone(),
                })
            })
            .into()
    });
}

/// A generator change that stops producing `NoVerifiedProof` (here: such cases filtered out) leaves
/// that bucket empty, and the coverage check names it.
// @tg: verifies:: [[openspec:hybrid-signatures#Acceptance cases in the oracle#Missing acceptance bucket]]
#[test]
fn missing_accept_bucket_is_named() {
    let r = run_accept(2_000, &|b| {
        let c = cz_model::Case {
            id: String::new(),
            expect: None,
            body: b.clone(),
        };
        match rust_result(&c) {
            cz_model::CaseResult::Inbound {
                inbound: cz_model::InboundResult::Error(cz_model::Failure::NoVerifiedProof),
            } => vec![],
            _ => vec![b],
        }
    });
    let kinds = load_kinds(&oracle_dir().join("kinds.toml")).unwrap();
    let empty = empty_buckets(&kinds, &r.seen, &accept_only());
    assert_eq!(empty, ["accept/error:noVerifiedProof"]);
}
