//! With the `seed-bug` feature, `cz-authz` tries the grant-chain witness before protocol action
//! rules, so generated cases where both apply disagree with the Lean model.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code (clippy.toml covers #[test] fns only)
#![cfg(feature = "seed-bug")]

use cz_model::{ActionRule, CaseBody, Who};
use cz_oracle::generate::Gen;
use cz_oracle::mutators::{message_of, state_mut};
use cz_oracle::runner::{FailureKind, Oracle};

// @tg: verifies:: [[openspec:differential-oracle#Results compared canonically#Disagreement]]
// @tg: verifies:: [[openspec:differential-oracle#Disagreements become regression cases#Disagreement recorded]]
#[test]
fn runner_reports_disagreement() {
    let mut o = Oracle::from_repo().unwrap();
    let dir = std::env::temp_dir().join(format!("cz-oracle-seed-bug-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    o.regressions = dir.clone();
    let both = |b: CaseBody| {
        let Some(m) = message_of(&b).cloned() else {
            return vec![];
        };
        let mut c = b;
        for pr in state_mut(&mut c)
            .expect("authorization case")
            .protocols
            .iter_mut()
            .filter(|p| p.hash == m.protocol)
        {
            for t in pr.rules.iter_mut().filter(|t| t.path == m.path) {
                t.actions.push(ActionRule {
                    who: Who::Anyone,
                    can: vec![m.action],
                });
            }
        }
        vec![c]
    };
    let r = o.run_generated(&Gen::new(1), 3_000, &both).unwrap();
    assert!(!r.ok(), "the seeded bug went unnoticed");
    let f = &r.failures[0];
    assert_eq!(f.kind, FailureKind::Disagreement);
    assert!(
        f.rust.contains("grantChain") && f.lean.contains("protocolAction"),
        "{}",
        r.summary()
    );
    let shrunk = f.shrunk.as_ref().expect("shrunk counterexample");
    let path = f.regression.as_ref().expect("regression file");
    assert!(path.starts_with(&dir) && path.is_file());
    let name = path.file_stem().unwrap().to_str().unwrap();
    assert!(
        name.len() == 16 && name.chars().all(|c| c.is_ascii_hexdigit()),
        "{name}"
    );
    let summary = r.summary();
    assert!(summary.contains(&path.display().to_string()) && summary.contains(shrunk.as_str()));
    eprintln!("{summary}");
}
