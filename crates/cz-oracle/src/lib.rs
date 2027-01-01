//! Differential harness comparing the Rust authorization core (`cz-authz`) with the Lean model
//! (`lake exe cz-oracle`), m0-authz-model design D5 and the differential-oracle capability.
//!
//! - [`lean`]: the Lean runner as a child process, in batches.
//! - [`runner`]: both sides on every case, JCS comparison, shrinking, regression files.
//! - [`buckets`]: the case-kind registry `lean/oracle/kinds.toml` and coverage buckets.
//! - [`corpus`]: recorded cases and the scenario-coverage check.
//! - [`deviations`]: accepted differences and their expiry.
//! - [`generate`] and [`mutators`]: generated cases and the mutations the Differential scenarios use.
//! - [`query_gen`] and [`query_buckets`]: the record-queries kinds' generators and coverage buckets
//!   (m1-records-api task 6.1).
//! - [`rel_gen`] and [`rel_buckets`]: the relationship kinds' generators and coverage buckets
//!   (m2-relay-relationships task 6.1).
//! - [`sync_gen`] and [`sync_buckets`]: the owner-sync kinds' generators and coverage buckets
//!   (m3-sync task 5.6).
#![forbid(unsafe_code)]

pub mod buckets;
pub mod corpus;
pub mod deviations;
pub mod generate;
pub mod lean;
pub mod mb_buckets;
pub mod mb_gen;
pub mod mutators;
pub mod query_buckets;
pub mod query_gen;
pub mod rel_buckets;
pub mod rel_gen;
pub mod runner;
pub mod sync_buckets;
pub mod sync_gen;

use std::path::PathBuf;

/// The repository root (two levels above this crate).
pub fn repo_root() -> PathBuf {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = here.join("..").join("..");
    root.canonicalize().unwrap_or(root)
}

/// `lean/oracle` in the repository.
pub fn oracle_dir() -> PathBuf {
    repo_root().join("lean").join("oracle")
}

/// A number from the environment, or the default.
pub fn env_count(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.replace('_', "").parse().ok())
        .unwrap_or(default)
}
