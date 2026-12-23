//! Policy fixtures over the ingest suite's fixtures: the built-in `credenza:policy` protocol as a
//! test type, policy records signed by the owner, and ingest under the policy in force.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_core::PolicyInputs;
use cz_ingest::{CompiledInputs, IngestOutcome, InputsBuilder, SignedMessage, TypeRules, ingest};
use cz_policy::{POLICY_CONTEXT, POLICY_MEDIA_TYPE, POLICY_PATH, POLICY_PROTOCOL};
use cz_store::{Cid, NodeTime};
use serde_json::{Value, json};

use crate::common::*;

/// The hash the tests give `credenza:policy` (the release-fixed hash comes with the system
/// protocols).
pub const PPOL: &str = "PPOL";

/// The type rules of `credenza:policy` path `policy`: JSON-LD under the policy context.
pub fn policy_rules() -> TypeRules {
    TypeRules::default()
        .formats(&[POLICY_MEDIA_TYPE])
        .contexts(&[POLICY_CONTEXT])
}

/// The open inputs of the ingest suite plus `credenza:policy` (owner-only: no action rule).
pub fn base_builder() -> InputsBuilder {
    open_builder().type_(PPOL, &[POLICY_PATH], vec![], policy_rules())
}

/// A policy document with these rules and extra top-level fields.
pub fn policy_doc(rules: Value, extra: Value) -> Value {
    let mut d = json!({
        "@context": POLICY_CONTEXT,
        "type": "PolicyDocument",
        "rules": rules,
    });
    if let Value::Object(m) = extra {
        for (k, v) in m {
            d[k] = v;
        }
    }
    d
}

/// A policy record by `p`: `op` (`create`, `update` of `parent`, or `delete` of `parent`).
pub fn policy_msg(p: &Party, op: &str, parent: Option<&Cid>, doc: Option<&Value>) -> SignedMessage {
    let mut m = json!({
        "op": op,
        "author": p.did,
        "protocol": {"uri": POLICY_PROTOCOL, "hash": PPOL},
        "path": [POLICY_PATH],
        "dateCreated": "2027-01-15T08:00:00Z",
    });
    if let Some(c) = parent {
        m["parent"] = json!(c.to_string());
    }
    match doc {
        Some(d) => {
            let data = serde_json::to_vec(d).unwrap();
            let m = with_data(m, POLICY_MEDIA_TYPE, &data);
            signed(p, &m, Some(&data))
        }
        None => signed(p, &m, None),
    }
}

/// A P1 `thread` message by `p`, distinct for each `n`.
pub fn note(p: &Party, n: u32) -> SignedMessage {
    let mut m = msg(&p.did, "create", &["thread"]);
    m["dateCreated"] = json!(format!("2027-01-15T08:{:02}:{:02}Z", (n / 60) % 60, n % 60));
    signed(p, &m, None)
}

/// Ingests under the policy in force at `at` in front of `inner`.
pub fn ingest_policy(
    env: &Env,
    inner: &dyn CompiledInputs,
    s: SignedMessage,
    at: NodeTime,
) -> IngestOutcome {
    let inputs = PolicyInputs::at(&env.store, inner, at).unwrap();
    ingest(&env.store, s, &inputs, at).unwrap()
}

/// The owner installs (or updates) the policy at `at`; returns the record.
pub fn install(
    env: &Env,
    inner: &dyn CompiledInputs,
    parent: Option<&Cid>,
    doc: &Value,
    at: NodeTime,
) -> Cid {
    let op = if parent.is_some() { "update" } else { "create" };
    let out = ingest_policy(
        env,
        inner,
        policy_msg(&env.owner, op, parent, Some(doc)),
        at,
    );
    admitted(&out)
}

/// The stage and rule of a refusal.
pub fn refusal(o: &IngestOutcome) -> (cz_model::Stage, String) {
    match o {
        IngestOutcome::Refused { stage, rule, .. } => (*stage, rule.clone()),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// An owner store with bob, carol and mallory's DIDs imported beside the owner's.
pub fn new_env() -> Env {
    let env = Env::new();
    for p in [bob(), carol(), mallory()] {
        env.import_peer(&p.did);
    }
    env
}

pub fn later_ms(ms: i64) -> NodeTime {
    later(T0, ms)
}
