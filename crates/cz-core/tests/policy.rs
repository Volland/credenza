//! Policy records in an owner store (tasks 5.1, 5.2, 5.3, 5.11, 5.12): owner-only installs through
//! `ingest`, the version current at `m.at`, invalid policies refused with `policy-invalid`, the
//! settings in force and the empty policy of a fresh owner.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../cz-ingest/tests/common/mod.rs"]
mod common;
mod support;

use common::*;
use cz_core::{PolicyInputs, policy_at, version_at, versions};
use cz_ingest::{CompiledInputs, IngestOutcome, StaticInputs, ingest, inspect};
use cz_model::{Action, Cond, Filter, Grant, GrantKind, Scope, Stage, Window, Witness};
use cz_policy::{
    Catalogue, NoProtocols, POLICY_INVALID, POLICY_OWNER_ONLY, POLICY_PATH, PolicyDocument, compile,
};
use serde_json::json;
use support::*;

fn owner_doc() -> serde_json::Value {
    policy_doc(
        json!([
            {"id": "blocklist", "stage": "envelope", "deny": {"fact": {"pred": "blocked", "who": "sender"}}},
            {"id": "too-big", "stage": "envelope", "deny": {"fact": {"pred": "size-exceeded", "who": "sender"}}},
            {"id": "no-carol", "stage": "admission", "deny": {"senderIn": [carol().did]}},
        ]),
        json!({"blocked": [mallory().did], "limits": {"maxEnvelopeBytes": 1_000_000}}),
    )
}

// @tg: verifies:: [[openspec:policy-records#Policy is an owner-signed record#Owner installs a policy]]
#[test]
fn owner_only_owner_installs_a_policy() {
    let env = new_env();
    let inner = base_builder().relationship(&mallory().did).build().unwrap();
    // Before: the empty policy, everyone related gets in.
    assert!(matches!(
        ingest_policy(&env, &inner, note(&carol(), 1), T0),
        IngestOutcome::Admitted { .. }
    ));
    let rec = install(&env, &inner, None, &owner_doc(), later_ms(10));
    let stored = inspect::record(&env.store, &rec).unwrap().unwrap();
    assert_eq!(stored.author.as_deref(), Some(env.owner.did.as_str()));
    assert_eq!(stored.admitted_under.as_deref(), Some(r#"{"t":"owner"}"#));
    // After: compiled, and the policy decide uses for later messages.
    let inputs = PolicyInputs::at(&env.store, &inner, later_ms(11)).unwrap();
    let ids: Vec<&str> = inputs.policy().iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids, ["blocklist", "too-big", "no-carol"]);
    assert_eq!(
        refusal(&ingest_policy(
            &env,
            &inner,
            note(&carol(), 2),
            later_ms(11)
        )),
        (Stage::Admission, "no-carol".to_string())
    );
    assert_eq!(
        refusal(&ingest_policy(
            &env,
            &inner,
            note(&mallory(), 3),
            later_ms(12)
        )),
        (Stage::Envelope, "blocklist".to_string())
    );
    assert!(matches!(
        ingest_policy(&env, &inner, note(&bob(), 4), later_ms(13)),
        IngestOutcome::Admitted { .. }
    ));
}

// @tg: verifies:: [[openspec:policy-records#Policy is an owner-signed record#Agent writes a policy]]
#[test]
fn owner_only_agent_writes_a_policy() {
    let env = new_env();
    let agent = bob();
    let g = Grant {
        id: "g-policy".into(),
        kind: GrantKind::Delegation,
        issuer: env.owner.did.clone(),
        grantee: agent.did.clone(),
        scope: Scope {
            protocol: PPOL.into(),
            path: vec![POLICY_PATH.into()],
            actions: vec![Action::Create, Action::Update],
            window: Window {
                start: 0,
                stop: None,
            },
            depth: 0,
            history: false,
            condition: Cond::Always,
            filter: Filter::Any,
        },
        parent: None,
        proof_ok: true,
    };
    let inner = base_builder().grant(g).build().unwrap();
    let doc = policy_doc(json!([]), json!({}));
    let mut m = serde_json::from_slice::<serde_json::Value>(
        &policy_msg(&agent, "create", None, Some(&doc)).payload,
    )
    .unwrap()["message"]
        .clone();
    m["grant"] = json!("g-policy");
    let data = serde_json::to_vec(&doc).unwrap();
    let s = signed(&agent, &m, Some(&data));
    // The grant alone would admit it (decide finds the chain) ...
    let under_model = ingest(&env.store, s.clone(), &inner, T0).unwrap();
    assert!(matches!(
        under_model,
        IngestOutcome::Admitted {
            witness: Witness::GrantChain { .. },
            ..
        }
    ));
    // ... but policy is owner-only regardless of grants.
    let env = new_env();
    let out = ingest_policy(&env, &inner, s, T0);
    assert_eq!(
        refusal(&out),
        (Stage::Admission, POLICY_OWNER_ONLY.to_string())
    );
    assert!(versions(&env.store).unwrap().is_empty());
}

fn v1() -> serde_json::Value {
    policy_doc(
        json!([{"id": "v1-no-carol", "stage": "admission", "deny": {"senderIn": [carol().did]}}]),
        json!({}),
    )
}

fn v2() -> serde_json::Value {
    policy_doc(
        json!([{"id": "v2-no-bob", "stage": "admission", "deny": {"senderIn": [bob().did]}}]),
        json!({"delegation": {"maxDepth": 2}}),
    )
}

// @tg: verifies:: [[openspec:policy-records#Policy versions supersede and are judged at node time#Version boundary]]
#[test]
fn versions_boundary() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    let r1 = install(&env, &inner, None, &v1(), later_ms(100));
    let r2 = install(&env, &inner, Some(&r1), &v2(), later_ms(200));
    assert_eq!(
        inspect::record(&env.store, &r2)
            .unwrap()
            .unwrap()
            .supersedes,
        Some(cz_store::vocab::record_iri(&r1))
    );
    let carol_at = |n, t| ingest_policy(&env, &inner, note(&carol(), n), later_ms(t));
    let bob_at = |n, t| ingest_policy(&env, &inner, note(&bob(), n), later_ms(t));
    // t - 1 of version 1: the empty policy.
    assert!(matches!(carol_at(1, 99), IngestOutcome::Admitted { .. }));
    // t and t + 1 of version 1; t - 1 of version 2.
    assert_eq!(refusal(&carol_at(2, 100)).1, "v1-no-carol");
    assert_eq!(refusal(&carol_at(3, 101)).1, "v1-no-carol");
    assert_eq!(refusal(&carol_at(4, 199)).1, "v1-no-carol");
    assert!(matches!(bob_at(5, 199), IngestOutcome::Admitted { .. }));
    // t and t + 1 of version 2.
    assert!(matches!(carol_at(6, 200), IngestOutcome::Admitted { .. }));
    assert_eq!(refusal(&bob_at(7, 200)).1, "v2-no-bob");
    assert_eq!(refusal(&bob_at(8, 201)).1, "v2-no-bob");
    // Settings follow the version too.
    let depth = |t| {
        PolicyInputs::at(&env.store, &inner, later_ms(t))
            .unwrap()
            .max_depth()
    };
    assert_eq!((depth(199), depth(200)), (3, 2));
}

// @tg: verifies:: [[openspec:policy-records#Policy versions supersede and are judged at node time#No retroactive effect]]
#[test]
fn versions_no_retroactive_effect() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    let r1 = install(
        &env,
        &inner,
        None,
        &policy_doc(json!([]), json!({})),
        later_ms(100),
    );
    let r = admitted(&ingest_policy(
        &env,
        &inner,
        note(&carol(), 1),
        later_ms(150),
    ));
    install(&env, &inner, Some(&r1), &v1(), later_ms(200));
    // r stays current and unflagged.
    let stored = inspect::record(&env.store, &r).unwrap().unwrap();
    assert_eq!(stored.replaced_by, None);
    assert_eq!(stored.grant_revoked_at, None);
    let item = env
        .store
        .item(&cz_store::vocab::record_iri(&r))
        .unwrap()
        .unwrap();
    assert_eq!(item.received_at, Some(later_ms(150)));
    assert_eq!((item.erased_at, item.expired_at), (None, None));
    // New messages are judged by version 2.
    assert_eq!(
        refusal(&ingest_policy(
            &env,
            &inner,
            note(&carol(), 2),
            later_ms(250)
        ))
        .1,
        "v1-no-carol"
    );
}

// @tg: verifies:: [[openspec:policy-records#Policy versions supersede and are judged at node time#History]]
#[test]
fn versions_history() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    let r1 = install(&env, &inner, None, &v1(), later_ms(100));
    let r2 = install(&env, &inner, Some(&r1), &v2(), later_ms(200));
    let all = versions(&env.store).unwrap();
    assert_eq!(all.len(), 2);
    let at = |t: i64| u64::try_from(later_ms(t).0).unwrap();
    let in_force = version_at(&env.store, at(150)).unwrap().unwrap();
    assert_eq!(in_force.record, cz_store::vocab::record_iri(&r1));
    assert_eq!(in_force.recorded_at, at(100));
    // Read from the superseded record.
    assert_eq!(
        in_force.document,
        Some(PolicyDocument::from_value(&v1()).unwrap())
    );
    let p = policy_at(&env.store, at(150), &Catalogue::builtin(), &NoProtocols).unwrap();
    assert_eq!(
        p,
        compile(
            &PolicyDocument::from_value(&v1()).unwrap(),
            &Catalogue::builtin()
        )
        .unwrap()
    );
    assert_eq!(
        version_at(&env.store, at(200)).unwrap().unwrap().record,
        cz_store::vocab::record_iri(&r2)
    );
    assert!(version_at(&env.store, at(99)).unwrap().is_none());
    // A delete returns to the empty policy from its node time on.
    let del = ingest_policy(
        &env,
        &inner,
        policy_msg(&env.owner, "delete", Some(&r2), None),
        later_ms(300),
    );
    admitted(&del);
    let p = policy_at(&env.store, at(300), &Catalogue::builtin(), &NoProtocols).unwrap();
    assert_eq!(p, cz_policy::CompiledPolicy::empty());
    assert_eq!(
        policy_at(&env.store, at(299), &Catalogue::builtin(), &NoProtocols)
            .unwrap()
            .policy[0]
            .id,
        "v2-no-bob"
    );
}

#[test]
fn compile_invalid_policy_record_is_refused() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    let r1 = install(&env, &inner, None, &v1(), later_ms(100));
    let dup = policy_doc(
        json!([
            {"id": "no-strangers", "stage": "envelope", "deny": {"fact": {"pred": "blocked", "who": "sender"}}},
            {"id": "no-strangers", "stage": "admission", "deny": "always"},
        ]),
        json!({}),
    );
    let out = ingest_policy(
        &env,
        &inner,
        policy_msg(&env.owner, "update", Some(&r1), Some(&dup)),
        later_ms(150),
    );
    match &out {
        IngestOutcome::Refused {
            stage, rule, error, ..
        } => {
            assert_eq!((*stage, rule.as_str()), (Stage::Admission, POLICY_INVALID));
            let e = error.as_deref().unwrap();
            assert!(
                e.contains("no-strangers") && e.contains("duplicate-id"),
                "{e}"
            );
        }
        other => panic!("{other:?}"),
    }
    // The previous policy stays current.
    let t = u64::try_from(later_ms(160).0).unwrap();
    assert_eq!(
        version_at(&env.store, t).unwrap().unwrap().record,
        cz_store::vocab::record_iri(&r1)
    );
    // A second create while a policy is current, and data that is not a policy document.
    let out = ingest_policy(
        &env,
        &inner,
        policy_msg(&env.owner, "create", None, Some(&v2())),
        later_ms(170),
    );
    assert_eq!(refusal(&out).1, POLICY_INVALID);
    let not_policy = json!({"@context": cz_policy::POLICY_CONTEXT, "type": "Recipe"});
    let out = ingest_policy(
        &env,
        &inner,
        policy_msg(&env.owner, "update", Some(&r1), Some(&not_policy)),
        later_ms(180),
    );
    assert_eq!(refusal(&out).1, POLICY_INVALID);
}

#[test]
fn settings_in_force_reach_decide() {
    let env = new_env();
    let inner = base_builder().max_depth(7).build().unwrap();
    // The empty policy's maxDepth replaces whatever the inner inputs said.
    let empty = PolicyInputs::at(&env.store, &inner, T0).unwrap();
    assert_eq!(empty.max_depth(), 3);
    assert_eq!(empty.compiled().settings, cz_policy::Settings::default());
    install(&env, &inner, None, &v2(), later_ms(10));
    assert_eq!(
        PolicyInputs::at(&env.store, &inner, later_ms(10))
            .unwrap()
            .max_depth(),
        2
    );
}

// @tg: verifies:: [[openspec:policy-records#Absent policy is the empty policy#Fresh owner]]
#[test]
fn absent_fresh_owner() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    let inputs = PolicyInputs::at(&env.store, &inner, T0).unwrap();
    assert_eq!(inputs.compiled(), &cz_policy::CompiledPolicy::empty());
    let out = ingest(&env.store, note(&mallory(), 1), &inputs, T0).unwrap();
    assert_eq!(
        refusal(&out),
        (Stage::Envelope, "relationship-required".to_string())
    );
}

// @tg: verifies:: [[openspec:policy-records#Absent policy is the empty policy#Fresh owner, related sender]]
#[test]
fn absent_fresh_owner_related_sender() {
    let env = new_env();
    let inner: StaticInputs = base_builder().build().unwrap();
    let out = ingest_policy(&env, &inner, note(&bob(), 1), T0);
    assert!(matches!(
        out,
        IngestOutcome::Admitted {
            witness: Witness::ProtocolAction { .. },
            ..
        }
    ));
}
