//! Task 4.10: the node delegation is an ordinary grant (`read` + `process`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_ingest::{IngestOutcome, StaticInputs, TypeRules};
use cz_model::{Action, GrantKind, Host};

fn relay_base() -> StaticInputs {
    StaticInputs::builder()
        .type_(
            P1,
            &["notes"],
            Vec::new(),
            TypeRules::default().formats(&["application/json"]),
        )
        .relationship(&agent_a().did)
        .host(Host::Relay)
        .build()
        .unwrap()
}

/// Onboarding: the owner's delegation grants to the node, written through the owner core.
fn onboard(env: &Env) -> Vec<String> {
    let (o, n) = (owner(), node());
    let mut ids = Vec::new();
    for c in cz_grants::node_delegations(&o.did, &n.did, &[P1, "credenza:grants"], JAN) {
        let v = sign(&c, &o);
        ids.push(id_of(&v));
        admitted(&env.send(grant_msg(&o, &v, None), &base(), T0));
    }
    ids
}

// @tg: verifies:: [[openspec:grant-lifecycle#Node delegation is a grant#Onboarding]]
#[test]
fn node_delegation_onboarding() {
    let env = Env::new();
    let n = node();
    let ids = onboard(&env);
    let b0 = base();
    let inputs = env.inputs(&b0);
    let state = inputs.state(&owner().did);
    for id in &ids {
        let g = state.grants.iter().find(|g| &g.id == id).unwrap();
        assert_eq!(g.kind, GrantKind::Delegation);
        assert_eq!(g.grantee, n.did);
        assert_eq!(g.issuer, owner().did);
        assert_eq!(g.scope.actions, vec![Action::Read, Action::Process]);
        assert!(g.scope.path.is_empty());
        assert!(g.proof_ok);
    }
    // An ordinary grant: stored as a credenza:grants record in the owner file, which is the file
    // the relay keeps a copy of.
    assert_eq!(cz_ingest::stored_grants(&env.store).unwrap().len(), 2);
    let path: Vec<String> = vec!["notes".into()];
    assert!(cz_grants::node_may_process(
        &state,
        &n.did,
        P1,
        &path,
        ms(T0)
    ));
    assert!(!cz_grants::node_may_process(
        &state,
        &agent_a().did,
        P1,
        &path,
        ms(T0)
    ));
    // Without onboarding the relay projects nothing.
    let fresh = Env::new();
    let rb = relay_base();
    let inputs = fresh.inputs(&rb).with_node(&n.did);
    let out = fresh.ingest_at(p1_write(&owner(), &["notes"], None, 1), &inputs, T0);
    assert!(matches!(out, IngestOutcome::ReceiptOnly { .. }), "{out:?}");
}

// @tg: verifies:: [[openspec:grant-lifecycle#Node delegation is a grant#Delegation revoked]]
#[test]
fn node_delegation_delegation_revoked() {
    let env = Env::new();
    let (o, n) = (owner(), node());
    let ids = onboard(&env);
    let rb = relay_base();
    let relay = |m, at| {
        let inputs = env.inputs(&rb).with_node(&n.did);
        env.ingest_at(m, &inputs, at)
    };
    // Projected while the delegation holds.
    admitted(&relay(p1_write(&o, &["notes"], None, 1), later(T0, 10)));
    // The owner revokes the P1 delegation at node time 50.
    admitted(&env.send(revoke_msg(&o, &ids[0]), &base(), later(T0, 50)));
    let out = relay(p1_write(&o, &["notes"], None, 2), later(T0, 51));
    assert!(matches!(out, IngestOutcome::ReceiptOnly { .. }), "{out:?}");
}
