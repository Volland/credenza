//! Task 4.11: relay grants — no parent, `mayDelegate` 0, actions exactly `["process"]`, and
//! never a witness.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_grants::{GrantRefusal, check_write, relay_shape};
use cz_model::{Action, GrantKind};

// @tg: verifies:: [[openspec:grant-lifecycle#Relay grants are issued by authors#Relayed author]]
#[test]
fn relay_shape_relayed_author() {
    let env = Env::new();
    let (a, gw) = (agent_a(), gateway());
    let rg = relay_grant(&a, &gw.did, &[Action::Process]);
    // Without the relay grant, author binding fails.
    let out = env.send(via(p1_write(&a, &["open"], None, 1), &gw), &base(), T0);
    assert_eq!(refused_rule(&out), "author-binding");
    // With it, author binding passes; admission still needs Alice's own authority.
    let m = via(p1_write(&a, &["notes"], None, 2), &gw).with_presentation(vp(
        &gw.did,
        &gw,
        std::slice::from_ref(&rg),
    ));
    assert_eq!(refused_rule(&env.send(m, &base(), T0)), "no-authority");
    let m = via(p1_write(&a, &["open"], None, 3), &gw).with_presentation(vp(
        &gw.did,
        &gw,
        std::slice::from_ref(&rg),
    ));
    let out = env.send(m, &base(), T0);
    assert!(matches!(
        witness(&out),
        cz_model::Witness::ProtocolAction { .. }
    ));
}

// @tg: verifies:: [[openspec:grant-lifecycle#Relay grants are issued by authors#Relay grant with extra actions]]
#[test]
fn relay_shape_relay_grant_with_extra_actions() {
    let env = Env::new();
    let (a, gw) = (agent_a(), gateway());
    let rg = relay_grant(&a, &gw.did, &[Action::Process, Action::Create]);
    let m = via(p1_write(&a, &["open"], None, 1), &gw).with_presentation(vp(
        &gw.did,
        &gw,
        std::slice::from_ref(&rg),
    ));
    let (rule, error) = refused(&env.send(m, &base(), T0));
    assert_eq!(rule, "grant-malformed");
    assert!(error.unwrap().contains("process"));
    assert!(cz_ingest::stored_grants(&env.store).unwrap().is_empty());
    // The shape rules, one by one.
    let ok = cz_grants::GrantCredential::from_value(relay_grant(&a, &gw.did, &[Action::Process]))
        .unwrap()
        .to_model(true);
    assert_eq!(relay_shape(&ok), Ok(()));
    let s = env.inputs(&base()).state(&owner().did);
    assert_eq!(check_write(&s, &ok, 3), Ok(()));
    let bad = |f: &dyn Fn(&mut cz_model::Grant)| {
        let mut g = ok.clone();
        f(&mut g);
        assert!(
            matches!(relay_shape(&g), Err(GrantRefusal::Malformed { .. })),
            "{g:?}"
        );
        assert!(matches!(
            check_write(&s, &g, 3),
            Err(GrantRefusal::Malformed { .. })
        ));
    };
    bad(&|g| g.parent = Some("p".into()));
    bad(&|g| g.scope.depth = 1);
    bad(&|g| g.scope.actions = vec![Action::Process, Action::Read]);
    bad(&|g| g.scope.actions = vec![Action::Read]);
    let mut d = ok.clone();
    d.kind = GrantKind::Delegation;
    assert!(relay_shape(&d).is_err());
}

// @tg: verifies:: [[openspec:grant-lifecycle#Relay grants are issued by authors#Relay grant as read authority]]
#[test]
fn relay_shape_relay_grant_as_read_authority() {
    let env = Env::new();
    let (o, a, gw) = (owner(), agent_a(), gateway());
    let rg = relay_grant(&a, &gw.did, &[Action::Process]);
    let rid = id_of(&rg);
    let m = via(p1_write(&a, &["open"], None, 1), &gw).with_presentation(vp(
        &gw.did,
        &gw,
        std::slice::from_ref(&rg),
    ));
    let r = admitted(&env.send(m, &base(), T0));
    let note = admitted(&env.send(p1_write(&o, &["notes"], None, 2), &base(), T0));
    let b0 = base();
    let inputs = env.inputs(&b0);
    assert!(
        inputs
            .state(&o.did)
            .grants
            .iter()
            .any(|g| g.id == rid && g.kind == GrantKind::Relay)
    );
    for rec in [r, note] {
        assert_eq!(
            cz_grants::read_under(&env.store, &inputs, &gw.did, &rid, &rec, later(T0, 1)).unwrap(),
            None
        );
    }
    // Nor is it a witness for a write.
    let out = env.send(
        p1_write(&gw, &["notes"], Some(&rid), 3),
        &base(),
        later(T0, 1),
    );
    assert_eq!(refused_rule(&out), "no-authority");
}
