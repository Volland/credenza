//! Task 4.5: a message names its leaf grant by hash; the chain resolves only from stored grants
//! and a chain presented with the same message.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::Action;

// @tg: verifies:: [[openspec:grant-lifecycle#Messages reference grants by hash#Known grant]]
#[test]
fn reference_known_grant() {
    let env = Env::new();
    let o = owner();
    let a = agent_a();
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Create], 0), None);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    let out = env.send(p1_write(&a, &["notes"], Some(&id_of(&g1)), 1), &base(), T0);
    assert_eq!(chain_ids(&out), vec![id_of(&g1)]);
}

// @tg: verifies:: [[openspec:grant-lifecycle#Messages reference grants by hash#Unknown grant id]]
#[test]
fn reference_unknown_grant_id() {
    let env = Env::new();
    let a = agent_a();
    // An id that is neither stored nor presented: a grant credential the owner never saw.
    let unseen = grant(
        &owner(),
        &a.did,
        scope(&["notes"], &[Action::Create], 0),
        None,
    );
    let out = env.send(
        p1_write(&a, &["notes"], Some(&id_of(&unseen)), 1),
        &base(),
        T0,
    );
    match out {
        cz_ingest::IngestOutcome::Refused { stage, rule, .. } => {
            assert_eq!(
                (stage, rule.as_str()),
                (cz_model::Stage::Admission, "no-authority")
            );
        }
        other => panic!("{other:?}"),
    }
    let out = env.send(
        p1_write(&a, &["notes"], Some("zQmNotAGrant"), 2),
        &base(),
        T0,
    );
    assert_eq!(refused_rule(&out), "no-authority");
}

#[test]
fn reference_revoked_grant() {
    let env = Env::new();
    let o = owner();
    let a = agent_a();
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Create], 0), None);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    admitted(&env.send(revoke_msg(&o, &id_of(&g1)), &base(), later(T0, 10)));
    let out = env.send(
        p1_write(&a, &["notes"], Some(&id_of(&g1)), 1),
        &base(),
        later(T0, 11),
    );
    assert_eq!(refused_rule(&out), "no-authority");
}
