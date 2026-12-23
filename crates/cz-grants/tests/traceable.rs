//! Task 4.15: "who let this in" and "what did this grant admit" as `admittedUnder` queries.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::{Action, Witness};

// @tg: verifies:: [[openspec:grant-lifecycle#Grant use is traceable#What did my agent do]]
#[test]
fn traceable_what_did_my_agent_do() {
    let env = Env::new();
    let (o, a, b) = (owner(), agent_a(), agent_b());
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Create], 1), None);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    let g2 = grant(
        &a,
        &b.did,
        scope(&["notes"], &[Action::Create], 0),
        Some(&id_of(&g1)),
    );
    admitted(&env.send(grant_msg(&a, &g2, None), &base(), T0));
    let r1 = admitted(&env.send(
        p1_write(&a, &["notes"], Some(&id_of(&g1)), 1),
        &base(),
        later(T0, 10),
    ));
    let r2 = admitted(&env.send(
        p1_write(&b, &["notes"], Some(&id_of(&g2)), 2),
        &base(),
        later(T0, 20),
    ));
    let r3 = admitted(&env.send(
        p1_write(&a, &["notes", "comment"], Some(&id_of(&g1)), 3),
        &base(),
        later(T0, 30),
    ));
    // Not admitted under g1's subtree.
    admitted(&env.send(p1_write(&o, &["notes"], None, 4), &base(), later(T0, 40)));
    let b0 = base();
    let inputs = env.inputs(&b0);
    let grants = inputs.state(&o.did).grants;
    let activity = cz_grants::admitted_by(&env.store, &grants, &id_of(&g1)).unwrap();
    let got: Vec<_> = activity
        .iter()
        .map(|r| {
            (
                r.record,
                r.author.clone(),
                r.protocol.clone(),
                r.path.clone(),
                r.received_at,
            )
        })
        .collect();
    assert_eq!(
        got,
        vec![
            (
                r1,
                a.did.clone(),
                P1.to_string(),
                vec!["notes".to_string()],
                later(T0, 10).0
            ),
            (
                r2,
                b.did.clone(),
                P1.to_string(),
                vec!["notes".to_string()],
                later(T0, 20).0
            ),
            (
                r3,
                a.did.clone(),
                P1.to_string(),
                vec!["notes".to_string(), "comment".to_string()],
                later(T0, 30).0
            ),
        ]
    );
    // Only g2: B's record.
    let only = cz_grants::admitted_by(&env.store, &grants, &id_of(&g2)).unwrap();
    assert_eq!(only.iter().map(|r| r.record).collect::<Vec<_>>(), vec![r2]);
    // Who let r2 in: the chain [g2, g1].
    assert_eq!(
        cz_grants::who_let_in(&env.store, &r2).unwrap(),
        Some(Witness::GrantChain {
            ids: vec![id_of(&g2), id_of(&g1)]
        })
    );
}
