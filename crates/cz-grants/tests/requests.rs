//! Task 4.14: grant requests under `credenza:grants` path `request`, approved only by the owner.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::Action;

fn request_id(o: &cz_ingest::IngestOutcome) -> String {
    admitted(o).to_string()
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grant requests need owner approval#Approved narrower]]
#[test]
fn requests_approved_narrower() {
    let env = Env::new();
    let (o, a) = (owner(), agent_a());
    let req = request_id(&env.send(
        request_msg(
            &a,
            scope(&["notes"], &[Action::Read, Action::Create], 0),
            86_400,
        ),
        &base(),
        T0,
    ));
    let b0 = base();
    let pending =
        cz_grants::requests(&env.store, &grants_protocol(), env.inputs(&b0).loaded()).unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].requester, a.did);
    assert!(!pending[0].answered);
    // The owner approves read only, as the request's child.
    let g = grant(&o, &a.did, scope(&["notes"], &[Action::Read], 0), None);
    let rec = admitted(&env.send(grant_msg(&o, &g, Some(&req)), &base(), later(T0, 10)));
    let r = cz_ingest::inspect::record(&env.store, &rec)
        .unwrap()
        .unwrap();
    assert_eq!(r.parent.as_deref(), Some(req.as_str()));
    let inputs = env.inputs(&b0);
    let state = inputs.state(&o.did);
    assert_eq!(state.grants[0].scope.actions, vec![Action::Read]);
    assert!(
        cz_grants::requests(&env.store, &grants_protocol(), inputs.loaded()).unwrap()[0].answered
    );
    // A's write under it is refused.
    let out = env.send(
        p1_write(&a, &["notes"], Some(&id_of(&g)), 1),
        &base(),
        later(T0, 11),
    );
    assert_eq!(refused_rule(&out), "no-authority");
    // Wider than the proposal, or to someone else: refused.
    let env2 = Env::new();
    let req2 = request_id(&env2.send(
        request_msg(&a, scope(&["notes"], &[Action::Read], 0), 86_400),
        &base(),
        T0,
    ));
    let wide = grant(
        &o,
        &a.did,
        scope(&["notes"], &[Action::Read, Action::Create], 0),
        None,
    );
    assert_eq!(
        refused(&env2.send(grant_msg(&o, &wide, Some(&req2)), &base(), later(T0, 1))),
        ("grant-not-attenuated".into(), Some("actions".into()))
    );
    let other = grant(
        &o,
        &agent_b().did,
        scope(&["notes"], &[Action::Read], 0),
        None,
    );
    assert_eq!(
        refused_rule(&env2.send(grant_msg(&o, &other, Some(&req2)), &base(), later(T0, 1))),
        "grant-not-attenuated"
    );
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grant requests need owner approval#Timeout]]
#[test]
fn requests_timeout() {
    let env = Env::new();
    let (o, a) = (owner(), agent_a());
    let req = request_id(&env.send(
        request_msg(&a, scope(&["notes"], &[Action::Read], 0), 86_400),
        &base(),
        T0,
    ));
    let b0 = base();
    let pending =
        cz_grants::requests(&env.store, &grants_protocol(), env.inputs(&b0).loaded()).unwrap();
    assert_eq!(pending[0].deadline, ms(T0) + 86_400_000);
    assert!(!pending[0].timed_out(later(T0, 86_400_000)));
    assert!(pending[0].timed_out(later(T0, 86_400_001)));
    // A late approval is refused, and no grant exists.
    let g = grant(&o, &a.did, scope(&["notes"], &[Action::Read], 0), None);
    let out = env.send(
        grant_msg(&o, &g, Some(&req)),
        &base(),
        later(T0, 86_400_001),
    );
    assert_eq!(refused_rule(&out), "request-timed-out");
    assert!(cz_ingest::stored_grants(&env.store).unwrap().is_empty());
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grant requests need owner approval#Request is not authority]]
#[test]
fn requests_request_is_not_authority() {
    let env = Env::new();
    let a = agent_a();
    let req = request_id(&env.send(
        request_msg(&a, scope(&["notes"], &[Action::Create], 0), 86_400),
        &base(),
        T0,
    ));
    let out = env.send(
        p1_write(&a, &["notes"], Some(&req), 1),
        &base(),
        later(T0, 1),
    );
    assert_eq!(refused_rule(&out), "no-authority");
}

#[test]
fn requests_self_issue_and_decline_are_refused() {
    let env = Env::new();
    let (o, a) = (owner(), agent_a());
    let req = request_id(&env.send(
        request_msg(&a, scope(&["notes"], &[Action::Read], 0), 86_400),
        &base(),
        T0,
    ));
    // A answers its own request with a grant it issues: refused.
    let mine = grant(&a, &a.did, scope(&["notes"], &[Action::Read], 0), None);
    assert_eq!(
        refused_rule(&env.send(grant_msg(&a, &mine, Some(&req)), &base(), later(T0, 1))),
        "no-authority"
    );
    // Only the owner declines.
    let decline = |p: &Party, n: &str| {
        let m = cz_grants::record_message(
            &p.did,
            &grants_protocol(),
            &["request", "decline"],
            None,
            Some(&req),
            n,
        );
        signed(p, &m, None)
    };
    let out = env.send(decline(&a, "2027-01-15T09:00:00Z"), &base(), later(T0, 2));
    assert_eq!(refused_rule(&out), "no-authority");
    admitted(&env.send(decline(&o, "2027-01-15T09:00:01Z"), &base(), later(T0, 3)));
    let b0 = base();
    assert!(
        cz_grants::requests(&env.store, &grants_protocol(), env.inputs(&b0).loaded()).unwrap()[0]
            .answered
    );
    // After the decline, an approval is refused.
    let g = grant(&o, &a.did, scope(&["notes"], &[Action::Read], 0), None);
    assert_eq!(
        refused_rule(&env.send(grant_msg(&o, &g, Some(&req)), &base(), later(T0, 4))),
        "no-authority"
    );
}
