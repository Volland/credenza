//! Task 4.9: read access ends at `tr`, through `visible`; evidence: oracle `visible` cases
//! around `tr`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::{Action, CaseBody, CaseResult};

// @tg: verifies:: [[openspec:grant-lifecycle#Revocation removes read access immediately#Read after revocation]]
#[test]
fn read_loss_read_after_revocation_lean_oracle() {
    let env = Env::new();
    let (o, a) = (owner(), agent_a());
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Read], 0), None);
    let id = id_of(&g1);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    let r = admitted(&env.send(p1_write(&o, &["notes"], None, 1), &base(), later(T0, 5)));
    let tr = later(T0, 100);
    admitted(&env.send(revoke_msg(&o, &id), &base(), tr));
    let b0 = base();
    let inputs = env.inputs(&b0);
    let read = |t| cz_grants::read_under(&env.store, &inputs, &a.did, &id, &r, t).unwrap();
    assert_eq!(read(later(tr, -1)), Some(b"{\"n\":1}".to_vec()));
    assert_eq!(read(tr), None);
    assert_eq!(read(later(tr, 1)), None);
    // The same not-found answer as for a record that does not exist.
    let missing = cz_store::Cid::of(b"no such record");
    assert_eq!(
        cz_grants::read_under(&env.store, &inputs, &a.did, &id, &missing, later(tr, -1)).unwrap(),
        read(tr)
    );
    // Someone else holding the id reads nothing either.
    assert_eq!(
        cz_grants::read_under(&env.store, &inputs, &agent_b().did, &id, &r, later(tr, -1)).unwrap(),
        None
    );
    // Oracle visible cases around tr.
    let state = inputs.state(&o.did);
    let g = state.grants[0].clone();
    let record = cz_ingest::inspect::model_record(&env.store, &r)
        .unwrap()
        .unwrap();
    let tr_ms = ms(tr);
    let bodies: Vec<_> = [tr_ms - 1, tr_ms, tr_ms + 1]
        .into_iter()
        .map(|at| CaseBody::Visible {
            state: state.clone(),
            grant: g.clone(),
            record: record.clone(),
            at,
        })
        .collect();
    let results = oracle_agrees(&bodies);
    assert_eq!(
        results,
        vec![
            CaseResult::Visible { visible: true },
            CaseResult::Visible { visible: false },
            CaseResult::Visible { visible: false },
        ]
    );
}
