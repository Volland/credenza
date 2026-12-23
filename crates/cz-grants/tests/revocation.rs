//! Task 4.7: `revoke` — the whole subtree in one transaction, `(id, tr)` and `revokedBy`.
//! Evidence: a depth-3 subtree fixture, and oracle `decide` and `visible` cases at `tr - 1`,
//! `tr` and `tr + 1`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_ingest::IngestOutcome;
use cz_model::{Action, CaseBody, CaseResult, Decision};

struct Tree {
    env: Env,
    ids: [String; 3],
    creds: [serde_json::Value; 3],
}

/// owner →g1→ A →g2→ B →g3→ C, all read+create on notes.
fn tree() -> Tree {
    let env = Env::new();
    let (o, a, b, c) = (owner(), agent_a(), agent_b(), agent_c());
    let rc = [Action::Read, Action::Create];
    let g1 = grant(&o, &a.did, scope(&["notes"], &rc, 2), None);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    let g2 = grant(&a, &b.did, scope(&["notes"], &rc, 1), Some(&id_of(&g1)));
    admitted(&env.send(grant_msg(&a, &g2, None), &base(), T0));
    let g3 = grant(&b, &c.did, scope(&["notes"], &rc, 0), Some(&id_of(&g2)));
    admitted(&env.send(grant_msg(&b, &g3, None), &base(), T0));
    Tree {
        env,
        ids: [id_of(&g1), id_of(&g2), id_of(&g3)],
        creds: [g1, g2, g3],
    }
}

// @tg: verifies:: [[openspec:grant-lifecycle#Revocation is a recorded retraction#Cascade in one transaction]]
#[test]
fn revocation_cascade_in_one_transaction_lean_oracle() {
    let t = tree();
    let (o, c) = (owner(), agent_c());
    // A note the owner wrote, for the visible cases.
    let note = admitted(&t.env.send(p1_write(&o, &["notes"], None, 7), &base(), T0));
    let tr = later(T0, 100);
    let before = t.env.store.last_t().unwrap();
    admitted(&t.env.send(revoke_msg(&o, &t.ids[0]), &base(), tr));
    // One transaction.
    assert_eq!(t.env.store.last_t().unwrap(), before + 1);
    let b0 = base();
    let inputs = t.env.inputs(&b0);
    let tr_ms = ms(tr);
    let mut revoked: Vec<_> = cz_ingest::CompiledInputs::revoked(&inputs).to_vec();
    revoked.sort();
    let mut want: Vec<_> = t.ids.iter().map(|g| (g.clone(), tr_ms)).collect();
    want.sort();
    assert_eq!(revoked, want);
    for s in cz_ingest::stored_grants(&t.env.store).unwrap() {
        assert_eq!(s.revoked_at, Some(tr.0));
        assert_eq!(s.revoked_by.as_deref(), Some(o.did.as_str()));
    }
    // The model's own subtree revocation agrees (authorization-model "Revocation cascades").
    let mut s = inputs.state(&o.did);
    s.revoked.clear();
    let mut model: Vec<_> = cz_grants::revoke(&s, &t.ids[0], tr_ms);
    model.sort();
    assert_eq!(model, want);
    // Oracle decide and visible cases at tr - 1, tr, tr + 1.
    let state = inputs.state(&o.did);
    let record = cz_ingest::inspect::model_record(&t.env.store, &note)
        .unwrap()
        .unwrap();
    let g3 = state
        .grants
        .iter()
        .find(|g| g.id == t.ids[2])
        .unwrap()
        .clone();
    let mut bodies = Vec::new();
    for at in [tr_ms - 1, tr_ms, tr_ms + 1] {
        bodies.push(CaseBody::Decide {
            state: state.clone(),
            policy: Vec::new(),
            message: model_message(&c.did, Action::Create, &["notes"], Some(&t.ids[2]), at),
        });
        bodies.push(CaseBody::Visible {
            state: state.clone(),
            grant: g3.clone(),
            record: record.clone(),
            at,
        });
    }
    let results = oracle_agrees(&bodies);
    let admits = |r: &CaseResult| {
        matches!(
            r,
            CaseResult::Decision {
                decision: Decision::Admit { .. },
                ..
            }
        )
    };
    let sees = |r: &CaseResult| matches!(r, CaseResult::Visible { visible: true });
    assert!(admits(&results[0]) && sees(&results[1]));
    assert!(!admits(&results[2]) && !sees(&results[3]));
    assert!(!admits(&results[4]) && !sees(&results[5]));
    // And ingest agrees: C's write before tr was possible, at tr it is refused.
    let out = t
        .env
        .send(p1_write(&c, &["notes"], Some(&t.ids[2]), 1), &base(), tr);
    assert_eq!(refused_rule(&out), "no-authority");
}

// @tg: verifies:: [[openspec:grant-lifecycle#Revocation is a recorded retraction#Stranger tries to revoke]]
#[test]
fn revocation_stranger_tries_to_revoke() {
    let t = tree();
    let s = stranger();
    match t.env.send(revoke_msg(&s, &t.ids[0]), &base(), later(T0, 5)) {
        IngestOutcome::Refused { stage, rule, .. } => {
            assert_eq!(
                (stage, rule.as_str()),
                (cz_model::Stage::Admission, "no-authority")
            );
        }
        other => panic!("{other:?}"),
    }
    // C, the leaf grantee, is not an issuer in g1's chain either; nor may anyone revoke what is
    // not there.
    let out = t
        .env
        .send(revoke_msg(&agent_c(), &t.ids[1]), &base(), later(T0, 6));
    assert_eq!(refused_rule(&out), "no-authority");
    let out = t
        .env
        .send(revoke_msg(&owner(), "zQmNothing"), &base(), later(T0, 7));
    assert_eq!(refused_rule(&out), "no-authority");
    assert!(
        cz_ingest::stored_grants(&t.env.store)
            .unwrap()
            .iter()
            .all(|g| g.revoked_at.is_none())
    );
}

// @tg: verifies:: [[openspec:grant-lifecycle#Revocation is a recorded retraction#Reissue after revocation]]
#[test]
fn revocation_reissue_after_revocation() {
    let t = tree();
    let o = owner();
    let first = t.env.store.items().unwrap();
    let rec = cz_ingest::stored_grants(&t.env.store)
        .unwrap()
        .into_iter()
        .find(|g| g.id == t.ids[0])
        .unwrap()
        .record;
    admitted(
        &t.env
            .send(revoke_msg(&o, &t.ids[0]), &base(), later(T0, 10)),
    );
    // The same credential in a new message.
    let data = serde_json::to_vec(&t.creds[0]).unwrap();
    let m = cz_grants::record_message(
        &o.did,
        &grants_protocol(),
        &["grant"],
        Some(&data),
        None,
        "2027-02-01T00:00:00Z",
    );
    match t
        .env
        .send(signed(&o, &m, Some(&data)), &base(), later(T0, 20))
    {
        IngestOutcome::Existing { record } => assert_eq!(cz_store::vocab::record_iri(&record), rec),
        other => panic!("{other:?}"),
    }
    let g = cz_ingest::stored_grants(&t.env.store)
        .unwrap()
        .into_iter()
        .find(|g| g.id == t.ids[0])
        .unwrap();
    assert_eq!(g.revoked_at, Some(later(T0, 10).0));
    // Revoking again changes nothing: revocation is permanent and keeps its time.
    let rdata = cz_grants::RevocationDoc::of(&t.ids[0]).to_bytes();
    let rm = cz_grants::record_message(
        &o.did,
        &grants_protocol(),
        &["revocation"],
        Some(&rdata),
        None,
        "2027-02-02T00:00:00Z",
    );
    admitted(
        &t.env
            .send(signed(&o, &rm, Some(&rdata)), &base(), later(T0, 30)),
    );
    let g = cz_ingest::stored_grants(&t.env.store)
        .unwrap()
        .into_iter()
        .find(|g| g.id == t.ids[0])
        .unwrap();
    assert_eq!(g.revoked_at, Some(later(T0, 10).0));
    assert!(t.env.store.items().unwrap().len() > first.len());
}

// @tg: verifies:: [[openspec:grant-lifecycle#Revocation is a recorded retraction#Issuer revokes its sub-grant]]
#[test]
fn revocation_issuer_revokes_its_sub_grant() {
    let t = tree();
    let a = agent_a();
    let tr = later(T0, 10);
    admitted(&t.env.send(revoke_msg(&a, &t.ids[1]), &base(), tr));
    let stored = cz_ingest::stored_grants(&t.env.store).unwrap();
    let by_id = |id: &str| stored.iter().find(|g| g.id == id).unwrap().clone();
    assert_eq!(by_id(&t.ids[0]).revoked_at, None);
    let g2 = by_id(&t.ids[1]);
    assert_eq!(g2.revoked_at, Some(tr.0));
    assert_eq!(g2.revoked_by.as_deref(), Some(a.did.as_str()));
    // g3 descends from g2: revoked in the same transaction, by A.
    assert_eq!(by_id(&t.ids[2]).revoked_by.as_deref(), Some(a.did.as_str()));
    // g2's record is retracted: its projection is gone from the current graph.
    let cid = cz_store::Cid::parse(cz_ingest::vocab::record_id(&g2.record).unwrap()).unwrap();
    let view = t.env.store.db().now();
    assert!(cz_ingest::inspect::graph(&view, &cid).unwrap().is_empty());
    let cid1 = cz_store::Cid::parse(cz_ingest::vocab::record_id(&by_id(&t.ids[0]).record).unwrap())
        .unwrap();
    assert!(!cz_ingest::inspect::graph(&view, &cid1).unwrap().is_empty());
}
