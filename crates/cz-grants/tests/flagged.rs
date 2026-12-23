//! Task 4.8: writes made under a grant later revoked are flagged `grantRevokedAt`, never
//! retracted; an integration test over a tiramemsu file.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::Action;

// @tg: verifies:: [[openspec:grant-lifecycle#Writes under a revoked grant are kept and flagged#Earlier write survives]]
#[test]
fn flagged_earlier_write_survives() {
    let env = Env::new();
    let (o, a) = (owner(), agent_a());
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Create], 0), None);
    let id = id_of(&g1);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    let r = admitted(&env.send(
        p1_write(&a, &["notes"], Some(&id), 1),
        &base(),
        later(T0, 10),
    ));
    let mine = admitted(&env.send(p1_write(&o, &["notes"], None, 2), &base(), later(T0, 11)));
    let graph_before = cz_ingest::inspect::graph(&env.store.db().now(), &r).unwrap();
    let rec_before = cz_ingest::inspect::record(&env.store, &r).unwrap().unwrap();
    admitted(&env.send(revoke_msg(&o, &id), &base(), later(T0, 20)));
    let rec = cz_ingest::inspect::record(&env.store, &r).unwrap().unwrap();
    assert_eq!(rec.replaced_by, None);
    assert_eq!(rec.admitted_grants, vec![id.clone()]);
    assert!(rec.admitted_under.as_deref().unwrap().contains(&id));
    assert_eq!(rec.grant_revoked_at, Some(later(T0, 20).0));
    // Nothing of the record is retracted: same graph, same statements but the new flag.
    let view = env.store.db().now();
    assert_eq!(cz_ingest::inspect::graph(&view, &r).unwrap(), graph_before);
    assert_eq!(
        cz_ingest::inspect::StoredRecord {
            grant_revoked_at: None,
            ..rec.clone()
        },
        rec_before
    );
    assert!(
        env.store
            .read_data(&cz_store::vocab::record_iri(&r))
            .unwrap()
            .is_some()
    );
    // The owner's own record is not flagged.
    let own = cz_ingest::inspect::record(&env.store, &mine)
        .unwrap()
        .unwrap();
    assert_eq!(own.grant_revoked_at, None);
}

// @tg: verifies:: [[openspec:grant-lifecycle#Writes under a revoked grant are kept and flagged#Later write refused]]
#[test]
fn flagged_later_write_refused() {
    let env = Env::new();
    let (o, a) = (owner(), agent_a());
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Create], 0), None);
    let id = id_of(&g1);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    admitted(&env.send(revoke_msg(&o, &id), &base(), later(T0, 20)));
    match env.send(
        p1_write(&a, &["notes"], Some(&id), 1),
        &base(),
        later(T0, 21),
    ) {
        cz_ingest::IngestOutcome::Refused { stage, rule, .. } => {
            assert_eq!(
                (stage, rule.as_str()),
                (cz_model::Stage::Admission, "no-authority")
            );
        }
        other => panic!("{other:?}"),
    }
}
