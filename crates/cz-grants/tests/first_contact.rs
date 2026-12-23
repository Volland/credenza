//! Task 4.6: `Presentation::verify` — an inline VP chain on first contact, cached as records.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::Action;

fn chain() -> (serde_json::Value, serde_json::Value) {
    let (o, a, b) = (owner(), agent_a(), agent_b());
    let g1 = grant(
        &o,
        &a.did,
        scope(&["notes"], &[Action::Read, Action::Create], 1),
        None,
    );
    let g2 = grant(
        &a,
        &b.did,
        scope(&["notes"], &[Action::Create], 0),
        Some(&id_of(&g1)),
    );
    (g1, g2)
}

// @tg: verifies:: [[openspec:grant-lifecycle#First contact presents the chain inline#First write with a delegated chain]]
#[test]
fn first_contact_first_write_with_a_delegated_chain() {
    let env = Env::new();
    let b = agent_b();
    let (g1, g2) = chain();
    let m = p1_write(&b, &["notes"], Some(&id_of(&g2)), 1).with_presentation(vp(
        &b.did,
        &b,
        &[g1.clone(), g2.clone()],
    ));
    let out = env.send(m, &base(), T0);
    assert_eq!(chain_ids(&out), vec![id_of(&g2), id_of(&g1)]);
    // Both grants are stored as credenza:grants records, with their credentials as data.
    let stored = cz_ingest::stored_grants(&env.store).unwrap();
    let mut ids: Vec<_> = stored.iter().map(|s| s.id.clone()).collect();
    ids.sort();
    let mut want = vec![id_of(&g1), id_of(&g2)];
    want.sort();
    assert_eq!(ids, want);
    for s in &stored {
        let cid = cz_store::Cid::parse(cz_ingest::vocab::record_id(&s.record).unwrap()).unwrap();
        let r = cz_ingest::inspect::record(&env.store, &cid)
            .unwrap()
            .unwrap();
        assert_eq!(r.protocol.as_deref(), Some("credenza:grants"));
        assert_eq!(r.path.as_deref(), Some("[\"grant\"]"));
        assert!(s.proof_ok);
        assert!(s.credential.is_some());
    }
}

// @tg: verifies:: [[openspec:grant-lifecycle#First contact presents the chain inline#Second write without a VP]]
#[test]
fn first_contact_second_write_without_a_vp() {
    let env = Env::new();
    let b = agent_b();
    let (g1, g2) = chain();
    let first = p1_write(&b, &["notes"], Some(&id_of(&g2)), 1).with_presentation(vp(
        &b.did,
        &b,
        &[g1.clone(), g2.clone()],
    ));
    admitted(&env.send(first, &base(), T0));
    let out = env.send(
        p1_write(&b, &["notes"], Some(&id_of(&g2)), 2),
        &base(),
        later(T0, 1),
    );
    assert_eq!(chain_ids(&out), vec![id_of(&g2), id_of(&g1)]);
    // Presenting the stored chain again stores nothing new.
    let again =
        p1_write(&b, &["notes"], Some(&id_of(&g2)), 3).with_presentation(vp(&b.did, &b, &[g1, g2]));
    admitted(&env.send(again, &base(), later(T0, 2)));
    assert_eq!(cz_ingest::stored_grants(&env.store).unwrap().len(), 2);
}

// @tg: verifies:: [[openspec:grant-lifecycle#First contact presents the chain inline#VP signed by someone else]]
#[test]
fn first_contact_vp_signed_by_someone_else() {
    let env = Env::new();
    let (a, b) = (agent_a(), agent_b());
    let (g1, g2) = chain();
    // Holder A (not the author B).
    let m = p1_write(&b, &["notes"], Some(&id_of(&g2)), 1).with_presentation(vp(
        &a.did,
        &a,
        &[g1.clone(), g2.clone()],
    ));
    match env.send(m, &base(), T0) {
        cz_ingest::IngestOutcome::Refused { stage, rule, .. } => {
            assert_eq!(stage, cz_model::Stage::Admission);
            assert_eq!(rule, "grant-presentation-invalid");
        }
        other => panic!("{other:?}"),
    }
    // Holder B, but signed with A's key.
    let m =
        p1_write(&b, &["notes"], Some(&id_of(&g2)), 2).with_presentation(vp(&b.did, &a, &[g1, g2]));
    assert_eq!(
        refused_rule(&env.send(m, &base(), T0)),
        "grant-presentation-invalid"
    );
    assert!(cz_ingest::stored_grants(&env.store).unwrap().is_empty());
}

#[test]
fn first_contact_presentation_errors() {
    let env = Env::new();
    let b = agent_b();
    let (g1, g2) = chain();
    // Not a presentation at all.
    let m = p1_write(&b, &["notes"], Some(&id_of(&g2)), 1).with_presentation(b"{}".to_vec());
    assert_eq!(
        refused_rule(&env.send(m, &base(), T0)),
        "grant-presentation-invalid"
    );
    // The chain without its root: the parent is unknown.
    let m = p1_write(&b, &["notes"], Some(&id_of(&g2)), 2).with_presentation(vp(
        &b.did,
        &b,
        std::slice::from_ref(&g2),
    ));
    assert_eq!(
        refused_rule(&env.send(m, &base(), T0)),
        "grant-not-attenuated"
    );
    // A widening child in the presented chain.
    let (o, a) = (owner(), agent_a());
    let wide = grant(
        &a,
        &b.did,
        scope(&["notes"], &[Action::Delete], 0),
        Some(&id_of(&g1)),
    );
    let m = p1_write(&b, &["notes"], Some(&id_of(&wide)), 3).with_presentation(vp(
        &b.did,
        &b,
        &[g1.clone(), wide],
    ));
    assert_eq!(
        refused(&env.send(m, &base(), T0)),
        ("grant-not-attenuated".into(), Some("actions".into()))
    );
    let _ = o;
    assert!(cz_ingest::stored_grants(&env.store).unwrap().is_empty());
}
