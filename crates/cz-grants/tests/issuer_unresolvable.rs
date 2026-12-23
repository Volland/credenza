//! Task 4.13: `issuer-unresolvable` when the issuer has no local key, re-evaluated on
//! redelivery.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::Action;

/// Carol: a party whose DID the owner has not imported.
fn carol() -> Party {
    party(12)
}

fn chain_msg() -> (cz_ingest::SignedMessage, String) {
    let (o, b, c) = (owner(), agent_b(), carol());
    let g1 = grant(&o, &c.did, scope(&["notes"], &[Action::Create], 1), None);
    let g2 = grant(
        &c,
        &b.did,
        scope(&["notes"], &[Action::Create], 0),
        Some(&id_of(&g1)),
    );
    let m = p1_write(&b, &["notes"], Some(&id_of(&g2)), 1).with_presentation(vp(
        &b.did,
        &b,
        &[g1, g2.clone()],
    ));
    (m, id_of(&g2))
}

// @tg: verifies:: [[openspec:grant-lifecycle#Unresolvable issuers are refused#Unknown issuer in M1]]
#[test]
fn issuer_unresolvable_unknown_issuer_in_m1() {
    let env = Env::new();
    let (m, _) = chain_msg();
    match env.send(m, &base(), T0) {
        cz_ingest::IngestOutcome::Refused {
            stage,
            rule,
            receipt,
            error,
        } => {
            assert_eq!(
                (stage, rule.as_str()),
                (cz_model::Stage::Admission, "issuer-unresolvable")
            );
            assert!(error.unwrap().contains(&carol().did));
            // A refusal receipt is written.
            assert!(env.store.item(&receipt).unwrap().is_some(), "{receipt}");
        }
        other => panic!("{other:?}"),
    }
    assert!(cz_ingest::stored_grants(&env.store).unwrap().is_empty());
}

// @tg: verifies:: [[openspec:grant-lifecycle#Unresolvable issuers are refused#Re-presented after import]]
#[test]
fn issuer_unresolvable_re_presented_after_import() {
    let env = Env::new();
    let (m, g2) = chain_msg();
    assert_eq!(
        refused_rule(&env.send(m.clone(), &base(), T0)),
        "issuer-unresolvable"
    );
    // The owner imports Carol's DID; the same message is delivered again.
    env.import_peer(&carol().did);
    let out = env.send(m, &base(), later(T0, 10));
    assert_eq!(chain_ids(&out)[0], g2);
    assert_eq!(cz_ingest::stored_grants(&env.store).unwrap().len(), 2);
}
