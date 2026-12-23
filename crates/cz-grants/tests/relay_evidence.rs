//! Task 4.12: relay grants from a holder-signed VP (holder = TSP sender) are stored as
//! `kind: relay` evidence; `relay-holder-mismatch` otherwise.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_model::{Action, GrantKind};

// @tg: verifies:: [[openspec:grant-lifecycle#Relay grants are admitted as evidence#Gateway presents Alice's relay grant]]
#[test]
fn relay_evidence_gateway_presents_alices_relay_grant() {
    let env = Env::new();
    let (o, a, gw) = (owner(), agent_a(), gateway());
    let rg = relay_grant(&a, &gw.did, &[Action::Process]);
    let m = via(p1_write(&a, &["open"], None, 1), &gw).with_presentation(vp(
        &gw.did,
        &gw,
        std::slice::from_ref(&rg),
    ));
    admitted(&env.send(m, &base(), T0));
    let stored = cz_ingest::stored_grants(&env.store).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, id_of(&rg));
    assert!(stored[0].proof_ok);
    let b0 = base();
    let inputs = env.inputs(&b0);
    let g = &inputs.loaded()[0].grant;
    assert_eq!(
        (g.kind, g.issuer.as_str(), g.grantee.as_str()),
        (GrantKind::Relay, a.did.as_str(), gw.did.as_str())
    );
    // Its record is a credenza:grants record authored by Alice, the issuer.
    let cid =
        cz_store::Cid::parse(cz_ingest::vocab::record_id(&stored[0].record).unwrap()).unwrap();
    let r = cz_ingest::inspect::record(&env.store, &cid)
        .unwrap()
        .unwrap();
    assert_eq!(r.protocol.as_deref(), Some("credenza:grants"));
    assert_eq!(r.author.as_deref(), Some(a.did.as_str()));
    // Later messages from the gateway for Alice reuse it without a VP.
    admitted(&env.send(
        via(p1_write(&a, &["open"], None, 2), &gw),
        &base(),
        later(T0, 1),
    ));
    let _ = o;
}

// @tg: verifies:: [[openspec:grant-lifecycle#Relay grants are admitted as evidence#Holder is not the sender]]
#[test]
fn relay_evidence_holder_is_not_the_sender() {
    let env = Env::new();
    let (a, gw, other) = (agent_a(), gateway(), stranger());
    let rg = relay_grant(&a, &gw.did, &[Action::Process]);
    // Held and signed by another party.
    let m = via(p1_write(&a, &["open"], None, 1), &gw).with_presentation(vp(
        &other.did,
        &other,
        std::slice::from_ref(&rg),
    ));
    match env.send(m, &base(), T0) {
        cz_ingest::IngestOutcome::Refused { stage, rule, .. } => {
            assert_eq!(
                (stage, rule.as_str()),
                (cz_model::Stage::Admission, "relay-holder-mismatch")
            );
        }
        other => panic!("{other:?}"),
    }
    // Naming the sender as holder but signed by another party.
    let m = via(p1_write(&a, &["open"], None, 2), &gw).with_presentation(vp(
        &gw.did,
        &other,
        std::slice::from_ref(&rg),
    ));
    assert_eq!(
        refused_rule(&env.send(m, &base(), T0)),
        "relay-holder-mismatch"
    );
    // A relay grant to someone else than the holder.
    let to_other = relay_grant(&a, &other.did, &[Action::Process]);
    let m = via(p1_write(&a, &["open"], None, 3), &gw).with_presentation(vp(
        &gw.did,
        &gw,
        std::slice::from_ref(&to_other),
    ));
    assert_eq!(
        refused_rule(&env.send(m, &base(), T0)),
        "relay-holder-mismatch"
    );
    assert!(cz_ingest::stored_grants(&env.store).unwrap().is_empty());
}
