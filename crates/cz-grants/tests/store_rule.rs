//! Task 4.2: the built-in `credenza:grants` write rule — only the owner and delegating grantees
//! write grants; grants are records under path `grant` with their scope projected.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_ingest::IngestOutcome;
use cz_model::{Action, Stage};
use cz_store::tiramemsu::Value as TmValue;

fn graph_has(env: &Env, record: &cz_store::Cid, pred: &str, obj: Option<&str>) -> bool {
    let view = env.store.db().now();
    cz_ingest::inspect::graph(&view, record)
        .unwrap()
        .iter()
        .any(|t| t.p == TmValue::iri(pred) && obj.is_none_or(|o| t.o == TmValue::iri(o)))
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grants are stored under credenza:grants#Owner issues a grant]]
#[test]
fn store_rule_owner_issues_a_grant() {
    let env = Env::new();
    let o = owner();
    let a = agent_a();
    let v = grant(
        &o,
        &a.did,
        scope(&["notes"], &[Action::Read, Action::Create], 1),
        None,
    );
    let id = id_of(&v);
    let rec = admitted(&env.send(grant_msg(&o, &v, None), &base(), T0));
    let r = cz_ingest::inspect::record(&env.store, &rec)
        .unwrap()
        .unwrap();
    assert_eq!(r.protocol.as_deref(), Some("credenza:grants"));
    assert_eq!(r.path.as_deref(), Some("[\"grant\"]"));
    // The credential is the record's data, as received.
    let data = env.store.read_data(&r.iri).unwrap().unwrap();
    assert_eq!(data, serde_json::to_vec(&v).unwrap());
    // The projection holds the grantee, kind, scope and parent.
    assert!(graph_has(
        &env,
        &rec,
        "https://www.w3.org/2018/credentials#credentialSubject",
        Some(&a.did)
    ));
    assert!(graph_has(&env, &rec, "urn:credenza:grants#kind", None));
    assert!(graph_has(&env, &rec, "urn:credenza:grants#scope", None));
    assert!(graph_has(&env, &rec, "urn:credenza:grants#actions", None));
    // And State.grants, as decide sees it, contains it.
    assert_eq!(state_grant_ids(&env, &base()), vec![id.clone()]);
    let stored = cz_ingest::stored_grants(&env.store).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, id);
    assert!(stored[0].proof_ok);
    // A sub-grant with a parent projects the parent too.
    let b = agent_b();
    let v2 = grant(&a, &b.did, scope(&["notes"], &[Action::Read], 0), Some(&id));
    let rec2 = admitted(&env.send(grant_msg(&a, &v2, None), &base(), T0));
    assert!(graph_has(&env, &rec2, "urn:credenza:grants#parent", None));
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grants are stored under credenza:grants#Grantee without delegation tries to issue]]
#[test]
fn store_rule_grantee_without_delegation_tries_to_issue() {
    let env = Env::new();
    let o = owner();
    let a = agent_a();
    let b = agent_b();
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Read], 0), None);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    let g2 = grant(
        &a,
        &b.did,
        scope(&["notes"], &[Action::Read], 0),
        Some(&id_of(&g1)),
    );
    match env.send(grant_msg(&a, &g2, None), &base(), T0) {
        IngestOutcome::Refused { stage, rule, .. } => {
            assert_eq!((stage, rule.as_str()), (Stage::Admission, "no-authority"));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(cz_ingest::stored_grants(&env.store).unwrap().len(), 1);
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grants are stored under credenza:grants#Same grant twice]]
#[test]
fn store_rule_same_grant_twice() {
    let env = Env::new();
    let o = owner();
    let v = grant(
        &o,
        &agent_a().did,
        scope(&["notes"], &[Action::Read], 0),
        None,
    );
    let first = admitted(&env.send(grant_msg(&o, &v, None), &base(), T0));
    // The same message again, and the same credential in another message.
    assert_eq!(
        env.send(grant_msg(&o, &v, None), &base(), later(T0, 1)),
        IngestOutcome::Existing { record: first }
    );
    let data = serde_json::to_vec_pretty(&v).unwrap();
    let m = cz_grants::record_message(
        &o.did,
        &grants_protocol(),
        &["grant"],
        Some(&data),
        None,
        "2027-01-16T08:00:00Z",
    );
    assert_eq!(
        env.send(signed(&o, &m, Some(&data)), &base(), later(T0, 2)),
        IngestOutcome::Existing { record: first }
    );
    assert_eq!(cz_ingest::stored_grants(&env.store).unwrap().len(), 1);
    assert_eq!(state_grant_ids(&env, &base()), vec![id_of(&v)]);
}

#[test]
fn store_rule_delegating_grantee_and_strangers() {
    let env = Env::new();
    let o = owner();
    let a = agent_a();
    let b = agent_b();
    let s = stranger();
    let g1 = grant(&o, &a.did, scope(&["notes"], &[Action::Read], 1), None);
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    // A holds mayDelegate 1: it may issue within its scope.
    let g2 = grant(
        &a,
        &b.did,
        scope(&["notes"], &[Action::Read], 0),
        Some(&id_of(&g1)),
    );
    admitted(&env.send(grant_msg(&a, &g2, None), &base(), T0));
    // A stranger may not write a root grant, nor a grant issued by someone else.
    let root = grant(&s, &b.did, scope(&["notes"], &[Action::Read], 0), None);
    assert_eq!(
        refused_rule(&env.send(grant_msg(&s, &root, None), &base(), T0)),
        "no-authority"
    );
    let by_a = grant(
        &a,
        &s.did,
        scope(&["notes"], &[Action::Read], 0),
        Some(&id_of(&g1)),
    );
    assert_eq!(
        refused_rule(&env.send(grant_msg(&s, &by_a, None), &base(), T0)),
        "no-authority"
    );
    // B (mayDelegate 0) may not.
    let by_b = grant(
        &b,
        &s.did,
        scope(&["notes"], &[Action::Read], 0),
        Some(&id_of(&g2)),
    );
    assert_eq!(
        refused_rule(&env.send(grant_msg(&b, &by_b, None), &base(), T0)),
        "no-authority"
    );
    // The owner writing a root grant issued by someone else: issuer mismatch.
    assert_eq!(
        refused_rule(&env.send(grant_msg(&o, &root, None), &base(), T0)),
        "grant-issuer-mismatch"
    );
    assert_eq!(cz_ingest::stored_grants(&env.store).unwrap().len(), 2);
}
