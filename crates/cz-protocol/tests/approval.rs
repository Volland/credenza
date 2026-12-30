//! The owner's approval of a named query as a stored record (m3-named-queries task 5.4, D2): a
//! `queryApproval` record of `credenza:protocols`, created for a query an installed protocol
//! declares and deleted to withdraw it.
#![cfg(not(target_arch = "wasm32"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::store::*;
use common::*;
use cz_ingest::IngestOutcome;
use cz_protocol::{PROTOCOLS_HASH, approved_queries};
use serde_json::{Value, json};

const NAME: &str = "https://schema.org/name";

fn contacts(rows: u64) -> Value {
    let mut d = doc(
        "https://example.org/contacts",
        json!({"contact": {
            "$actions": [{"who": "anyone", "can": ["read", "query"]}],
            "dataFormats": ["application/ld+json"],
            "shapes": [{
                "id": "https://example.org/contact-shape",
                "sh:targetClass": "https://schema.org/Person",
                "sh:property": [{"sh:path": NAME}],
            }],
        }}),
    );
    d["queries"] = json!({"names": {
        "template": format!("SELECT ?n WHERE {{ ?s <{NAME}> ?n }}"),
        "maxRows": rows, "maxSteps": 1000, "maxBindings": 100,
    }});
    d
}

fn approval(env: &Env, protocol: &str, id: &str, hash: &str) -> cz_ingest::SignedMessage {
    let body = json!({"protocol": protocol, "id": id, "hash": hash});
    let data = serde_json::to_vec(&body).unwrap();
    let m = with_data(
        msg(
            &env.owner.did,
            "create",
            "credenza:protocols",
            PROTOCOLS_HASH,
            &["queryApproval"],
        ),
        "application/json",
        &data,
    );
    signed(&env.owner, &m, Some(&data))
}

fn declared(env: &Env) -> (String, String) {
    let installed = env.installed();
    let c = installed.current("https://example.org/contacts").unwrap();
    (c.hash.clone(), c.queries[0].query.hash.clone())
}

// @tg: verifies:: [[openspec:record-queries#Named queries require approval and the query action#Differential named-query gate]]
#[test]
fn approval_of_a_declared_query_is_stored_and_listed() {
    let env = Env::new();
    env.install(&contacts(10));
    let (protocol, hash) = declared(&env);
    assert!(approved_queries(&env.store).unwrap().is_empty());
    let out = env.ingest_with(approval(&env, &protocol, "names", &hash), &empty(), T0);
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
    assert_eq!(
        approved_queries(&env.store).unwrap(),
        vec![(protocol, "names".to_owned(), hash)]
    );
}

#[test]
fn approval_of_an_undeclared_or_changed_query_is_refused() {
    let env = Env::new();
    env.install(&contacts(10));
    let (protocol, hash) = declared(&env);
    for (p, id, h) in [
        (protocol.as_str(), "other", hash.as_str()),
        (protocol.as_str(), "names", "zNotTheHash"),
        ("zNoSuchProtocol", "names", hash.as_str()),
    ] {
        let out = env.ingest_with(approval(&env, p, id, h), &empty(), T0);
        assert_eq!(refused(&out).1, "invalid-protocol", "{p} {id} {h}");
    }
    assert!(approved_queries(&env.store).unwrap().is_empty());
}

// @tg: verifies:: [[openspec:record-queries#Named queries require approval and the query action#Protocol update changes the query]]
#[test]
fn a_changed_query_has_a_new_hash_and_an_unchanged_one_keeps_it() {
    let env = Env::new();
    env.install(&contacts(10));
    let (_, h10) = declared(&env);
    let mut v2 = contacts(10);
    v2["supersedes"] = json!(declared(&env).0);
    v2["structure"]["contact"]["maxSize"] = json!(2048);
    env.install(&v2);
    // A protocol update that leaves the query alone keeps the hash, hence the approval.
    assert_eq!(declared(&env).1, h10);
    let mut v3 = contacts(20);
    v3["supersedes"] = json!(declared(&env).0);
    env.install(&v3);
    // A changed budget is a new query.
    assert_ne!(declared(&env).1, h10);
}

#[test]
fn deleting_the_approval_record_withdraws_it() {
    let env = Env::new();
    env.install(&contacts(10));
    let (protocol, hash) = declared(&env);
    let IngestOutcome::Admitted { record, .. } =
        env.ingest_with(approval(&env, &protocol, "names", &hash), &empty(), T0)
    else {
        panic!("approval refused");
    };
    let mut m = msg(
        &env.owner.did,
        "delete",
        "credenza:protocols",
        PROTOCOLS_HASH,
        &["queryApproval"],
    );
    m["parent"] = json!(record.to_string());
    let out = env.ingest_with(signed(&env.owner, &m, None), &empty(), T0);
    assert!(matches!(out, IngestOutcome::Admitted { .. }), "{out:?}");
    assert!(approved_queries(&env.store).unwrap().is_empty());
}

// @tg: verifies:: [[openspec:record-queries#Named queries require approval and the query action#Differential named-query gate]]
#[test]
fn the_gate_reads_the_stored_declaration_and_approval() {
    use cz_model::query::{Err as QErr, Principal, Req};
    use cz_query::request::gate_named;
    use cz_query::store::named_inputs;

    let env = Env::new();
    env.install(&contacts(10));
    let (protocol, hash) = declared(&env);
    let req = Req::Named {
        proto: protocol.clone(),
        qid: hash.clone(),
        args: vec![],
    };
    let gate = |env: &Env| {
        let (approved, declared) = named_inputs(&env.store).unwrap();
        gate_named(&approved, &declared, &Principal::Owner, &req).map(|o| o.map(|(q, _)| q.hash))
    };
    // Declared but not approved.
    assert_eq!(gate(&env), Err(QErr::UnknownQuery));
    let IngestOutcome::Admitted { record, .. } =
        env.ingest_with(approval(&env, &protocol, "names", &hash), &empty(), T0)
    else {
        panic!("approval refused");
    };
    assert!(gate(&env).unwrap().is_some());
    // Withdrawn again.
    let mut m = msg(
        &env.owner.did,
        "delete",
        "credenza:protocols",
        PROTOCOLS_HASH,
        &["queryApproval"],
    );
    m["parent"] = json!(record.to_string());
    env.ingest_with(signed(&env.owner, &m, None), &empty(), T0);
    assert_eq!(gate(&env), Err(QErr::UnknownQuery));
}
