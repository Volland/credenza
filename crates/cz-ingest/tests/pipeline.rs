//! The pipeline steps: data binding, type checks, author signature, admission, record nodes,
//! idempotence, cascade and the single write path (tasks 5.3, 5.4, 5.6–5.9, 5.13, 5.16).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_crypto::accept::accept_composite;
use cz_crypto::composite::{CTX, Primitives, check_rfc10073, decode_composite_signature};
use cz_ingest::inspect::{self, StoredRecord};
use cz_ingest::{DidSource, IngestOutcome, InputsError, SIGNING_PREFIX, StaticInputs, TypeRules};
use cz_model::{Action, Cond, Filter, Grant, GrantKind, Scope, Stage, Window, Witness};
use cz_store::tiramemsu::{TimeRef, Value};
use serde_json::json;

fn stored(env: &Env, cid: &cz_store::Cid) -> StoredRecord {
    inspect::record(&env.store, cid).unwrap().unwrap()
}

/// A small JSON-LD document with an inline context.
fn ld(name: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "@context": {"name": "http://schema.org/name", "knows": {"@id": "http://schema.org/knows", "@type": "@id"}},
        "@id": format!("urn:example:{name}"),
        "name": name,
        "knows": "urn:example:someone",
    }))
    .unwrap()
}

// --- 5.3 data binding --------------------------------------------------------------------------

// @tg: verifies:: [[openspec:record-ingest#Data is bound by CID#Data swapped in transit]]
#[test]
fn data_cid_swapped_data_is_refused() {
    let env = Env::new();
    let o = &env.owner;
    let m = with_data(
        msg(&o.did, "create", &["doc"]),
        "application/json",
        b"{\"a\":1}",
    );
    let s = signed(o, &m, Some(b"{\"a\":2}"));
    let out = env.ingest(s, &open_inputs());
    assert_eq!(refused_rule(&out), "data-cid-mismatch");
    // Missing data is a mismatch too.
    let out = env.ingest(signed(o, &m, None), &open_inputs());
    assert_eq!(refused_rule(&out), "data-cid-mismatch");
}

// @tg: verifies:: [[openspec:record-ingest#Data is bound by CID#Exactly at the limit]]
#[test]
fn data_cid_exactly_at_the_limit_passes() {
    let env = Env::new();
    let o = &env.owner;
    let all = [Action::Create];
    let inputs = StaticInputs::builder()
        .type_(
            P1,
            &["doc"],
            anyone(&all),
            TypeRules::default()
                .formats(&["application/octet-stream"])
                .max_size(1024),
        )
        .build()
        .unwrap();
    let at = vec![7u8; 1024];
    admitted(&env.ingest(
        data_msg(o, &["doc"], "application/octet-stream", &at),
        &inputs,
    ));
    let over = vec![7u8; 1025];
    let out = env.ingest(
        data_msg(o, &["doc"], "application/octet-stream", &over),
        &inputs,
    );
    match out {
        IngestOutcome::Refused { stage, rule, .. } => {
            assert_eq!((stage, rule.as_str()), (Stage::Admission, "data-too-large"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn data_cid_default_limit_is_one_mib_and_the_ceiling_is_enforced() {
    assert_eq!(TypeRules::default().max_size, 1 << 20);
    let err = StaticInputs::builder()
        .type_(
            P1,
            &["doc"],
            anyone(&[Action::Create]),
            TypeRules::default().max_size((64 << 20) + 1),
        )
        .build()
        .unwrap_err();
    assert!(matches!(err, InputsError::InvalidProtocol { .. }));
    assert!(
        StaticInputs::builder()
            .type_(
                P1,
                &["doc"],
                anyone(&[Action::Create]),
                TypeRules::default().max_size(64 << 20)
            )
            .build()
            .is_ok()
    );
}

// --- 5.4 data type -----------------------------------------------------------------------------

// @tg: verifies:: [[openspec:record-ingest#Data matches its declared type#Credential labelled as an image]]
#[test]
fn data_type_credential_labelled_as_an_image() {
    let env = Env::new();
    let o = &env.owner;
    let inputs = open_builder()
        .rules(P1, &["doc"], open_rules().formats(&["application/vc"]))
        .build()
        .unwrap();
    // A credential with a broken proof: verifying it would refuse with credential-proof-failed.
    let mut vc = with_proofs(
        &credential(&composite_vm(&composite(40)), None),
        vec![eddsa_proof(
            &credential(&composite_vm(&composite(40)), None),
            40,
        )],
    );
    vc["credentialSubject"]["name"] = json!("Mallory");
    let data = serde_json::to_vec(&vc).unwrap();
    let out = env.ingest(data_msg(o, &["doc"], "image/png", &data), &inputs);
    assert_eq!(refused_rule(&out), "data-format-mismatch");
    let out = env.ingest(data_msg(o, &["doc"], "application/vc", &data), &inputs);
    assert_eq!(refused_rule(&out), "credential-proof-failed");
}

// @tg: verifies:: [[openspec:record-ingest#Data matches its declared type#Pinned context outside the type]]
#[test]
fn data_type_pinned_context_outside_the_type() {
    let env = Env::new();
    let o = &env.owner;
    // The examples context is pinned, but the type declares only credentials/v2.
    let inputs = open_builder()
        .rules(P1, &["doc"], open_rules().contexts(&[CREDENTIALS_V2]))
        .build()
        .unwrap();
    let vc = credential("did:example:issuer", None);
    let data = serde_json::to_vec(&vc).unwrap();
    match env.ingest(data_msg(o, &["doc"], "application/ld+json", &data), &inputs) {
        IngestOutcome::Refused { rule, error, .. } => {
            assert_eq!(rule, "projection-failed");
            assert_eq!(error.as_deref(), Some("UnknownContext"));
        }
        other => panic!("{other:?}"),
    }
    // Declared, it projects.
    admitted(&env.ingest(
        data_msg(o, &["doc"], "application/ld+json", &data),
        &open_inputs(),
    ));
}

// --- 5.6 author signature ----------------------------------------------------------------------

// @tg: verifies:: [[openspec:record-ingest#Author signature is verified once#Valid composite signature]]
#[test]
fn author_sig_valid_composite_signature_is_recorded() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let cid = admitted(&env.ingest(
        signed(&b, &msg(&b.did, "create", &["thread"]), None),
        &open_inputs(),
    ));
    let r = stored(&env, &cid);
    assert_eq!(r.author_signature.as_deref(), Some("verified"));
    assert_eq!(r.verification_method, Some(format!("{}#key-1", b.did)));
}

// @tg: verifies:: [[openspec:record-ingest#Author signature is verified once#Only the Ed25519 half verifies]]
#[test]
fn author_sig_only_the_ed25519_half_verifies() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let m = msg(&b.did, "create", &["thread"]);
    for ml_dsa in [true, false] {
        let sig = corrupt_half(&sign_with(&b.key, &m, 2), ml_dsa);
        let s = cz_ingest::SignedMessage::local(cz_ingest::signed_form(&m, &sig, None));
        match env.ingest(s, &open_inputs()) {
            IngestOutcome::Refused { stage, rule, .. } => {
                assert_eq!(
                    (stage, rule.as_str()),
                    (Stage::Admission, "author-signature")
                );
            }
            other => panic!("{other:?}"),
        }
    }
}

// @tg: verifies:: [[openspec:record-ingest#Author signature is verified once#Key rotated before receipt]]
#[test]
fn author_sig_key_rotated_before_receipt() {
    let env = Env::new();
    // Key 21 until March, key 22 from March.
    let log = webvh_log(&[(JAN, 21), (MAR, 22)]);
    let did = log_did(&log);
    env.import(
        &DidSource::Webvh {
            log: &log.to_jsonl(),
            witness: None,
        },
        at(JUN),
    );
    let inputs = open_builder().relationship(&did).build().unwrap();
    let old = as_did(&did, 21);
    let new = as_did(&did, 22);
    let m = |p: &Party, dc: &str| set(msg(&p.did, "create", &["thread"]), "dateCreated", dc);
    // Signed with the rotated-away key, received after the rotation.
    let out = env.ingest_at(signed(&old, &m(&old, JUN), None), &inputs, at(JUN));
    assert_eq!(refused_rule(&out), "author-signature");
    // The current key verifies.
    admitted(&env.ingest_at(signed(&new, &m(&new, JUN), None), &inputs, at(JUN)));
    // The old key was valid at a node time before the rotation.
    admitted(&env.ingest_at(
        signed(&old, &m(&old, "2027-02-01T00:00:00Z"), None),
        &inputs,
        at("2027-02-01T00:00:00Z"),
    ));
}

#[test]
fn author_sig_is_checked_with_the_message_prefix() {
    // A signature over JCS(M) without the domain prefix does not verify.
    let env = Env::new();
    let o = &env.owner;
    let m = msg(&o.did, "create", &["thread"]);
    let bare = cz_crypto::jcs::canonicalize(&serde_json::to_vec(&m).unwrap()).unwrap();
    let sig = o
        .key
        .sign_rfc10073(&bare, CTX, &mut rng(3))
        .unwrap()
        .encode();
    let s = cz_ingest::SignedMessage::local(cz_ingest::signed_form(&m, &sig, None));
    assert_eq!(
        refused_rule(&env.ingest(s, &open_inputs())),
        "author-signature"
    );
}

// --- 5.7 admission ----------------------------------------------------------------------------

fn scope(path: &[&str], depth: u64) -> Scope {
    Scope {
        protocol: P1.into(),
        path: path.iter().map(|s| (*s).to_string()).collect(),
        actions: vec![Action::Create],
        window: Window {
            start: 0,
            stop: None,
        },
        depth,
        history: false,
        condition: Cond::Always,
        filter: Filter::Any,
    }
}

/// `g1` owner → bob, `g2` bob → carol, both over P1 `doc` (whose type has no action rule).
fn grant_inputs(env: &Env) -> cz_ingest::InputsBuilder {
    StaticInputs::builder()
        .type_(P1, &["doc"], vec![], open_rules())
        .relationship(&bob().did)
        .relationship(&carol().did)
        .grant(Grant {
            id: "g1".into(),
            kind: GrantKind::Delegation,
            issuer: env.owner.did.clone(),
            grantee: bob().did,
            scope: scope(&[], 3),
            parent: None,
            proof_ok: true,
        })
        .grant(Grant {
            id: "g2".into(),
            kind: GrantKind::Delegation,
            issuer: bob().did,
            grantee: carol().did,
            scope: scope(&["doc"], 2),
            parent: Some("g1".into()),
            proof_ok: true,
        })
}

fn grant_msg(p: &Party, n: u32) -> cz_ingest::SignedMessage {
    let m = set(msg(&p.did, "create", &["doc"]), "grant", "g2");
    let data = format!("{{\"n\":{n}}}");
    let m = with_data(m, "application/json", data.as_bytes());
    signed(p, &m, Some(data.as_bytes()))
}

// @tg: verifies:: [[openspec:record-ingest#Admission is recorded with the record#Grant witness]]
#[test]
fn admission_grant_witness_is_recorded() {
    let env = Env::new();
    let c = carol();
    env.import_peer(&c.did);
    let inputs = grant_inputs(&env).build().unwrap();
    match env.ingest(grant_msg(&c, 1), &inputs) {
        IngestOutcome::Admitted { record, witness } => {
            let w = Witness::GrantChain {
                ids: vec!["g2".into(), "g1".into()],
            };
            assert_eq!(witness, w);
            let r = stored(&env, &record);
            let under: Witness =
                serde_json::from_str(r.admitted_under.as_deref().unwrap()).unwrap();
            assert_eq!(under, w);
            assert_eq!(r.admitted_protocol.as_deref(), Some(P1));
            let mut grants = r.admitted_grants.clone();
            grants.sort();
            assert_eq!(grants, vec!["g1".to_string(), "g2".to_string()]);
        }
        other => panic!("{other:?}"),
    }
}

// @tg: verifies:: [[openspec:record-ingest#Admission is recorded with the record#Revocation flags earlier writes]]
#[test]
fn admission_revocation_flags_earlier_writes() {
    let env = Env::new();
    let c = carol();
    env.import_peer(&c.did);
    let inputs = grant_inputs(&env).build().unwrap();
    let cids: Vec<_> = (0..5)
        .map(|n| admitted(&env.ingest(grant_msg(&c, n), &inputs)))
        .collect();
    let revoked_at = later(T0, 60_000);
    let after = grant_inputs(&env)
        .revoke("g2", u64::try_from(revoked_at.0).unwrap())
        .build()
        .unwrap();
    assert_eq!(
        cz_ingest::record_revocations(&env.store, &after, later(revoked_at, 1)).unwrap(),
        5
    );
    // Idempotent: nothing left to flag.
    assert_eq!(
        cz_ingest::record_revocations(&env.store, &after, later(revoked_at, 2)).unwrap(),
        0
    );
    for cid in &cids {
        let r = stored(&env, cid);
        assert_eq!(r.grant_revoked_at, Some(revoked_at.0));
        assert_eq!(r.replaced_by, None);
        assert!(env.store.item(&r.iri).unwrap().is_some());
    }
    // New writes under the revoked grant are refused.
    let out = env.ingest_at(grant_msg(&c, 9), &after, later(revoked_at, 3));
    assert_eq!(refused_rule(&out), "no-authority");
}

#[test]
fn admission_protocol_action_and_owner_witnesses() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    match env.ingest(
        signed(&b, &msg(&b.did, "create", &["thread"]), None),
        &open_inputs(),
    ) {
        IngestOutcome::Admitted { witness, .. } => assert_eq!(
            witness,
            Witness::ProtocolAction {
                path: vec!["thread".into()],
                ix: 0
            }
        ),
        other => panic!("{other:?}"),
    }
    let o = &env.owner;
    match env.ingest(
        signed(o, &msg(&o.did, "create", &["thread"]), None),
        &open_inputs(),
    ) {
        IngestOutcome::Admitted { witness, .. } => assert_eq!(witness, Witness::Owner),
        other => panic!("{other:?}"),
    }
}

#[test]
fn admission_relay_routes_owner_custody_to_a_receipt() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let inputs = open_builder()
        .type_(
            P1,
            &["diary"],
            anyone(&[Action::Create]),
            open_rules().custody(cz_model::Custody::Owner),
        )
        .host(cz_model::Host::Relay)
        .build()
        .unwrap();
    let out = env.ingest(
        signed(&b, &msg(&b.did, "create", &["diary"]), None),
        &inputs,
    );
    assert!(matches!(out, IngestOutcome::ReceiptOnly { .. }), "{out:?}");
    admitted(&env.ingest(
        signed(&b, &msg(&b.did, "create", &["thread"]), None),
        &inputs,
    ));
}

// --- 5.8 record nodes --------------------------------------------------------------------------

// @tg: verifies:: [[openspec:record-ingest#Record nodes are immutable#Record node content]]
#[test]
fn record_node_content() {
    let env = Env::new();
    let o = &env.owner;
    let s = data_msg(o, &["doc"], "application/json", b"{\"k\":1}");
    let cid = admitted(&env.ingest_at(s, &open_inputs(), cz_store::NodeTime(1700)));
    assert_eq!(
        cid,
        record_cid(&data_msg(o, &["doc"], "application/json", b"{\"k\":1}"))
    );
    let info = env
        .store
        .item(&cz_store::vocab::record_iri(&cid))
        .unwrap()
        .unwrap();
    assert_eq!(info.received_at, Some(cz_store::NodeTime(1700)));
    assert_eq!(info.data_cid, Some(cz_store::Cid::of(b"{\"k\":1}")));
    let r = stored(&env, &cid);
    assert_eq!(r.protocol.as_deref(), Some(P1));
    assert_eq!(r.path.as_deref(), Some(r#"["doc"]"#));
    assert_eq!(r.author.as_deref(), Some(o.did.as_str()));
    assert_eq!(r.media_type.as_deref(), Some("application/json"));
    assert_eq!(r.op.as_deref(), Some("create"));
}

// @tg: verifies:: [[openspec:record-ingest#Record nodes are immutable#Synced record re-verifies its author]]
#[test]
fn record_node_synced_record_reverifies_its_author() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let cid = admitted(&env.ingest(
        signed(&b, &msg(&b.did, "create", &["thread"]), None),
        &open_inputs(),
    ));
    let r = stored(&env, &cid);
    // Another store only has the kept bytes and the author key valid at receivedAt.
    let mut m = SIGNING_PREFIX.to_vec();
    m.extend_from_slice(r.signed_message.unwrap().as_bytes());
    let sig = decode_composite_signature(r.author_sig.as_deref().unwrap()).unwrap();
    let check = check_rfc10073(&mut Primitives, &b.key.public_key(), &m, CTX, &sig).unwrap();
    assert!(accept_composite(check));
    // And the kept bytes rebuild the record id.
    let msg: serde_json::Value = serde_json::from_slice(&m[SIGNING_PREFIX.len()..]).unwrap();
    let form = cz_ingest::signed_form(&msg, r.author_sig.as_deref().unwrap(), None);
    assert_eq!(cz_ingest::decode_message(&form).unwrap().signed_cid, cid);
}

// @tg: verifies:: [[openspec:record-ingest#Record nodes are immutable#Update creates a new record]]
#[test]
fn record_node_update_creates_a_new_record() {
    let env = Env::new();
    let o = &env.owner;
    let old = admitted(&env.ingest(
        data_msg(o, &["doc"], "application/ld+json", &ld("v1")),
        &open_inputs(),
    ));
    let old_iri = cz_store::vocab::record_iri(&old);
    let snapshot = |env: &Env| {
        let view = env.store.db().now();
        let s = view.encode(&Value::iri(&old_iri)).unwrap().unwrap();
        // The record node's statements; the projection's literal anchors (graph members, retracted
        // by the cascade) are not part of the node.
        let literal = view.encode(&Value::iri(cz_ingest::vocab::LITERAL)).unwrap();
        view.triples(Some(s), None, None)
            .unwrap()
            .into_iter()
            .filter(|t| Some(t.p) != literal)
            .map(|t| (t.eid, t.p, t.o, t.t_add))
            .collect::<Vec<_>>()
    };
    let before = snapshot(&env);
    let data = ld("v2");
    let m = with_data(
        set(msg(&o.did, "update", &["doc"]), "parent", old.to_string()),
        "application/ld+json",
        &data,
    );
    let new = admitted(&env.ingest(signed(o, &m, Some(&data)), &open_inputs()));
    assert_ne!(new, old);
    assert_eq!(stored(&env, &new).supersedes, Some(old_iri.clone()));
    assert_eq!(
        stored(&env, &old).replaced_by,
        Some(cz_store::vocab::record_iri(&new))
    );
    assert_eq!(snapshot(&env), before);
    // A second update of the superseded record is refused: its target is no longer current.
    let m2 = with_data(
        set(msg(&o.did, "update", &["doc"]), "parent", old.to_string()),
        "application/ld+json",
        &ld("v3"),
    );
    assert_eq!(
        refused_rule(&env.ingest(signed(o, &m2, Some(&ld("v3"))), &open_inputs())),
        "unknown-target"
    );
}

// --- 5.9 idempotence ---------------------------------------------------------------------------

// @tg: verifies:: [[openspec:record-ingest#Re-ingest is idempotent#Duplicate delivery]]
#[test]
fn idempotent_duplicate_delivery() {
    let env = Env::new();
    let o = &env.owner;
    let s = data_msg(o, &["doc"], "application/ld+json", &ld("dup"));
    let initial = blob_count(&env);
    let cid = admitted(&env.ingest(s.clone(), &open_inputs()));
    let t = env.store.last_t().unwrap();
    let blobs = blob_count(&env);
    assert_eq!(blobs, initial + 1);
    for _ in 0..2 {
        assert_eq!(
            env.ingest(s.clone(), &open_inputs()),
            IngestOutcome::Existing { record: cid }
        );
    }
    assert_eq!(env.store.last_t().unwrap(), t);
    assert_eq!(blob_count(&env), blobs);
}

// @tg: verifies:: [[openspec:record-ingest#Re-ingest is idempotent#Refused, then admitted]]
#[test]
fn idempotent_refused_then_admitted() {
    let env = Env::new();
    let d = party(4);
    env.import_peer(&d.did);
    let s = signed(&d, &msg(&d.did, "create", &["thread"]), None);
    let receipt = match env.ingest(s.clone(), &open_inputs()) {
        IngestOutcome::Refused {
            stage,
            rule,
            receipt,
            ..
        } => {
            assert_eq!(
                (stage, rule.as_str()),
                (Stage::Envelope, "relationship-required")
            );
            receipt
        }
        other => panic!("{other:?}"),
    };
    let related = open_builder().relationship(&d.did).build().unwrap();
    let cid = admitted(&env.ingest_at(s, &related, later(T0, 1)));
    assert!(env.store.item(&receipt).unwrap().is_some());
    assert!(
        env.store
            .item(&cz_store::vocab::record_iri(&cid))
            .unwrap()
            .is_some()
    );
}

#[test]
fn idempotent_each_refusal_writes_its_own_receipt() {
    let env = Env::new();
    let d = party(4);
    env.import_peer(&d.did);
    let s = signed(&d, &msg(&d.did, "create", &["thread"]), None);
    let r = |o: IngestOutcome| match o {
        IngestOutcome::Refused { receipt, .. } => receipt,
        other => panic!("{other:?}"),
    };
    let a = r(env.ingest_at(s.clone(), &open_inputs(), T0));
    let b = r(env.ingest_at(s, &open_inputs(), later(T0, 5)));
    assert_ne!(a, b);
}

// --- 5.13 cascade ------------------------------------------------------------------------------

fn current_graph(env: &Env, cid: &cz_store::Cid) -> usize {
    inspect::graph(&env.store.db().now(), cid).unwrap().len()
}

// @tg: verifies:: [[openspec:record-ingest#Supersede and retract cascade to the graph#Delete retracts the projection]]
#[test]
fn cascade_delete_retracts_the_projection() {
    let env = Env::new();
    let o = &env.owner;
    let cid = admitted(&env.ingest(
        data_msg(o, &["doc"], "application/ld+json", &ld("gone")),
        &open_inputs(),
    ));
    let n = current_graph(&env, &cid);
    assert!(n > 0);
    let t_before = env.store.last_t().unwrap();
    let del = set(msg(&o.did, "delete", &["doc"]), "parent", cid.to_string());
    let d = admitted(&env.ingest(signed(o, &del, None), &open_inputs()));
    let t = env.store.last_t().unwrap();
    assert_eq!(t, t_before + 1, "one transaction");
    assert_eq!(current_graph(&env, &cid), 0);
    let as_of = env.store.db().as_of(TimeRef::Tx(t_before));
    assert_eq!(inspect::graph(&as_of, &cid).unwrap().len(), n);
    let r = stored(&env, &cid);
    assert_eq!(r.replaced_by, Some(cz_store::vocab::record_iri(&d)));
    assert_eq!(
        stored(&env, &d).retracts,
        Some(cz_store::vocab::record_iri(&cid))
    );
    assert!(env.store.item(&r.iri).unwrap().is_some());
}

// @tg: verifies:: [[openspec:record-ingest#Supersede and retract cascade to the graph#Children are kept]]
#[test]
fn cascade_children_are_kept() {
    let env = Env::new();
    let o = &env.owner;
    let parent = admitted(&env.ingest(
        data_msg(o, &["thread"], "application/ld+json", &ld("parent")),
        &open_inputs(),
    ));
    let reply = |name: &str| {
        let data = ld(name);
        let m = with_data(
            set(
                msg(&o.did, "create", &["thread", "reply"]),
                "parent",
                parent.to_string(),
            ),
            "application/ld+json",
            &data,
        );
        admitted(&env.ingest(signed(o, &m, Some(&data)), &open_inputs()))
    };
    let (r1, r2) = (reply("r1"), reply("r2"));
    let snap = |env: &Env, c: &cz_store::Cid| {
        (
            stored(env, c),
            inspect::graph(&env.store.db().now(), c).unwrap(),
        )
    };
    let (b1, b2) = (snap(&env, &r1), snap(&env, &r2));
    let del = set(
        msg(&o.did, "delete", &["thread"]),
        "parent",
        parent.to_string(),
    );
    admitted(&env.ingest(signed(o, &del, None), &open_inputs()));
    assert_eq!(current_graph(&env, &parent), 0);
    assert_eq!(snap(&env, &r1), b1);
    assert_eq!(snap(&env, &r2), b2);
}

#[test]
fn cascade_update_replaces_the_graph_in_one_transaction() {
    let env = Env::new();
    let o = &env.owner;
    let old = admitted(&env.ingest(
        data_msg(o, &["doc"], "application/ld+json", &ld("one")),
        &open_inputs(),
    ));
    let t0 = env.store.last_t().unwrap();
    let data = ld("two");
    let m = with_data(
        set(msg(&o.did, "update", &["doc"]), "parent", old.to_string()),
        "application/ld+json",
        &data,
    );
    let new = admitted(&env.ingest(signed(o, &m, Some(&data)), &open_inputs()));
    assert_eq!(env.store.last_t().unwrap(), t0 + 1);
    assert_eq!(current_graph(&env, &old), 0);
    assert!(current_graph(&env, &new) > 0);
}

#[test]
fn cascade_delete_of_unknown_target_is_refused() {
    let env = Env::new();
    let o = &env.owner;
    let del = set(
        msg(&o.did, "delete", &["doc"]),
        "parent",
        cz_store::Cid::of(b"nothing").to_string(),
    );
    assert_eq!(
        refused_rule(&env.ingest(signed(o, &del, None), &open_inputs())),
        "unknown-target"
    );
    let no_parent = msg(&o.did, "delete", &["doc"]);
    assert_eq!(
        refused_rule(&env.ingest(signed(o, &no_parent, None), &open_inputs())),
        "unknown-target"
    );
}

// --- 5.16 the only write path ------------------------------------------------------------------

// @tg: verifies:: [[openspec:record-ingest#Ingest is the only write path#Owner write goes through the pipeline]]
#[test]
fn write_path_owner_write_goes_through_the_pipeline() {
    let env = Env::new();
    let o = &env.owner;
    let cid = admitted(&env.ingest(
        signed(o, &msg(&o.did, "create", &["thread"]), None),
        &open_inputs(),
    ));
    let r = stored(&env, &cid);
    assert_eq!(r.author_signature.as_deref(), Some("verified"));
    let w: Witness = serde_json::from_str(r.admitted_under.as_deref().unwrap()).unwrap();
    assert_eq!(w, Witness::Owner);
}

// @tg: verifies:: [[openspec:record-ingest#Ingest is the only write path#Pipeline order is observable in refusals]]
#[test]
fn write_path_pipeline_order_is_observable_in_refusals() {
    let env = Env::new();
    let b = bob();
    env.import_peer(&b.did);
    let m = set(
        msg(&b.did, "create", &["thread"]),
        "protocol",
        json!({"uri": "https://example.com/nope", "hash": "P9"}),
    );
    let bad = corrupt_half(&sign_with(&b.key, &m, 2), true);
    let s = cz_ingest::SignedMessage::local(cz_ingest::signed_form(&m, &bad, None));
    assert_eq!(
        refused_rule(&env.ingest(s, &open_inputs())),
        "author-signature"
    );
    // With a good signature the later step refuses.
    assert_eq!(
        refused_rule(&env.ingest(signed(&b, &m, None), &open_inputs())),
        "unknown-protocol"
    );
}

/// The `cargo public-api` check is not installed here; this scan is its stand-in: outside
/// `cz-store` (which defines the primitive) and `cz-ingest`, no crate source builds a record item
/// (`ItemKind::Record`) or calls the store's `commit` that writes one.
#[test]
fn write_path_no_record_constructor_outside_ingest() {
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut offenders = Vec::new();
    let mut scanned = 0;
    for e in std::fs::read_dir(&crates).unwrap() {
        let dir = e.unwrap().path();
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        if name == "cz-store" || name == "cz-ingest" || !dir.join("src").is_dir() {
            continue;
        }
        let mut stack = vec![dir.join("src")];
        while let Some(d) = stack.pop() {
            for f in std::fs::read_dir(&d).unwrap() {
                let p = f.unwrap().path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs") {
                    scanned += 1;
                    let text = std::fs::read_to_string(&p).unwrap();
                    for needle in ["ItemKind::Record", "ItemWrite {", ".commit(&["] {
                        if text.contains(needle) {
                            offenders.push(format!("{}: {needle}", p.display()));
                        }
                    }
                }
            }
        }
    }
    assert!(scanned > 20, "scanned only {scanned} files");
    assert!(
        offenders.is_empty(),
        "record writes outside cz-ingest: {offenders:?}"
    );
}
