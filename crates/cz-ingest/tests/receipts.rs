//! A refusal receipt for every rule id (record-ingest "Every refusal writes a receipt"; task 5.14).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_ingest::{
    DidSource, ImportOutcome, IngestOutcome, OwnerSignature, RefusalRule, SignedMessage,
    StaticInputs, import_did, stage_name,
};
use cz_model::{Action, Custody, Strength};
use cz_store::tiramemsu::Value;
use cz_store::{Cid, ItemKind, vocab};
use serde_json::json;

/// What a receipt says.
#[derive(Debug, PartialEq, Eq)]
struct Receipt {
    sender: String,
    payload_cid: String,
    payload_size: i64,
    received_at: i64,
    stage: String,
    rule: String,
}

fn receipt(env: &Env, iri: &str) -> Receipt {
    let view = env.store.db().now();
    let s = view.encode(&Value::iri(iri)).unwrap().unwrap();
    let one = |p: &str| {
        let p = view.encode(&Value::iri(p)).unwrap().unwrap();
        view.decode(view.triples(Some(s), Some(p), None).unwrap()[0].o)
            .unwrap()
    };
    let text = |p: &str| match one(p) {
        Value::Str(s) => s,
        other => panic!("{other:?}"),
    };
    let int = |p: &str| match one(p) {
        Value::Int(n) => n,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        env.store.item(iri).unwrap().unwrap().kind,
        ItemKind::Receipt
    );
    Receipt {
        sender: text(vocab::SENDER),
        payload_cid: text(vocab::PAYLOAD_CID),
        payload_size: int(vocab::PAYLOAD_SIZE),
        received_at: int(vocab::RECEIVED_AT),
        stage: text(vocab::STAGE),
        rule: text(vocab::RULE),
    }
}

/// What a refused ingest leaves: the store's records, graphs and blob files.
fn footprint(env: &Env) -> (usize, usize, usize) {
    let records = env
        .store
        .items()
        .unwrap()
        .into_iter()
        .filter(|i| env.store.item(i).unwrap().unwrap().kind == ItemKind::Record)
        .count();
    let graphs = {
        // Record data graphs only: item and part graphs hold no projected data.
        let view = env.store.db().now();
        view.graphs()
            .unwrap()
            .into_iter()
            .filter(|g| {
                matches!(view.decode(*g), Ok(cz_store::tiramemsu::Value::Iri(i)) if i.starts_with("urn:cz:record:"))
            })
            .count()
    };
    let blobs = blob_count(env);
    (records, graphs, blobs)
}

/// Ingests `s` and checks the refusal: rule, stage, a receipt naming the payload, nothing else.
fn refuse(env: &Env, s: SignedMessage, inputs: &StaticInputs, rule: RefusalRule) {
    let before = footprint(env);
    let payload = s.payload.clone();
    let sender = s.sender.clone();
    match env.ingest(s, inputs) {
        IngestOutcome::Refused {
            stage,
            rule: r,
            receipt: iri,
            ..
        } => {
            assert_eq!(r, rule.as_str());
            assert_eq!(stage, rule.stage());
            let rc = receipt(env, &iri);
            assert_eq!(rc.rule, rule.as_str());
            assert_eq!(rc.stage, stage_name(rule.stage()));
            assert_eq!(rc.payload_cid, Cid::of(&payload).to_string());
            assert_eq!(rc.payload_size, i64::try_from(payload.len()).unwrap());
            assert_eq!(rc.received_at, T0.0);
            if let Some(sn) = sender {
                assert_eq!(rc.sender, sn);
            }
        }
        other => panic!("{rule:?}: {other:?}"),
    }
    assert_eq!(footprint(env), before, "{rule:?} left more than a receipt");
}

fn related(env: &Env, p: &Party) {
    env.import_peer(&p.did);
}

fn trigger(rule: RefusalRule) {
    let env = Env::new();
    let o = &env.owner;
    let b = bob();
    let inputs = open_inputs();
    match rule {
        RefusalRule::SystemProtocol => {
            env.import_peer(&b.did);
            let relay = open_builder()
                .host(cz_model::Host::Relay)
                .owner_only(P1)
                .build()
                .unwrap();
            refuse(
                &env,
                signed(&b, &msg(&b.did, "create", &["thread"]), None),
                &relay,
                rule,
            );
            // the owner's own record of the same protocol is not refused by it
            admitted(&env.ingest(signed(o, &msg(&o.did, "create", &["thread"]), None), &relay));
        }
        RefusalRule::MalformedMessage => {
            refuse(
                &env,
                SignedMessage::local(b"{not json".to_vec()),
                &inputs,
                rule,
            );
        }
        RefusalRule::DataCidMismatch => {
            let m = with_data(msg(&o.did, "create", &["doc"]), "application/json", b"1");
            refuse(&env, signed(o, &m, Some(b"2")), &inputs, rule);
        }
        RefusalRule::DataTooLarge => {
            let small = open_builder()
                .rules(P1, &["doc"], open_rules().max_size(10))
                .build()
                .unwrap();
            refuse(
                &env,
                data_msg(o, &["doc"], "application/json", b"[1,2,3,4,5]"),
                &small,
                rule,
            );
        }
        RefusalRule::AuthorUnresolvable => {
            refuse(
                &env,
                signed(&b, &msg(&b.did, "create", &["thread"]), None),
                &inputs,
                rule,
            );
        }
        RefusalRule::RelationshipRequired => {
            let d = party(4);
            related(&env, &d);
            refuse(
                &env,
                signed(&d, &msg(&d.did, "create", &["thread"]), None),
                &inputs,
                rule,
            );
        }
        RefusalRule::AuthorSignature => {
            related(&env, &b);
            let m = msg(&b.did, "create", &["thread"]);
            let sig = corrupt_half(&sign_with(&b.key, &m, 2), false);
            refuse(
                &env,
                SignedMessage::local(cz_ingest::signed_form(&m, &sig, None)),
                &inputs,
                rule,
            );
        }
        RefusalRule::AuthorBinding => {
            // Carol's message forwarded by Bob without a relay grant.
            let c = carol();
            related(&env, &c);
            let s = signed(&c, &msg(&c.did, "create", &["thread"]), None);
            refuse(
                &env,
                SignedMessage::from_envelope(s.payload, &b.did, Custody::Node),
                &inputs,
                rule,
            );
        }
        RefusalRule::UnknownProtocol => {
            let m = set(
                msg(&o.did, "create", &["thread"]),
                "protocol",
                json!({"uri": "https://example.com/p9", "hash": "P9"}),
            );
            refuse(&env, signed(o, &m, None), &inputs, rule);
        }
        RefusalRule::UnknownPath => {
            refuse(
                &env,
                signed(o, &msg(&o.did, "create", &["nowhere"]), None),
                &inputs,
                rule,
            );
        }
        RefusalRule::NoAuthority => {
            related(&env, &b);
            let closed = StaticInputs::builder()
                .type_(P1, &["doc"], vec![], open_rules())
                .relationship(&b.did)
                .build()
                .unwrap();
            let s = data_msg(&b, &["doc"], "application/json", b"{\"x\":1}");
            refuse(&env, s, &closed, rule);
        }
        RefusalRule::UnknownTarget => {
            let m = set(
                msg(&o.did, "delete", &["doc"]),
                "parent",
                Cid::of(b"none").to_string(),
            );
            refuse(&env, signed(o, &m, None), &inputs, rule);
        }
        RefusalRule::DataFormatMismatch => {
            refuse(
                &env,
                data_msg(o, &["doc"], "text/plain", b"hello"),
                &inputs,
                rule,
            );
        }
        RefusalRule::ProjectionFailed => {
            let mut vc = credential("did:example:issuer", None);
            vc["@context"] = json!([CREDENTIALS_V2, "https://example.org/unpinned/v1"]);
            let data = serde_json::to_vec(&vc).unwrap();
            refuse(
                &env,
                data_msg(o, &["doc"], "application/ld+json", &data),
                &inputs,
                rule,
            );
        }
        RefusalRule::CredentialProofFailed => {
            let vc = credential("did:example:issuer", None);
            let mut vc = with_proofs(&vc, vec![eddsa_proof(&vc, 40)]);
            vc["credentialSubject"]["name"] = json!("Mallory");
            refuse(&env, vc_msg(o, &["doc"], &vc), &inputs, rule);
        }
        RefusalRule::CredentialUnverified => {
            let vc = with_proofs(
                &credential("did:example:issuer", None),
                vec![unsupported_proof(40)],
            );
            refuse(&env, vc_msg(o, &["doc"], &vc), &inputs, rule);
        }
        RefusalRule::ProofTooWeak => {
            let vc = credential("did:example:issuer", None);
            let vc = with_proofs(&vc, vec![eddsa_proof(&vc, 40)]);
            let strict = open_builder()
                .rules(
                    P1,
                    &["doc"],
                    open_rules().required_strength(Strength::Hybrid),
                )
                .build()
                .unwrap();
            refuse(&env, vc_msg(o, &["doc"], &vc), &strict, rule);
        }
        RefusalRule::InvalidValidity => {
            let vc = credential(
                "did:example:issuer",
                Some(("2027-01-01T00:00:00Z", "2026-01-01T00:00:00Z")),
            );
            let vc = with_proofs(&vc, vec![eddsa_proof(&vc, 40)]);
            refuse(&env, vc_msg(o, &["doc"], &vc), &inputs, rule);
        }
        RefusalRule::ImportNotOwner => {
            related(&env, &b);
            let source = DidSource::Peer(&carol().did);
            let sig = b
                .key
                .sign(&cz_ingest::import_request(&source), &mut rng(5))
                .unwrap();
            let before = footprint(&env);
            match import_did(
                &env.store,
                &OwnerSignature {
                    signer: &b.did,
                    signature: &sig,
                },
                &source,
                T0,
            )
            .unwrap()
            {
                ImportOutcome::Refused {
                    stage,
                    rule: r,
                    receipt: iri,
                } => {
                    assert_eq!((stage, r.as_str()), (rule.stage(), rule.as_str()));
                    let rc = receipt(&env, &iri);
                    assert_eq!(
                        (rc.rule.as_str(), rc.sender.as_str()),
                        (rule.as_str(), b.did.as_str())
                    );
                    assert_eq!(
                        rc.payload_cid,
                        Cid::of(&cz_ingest::import_request(&source)).to_string()
                    );
                }
                other => panic!("{other:?}"),
            }
            assert_eq!(footprint(&env), before);
        }
        RefusalRule::DidLogForked => {
            let log = webvh_log(&[(JAN, 21), (MAR, 22)]);
            env.import(
                &DidSource::Webvh {
                    log: &log.to_jsonl(),
                    witness: None,
                },
                at(JUN),
            );
            let forked = webvh_log(&[(JAN, 21), (MAR, 29)]).to_jsonl();
            let source = DidSource::Webvh {
                log: &forked,
                witness: None,
            };
            let sig = env.owner_sig(&source);
            let before = footprint(&env);
            let err = import_did(
                &env.store,
                &OwnerSignature {
                    signer: &env.owner.did,
                    signature: &sig,
                },
                &source,
                at(SEP),
            )
            .unwrap_err();
            assert!(matches!(
                err,
                cz_ingest::IngestError::Identity(cz_identity::IdentityError::LogForked { .. })
            ));
            let receipts: Vec<_> = env
                .store
                .items()
                .unwrap()
                .into_iter()
                .filter(|i| env.store.item(i).unwrap().unwrap().kind == ItemKind::Receipt)
                .collect();
            assert_eq!(receipts.len(), 1);
            let rc = receipt(&env, &receipts[0]);
            assert_eq!(
                (rc.stage.as_str(), rc.rule.as_str()),
                ("admission", rule.as_str())
            );
            assert_eq!(footprint(&env), before);
        }
    }
}

macro_rules! per_rule {
    ($($name:ident => $rule:ident,)*) => {
        $(
            #[test]
            fn $name() {
                trigger(RefusalRule::$rule);
            }
        )*

        /// Every rule id of the enum has its test above.
        #[test]
        fn receipts_cover_every_rule_id() {
            let tested = [$(RefusalRule::$rule),*];
            for r in RefusalRule::ALL {
                assert!(tested.contains(&r), "no receipt test for {r:?}");
            }
            assert_eq!(tested.len(), RefusalRule::ALL.len());
        }
    };
}

per_rule! {
    receipts_malformed_message => MalformedMessage,
    receipts_data_cid_mismatch => DataCidMismatch,
    receipts_data_too_large => DataTooLarge,
    receipts_author_unresolvable => AuthorUnresolvable,
    receipts_relationship_required => RelationshipRequired,
    receipts_author_signature => AuthorSignature,
    receipts_author_binding => AuthorBinding,
    receipts_unknown_protocol => UnknownProtocol,
    receipts_unknown_path => UnknownPath,
    receipts_no_authority => NoAuthority,
    receipts_unknown_target => UnknownTarget,
    receipts_data_format_mismatch => DataFormatMismatch,
    receipts_projection_failed => ProjectionFailed,
    receipts_credential_proof_failed => CredentialProofFailed,
    receipts_credential_unverified => CredentialUnverified,
    receipts_proof_too_weak => ProofTooWeak,
    receipts_invalid_validity => InvalidValidity,
    receipts_import_not_owner => ImportNotOwner,
    receipts_did_log_forked => DidLogForked,
    receipts_system_protocol => SystemProtocol,
}

// @tg: verifies:: [[openspec:record-ingest#Every refusal writes a receipt#Refused message leaves only a receipt]]
#[test]
fn receipts_refused_message_leaves_only_a_receipt() {
    trigger(RefusalRule::NoAuthority);
}

// @tg: verifies:: [[openspec:record-ingest#Every refusal writes a receipt#Undecodable payload]]
#[test]
fn receipts_undecodable_payload() {
    let env = Env::new();
    let payload = b"\xff\xfe definitely not JSON".to_vec();
    let out = env.ingest(SignedMessage::local(payload.clone()), &open_inputs());
    match out {
        IngestOutcome::Refused {
            rule, receipt: iri, ..
        } => {
            assert_eq!(rule, "malformed-message");
            let rc = receipt(&env, &iri);
            assert_eq!(rc.payload_cid, Cid::of(&payload).to_string());
            assert_eq!(rc.sender, cz_ingest::LOCAL_SENDER);
        }
        other => panic!("{other:?}"),
    }
    // From an envelope, the receipt names the envelope's sender.
    let out = env.ingest(
        SignedMessage::from_envelope(payload, &bob().did, Custody::Node),
        &open_inputs(),
    );
    match out {
        IngestOutcome::Refused { receipt: iri, .. } => {
            assert_eq!(receipt(&env, &iri).sender, bob().did)
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn receipts_rule_ids_round_trip() {
    for r in RefusalRule::ALL {
        assert_eq!(RefusalRule::from_id(r.as_str()), Some(r));
    }
    let _ = Action::Create;
}
