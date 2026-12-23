//! Facts, admission rules, refusal receipts and post effects through `ingest` (tasks 5.6–5.10):
//! predicates computed by the core before `decide` and failing closed, stage-2 rules over the
//! verified payload, a receipt naming stage and rule for every refusal, post effects that never
//! refuse, and retention overrides that only shorten.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../cz-ingest/tests/common/mod.rs"]
mod common;
mod support;

use std::cell::RefCell;
use std::time::Duration;

use common::*;
use cz_core::facts::{compute_facts, evaluate};
use cz_core::{Notifier, NotifyError, PolicyInputs, WakeToken};
use cz_crypto::accept::{Check, PqClass};
use cz_ingest::{Envelope, IngestOutcome, ProofCheck, Verified, ingest, inspect};
use cz_model::{Action, Custody, Stage, Strength};
use cz_policy::{
    Catalogue, CompiledPolicy, POLICY_INVALID, POST_EFFECT_FAILED, PREDICATE_ERROR, PolicyDocument,
    compile,
};
use cz_store::{Cid, Retention};
use serde_json::{Value, json};
use support::*;

const DAY: i64 = 86_400_000;

fn compiled(doc: &Value) -> CompiledPolicy {
    compile(
        &PolicyDocument::from_value(doc).unwrap(),
        &Catalogue::builtin(),
    )
    .unwrap()
}

fn envelope<'a>(sender: &'a str, size: u64, at: i64) -> Envelope<'a> {
    Envelope {
        sender,
        author: sender,
        size,
        at: u64::try_from(at).unwrap(),
    }
}

#[test]
fn facts_envelope_predicates() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    // Two of bob's messages are stored (an admission and a refusal both count), one of carol's.
    admitted(&ingest_policy(
        &env,
        &inner,
        data_msg(&bob(), &["doc"], "application/json", b"0123456789"),
        T0,
    ));
    let strict = base_builder().build().unwrap();
    let p_no_bob = policy_doc(
        json!([{"id": "no-bob", "stage": "admission", "deny": {"senderIn": [bob().did]}}]),
        json!({}),
    );
    let inputs = PolicyInputs::new(&strict, compiled(&p_no_bob));
    refusal(&ingest(&env.store, note(&bob(), 1), &inputs, later_ms(10)).unwrap());
    admitted(&ingest_policy(
        &env,
        &inner,
        note(&carol(), 2),
        later_ms(20),
    ));

    let p = compiled(&policy_doc(
        json!([
            {"id": "b", "stage": "envelope", "deny": {"fact": {"pred": "blocked", "who": "sender"}}},
            {"id": "s", "stage": "envelope", "deny": {"fact": {"pred": "size-exceeded", "who": "sender"}}},
            {"id": "r", "stage": "envelope", "deny": {"fact": {"pred": "rate-exceeded", "who": "sender"}}},
            {"id": "q", "stage": "envelope", "deny": {"fact": {"pred": "quota-exceeded", "who": "sender"}}},
            {"id": "i", "stage": "admission", "deny": {"fact": {"pred": "issuer-untrusted", "who": "author"}}},
        ]),
        json!({"blocked": [mallory().did], "limits": {"maxEnvelopeBytes": 100, "rate": {"count": 2, "window": 50}, "quotaBytes": 15}}),
    ));
    let cat = Catalogue::builtin();
    let facts = |sender: &str, size, at| {
        compute_facts(&envelope(sender, size, at), None, &p, &cat, &env.store)
            .unwrap()
            .into_iter()
            .map(|(pred, _)| pred)
            .collect::<Vec<_>>()
    };
    let (b, c, m) = (bob().did, carol().did, mallory().did);
    // Envelope predicates only, for the sender.
    assert_eq!(facts(&m, 10, T0.0 + 30), ["blocked"]);
    // 101 bytes are over the envelope limit and, on their own, over the 15-byte quota.
    assert_eq!(
        facts(&c, 101, T0.0 + 30),
        ["size-exceeded", "quota-exceeded"]
    );
    // The sliding window (m.at - 50, m.at]: bob's two items at T0 and T0+10.
    assert_eq!(facts(&b, 1, T0.0 + 30), ["rate-exceeded"]);
    // At T0+50 the item at T0 has left the window (its lower bound is open).
    assert_eq!(facts(&b, 1, T0.0 + 50), Vec::<String>::new());
    assert_eq!(facts(&b, 1, T0.0 + 51), Vec::<String>::new());
    assert_eq!(facts(&b, 1, T0.0 + 59), Vec::<String>::new());
    // Quota: bob stored 10 bytes; 10 + 6 > 15, 10 + 5 is not.
    assert_eq!(facts(&b, 6, T0.0 + 1000), ["quota-exceeded"]);
    assert!(facts(&b, 5, T0.0 + 1000).is_empty());
    assert!(facts(&c, 15, T0.0 + 1000).is_empty());
    // The window's lower bound is open, its upper bound closed.
    let at = |t: i64| u64::try_from(t).unwrap();
    assert!(cz_core::facts::rate_exceeded(&env.store, &b, at(T0.0 + 49), 2, 50).unwrap());
    assert!(!cz_core::facts::rate_exceeded(&env.store, &b, at(T0.0 + 50), 2, 50).unwrap());
    assert!(!cz_core::facts::rate_exceeded(&env.store, &b, at(T0.0 - 1), 1, 50).unwrap());
}

fn proof(document: usize, check: Check, cls: PqClass, issuer_bound: bool) -> ProofCheck {
    ProofCheck {
        index: 0,
        document,
        suite: "s".into(),
        cls,
        check,
        method: None,
        issuer_bound,
    }
}

#[test]
fn facts_admission_predicates() {
    let env = new_env();
    let p = compiled(&policy_doc(
        json!([]),
        json!({"trustedIssuers": ["did:example:uni"]}),
    ));
    let m = cz_model::Message {
        author: bob().did,
        sender: bob().did,
        sealed_to: Custody::Node,
        protocol: P1.into(),
        path: vec!["doc".into()],
        action: Action::Create,
        recipient: None,
        parent: None,
        grant: None,
        at: 1,
        author_sig_ok: true,
    };
    let vc = |issuer: &str| json!({"issuer": issuer});
    let eval =
        |pred: &str, format: Option<&str>, doc: Option<&Value>, proofs: &[ProofCheck], strength| {
            let b = bob().did;
            let v = Verified {
                message: &m,
                protocol_uri: P1_URI,
                data_format: format,
                document: doc,
                proofs,
                strength,
                unverified: strength.is_none(),
                envelope: envelope(&b, 1, 1),
            };
            evaluate(pred, &b, &v.envelope, Some(&v), &p, &env.store)
        };
    let bound = [proof(0, Check::Verified, PqClass::Classical, true)];
    let uni = vc("did:example:uni");
    let other = vc("did:example:other");
    let vcf = Some("application/vc");
    assert_eq!(
        eval(
            "issuer-untrusted",
            vcf,
            Some(&uni),
            &bound,
            Some(Strength::Classical)
        ),
        Ok(false)
    );
    assert_eq!(
        eval(
            "issuer-untrusted",
            vcf,
            Some(&other),
            &bound,
            Some(Strength::Classical)
        ),
        Ok(true)
    );
    // Unbound or failed proofs: the issuer cannot be established, fail closed.
    let unbound = [proof(0, Check::Verified, PqClass::Classical, false)];
    assert!(
        eval(
            "issuer-untrusted",
            vcf,
            Some(&uni),
            &unbound,
            Some(Strength::Classical)
        )
        .is_err()
    );
    // A presentation: its embedded credentials are documents 1, 2, ...
    let vp = json!({"holder": "did:x", "verifiableCredential": [uni.clone(), other.clone()]});
    let vp_proofs = [
        proof(0, Check::Verified, PqClass::Classical, true),
        proof(1, Check::Verified, PqClass::Classical, true),
        proof(2, Check::Verified, PqClass::Classical, true),
    ];
    let vpf = Some("application/vp");
    assert_eq!(
        eval(
            "issuer-untrusted",
            vpf,
            Some(&vp),
            &vp_proofs,
            Some(Strength::Classical)
        ),
        Ok(true)
    );
    assert!(
        eval(
            "issuer-untrusted",
            vpf,
            Some(&vp),
            &vp_proofs[..2],
            Some(Strength::Classical)
        )
        .is_err()
    );
    // Not a credential: nothing is untrusted, nothing is below a floor.
    let json_f = Some("application/json");
    assert_eq!(eval("issuer-untrusted", json_f, None, &[], None), Ok(false));
    assert_eq!(
        eval("proof-below-hybrid", json_f, None, &[], None),
        Ok(false)
    );
    // Proof strength floors.
    for (s, below_pq, below_h) in [
        (Some(Strength::Classical), true, true),
        (Some(Strength::PostQuantum), false, true),
        (Some(Strength::Hybrid), false, false),
        (None, true, true),
    ] {
        assert_eq!(
            eval("proof-below-postQuantum", vcf, Some(&uni), &bound, s),
            Ok(below_pq)
        );
        assert_eq!(
            eval("proof-below-hybrid", vcf, Some(&uni), &bound, s),
            Ok(below_h)
        );
    }
    // A presented credential, or a grant, satisfies no-presented-vc.
    assert_eq!(eval("no-presented-vc", json_f, None, &[], None), Ok(true));
    assert_eq!(
        eval(
            "no-presented-vc",
            vcf,
            Some(&uni),
            &bound,
            Some(Strength::Classical)
        ),
        Ok(false)
    );
    assert_eq!(
        eval("no-presented-vc", vcf, Some(&uni), &bound, None),
        Ok(true)
    );
    // Admission predicates need the payload; unknown predicates are errors.
    let b = bob().did;
    assert!(
        evaluate(
            "issuer-untrusted",
            &b,
            &envelope(&b, 1, 1),
            None,
            &p,
            &env.store
        )
        .is_err()
    );
    assert!(evaluate("is-friendly", &b, &envelope(&b, 1, 1), None, &p, &env.store).is_err());
}

/// The `did:key` DID of composite key `seed`, which its proofs' verification method belongs to.
fn key_did(seed: u8) -> String {
    composite_vm(&composite(seed))
        .split('#')
        .next()
        .unwrap()
        .to_string()
}

/// A credential issued by `issuer`, with the proofs of key `seed`.
fn signed_vc(issuer: &str, seed: u8, hybrid: bool) -> Value {
    let vc = credential(issuer, None);
    let mut proofs = vec![eddsa_proof(&vc, seed)];
    if hybrid {
        proofs.push(mldsa_proof(&vc, seed));
    }
    with_proofs(&vc, proofs)
}

fn trusted_only(trusted: &[String]) -> Value {
    policy_doc(
        json!([{"id": "trusted-issuers-only", "stage": "admission",
            "deny": {"and": [{"protocolIs": P1}, {"fact": {"pred": "issuer-untrusted", "who": "author"}}]}}]),
        json!({"trustedIssuers": trusted}),
    )
}

// @tg: verifies:: [[openspec:policy-records#Named predicates are computed by the core#Fail closed]]
#[test]
fn facts_fail_closed() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    install(&env, &inner, None, &trusted_only(&[key_did(40)]), T0);
    // The issuer DID is not the signer's and resolves nowhere: issuer-untrusted cannot be
    // evaluated.
    let vc = signed_vc("did:example:nowhere", 40, true);
    let out = ingest_policy(&env, &inner, vc_msg(&bob(), &["doc"], &vc), later_ms(1));
    match out {
        IngestOutcome::Refused {
            stage, rule, error, ..
        } => {
            assert_eq!(
                (stage, rule.as_str()),
                (Stage::Admission, "trusted-issuers-only")
            );
            assert_eq!(error.as_deref(), Some(PREDICATE_ERROR));
        }
        other => panic!("{other:?}"),
    }
}

// @tg: verifies:: [[openspec:policy-records#Admission rules see the verified payload#Untrusted issuer]]
#[test]
fn admission_rules_untrusted_issuer() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    let r = install(
        &env,
        &inner,
        None,
        &trusted_only(&["did:example:university".to_string()]),
        T0,
    );
    let vc = signed_vc(&key_did(41), 41, true);
    let out = ingest_policy(&env, &inner, vc_msg(&bob(), &["doc"], &vc), later_ms(1));
    assert_eq!(
        refusal(&out),
        (Stage::Admission, "trusted-issuers-only".to_string())
    );
    // The same credential once its issuer is trusted.
    install(
        &env,
        &inner,
        Some(&r),
        &trusted_only(&[key_did(41)]),
        later_ms(2),
    );
    let out = ingest_policy(&env, &inner, vc_msg(&bob(), &["doc"], &vc), later_ms(3));
    let rec = admitted(&out);
    let stored = inspect::record(&env.store, &rec).unwrap().unwrap();
    assert!(
        stored
            .proof_results
            .iter()
            .all(|p| p.contains(r#""issuerBound":true"#))
    );
}

// @tg: verifies:: [[openspec:policy-records#Admission rules see the verified payload#Classical credential under a hybrid floor]]
#[test]
fn admission_rules_classical_credential_under_hybrid_floor() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    let floor = policy_doc(
        json!([{"id": "hybrid-floor", "stage": "admission", "deny": {"fact": {"pred": "proof-below-hybrid", "who": "author"}}}]),
        json!({}),
    );
    install(&env, &inner, None, &floor, T0);
    let classical = signed_vc(&key_did(42), 42, false);
    let out = ingest_policy(
        &env,
        &inner,
        vc_msg(&bob(), &["doc"], &classical),
        later_ms(1),
    );
    assert_eq!(
        refusal(&out),
        (Stage::Admission, "hybrid-floor".to_string())
    );
    let hybrid = signed_vc(&key_did(42), 42, true);
    let out = ingest_policy(&env, &inner, vc_msg(&bob(), &["doc"], &hybrid), later_ms(2));
    let rec = admitted(&out);
    let stored = inspect::record(&env.store, &rec).unwrap().unwrap();
    assert_eq!(stored.proof_strength.as_deref(), Some("hybrid"));
    // Messages without credentials are not below any floor.
    admitted(&ingest_policy(&env, &inner, note(&bob(), 1), later_ms(3)));
}

#[test]
fn admission_rules_no_presented_vc_from_senders_without_a_grant() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    let doc = policy_doc(
        json!([{"id": "vc-required", "stage": "admission",
            "deny": {"and": [{"not": {"senderIn": [env.owner.did]}}, {"fact": {"pred": "no-presented-vc", "who": "author"}}]}}]),
        json!({}),
    );
    install(&env, &inner, None, &doc, T0);
    assert_eq!(
        refusal(&ingest_policy(&env, &inner, note(&bob(), 1), later_ms(1))).1,
        "vc-required"
    );
    let vc = signed_vc(&key_did(43), 43, false);
    admitted(&ingest_policy(
        &env,
        &inner,
        vc_msg(&bob(), &["doc"], &vc),
        later_ms(2),
    ));
    // The owner is exempted by the rule itself.
    admitted(&ingest_policy(
        &env,
        &inner,
        note(&env.owner, 2),
        later_ms(3),
    ));
}

// @tg: verifies:: [[openspec:policy-records#Every refusal is recorded#Envelope refusal receipt]]
#[test]
fn receipts_envelope_refusal_receipt() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    let s = note(&mallory(), 1);
    let payload = s.payload.clone();
    let out = ingest_policy(&env, &inner, s, later_ms(5));
    let IngestOutcome::Refused {
        stage,
        rule,
        receipt,
        ..
    } = out
    else {
        panic!("{out:?}");
    };
    assert_eq!(
        (stage, rule.as_str()),
        (Stage::Envelope, "relationship-required")
    );
    let r = inspect::receipt(&env.store, &receipt).unwrap().unwrap();
    assert_eq!(r.stage.as_deref(), Some("envelope"));
    assert_eq!(r.rule.as_deref(), Some("relationship-required"));
    assert_eq!(r.sender.as_deref(), Some(mallory().did.as_str()));
    assert_eq!(r.payload_cid, Some(Cid::of(&payload).to_string()));
    assert_eq!(r.payload_size, Some(i64::try_from(payload.len()).unwrap()));
    assert_eq!(r.received_at, Some(later_ms(5).0));
    // No payload field: only the receipt's own predicates.
    let allowed = [
        cz_store::vocab::KIND,
        cz_store::vocab::RECEIVED_AT,
        cz_store::vocab::RETENTION,
        cz_store::vocab::SENDER,
        cz_store::vocab::PAYLOAD_CID,
        cz_store::vocab::PAYLOAD_SIZE,
        cz_store::vocab::STAGE,
        cz_store::vocab::RULE,
    ];
    for p in &r.predicates {
        assert!(allowed.contains(&p.as_str()), "receipt holds {p}");
    }
    // A policy refusal is recorded the same way, naming the policy rule.
    let doc = policy_doc(
        json!([{"id": "no-carol", "stage": "admission", "deny": {"senderIn": [carol().did]}}]),
        json!({}),
    );
    install(&env, &inner, None, &doc, later_ms(6));
    let out = ingest_policy(&env, &inner, note(&carol(), 2), later_ms(7));
    let IngestOutcome::Refused { receipt, .. } = out else {
        panic!("{out:?}");
    };
    let r = inspect::receipt(&env.store, &receipt).unwrap().unwrap();
    assert_eq!(
        (r.stage.as_deref(), r.rule.as_deref()),
        (Some("admission"), Some("no-carol"))
    );
}

/// A notifier that records what it delivers, or fails like an unreachable push service.
struct Push {
    up: bool,
    sent: RefCell<Vec<WakeToken>>,
}

impl Notifier for Push {
    fn notify(&self, token: &WakeToken) -> Result<(), NotifyError> {
        if self.up {
            self.sent.borrow_mut().push(token.clone());
            Ok(())
        } else {
            Err(NotifyError("push service unreachable".into()))
        }
    }
}

fn wake_doc() -> Value {
    policy_doc(
        json!([{"id": "wake", "stage": "post", "when": "always", "effect": {"notify": {}}}]),
        json!({}),
    )
}

fn post_receipts(env: &Env) -> Vec<inspect::StoredReceipt> {
    env.store
        .items()
        .unwrap()
        .iter()
        .filter_map(|i| inspect::receipt(&env.store, i).unwrap())
        .filter(|r| r.rule.as_deref() == Some(POST_EFFECT_FAILED))
        .collect()
}

// @tg: verifies:: [[openspec:policy-records#Post-admission effects never refuse#Notification failure]]
#[test]
fn post_notification_failure() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    install(&env, &inner, None, &wake_doc(), T0);
    let push = Push {
        up: false,
        sent: RefCell::new(Vec::new()),
    };
    let inputs = PolicyInputs::at(&env.store, &inner, later_ms(1))
        .unwrap()
        .with_notifier(&push);
    let s = note(&bob(), 1);
    let payload = s.payload.clone();
    let out = ingest(&env.store, s, &inputs, later_ms(1)).unwrap();
    // The record stays admitted ...
    let rec = admitted(&out);
    assert_eq!(
        inspect::record(&env.store, &rec)
            .unwrap()
            .unwrap()
            .replaced_by,
        None
    );
    // ... and a receipt records the failed effect.
    let receipts = post_receipts(&env);
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].stage.as_deref(), Some("post"));
    assert_eq!(receipts[0].sender.as_deref(), Some(bob().did.as_str()));
    assert_eq!(receipts[0].payload_cid, Some(Cid::of(&payload).to_string()));
}

#[test]
fn post_notification_is_content_free_and_runs_only_after_admission() {
    let env = new_env();
    let inner = base_builder().build().unwrap();
    install(&env, &inner, None, &wake_doc(), T0);
    let push = Push {
        up: true,
        sent: RefCell::new(Vec::new()),
    };
    let inputs = PolicyInputs::at(&env.store, &inner, later_ms(1))
        .unwrap()
        .with_notifier(&push);
    admitted(&ingest(&env.store, note(&bob(), 1), &inputs, later_ms(1)).unwrap());
    // A refused message runs no post rule.
    refusal(&ingest(&env.store, note(&mallory(), 2), &inputs, later_ms(2)).unwrap());
    let sent = push.sent.borrow();
    assert_eq!(
        *sent,
        [WakeToken {
            owner: env.owner.did.clone(),
            rule: "wake".into(),
            at: later_ms(1)
        }]
    );
    assert!(post_receipts(&env).is_empty());
    // Without a push service every notification fails, and is recorded.
    admitted(&ingest_policy(&env, &inner, note(&carol(), 3), later_ms(3)));
    assert_eq!(post_receipts(&env).len(), 1);
}

/// P1 `thread` kept 30 days.
fn thirty_day_inputs() -> cz_ingest::StaticInputs {
    base_builder()
        .rules(
            P1,
            &["thread"],
            open_rules().retention(Retention::Ttl(Duration::from_millis(30 * 86_400_000))),
        )
        .build()
        .unwrap()
}

fn override_doc(ttl: &str) -> Value {
    policy_doc(
        json!([{"id": "short-for-bob", "stage": "post", "when": {"senderIn": [bob().did]},
            "effect": {"retention": {"protocol": P1, "ttl": ttl}}}]),
        json!({}),
    )
}

// @tg: verifies:: [[openspec:policy-records#Retention overrides only shorten#Shorter TTL]]
#[test]
fn retention_override_shorter_ttl() {
    let env = new_env();
    let inner = thirty_day_inputs();
    install(&env, &inner, None, &override_doc("P7D"), T0);
    let t = later_ms(1000);
    let from_bob = admitted(&ingest_policy(&env, &inner, note(&bob(), 1), t));
    let from_carol = admitted(&ingest_policy(&env, &inner, note(&carol(), 2), t));
    let item = |c: &Cid| {
        env.store
            .item(&cz_store::vocab::record_iri(c))
            .unwrap()
            .unwrap()
    };
    assert_eq!(item(&from_bob).expires_at, Some(later(t, 7 * DAY)));
    assert_eq!(item(&from_carol).expires_at, Some(later(t, 30 * DAY)));
    assert_eq!(item(&from_bob).retention.as_deref(), Some("ttl"));
    // Shredded after 7 days of node time; carol's record is not.
    let swept = env.store.sweep_expired(later(t, 7 * DAY - 1)).unwrap();
    assert!(swept.expired.is_empty());
    let swept = env.store.sweep_expired(later(t, 7 * DAY)).unwrap();
    assert_eq!(swept.expired, [cz_store::vocab::record_iri(&from_bob)]);
    assert!(item(&from_carol).expired_at.is_none());
}

#[test]
fn retention_override_longer_ttl_policy_is_refused_and_never_lengthens() {
    let env = new_env();
    let inner = thirty_day_inputs();
    let out = ingest_policy(
        &env,
        &inner,
        policy_msg(&env.owner, "create", None, Some(&override_doc("P90D"))),
        T0,
    );
    match &out {
        IngestOutcome::Refused { rule, error, .. } => {
            assert_eq!(rule, POLICY_INVALID);
            assert!(error.as_deref().unwrap().contains("retention-lengthened"));
        }
        other => panic!("{other:?}"),
    }
    // Applied directly (bypassing the compile check), the store still refuses to lengthen.
    let rec = admitted(&ingest_policy(&env, &inner, note(&bob(), 1), later_ms(1)));
    let iri = cz_store::vocab::record_iri(&rec);
    assert!(
        !env.store
            .shorten_retention(&iri, Retention::Ttl(Duration::from_millis(90 * 86_400_000)))
            .unwrap()
    );
    assert!(
        !env.store
            .shorten_retention(&iri, Retention::UntilAck)
            .unwrap()
    );
    assert!(
        env.store
            .shorten_retention(&iri, Retention::Ttl(Duration::from_millis(DAY as u64)))
            .unwrap()
    );
    assert_eq!(
        env.store.item(&iri).unwrap().unwrap().expires_at,
        Some(later_ms(1 + DAY))
    );
}
