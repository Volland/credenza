//! Issuer proofs, unverified credentials, projection and valid time (tasks 5.10–5.12).
//!
//! `vectors/eddsa-rdfc-2022-signed.json` and `vectors/eddsa-keypair.json` are the W3C VC Data
//! Integrity EdDSA test vectors (w3c/vc-di-eddsa, `TestVectors/eddsa-rdfc-2022/
//! eddsa-rdfc-2022_signedDataInt.json` and `TestVectors/keyPair.json`);
//! `vectors/credentials-examples-v2.jsonld` is the pinned examples context, copied from
//! `cz-jsonld`'s vectors.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::*;
use cz_ingest::inspect::{self, GraphStatement};
use cz_ingest::{IngestOutcome, StaticInputs, vocab};
use cz_jsonld::{Limits, PinManifest};
use cz_model::{Action, Strength};
use cz_store::tiramemsu::Value;
use cz_store::{Cid, ErasureRequest};
use oxrdf::{GraphName, Subject, Term};
use serde_json::json;

const W3C_SIGNED: &[u8] = include_bytes!("vectors/eddsa-rdfc-2022-signed.json");

fn stored(env: &Env, cid: &Cid) -> inspect::StoredRecord {
    inspect::record(&env.store, cid).unwrap().unwrap()
}

fn proof_results(env: &Env, cid: &Cid) -> Vec<serde_json::Value> {
    let mut v: Vec<serde_json::Value> = stored(env, cid)
        .proof_results
        .iter()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    v.sort_by_key(|x| x["index"].as_u64());
    v
}

fn inputs_with(rules: cz_ingest::TypeRules) -> StaticInputs {
    open_builder().rules(P1, &["doc"], rules).build().unwrap()
}

/// The issuer of seed 40 as a `did:key`.
fn issuer() -> String {
    let mk = cz_identity::composite_multikey(&composite(40).public_key());
    format!("did:key:{mk}")
}

fn hybrid_vc(valid: Option<(&str, &str)>) -> serde_json::Value {
    let vc = credential(&issuer(), valid);
    with_proofs(&vc, vec![eddsa_proof(&vc, 40), mldsa_proof(&vc, 40)])
}

// --- 5.10 issuer proofs ------------------------------------------------------------------------

/// The W3C `eddsa-rdfc-2022` vector verifies through ingest: an independent check of the suite.
/// The record data graphs of the store; item and part graphs hold no projected data.
fn data_graphs(env: &Env) -> Vec<cz_store::tiramemsu::ObjectId> {
    let view = env.store.db().now();
    view.graphs()
        .unwrap()
        .into_iter()
        .filter(|g| {
            matches!(view.decode(*g), Ok(cz_store::tiramemsu::Value::Iri(i)) if i.starts_with("urn:cz:record:"))
        })
        .collect()
}

#[test]
fn issuer_proofs_w3c_eddsa_rdfc_2022_vector() {
    let env = Env::new();
    let vc: serde_json::Value = serde_json::from_slice(W3C_SIGNED).unwrap();
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["doc"], &vc), &open_inputs()));
    let r = stored(&env, &cid);
    assert_eq!(r.proof_strength.as_deref(), Some("classical"));
    let p = proof_results(&env, &cid);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0]["check"], "verified");
    assert_eq!(p[0]["suite"], "eddsa-rdfc-2022");
    // One changed byte of the claims fails it.
    let mut bad = vc.clone();
    bad["credentialSubject"]["alumniOf"] = json!("The School of Forgery");
    let out = env.ingest(vc_msg(&env.owner, &["doc"], &bad), &open_inputs());
    assert_eq!(refused_rule(&out), "credential-proof-failed");
}

/// Our signer agrees with the W3C vector's key: the same key and document give the same proof.
#[test]
fn issuer_proofs_w3c_key_signs_the_vector() {
    let keys: serde_json::Value =
        serde_json::from_slice(include_bytes!("vectors/eddsa-keypair.json")).unwrap();
    let sk = keys["privateKeyMultibase"].as_str().unwrap();
    let raw = bs58::decode(&sk[1..]).into_vec().unwrap();
    assert_eq!(&raw[..2], &[0x80, 0x26]);
    let secret: [u8; 32] = raw[2..].try_into().unwrap();
    let vc: serde_json::Value = serde_json::from_slice(W3C_SIGNED).unwrap();
    let mut cfg = vc["proof"].clone();
    cfg.as_object_mut().unwrap().remove("proofValue");
    let h = hash_data(&vc, &cfg, cz_jsonld::CanonHash::Sha256);
    use ed25519_dalek::Signer as _;
    let sig = ed25519_dalek::SigningKey::from_bytes(&secret).sign(&h);
    let expected = vc["proof"]["proofValue"].as_str().unwrap();
    assert_eq!(
        format!("z{}", bs58::encode(sig.to_bytes()).into_string()),
        expected
    );
}

// @tg: verifies:: [[openspec:record-ingest#Issuer proofs are verified once at ingest#Hybrid-proven credential]]
#[test]
fn issuer_proofs_hybrid_proven_credential() {
    let env = Env::new();
    let cid = admitted(&env.ingest(
        vc_msg(&env.owner, &["doc"], &hybrid_vc(None)),
        &open_inputs(),
    ));
    assert_eq!(stored(&env, &cid).proof_strength.as_deref(), Some("hybrid"));
    let p = proof_results(&env, &cid);
    assert_eq!(p.len(), 2);
    assert!(p.iter().all(|x| x["check"] == "verified"), "{p:?}");
    assert_eq!(p[0]["cls"], "classical");
    assert_eq!(p[1]["cls"], "postQuantum");
}

// @tg: verifies:: [[openspec:record-ingest#Issuer proofs are verified once at ingest#Unsupported suite only]]
#[test]
fn issuer_proofs_unsupported_suite_only() {
    let env = Env::new();
    let vc = with_proofs(&credential(&issuer(), None), vec![unsupported_proof(40)]);
    // The set has no verified proof: refused by default…
    assert_eq!(
        refused_rule(&env.ingest(vc_msg(&env.owner, &["doc"], &vc), &open_inputs())),
        "credential-unverified"
    );
    // …and, where the type allows it, stored with an `unsupported` result and no strength.
    let cid = admitted(&env.ingest(
        vc_msg(&env.owner, &["doc"], &vc),
        &inputs_with(open_rules().allow_unverified(true)),
    ));
    let p = proof_results(&env, &cid);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0]["check"], "unsupported");
    assert_eq!(p[0]["suite"], "bbs-2023");
    assert_eq!(stored(&env, &cid).proof_strength, None);
}

// @tg: verifies:: [[openspec:record-ingest#Issuer proofs are verified once at ingest#Required strength not met]]
#[test]
fn issuer_proofs_required_strength_not_met() {
    let env = Env::new();
    let vc = credential(&issuer(), None);
    let classical = with_proofs(&vc, vec![eddsa_proof(&vc, 40)]);
    let inputs = inputs_with(open_rules().required_strength(Strength::PostQuantum));
    match env.ingest(vc_msg(&env.owner, &["doc"], &classical), &inputs) {
        IngestOutcome::Refused { stage, rule, .. } => {
            assert_eq!(
                (stage, rule.as_str()),
                (cz_model::Stage::Admission, "proof-too-weak")
            );
        }
        other => panic!("{other:?}"),
    }
    // Post-quantum alone meets it.
    let pq = with_proofs(&vc, vec![mldsa_proof(&vc, 40)]);
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["doc"], &pq), &inputs));
    assert_eq!(
        stored(&env, &cid).proof_strength.as_deref(),
        Some("postQuantum")
    );
}

#[test]
fn issuer_proofs_wrong_purpose_or_unknown_method_fail() {
    let env = Env::new();
    let vc = credential(&issuer(), None);
    let mut wrong_purpose = eddsa_proof(&vc, 40);
    wrong_purpose["proofPurpose"] = json!("authentication");
    let mut unknown_vm = eddsa_proof(&vc, 40);
    unknown_vm["verificationMethod"] = json!("did:webvh:QmUnknown:example.com#key-1");
    for p in [wrong_purpose, unknown_vm] {
        let out = env.ingest(
            vc_msg(&env.owner, &["doc"], &with_proofs(&vc, vec![p])),
            &open_inputs(),
        );
        assert_eq!(refused_rule(&out), "credential-proof-failed");
    }
}

#[test]
fn issuer_proofs_of_a_presentation_include_its_credentials() {
    let env = Env::new();
    let vp = json!({
        "@context": [CREDENTIALS_V2, EXAMPLES_V2],
        "type": ["VerifiablePresentation"],
        "verifiableCredential": [hybrid_vc(None)],
    });
    let data = serde_json::to_vec(&vp).unwrap();
    let cid = admitted(&env.ingest(
        data_msg(&env.owner, &["doc"], "application/vp", &data),
        &open_inputs(),
    ));
    assert_eq!(proof_results(&env, &cid).len(), 2);
    assert_eq!(stored(&env, &cid).proof_strength.as_deref(), Some("hybrid"));
}

/// Each proof result records whether its verification method belongs to the issuer: a key of
/// another DID proves the bytes but not the issuer claim (notes N9).
#[test]
fn issuer_proofs_record_issuer_binding() {
    let env = Env::new();
    let own = hybrid_vc(None);
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["doc"], &own), &open_inputs()));
    let p = proof_results(&env, &cid);
    assert_eq!(p.len(), 2);
    assert!(
        p.iter()
            .all(|x| x["check"] == "verified" && x["issuerBound"] == true)
    );

    let vc = credential("did:example:someone-else", None);
    let forged = with_proofs(&vc, vec![eddsa_proof(&vc, 40)]);
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["doc"], &forged), &open_inputs()));
    let p = proof_results(&env, &cid);
    assert_eq!(p.len(), 1);
    assert_eq!(p[0]["check"], "verified");
    assert_eq!(p[0]["issuerBound"], false);

    // The W3C vector's issuer is an https URL, not the did:key that signed it.
    let w3c: serde_json::Value = serde_json::from_slice(W3C_SIGNED).unwrap();
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["doc"], &w3c), &open_inputs()));
    assert_eq!(proof_results(&env, &cid)[0]["issuerBound"], false);
}

// --- 5.11 unverified ---------------------------------------------------------------------------

// @tg: verifies:: [[openspec:record-ingest#Only verified credentials are projected#Tampered credential]]
#[test]
fn unverified_tampered_credential_is_refused_and_not_projected() {
    let env = Env::new();
    let mut vc = hybrid_vc(None);
    vc["credentialSubject"]["name"] = json!("Mallory Example");
    let s = vc_msg(&env.owner, &["doc"], &vc);
    let cid = record_cid(&s);
    let graphs = data_graphs(&env).len();
    assert_eq!(
        refused_rule(&env.ingest(s, &open_inputs())),
        "credential-proof-failed"
    );
    assert!(inspect::record(&env.store, &cid).unwrap().is_none());
    assert!(
        inspect::graph(&env.store.db().now(), &cid)
            .unwrap()
            .is_empty()
    );
    assert_eq!(data_graphs(&env).len(), graphs);
}

// @tg: verifies:: [[openspec:record-ingest#Only verified credentials are projected#Unverified allowed by protocol]]
#[test]
fn unverified_allowed_by_protocol_is_projected_and_flagged() {
    let env = Env::new();
    let vc = with_proofs(&credential(&issuer(), None), vec![unsupported_proof(40)]);
    let cid = admitted(&env.ingest(
        vc_msg(&env.owner, &["doc"], &vc),
        &inputs_with(open_rules().allow_unverified(true)),
    ));
    assert_eq!(
        stored(&env, &cid).verification.as_deref(),
        Some("unverified")
    );
    assert!(
        !inspect::graph(&env.store.db().now(), &cid)
            .unwrap()
            .is_empty()
    );
    // A failed proof is refused even where unverified credentials are allowed.
    let mut tampered = hybrid_vc(None);
    tampered["credentialSubject"]["name"] = json!("Mallory Example");
    let out = env.ingest(
        vc_msg(&env.owner, &["doc"], &tampered),
        &inputs_with(open_rules().allow_unverified(true)),
    );
    assert_eq!(refused_rule(&out), "credential-proof-failed");
}

// --- 5.12 projection ---------------------------------------------------------------------------

/// The projected graph read back as `(s, p, o)` strings, literals as `[lex, datatype, lang]`.
fn resolved(stmts: &[GraphStatement]) -> BTreeSet<(String, String, String)> {
    let show = |v: &Value| match v {
        Value::Iri(i) => i.clone(),
        other => format!("{other:?}"),
    };
    let mut handle_of_eid = BTreeMap::new();
    let mut literal_of_handle = BTreeMap::new();
    for t in stmts {
        if t.p == Value::iri(vocab::LITERAL) {
            handle_of_eid.insert(t.eid, show(&t.o));
        }
    }
    for t in stmts {
        if t.p == Value::iri(vocab::LITERAL_VALUE) {
            let Value::Stmt(e) = &t.s else {
                panic!("{t:?}")
            };
            let lit = match &t.o {
                Value::Str(s) => s.clone(),
                other => format!("{other:?}"),
            };
            literal_of_handle.insert(handle_of_eid[e].clone(), lit);
        }
    }
    stmts
        .iter()
        .filter(|t| {
            ![vocab::LITERAL, vocab::LITERAL_VALUE, vocab::SOURCE_GRAPH]
                .contains(&show(&t.p).as_str())
        })
        .map(|t| {
            let o = show(&t.o);
            let o = literal_of_handle.get(&o).cloned().unwrap_or(o);
            (show(&t.s), show(&t.p), o)
        })
        .collect()
}

/// `cz-jsonld`'s expansion of the document without proofs, skolemized like the projection.
fn expected(doc: &serde_json::Value, record: &str) -> BTreeSet<(String, String, String)> {
    let mut d = doc.clone();
    d.as_object_mut().unwrap().remove("proof");
    let mut ctx = cz_ingest::MapContexts::builtin();
    ctx.insert(EXAMPLES_V2, EXAMPLES_CONTEXT);
    let pins = PinManifest::builtin().with(EXAMPLES_V2, cz_jsonld::sha256(EXAMPLES_CONTEXT));
    let ds = cz_jsonld::expand(
        &serde_json::to_vec(&d).unwrap(),
        &ctx,
        &pins,
        &Limits::default(),
    )
    .unwrap();
    let mut blanks: BTreeMap<String, String> = BTreeMap::new();
    let mut blank = |b: &str| {
        let n = blanks.len();
        blanks
            .entry(b.to_string())
            .or_insert_with(|| format!("{record}#b{n}"))
            .clone()
    };
    ds.quads()
        .iter()
        .map(|q| {
            assert_eq!(q.graph_name, GraphName::DefaultGraph);
            let s = match &q.subject {
                Subject::NamedNode(n) => n.as_str().to_string(),
                Subject::BlankNode(b) => blank(b.as_str()),
            };
            let o = match &q.object {
                Term::NamedNode(n) => n.as_str().to_string(),
                Term::BlankNode(b) => blank(b.as_str()),
                Term::Literal(l) => {
                    json!([l.value(), l.datatype().as_str(), l.language()]).to_string()
                }
            };
            (s, q.predicate.as_str().to_string(), o)
        })
        .collect()
}

// @tg: verifies:: [[openspec:record-ingest#Projection into the record's named graph#Credential is projected]]
#[test]
fn projection_credential_is_projected() {
    let env = Env::new();
    let vc = hybrid_vc(None);
    let before: BTreeSet<_> = data_graphs(&env).into_iter().collect();
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["doc"], &vc), &open_inputs()));
    let rec = cz_store::vocab::record_iri(&cid);
    let got = resolved(&inspect::graph(&env.store.db().now(), &cid).unwrap());
    assert_eq!(got, expected(&vc, &rec));
    // The three claims are there.
    for claim in ["Alice Example", "Bachelor of Science and Arts"] {
        assert!(got.iter().any(|(_, _, o)| o.contains(claim)), "{claim}");
    }
    assert!(
        got.iter()
            .any(|(_, _, o)| o == "did:example:ebfeb1f712ebc6f1c276e12ec21")
    );
    // Exactly one new graph: the record's.
    let after: BTreeSet<_> = data_graphs(&env).into_iter().collect();
    let new: Vec<_> = after.difference(&before).collect();
    assert_eq!(new.len(), 1);
    assert_eq!(
        env.store.db().now().decode(*new[0]).unwrap(),
        Value::iri(&rec)
    );
}

// @tg: verifies:: [[openspec:record-ingest#Projection into the record's named graph#Unknown context]]
#[test]
fn projection_unknown_context_is_refused() {
    let env = Env::new();
    let mut vc = credential("did:example:issuer", None);
    vc["@context"] = json!([CREDENTIALS_V2, "https://example.org/unpinned/v1"]);
    let inputs =
        inputs_with(open_rules().contexts(&[CREDENTIALS_V2, "https://example.org/unpinned/v1"]));
    let data = serde_json::to_vec(&vc).unwrap();
    match env.ingest(
        data_msg(&env.owner, &["doc"], "application/ld+json", &data),
        &inputs,
    ) {
        IngestOutcome::Refused { rule, error, .. } => {
            assert_eq!(rule, "projection-failed");
            assert_eq!(error.as_deref(), Some("UnknownContext"));
        }
        other => panic!("{other:?}"),
    }
}

// @tg: verifies:: [[openspec:record-ingest#Projection into the record's named graph#Binary data]]
#[test]
fn projection_binary_data_is_a_blob_only() {
    let env = Env::new();
    let png = b"\x89PNG\r\n\x1a\n not really";
    let before = data_graphs(&env);
    let cid = admitted(&env.ingest(
        data_msg(&env.owner, &["doc"], "image/png", png),
        &open_inputs(),
    ));
    assert_eq!(
        env.store
            .read_data(&cz_store::vocab::record_iri(&cid))
            .unwrap()
            .as_deref(),
        Some(&png[..])
    );
    assert_eq!(data_graphs(&env), before);
}

// @tg: verifies:: [[openspec:record-ingest#Valid time comes from content#Credential valid on a date]]
#[test]
fn projection_credential_valid_on_a_date() {
    let env = Env::new();
    let vc = hybrid_vc(Some(("2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")));
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["doc"], &vc), &open_inputs()));
    let n = |when: &str| {
        inspect::graph(&env.store.db().now().valid_at(at(when).0), &cid)
            .unwrap()
            .len()
    };
    assert!(n("2026-06-01T00:00:00Z") > 0);
    assert_eq!(n("2027-02-01T00:00:00Z"), 0);
    assert_eq!(n("2025-12-31T00:00:00Z"), 0);
    // Without validity bounds the graph is valid from receivedAt on.
    let open = hybrid_vc(None);
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["thread"], &open), &open_inputs()));
    let n = |ms: i64| {
        inspect::graph(&env.store.db().now().valid_at(ms), &cid)
            .unwrap()
            .len()
    };
    assert_eq!(n(T0.0 - 1), 0);
    assert!(n(T0.0) > 0);
}

// @tg: verifies:: [[openspec:record-ingest#Valid time comes from content#Inverted interval]]
#[test]
fn projection_inverted_interval_is_refused() {
    let env = Env::new();
    for (from, until) in [
        ("2027-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
        ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
    ] {
        let vc = hybrid_vc(Some((from, until)));
        assert_eq!(
            refused_rule(&env.ingest(vc_msg(&env.owner, &["doc"], &vc), &open_inputs())),
            "invalid-validity"
        );
    }
}

/// Erasing a projected record leaves the graph's structure and makes every literal unreadable.
#[test]
fn projection_literals_are_erased_with_the_record() {
    let env = Env::new();
    let vc = hybrid_vc(None);
    let cid = admitted(&env.ingest(vc_msg(&env.owner, &["doc"], &vc), &open_inputs()));
    let before = inspect::graph(&env.store.db().now(), &cid).unwrap();
    assert!(
        before
            .iter()
            .any(|t| matches!(&t.o, Value::Str(s) if s.contains("Alice Example")))
    );
    env.store
        .erase(
            &ErasureRequest {
                requester: &env.owner.did,
                record: cid,
                signed: b"erase",
            },
            later(T0, 10),
        )
        .unwrap();
    let after = inspect::graph(&env.store.db().now(), &cid).unwrap();
    assert_eq!(after.len(), before.len());
    let values: Vec<_> = after
        .iter()
        .filter(|t| t.p == Value::iri(vocab::LITERAL_VALUE))
        .collect();
    assert!(!values.is_empty());
    assert!(values.iter().all(|t| t.o == Value::Erased), "{values:?}");
    assert!(
        !after
            .iter()
            .any(|t| matches!(&t.o, Value::Str(s) if s.contains("Alice")))
    );
}

#[test]
fn projection_ld_json_without_proofs_is_projected() {
    let env = Env::new();
    let inputs = StaticInputs::builder()
        .type_(P1, &["note"], anyone(&[Action::Create]), open_rules())
        .build()
        .unwrap();
    let doc = json!({"@context": {"name": "http://schema.org/name"}, "@id": "urn:example:n", "name": "note"});
    let cid = admitted(&env.ingest(
        data_msg(
            &env.owner,
            &["note"],
            "application/ld+json",
            &serde_json::to_vec(&doc).unwrap(),
        ),
        &inputs,
    ));
    let got = resolved(&inspect::graph(&env.store.db().now(), &cid).unwrap());
    assert_eq!(got, expected(&doc, &cz_store::vocab::record_iri(&cid)));
    assert_eq!(stored(&env, &cid).proof_strength, None);
}
