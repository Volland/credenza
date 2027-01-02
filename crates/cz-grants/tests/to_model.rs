//! Task 4.3: `to_model` maps each credential to exactly one M0 `Grant`, `proofOk` from the issuer
//! key; evidence: every grant of the M0 `decide` corpus regenerated as a credential and
//! round-tripped (JCS-equal), and the round-tripped cases accepted by the Lean oracle.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use cz_authz::chain::{chain_valid, resolve};
use cz_grants::{GrantCredential, to_model};
use cz_model::{Action, Case, CaseBody, Cond, Filter, Grant, GrantKind, Scope, Window};
use serde_json::{Value, json};

fn did(name: &str) -> String {
    format!("did:example:{name}")
}

fn undid(s: &str) -> String {
    s.strip_prefix("did:example:").unwrap_or(s).to_string()
}

/// A model grant through a credential and back: VIDs become `did:example:<name>` (credentials
/// name DIDs), the credential gets a placeholder composite proof object (its value is not
/// checked here: `proofOk` is the issuer-proof result, carried over).
fn round_trip(g: &Grant) -> Grant {
    let mut named = g.clone();
    named.issuer = did(&g.issuer);
    named.grantee = did(&g.grantee);
    let mut c = GrantCredential::from_model(&named).unwrap();
    c.proof = Some(json!({
        "type": "DataIntegrityProof",
        "cryptosuite": "credenza-composite-jcs-v1",
        "created": "2027-01-10T00:00:00Z",
        "verificationMethod": format!("{}#key-1", named.issuer),
        "proofPurpose": "assertionMethod",
        "proofValue": "u",
    }));
    let bytes = serde_json::to_vec(&c.to_value()).unwrap();
    let parsed = GrantCredential::parse(&bytes).unwrap();
    let mut back = to_model(&parsed, g.proof_ok);
    // The id is the credential's own hash; the corpus's ids are names.
    assert!(back.id.starts_with("zQm"));
    back.id = g.id.clone();
    back.issuer = undid(&back.issuer);
    back.grantee = undid(&back.grantee);
    back
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grant ingest yields the model grant#Round trip to the model]]
#[test]
fn to_model_round_trip_to_the_model_lean_oracle() {
    // Every grant of the recorded corpus, round-tripped, JCS-equal to the original.
    let dir = cz_oracle::oracle_dir();
    let files = cz_oracle::corpus::recorded_files(&dir.join("cases"));
    let lines = cz_oracle::corpus::load_lines(&files).unwrap();
    let mut grants = 0usize;
    let mut bodies = Vec::new();
    let mut originals = Vec::new();
    for line in &lines {
        let Ok(case) = serde_json::from_str::<Case>(line) else {
            continue;
        };
        let mut body = case.body.clone();
        let state = match &mut body {
            CaseBody::Decide { state, .. }
            | CaseBody::Route { state, .. }
            | CaseBody::Visible { state, .. } => state,
            // acceptance and record-queries cases are not authorization corpus cases
            CaseBody::Accept(_)
            | CaseBody::QueryView { .. }
            | CaseBody::QueryNoninterference { .. }
            | CaseBody::QueryNamed { .. }
            | CaseBody::QuerySubscribe { .. }
            | CaseBody::RelationshipStep { .. }
            | CaseBody::RelationshipTrace { .. }
            | CaseBody::RelationshipAdmission { .. }
            | CaseBody::MailboxTrace { .. }
            | CaseBody::SyncExport { .. }
            | CaseBody::SyncImport { .. }
            | CaseBody::SyncTrace { .. } => continue,
        };
        for g in &mut state.grants {
            let back = round_trip(g);
            assert_eq!(
                cz_crypto::jcs::canonicalize_value(&serde_json::to_value(&back).unwrap()).unwrap(),
                cz_crypto::jcs::canonicalize_value(&serde_json::to_value(&*g).unwrap()).unwrap(),
                "grant {} of {}",
                g.id,
                case.id
            );
            *g = back;
            grants += 1;
        }
        if let CaseBody::Visible { grant, .. } = &mut body {
            *grant = round_trip(grant);
            grants += 1;
        }
        if matches!(body, CaseBody::Decide { .. } | CaseBody::Visible { .. }) {
            originals.push(case.body.clone());
            bodies.push(body);
        }
    }
    assert!(grants >= 90, "only {grants} corpus grants");
    // The round-tripped cases are accepted by the Lean oracle, with the original results.
    let back = oracle_agrees(&bodies);
    let orig = oracle_agrees(&originals);
    assert_eq!(back, orig);

    // A stored grant: its model grant is the field case of the mapping table.
    let env = Env::new();
    let o = owner();
    let a = agent_a();
    let mut sc = scope(&["notes"], &[Action::Read, Action::Create], 2);
    sc.valid_until = Some("2027-12-31T23:59:59.5Z".into());
    sc.history = Some(true);
    sc.conditions = Some(Cond::SenderIn {
        vs: vec![a.did.clone()],
    });
    let v = grant(&o, &a.did, sc, None);
    admitted(&env.send(grant_msg(&o, &v, None), &base(), T0));
    let b0 = base();
    let inputs = env.inputs(&b0);
    let loaded = &inputs.loaded()[0].grant;
    let expected = json!({
        "id": id_of(&v),
        "kind": "delegation",
        "issuer": o.did,
        "grantee": a.did,
        "parent": null,
        "proofOk": true,
        "scope": {
            "protocol": "P1",
            "path": ["notes"],
            "actions": ["read", "create"],
            "window": {"start": 1_798_761_600_000u64, "stop": 1_830_297_599_500u64},
            "depth": 2,
            "history": true,
            "condition": {"t": "senderIn", "vs": [a.did]},
            "filter": {"t": "any"},
        },
    });
    assert_eq!(serde_json::to_value(loaded).unwrap(), expected);
    let state = inputs.state(&o.did);
    oracle_agrees(&[CaseBody::Decide {
        state,
        policy: Vec::new(),
        message: model_message(&a.did, Action::Create, &["notes"], Some(&id_of(&v)), ms(T0)),
    }]);
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grant ingest yields the model grant#Bad issuer proof]]
#[test]
fn to_model_bad_issuer_proof_lean_oracle() {
    let env = Env::new();
    let o = owner();
    let a = agent_a();
    let b = agent_b();
    let g1 = grant(
        &o,
        &a.did,
        scope(&["notes"], &[Action::Read, Action::Create], 1),
        None,
    );
    admitted(&env.send(grant_msg(&o, &g1, None), &base(), T0));
    // A's sub-grant to B, whose ML-DSA-65 half is broken (the Ed25519 half still verifies).
    let mut g2 = grant(
        &a,
        &b.did,
        scope(&["notes"], &[Action::Create], 0),
        Some(&id_of(&g1)),
    );
    let pv = g2["proof"]["proofValue"].as_str().unwrap().to_string();
    let mut sig = cz_crypto::composite::decode_composite_signature(&pv).unwrap();
    sig.ml_dsa_65[10] ^= 0x01;
    g2["proof"]["proofValue"] = Value::String(sig.encode());
    admitted(&env.send(grant_msg(&a, &g2, None), &base(), T0));
    let g2_id = id_of(&g2);
    let stored = cz_ingest::stored_grants(&env.store).unwrap();
    let s2 = stored.iter().find(|s| s.id == g2_id).unwrap();
    assert!(!s2.proof_ok);
    let b0 = base();
    let inputs = env.inputs(&b0);
    let state = inputs.state(&o.did);
    let m = model_message(&b.did, Action::Create, &["notes"], Some(&g2_id), ms(T0));
    let chain = resolve(&state, &g2_id).unwrap();
    assert_eq!(chain.len(), 2);
    assert!(!chain_valid(&state, &m, &chain));
    // B's write through it is refused.
    let out = env.send(p1_write(&b, &["notes"], Some(&g2_id), 1), &base(), T0);
    assert_eq!(refused_rule(&out), "no-authority");
    oracle_agrees(&[CaseBody::Decide {
        state,
        policy: Vec::new(),
        message: m,
    }]);
}

// @tg: verifies:: [[openspec:grant-lifecycle#Grant ingest yields the model grant#Missing validUntil]]
#[test]
fn to_model_missing_valid_until() {
    let o = owner();
    let v = grant(
        &o,
        &agent_a().did,
        scope(&["notes"], &[Action::Read], 0),
        None,
    );
    assert!(v["scope"].get("validUntil").is_none());
    let g = GrantCredential::from_value(v).unwrap().to_model(true);
    assert_eq!(
        g.scope.window,
        Window {
            start: 1_798_761_600_000,
            stop: None
        }
    );
}

#[test]
fn to_model_defaults_and_from_model() {
    let g = Grant {
        id: "x".into(),
        kind: GrantKind::Relay,
        issuer: "did:example:a".into(),
        grantee: "did:example:b".into(),
        scope: Scope {
            protocol: "P1".into(),
            path: Vec::new(),
            actions: vec![Action::Process],
            window: Window {
                start: 0,
                stop: Some(1),
            },
            depth: 0,
            history: false,
            condition: Cond::Always,
            filter: Filter::Any,
        },
        parent: None,
        proof_ok: true,
    };
    let c = GrantCredential::from_model(&g).unwrap().to_value();
    let scope = c["scope"].as_object().unwrap();
    for absent in ["conditions", "filter", "mayDelegate", "history"] {
        assert!(
            !scope.contains_key(absent),
            "{absent} written for its default"
        );
    }
    assert_eq!(scope["validFrom"], json!("1970-01-01T00:00:00Z"));
    assert_eq!(scope["validUntil"], json!("1970-01-01T00:00:00.001Z"));
    assert_eq!(c["kind"], json!("relay"));
}
