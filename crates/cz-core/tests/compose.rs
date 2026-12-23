//! The production composition (task 5.13, design D25): protocol inputs, then grant inputs, then
//! the policy in force, built fresh from the owner store for each ingest. The system protocols'
//! type layouts agree with what `cz-grants` and `cz-policy` write, an installed protocol is
//! written under, a grant issued in the store authorizes and its revocation ends that, and a
//! policy record changes the next decision.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[path = "../../cz-ingest/tests/common/mod.rs"]
mod common;

use common::*;
use cz_core::{Base, with_inputs};
use cz_grants::credential::{CredentialSubject, GRANT_TYPES, GrantCredential, GrantScope};
use cz_grants::proof::ASSERTION;
use cz_grants::{CREDENTIALS_V2 as VC2, GRANTS_CONTEXT, RevocationDoc, record_message};
use cz_ingest::{IngestOutcome, ProtocolRef, SignedMessage};
use cz_model::{Action, Custody, GrantKind, Stage, Witness};
use cz_policy::{POLICY_CONTEXT, POLICY_MEDIA_TYPE, POLICY_PATH, POLICY_PROTOCOL};
use cz_protocol::{
    GRANTS_HASH, Installed, POLICY_HASH, PROTOCOLS_HASH, PROTOCOLS_URI, protocol_hash, type_rules,
};
use cz_store::NodeTime;
use serde_json::{Value, json};

const NOTES_URI: &str = "https://example.org/notes";
const CREATED: &str = "2027-01-10T00:00:00Z";

fn notes_doc() -> Value {
    json!({
        "@context": cz_jsonld::PROTOCOL_CONTEXT_V1,
        "type": "CredenzaProtocol",
        "uri": NOTES_URI,
        "structure": {
            "note": {"$actions": [{"who": "anyone", "can": ["create"]}], "dataFormats": ["application/json"]},
            "private": {"$actions": [], "dataFormats": ["application/json"]},
        },
    })
}

fn notes_hash() -> String {
    protocol_hash(&notes_doc()).unwrap()
}

/// The owner store with bob and carol imported; bob is related.
fn env() -> (Env, Base) {
    let env = Env::new();
    for p in [bob(), carol()] {
        env.import_peer(&p.did);
    }
    (env, Base::new().relationship(&bob().did))
}

fn send(env: &Env, base: &Base, s: SignedMessage, at: NodeTime) -> IngestOutcome {
    cz_core::ingest(&env.store, s, base, None, at).unwrap()
}

fn rule_of(o: &IngestOutcome) -> (Stage, String) {
    match o {
        IngestOutcome::Refused { stage, rule, .. } => (*stage, rule.clone()),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn witness(o: &IngestOutcome) -> Witness {
    match o {
        IngestOutcome::Admitted { witness, .. } => witness.clone(),
        other => panic!("expected an admission, got {other:?}"),
    }
}

/// A `create` by `p` of `{"n": n}` at `path` of the notes protocol, under `grant`.
fn note(p: &Party, path: &str, grant: Option<&str>, n: u32) -> SignedMessage {
    let data = format!("{{\"n\":{n}}}");
    let mut m = json!({
        "op": "create",
        "author": p.did,
        "protocol": {"uri": NOTES_URI, "hash": notes_hash()},
        "path": [path],
        "dateCreated": "2027-01-15T08:00:00Z",
    });
    if let Some(g) = grant {
        m["grant"] = json!(g);
    }
    let m = with_data(m, "application/json", data.as_bytes());
    signed(p, &m, Some(data.as_bytes()))
}

fn install_msg(p: &Party, doc: &Value) -> SignedMessage {
    let data = serde_json::to_vec(doc).unwrap();
    let m = json!({
        "op": "create",
        "author": p.did,
        "protocol": {"uri": PROTOCOLS_URI, "hash": PROTOCOLS_HASH},
        "path": ["protocol"],
        "dateCreated": "2027-01-15T08:00:00Z",
    });
    let m = with_data(m, "application/ld+json", &data);
    signed(p, &m, Some(&data))
}

fn grants_ref() -> ProtocolRef {
    ProtocolRef {
        uri: cz_grants::GRANTS_PROTOCOL.into(),
        hash: GRANTS_HASH.into(),
    }
}

/// The owner's grant to `grantee` of `create` on the notes path `private`, signed; and its id.
fn grant_to(owner: &Party, grantee: &str) -> (Value, String) {
    let c = GrantCredential {
        context: vec![VC2.into(), GRANTS_CONTEXT.into()],
        types: GRANT_TYPES.iter().map(|s| (*s).to_string()).collect(),
        issuer: owner.did.clone(),
        subject: CredentialSubject { id: grantee.into() },
        kind: GrantKind::Delegation,
        parent: None,
        scope: GrantScope {
            protocol: notes_hash(),
            protocol_path: vec!["private".into()],
            actions: vec![Action::Create],
            filter: None,
            valid_from: JAN.into(),
            valid_until: None,
            conditions: None,
            may_delegate: None,
            history: None,
        },
        proof: None,
    };
    let v = cz_grants::sign_document(
        &c.to_value(),
        &owner.key,
        &format!("{}#key-1", owner.did),
        CREATED,
        ASSERTION,
        &mut rng(41),
    )
    .unwrap();
    let id = GrantCredential::from_value(v.clone()).unwrap().id;
    (v, id)
}

fn grants_record(p: &Party, path: &str, data: &[u8]) -> SignedMessage {
    let m = record_message(
        &p.did,
        &grants_ref(),
        &[path],
        Some(data),
        None,
        "2027-01-15T08:00:00Z",
    );
    signed(p, &m, Some(data))
}

fn policy_msg(p: &Party, doc: &Value) -> SignedMessage {
    let data = serde_json::to_vec(doc).unwrap();
    let m = json!({
        "op": "create",
        "author": p.did,
        "protocol": {"uri": POLICY_PROTOCOL, "hash": POLICY_HASH},
        "path": [POLICY_PATH],
        "dateCreated": "2027-01-15T08:00:00Z",
    });
    let m = with_data(m, POLICY_MEDIA_TYPE, &data);
    signed(p, &m, Some(&data))
}

/// The built-in `credenza:grants` and `credenza:policy` documents declare the layouts the grant
/// and policy crates write: the same formats, contexts, size and custody per path, owner-only in
/// the document, and the composition decides `credenza:grants` under the grant crate's model rules
/// at the release hash.
#[test]
fn system_layouts_match_grants_and_policy() {
    let installed = Installed::system_only();
    let grants = installed.current(cz_grants::GRANTS_PROTOCOL).unwrap();
    assert_eq!(grants.hash, GRANTS_HASH);
    let paths: Vec<Vec<String>> = grants.types.keys().cloned().collect();
    let mut expected = cz_grants::protocol::paths();
    expected.sort();
    assert_eq!(paths, expected);
    for (path, t) in &grants.types {
        assert_eq!(type_rules(t), cz_grants::protocol::type_rules(), "{path:?}");
    }
    let policy = installed.current(POLICY_PROTOCOL).unwrap();
    assert_eq!(policy.hash, POLICY_HASH);
    let t = &policy.types[&vec![POLICY_PATH.to_string()]];
    assert_eq!(t.data_formats, [POLICY_MEDIA_TYPE]);
    assert_eq!(t.contexts, [POLICY_CONTEXT]);
    assert_eq!(t.custody, Custody::Node);
    assert!(policy.protocol.rules.iter().all(|r| r.actions.is_empty()));

    let (env, base) = env();
    with_inputs(&env.store, &base, None, T0, |i| {
        let g = i
            .protocols()
            .iter()
            .find(|p| p.hash == GRANTS_HASH)
            .unwrap();
        assert_eq!(*g, cz_grants::model_protocol(GRANTS_HASH));
        assert!(i.protocols().iter().any(|p| p.hash == POLICY_HASH));
        assert!(i.grant_hooks().is_some());
        assert!(i.write_check().is_some());
        assert_eq!(i.max_depth(), 3);
    })
    .unwrap();
}

/// The owner installs a protocol through ingest; the next ingest decides under it.
#[test]
fn install_then_write_under_it() {
    let (env, base) = env();
    let (o, b) = (owner(), bob());
    // Not installed yet: no protocol to decide under.
    assert_eq!(
        rule_of(&send(&env, &base, note(&b, "note", None, 1), T0)).1,
        "unknown-protocol"
    );
    // Bob cannot install.
    assert_eq!(
        rule_of(&send(&env, &base, install_msg(&b, &notes_doc()), T0)).1,
        "install-not-owner"
    );
    assert_eq!(
        witness(&send(
            &env,
            &base,
            install_msg(&o, &notes_doc()),
            later(T0, 1)
        )),
        Witness::Owner
    );
    assert!(matches!(
        witness(&send(&env, &base, note(&b, "note", None, 2), later(T0, 2))),
        Witness::ProtocolAction { .. }
    ));
    // Carol is not related: the base's relationships still apply.
    assert_eq!(
        rule_of(&send(
            &env,
            &base,
            note(&carol(), "note", None, 3),
            later(T0, 3)
        )),
        (Stage::Envelope, "relationship-required".to_string())
    );
}

/// A grant written to `credenza:grants` at the release hash authorizes the grantee on the next
/// ingest; its revocation ends that.
#[test]
fn grant_issue_and_revoke() {
    let (env, base) = env();
    let (o, b) = (owner(), bob());
    send(&env, &base, install_msg(&o, &notes_doc()), T0);
    assert_eq!(
        rule_of(&send(
            &env,
            &base,
            note(&b, "private", None, 1),
            later(T0, 1)
        ))
        .1,
        "no-authority"
    );
    let (cred, id) = grant_to(&o, &b.did);
    let data = serde_json::to_vec(&cred).unwrap();
    assert_eq!(
        witness(&send(
            &env,
            &base,
            grants_record(&o, "grant", &data),
            later(T0, 2)
        )),
        Witness::Owner
    );
    assert_eq!(
        witness(&send(
            &env,
            &base,
            note(&b, "private", Some(&id), 2),
            later(T0, 3)
        )),
        Witness::GrantChain {
            ids: vec![id.clone()]
        }
    );
    let rev = RevocationDoc::of(&id).to_bytes();
    witness(&send(
        &env,
        &base,
        grants_record(&o, "revocation", &rev),
        later(T0, 4),
    ));
    let (stage, _) = rule_of(&send(
        &env,
        &base,
        note(&b, "private", Some(&id), 3),
        later(T0, 5),
    ));
    assert_eq!(stage, Stage::Admission);
}

/// A policy record under the release hash of `credenza:policy` is the policy of later decisions,
/// and its `maxDepth` reaches the grant layer.
#[test]
fn policy_record_applies_to_later_messages() {
    let (env, base) = env();
    let (o, b) = (owner(), bob());
    send(&env, &base, install_msg(&o, &notes_doc()), T0);
    let doc = json!({
        "@context": POLICY_CONTEXT,
        "type": "PolicyDocument",
        "rules": [{"id": "no-bob", "stage": "admission", "deny": {"senderIn": [b.did]}}],
        "delegation": {"maxDepth": 1},
    });
    // A policy under another context does not fit the type.
    let mut wrong = doc.clone();
    wrong["@context"] = json!(VC2);
    assert_eq!(
        rule_of(&send(&env, &base, policy_msg(&o, &wrong), later(T0, 1))),
        (Stage::Admission, "projection-failed".to_string())
    );
    assert_eq!(
        witness(&send(&env, &base, policy_msg(&o, &doc), later(T0, 2))),
        Witness::Owner
    );
    assert_eq!(
        rule_of(&send(&env, &base, note(&b, "note", None, 1), later(T0, 3))),
        (Stage::Admission, "no-bob".to_string())
    );
    with_inputs(&env.store, &base, None, later(T0, 3), |i| {
        assert_eq!(i.max_depth(), 1);
        assert_eq!(i.policy().len(), 1);
    })
    .unwrap();
    // Before the policy's node time the empty policy applies.
    with_inputs(&env.store, &base, None, later(T0, 1), |i| {
        assert!(i.policy().is_empty());
        assert_eq!(i.max_depth(), 3);
    })
    .unwrap();
}
