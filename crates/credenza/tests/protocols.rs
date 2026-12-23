//! Protocols, grants and policy through the facade (m1-protocols-grants-policy tasks 5.13-5.14):
//! the owner installs a protocol and a related agent writes under it, the owner issues a grant the
//! agent then writes under and revokes it, and the owner's policy decides later messages. Every
//! ingest decides under the inputs composed from the store.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use credenza::{
    CompositeKey, DidSource, GrantSpec, ImportOutcome, IngestOutcome, IngestResult, Inputs,
    OpenMode, OwnerSignature, Store, data_cid, peer_did, protocol_hash, signed_message,
};

/// 2027-01-15T08:00:00Z.
const NOW: i64 = 1_800_000_000_000;

const NOTES: &str = r#"{"@context": "urn:credenza:context:protocol:v1", "type": "CredenzaProtocol",
  "uri": "https://example.org/notes", "structure": {
    "note": {"$actions": [{"who": "anyone", "can": ["create"]}], "dataFormats": ["application/json"]},
    "private": {"$actions": [], "dataFormats": ["application/json"]}}}"#;

struct Party {
    key: CompositeKey,
    did: String,
}

fn party() -> Party {
    let key = CompositeKey::generate().unwrap();
    let did = peer_did(&key.public_multikey()).unwrap();
    Party { key, did }
}

/// The owner's store, with the owner's and the agent's DIDs imported.
fn setup(dir: &tempfile::TempDir) -> (Store, Party, Party) {
    let (owner, agent) = (party(), party());
    let root = dir.path().join("stores");
    let store = Store::open(root.to_str().unwrap(), &owner.did, OpenMode::Create).unwrap();
    for did in [&owner.did, &agent.did] {
        let source = DidSource::peer(did);
        let sig = OwnerSignature {
            signer: owner.did.clone(),
            signature: owner.key.sign(&source.import_request().unwrap()).unwrap(),
        };
        let out = store.import_did(&source, &sig, NOW).unwrap();
        assert_eq!(out.outcome, ImportOutcome::Imported, "{out:?}");
    }
    (store, owner, agent)
}

/// The agent is related (relationships are not compiled from the store in M1).
fn related(agent: &Party) -> Inputs {
    Inputs::from_json(&format!(r#"{{"relationships":["{}"]}}"#, agent.did)).unwrap()
}

/// A `create` of `{"n": n}` by `p` at `path` of the notes protocol, under `grant`.
fn note(p: &Party, path: &str, grant: Option<&str>, n: u32) -> Vec<u8> {
    let data = format!(r#"{{"n":{n}}}"#);
    let mut m = serde_json::json!({
        "op": "create",
        "author": p.did,
        "protocol": {"uri": "https://example.org/notes", "hash": protocol_hash(NOTES).unwrap()},
        "path": [path],
        "dateCreated": "2027-01-15T08:00:00Z",
        "dataCid": data_cid(data.as_bytes()),
        "dataFormat": "application/json",
    });
    if let Some(g) = grant {
        m["grant"] = g.into();
    }
    let m = m.to_string();
    signed_message(&m, &p.key.sign_message(&m).unwrap(), Some(data.as_bytes())).unwrap()
}

fn admitted(r: &IngestResult) -> String {
    assert_eq!(r.outcome, IngestOutcome::Admitted, "{r:?}");
    r.witness_json.clone().unwrap()
}

fn rule(r: &IngestResult) -> String {
    assert_eq!(r.outcome, IngestOutcome::Refused, "{r:?}");
    r.rule.clone().unwrap()
}

// @tg: [[openspec:language-bindings#Same API in every language]]
#[test]
fn install_protocol_then_write_under_it() {
    let dir = tempfile::tempdir().unwrap();
    let (store, owner, agent) = setup(&dir);
    let inputs = related(&agent);
    let at = |ms: i64| NOW + ms;
    assert_eq!(
        rule(
            &store
                .ingest(&note(&agent, "note", None, 1), Some(&inputs), at(1))
                .unwrap()
        ),
        "unknown-protocol"
    );
    // Only the owner installs.
    assert_eq!(
        rule(&store.install_protocol(&agent.key, NOTES, at(2)).unwrap()),
        "author-signature"
    );
    let installed = store.install_protocol(&owner.key, NOTES, at(3)).unwrap();
    assert_eq!(admitted(&installed), r#"{"t":"owner"}"#);
    let w = admitted(
        &store
            .ingest(&note(&agent, "note", None, 2), Some(&inputs), at(4))
            .unwrap(),
    );
    assert!(w.contains("protocolAction"), "{w}");
    // Without the relationship the agent is refused at the envelope.
    let r = store
        .ingest(&note(&agent, "note", None, 3), None, at(5))
        .unwrap();
    assert_eq!(rule(&r), "relationship-required");
    // An invalid document is a refusal, not an error.
    let bad = store
        .install_protocol(&owner.key, r#"{"uri":"x"}"#, at(6))
        .unwrap();
    assert_eq!(rule(&bad), "invalid-protocol");
    assert_eq!(protocol_hash("not json").unwrap_err().code(), "DecodeError");
}

#[test]
fn issue_and_revoke_a_grant() {
    let dir = tempfile::tempdir().unwrap();
    let (store, owner, agent) = setup(&dir);
    let inputs = related(&agent);
    let at = |ms: i64| NOW + ms;
    admitted(&store.install_protocol(&owner.key, NOTES, at(1)).unwrap());
    assert_eq!(
        rule(
            &store
                .ingest(&note(&agent, "private", None, 1), Some(&inputs), at(2))
                .unwrap()
        ),
        "no-authority"
    );
    let spec = GrantSpec {
        issuer: owner.did.clone(),
        grantee: agent.did.clone(),
        scope_json: format!(
            r#"{{"protocol":"{}","protocolPath":["private"],"actions":["create"],
                 "validFrom":"2027-01-01T00:00:00Z"}}"#,
            protocol_hash(NOTES).unwrap()
        ),
        parent: None,
    };
    let issued = store.issue_grant(&owner.key, &spec, None, at(3)).unwrap();
    assert_eq!(admitted(&issued.result), r#"{"t":"owner"}"#);
    assert!(issued.grant_id.starts_with("zQm"), "{}", issued.grant_id);
    let id = issued.grant_id;
    let w = admitted(
        &store
            .ingest(&note(&agent, "private", Some(&id), 2), Some(&inputs), at(4))
            .unwrap(),
    );
    assert_eq!(w, format!(r#"{{"ids":["{id}"],"t":"grantChain"}}"#));
    // The grantee cannot revoke the owner's grant; the owner can.
    let r = store
        .revoke_grant(&agent.did, &agent.key, &id, Some(&inputs), at(5))
        .unwrap();
    assert_eq!(r.outcome, IngestOutcome::Refused, "{r:?}");
    admitted(
        &store
            .revoke_grant(&owner.did, &owner.key, &id, None, at(6))
            .unwrap(),
    );
    let after = store
        .ingest(&note(&agent, "private", Some(&id), 3), Some(&inputs), at(7))
        .unwrap();
    assert_eq!(after.outcome, IngestOutcome::Refused, "{after:?}");
    assert_eq!(after.stage.as_deref(), Some("admission"));
    // A scope that is not a grant scope is a decode error.
    let bad = GrantSpec {
        scope_json: "{}".into(),
        ..spec
    };
    assert_eq!(
        store
            .issue_grant(&owner.key, &bad, None, at(8))
            .unwrap_err()
            .code(),
        "DecodeError"
    );
}

#[test]
fn write_policy_creates_then_updates() {
    let dir = tempfile::tempdir().unwrap();
    let (store, owner, agent) = setup(&dir);
    let inputs = related(&agent);
    let at = |ms: i64| NOW + ms;
    admitted(&store.install_protocol(&owner.key, NOTES, at(1)).unwrap());
    let deny = |id: &str| {
        format!(
            r#"{{"@context":"urn:credenza:context:policy:v1","type":"PolicyDocument",
                 "rules":[{{"id":"{id}","stage":"admission","deny":{{"senderIn":["{}"]}}}}]}}"#,
            agent.did
        )
    };
    admitted(
        &store
            .write_policy(&owner.key, &deny("no-agent"), at(2))
            .unwrap(),
    );
    assert_eq!(
        rule(
            &store
                .ingest(&note(&agent, "note", None, 1), Some(&inputs), at(3))
                .unwrap()
        ),
        "no-agent"
    );
    // The second write updates the version in force.
    admitted(
        &store
            .write_policy(&owner.key, &deny("still-no"), at(4))
            .unwrap(),
    );
    assert_eq!(
        rule(
            &store
                .ingest(&note(&agent, "note", None, 2), Some(&inputs), at(5))
                .unwrap()
        ),
        "still-no"
    );
    let empty =
        r#"{"@context":"urn:credenza:context:policy:v1","type":"PolicyDocument","rules":[]}"#;
    admitted(&store.write_policy(&owner.key, empty, at(6)).unwrap());
    admitted(
        &store
            .ingest(&note(&agent, "note", None, 3), Some(&inputs), at(7))
            .unwrap(),
    );
    // A policy that does not compile is refused.
    let r = store
        .write_policy(&owner.key, r#"{"type":"PolicyDocument"}"#, at(8))
        .unwrap();
    assert_eq!(r.outcome, IngestOutcome::Refused, "{r:?}");
}

#[test]
fn inputs_refuse_a_json_policy() {
    for json in [
        r#"{"policy":[{"id":"r","stage":"admission","deny":{"t":"always"}}]}"#,
        r#"{"maxDepth":5}"#,
    ] {
        assert_eq!(Inputs::from_json(json).unwrap_err().code(), "DecodeError");
    }
    assert!(Inputs::from_json(r#"{"maxDepth":3}"#).is_ok());
}
