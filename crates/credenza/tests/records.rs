//! The records API through the facade (m1-records-api task 7.1): the owner writes records with
//! `write_record`, and the owner and a grantee `query`, `read` and `subscribe` (pull-based, with
//! `poll`); refusals are JSON results.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use credenza::{
    CompositeKey, DidSource, GrantSpec, ImportOutcome, IngestOutcome, IngestResult, OpenMode,
    OwnerSignature, RecordOp, RecordWrite, Store, peer_did, protocol_hash,
};
use serde_json::Value;

/// 2027-01-15T08:00:00Z.
const NOW: i64 = 1_800_000_000_000;

const NOTES: &str = r#"{"@context": "urn:credenza:context:protocol:v1", "type": "CredenzaProtocol",
  "uri": "https://example.org/notes", "structure": {
    "note": {"$actions": [], "dataFormats": ["application/json"]},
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
        assert_eq!(
            store.import_did(&source, &sig, NOW).unwrap().outcome,
            ImportOutcome::Imported
        );
    }
    (store, owner, agent)
}

fn note(owner: &Party, path: &str, n: u32) -> RecordWrite {
    RecordWrite {
        op: RecordOp::Create,
        author: owner.did.clone(),
        protocol_uri: "https://example.org/notes".into(),
        protocol_hash: protocol_hash(NOTES).unwrap(),
        path: vec![path.into()],
        parent: None,
        recipient: None,
        grant: None,
        data: Some(format!(r#"{{"n":{n}}}"#).into_bytes()),
        data_format: Some("application/json".into()),
    }
}

fn cid(r: &IngestResult) -> String {
    assert_eq!(r.outcome, IngestOutcome::Admitted, "{r:?}");
    r.record_cid.clone().unwrap()
}

fn ids(page: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(page).unwrap();
    v["rows"]
        .as_array()
        .unwrap_or_else(|| panic!("{page}"))
        .iter()
        .map(|r| r["record"]["id"].as_str().unwrap().to_owned())
        .collect()
}

// @tg: [[openspec:language-bindings#Same API in every language]]
#[test]
fn write_query_read_subscribe() {
    let dir = tempfile::tempdir().unwrap();
    let (store, owner, agent) = setup(&dir);
    let at = |ms: i64| NOW + ms;
    assert_eq!(
        store
            .install_protocol(&owner.key, NOTES, at(1))
            .unwrap()
            .outcome,
        IngestOutcome::Admitted
    );
    let spec = GrantSpec {
        issuer: owner.did.clone(),
        grantee: agent.did.clone(),
        scope_json: format!(
            r#"{{"protocol":"{}","protocolPath":["note"],"actions":["read"],
                 "validFrom":"2027-01-01T00:00:00Z"}}"#,
            protocol_hash(NOTES).unwrap()
        ),
        parent: None,
    };
    let grant = store
        .issue_grant(&owner.key, &spec, None, at(2))
        .unwrap()
        .grant_id;
    let g = Some(grant.as_str());
    let sub = store.subscribe("", g, None, at(3)).unwrap();
    let n1 = cid(&store
        .write_record(&owner.key, &note(&owner, "note", 1), None, at(4))
        .unwrap());
    let p1 = cid(&store
        .write_record(&owner.key, &note(&owner, "private", 2), None, at(5))
        .unwrap());
    let n2 = cid(&store
        .write_record(&owner.key, &note(&owner, "note", 3), None, at(6))
        .unwrap());

    // the grantee sees the notes only; the owner sees everything
    assert_eq!(
        ids(&store.query("{}", g, None, at(10)).unwrap()),
        [n1.clone(), n2.clone()]
    );
    assert!(ids(&store.query("{}", None, None, at(10)).unwrap()).contains(&p1));
    // pages follow the cursor token
    let first: Value =
        serde_json::from_str(&store.query(r#"{"limit":1}"#, g, None, at(10)).unwrap()).unwrap();
    assert_eq!(first["total"], 2);
    let next = first["next"].as_str().unwrap();
    let second = store
        .query(
            &format!(r#"{{"limit":1,"cursor":"{next}"}}"#),
            g,
            None,
            at(10),
        )
        .unwrap();
    assert_eq!(ids(&second), std::slice::from_ref(&n2));
    // reads: a row, or the same NotFound bytes for invisible and missing records
    assert!(
        store
            .read(&n1, g, None, at(10))
            .unwrap()
            .starts_with(r#"{"row":"#)
    );
    assert_eq!(
        store.read(&p1, g, None, at(10)).unwrap(),
        r#"{"error":"NotFound"}"#
    );
    assert_eq!(
        store.read("bafkreiaaaa", g, None, at(10)).unwrap(),
        r#"{"error":"NotFound"}"#
    );
    // refusals are results
    assert_eq!(
        store.query(r#"{"limit":0}"#, g, None, at(10)).unwrap(),
        r#"{"error":"InvalidQuery","field":"limit"}"#
    );
    assert_eq!(
        store.query("{}", Some("zQmnope"), None, at(10)).unwrap(),
        r#"{"error":"NoAuthority"}"#
    );

    // the subscription delivers the visible writes, then ends at the revocation
    assert_eq!(
        store.poll(&sub, None, at(10)).unwrap(),
        [
            format!(r#"{{"id":"{n1}","t":"deliver"}}"#),
            format!(r#"{{"id":"{n2}","t":"deliver"}}"#)
        ]
    );
    assert!(store.poll(&sub, None, at(10)).unwrap().is_empty());
    store
        .revoke_grant(&owner.did, &owner.key, &grant, None, at(11))
        .unwrap();
    cid(&store
        .write_record(&owner.key, &note(&owner, "note", 4), None, at(12))
        .unwrap());
    assert_eq!(
        store.poll(&sub, None, at(13)).unwrap(),
        [r#"{"reason":"grant-revoked","t":"ended"}"#]
    );
    assert!(sub.is_ended());
    assert!(store.poll(&sub, None, at(14)).unwrap().is_empty());
    assert_eq!(
        store.query("{}", g, None, at(14)).unwrap(),
        r#"{"next":null,"rows":[],"total":0}"#
    );

    // updates and deletes go through write_record too
    let mut upd = note(&owner, "note", 5);
    upd.op = RecordOp::Update;
    upd.parent = Some(n1.clone());
    let n1b = cid(&store.write_record(&owner.key, &upd, None, at(15)).unwrap());
    let mut del = note(&owner, "note", 0);
    del.op = RecordOp::Delete;
    del.parent = Some(n2.clone());
    del.data = None;
    del.data_format = None;
    cid(&store.write_record(&owner.key, &del, None, at(16)).unwrap());
    let now = ids(&store
        .query(
            r#"{"filter":{"t":"pathUnder","p":["note"]}}"#,
            None,
            None,
            at(20),
        )
        .unwrap());
    assert!(
        now.contains(&n1b) && !now.contains(&n1) && !now.contains(&n2),
        "{now:?}"
    );
}

#[test]
fn subscribe_under_unknown_grant_and_bad_filter() {
    let dir = tempfile::tempdir().unwrap();
    let (store, _owner, _agent) = setup(&dir);
    let sub = store.subscribe("null", Some("zQmnope"), None, NOW).unwrap();
    assert!(sub.is_ended());
    assert_eq!(
        store.poll(&sub, None, NOW).unwrap(),
        [r#"{"error":"NoAuthority"}"#]
    );
    assert!(store.poll(&sub, None, NOW).unwrap().is_empty());
    assert_eq!(
        store
            .subscribe(r#"{"t":"nope"}"#, None, None, NOW)
            .unwrap_err()
            .code(),
        "DecodeError"
    );
    assert_eq!(
        store.query("{}", None, None, -1).unwrap_err().code(),
        "DecodeError"
    );
}
