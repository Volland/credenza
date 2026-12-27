//! The mailbox through the facade (m2-mailbox task 7.1): the owner and a grantee pull, claim,
//! ack, release and subscribe on the owner's store; results are JCS JSON in the `cz-model` mailbox
//! encoding, and refusals are results.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use credenza::{
    CompositeKey, CredenzaError, DidSource, GrantSpec, ImportOutcome, IngestOutcome, IngestResult,
    OpenMode, OwnerSignature, RecordOp, RecordWrite, Store, peer_did, protocol_hash,
};
use serde_json::Value;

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

fn hashes(reply: &str) -> Vec<String> {
    let v: Value = serde_json::from_str(reply).unwrap();
    let es = if v["t"] == "entries" {
        &v["es"]
    } else {
        &v["entries"]
    };
    es.as_array()
        .unwrap_or_else(|| panic!("{reply}"))
        .iter()
        .map(|e| e["hash"].as_str().unwrap().to_owned())
        .collect()
}

// @tg: [[openspec:language-bindings#Same API in every language]]
#[test]
fn mailbox_through_the_facade() {
    let dir = tempfile::tempdir().unwrap();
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
    let at = |ms: i64| NOW + ms;
    store.install_protocol(&owner.key, NOTES, at(1)).unwrap();
    let hash = protocol_hash(NOTES).unwrap();
    let spec = GrantSpec {
        issuer: owner.did.clone(),
        grantee: agent.did.clone(),
        scope_json: format!(
            r#"{{"protocol":"{hash}","protocolPath":["note"],"actions":["read","process"],
                 "validFrom":"2027-01-01T00:00:00Z"}}"#
        ),
        parent: None,
    };
    let grant = store
        .issue_grant(&owner.key, &spec, None, at(2))
        .unwrap()
        .grant_id;
    let g = Some(grant.as_str());
    let n1 = cid(&store
        .write_record(&owner.key, &note(&owner, "note", 1), None, at(4))
        .unwrap());
    let p1 = cid(&store
        .write_record(&owner.key, &note(&owner, "private", 2), None, at(5))
        .unwrap());
    let n2 = cid(&store
        .write_record(&owner.key, &note(&owner, "note", 3), None, at(6))
        .unwrap());
    let notes = format!(r#"{{"protocol":"{hash}"}}"#);

    // pull: the owner sees every entry of the protocol, the grantee only the notes
    assert_eq!(
        hashes(
            &store
                .mailbox_pull(0, &notes, 50, None, None, at(10))
                .unwrap()
        ),
        [n1.clone(), p1.clone(), n2.clone()]
    );
    assert_eq!(
        hashes(&store.mailbox_pull(0, "", 50, g, None, at(10)).unwrap()),
        [n1.clone(), n2.clone()]
    );
    let page: Value =
        serde_json::from_str(&store.mailbox_pull(0, "", 1, g, None, at(10)).unwrap()).unwrap();
    let seq = page["es"][0]["seq"].as_u64().unwrap();
    assert_eq!(
        hashes(&store.mailbox_pull(seq, "", 1, g, None, at(10)).unwrap()),
        std::slice::from_ref(&n2)
    );

    // claim: exclusive; release frees it
    let leased = store.mailbox_claim(&n1, 30_000, g, None, at(20)).unwrap();
    assert_eq!(
        leased,
        format!(r#"{{"expires":{},"t":"leased"}}"#, at(20) + 30_000)
    );
    assert_eq!(
        store
            .mailbox_claim(&n1, 30_000, None, None, at(21))
            .unwrap(),
        r#"{"rule":"lease-held","t":"error"}"#
    );
    assert_eq!(
        store.mailbox_release(&n1, g, None, at(22)).unwrap(),
        r#"{"t":"released"}"#
    );
    // ack: the first permitted ack counts
    let one = format!(r#"{{"h":"{n1}","t":"one"}}"#);
    assert_eq!(
        store.mailbox_ack(&one, g, None, at(23)).unwrap(),
        r#"{"n":1,"t":"acked"}"#
    );
    assert_eq!(
        store.mailbox_ack(&one, None, None, at(24)).unwrap(),
        r#"{"n":0,"t":"acked"}"#
    );
    // the grantee cannot ack what its grant does not cover
    assert_eq!(
        store
            .mailbox_ack(&format!(r#"{{"h":"{p1}","t":"one"}}"#), g, None, at(25))
            .unwrap(),
        r#"{"rule":"ack-not-permitted","t":"error"}"#
    );
    // refusals are results; malformed arguments are errors
    assert_eq!(
        store
            .mailbox_pull(0, "", 50, Some("zQmnope"), None, at(26))
            .unwrap(),
        r#"{"rule":"no-authority","t":"error"}"#
    );
    assert!(matches!(
        store.mailbox_pull(0, "{", 50, None, None, at(26)),
        Err(CredenzaError::DecodeError(_))
    ));
    assert!(matches!(
        store.mailbox_ack("{}", None, None, at(26)),
        Err(CredenzaError::DecodeError(_))
    ));

    // subscribe: delivers what pull would, then ends once the grant is revoked
    let d: Value =
        serde_json::from_str(&store.mailbox_subscribe(0, "", g, None, at(30)).unwrap()).unwrap();
    assert_eq!(d["ended"], Value::Null);
    assert_eq!(hashes(&d.to_string()), [n1.clone(), n2.clone()]);
    store
        .revoke_grant(&owner.did, &owner.key, &grant, None, at(31))
        .unwrap();
    let d: Value =
        serde_json::from_str(&store.mailbox_subscribe(0, "", g, None, at(32)).unwrap()).unwrap();
    assert_eq!(d["ended"], "grant-revoked");
    assert!(hashes(&store.mailbox_pull(0, "", 50, g, None, at(33)).unwrap()).is_empty());
}
