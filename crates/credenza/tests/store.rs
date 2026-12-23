//! The facade's owner store (m1-storage-ingest task 5.17): open a store on the native host, seed
//! the owner's own `did:peer:2`, ingest an owner message (admitted, then `Existing`), refuse a
//! malformed payload with a receipt, refuse a non-owner import, and map store errors to codes.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use credenza::{
    CompositeKey, DidSource, ImportOutcome, IngestOutcome, Inputs, OpenMode, OwnerSignature, Store,
    data_cid, peer_did, signed_message,
};

/// 2027-01-15T08:00:00Z.
const NOW: i64 = 1_800_000_000_000;

/// Compiled inputs with protocol `P1`, whose type `note` anyone may create.
const NOTES: &str = r#"{"protocols":[{"hash":"P1","rules":[{"path":["note"],"custody":"node",
    "actions":[{"who":{"t":"anyone"},"can":["create"]}]}]}]}"#;

/// [`NOTES`] whose `note` type takes JSON data.
const NOTES_JSON: &str = r#"{"protocols":[{"hash":"P1","rules":[{"path":["note"],"custody":"node",
    "actions":[{"who":{"t":"anyone"},"can":["create"]}]}]}],
    "types":[{"protocol":"P1","path":["note"],"dataFormats":["application/json"]}]}"#;

fn root(dir: &tempfile::TempDir) -> String {
    dir.path().join("stores").to_str().unwrap().to_owned()
}

fn message(author: &str) -> String {
    serde_json::json!({
        "op": "create",
        "author": author,
        "protocol": {"uri": "https://example.com/protocols/notes", "hash": "P1"},
        "path": ["note"],
        "dateCreated": "2027-01-15T08:00:00Z",
    })
    .to_string()
}

/// A store whose owner (a fresh composite key's `did:peer:2`) has imported its own DID.
fn owner_store(dir: &tempfile::TempDir) -> (CompositeKey, String, Store) {
    let key = CompositeKey::generate().unwrap();
    let did = peer_did(&key.public_multikey()).unwrap();
    assert!(did.starts_with("did:peer:2.Az"), "{did}");
    let store = Store::open(&root(dir), &did, OpenMode::Create).unwrap();
    assert_eq!(store.owner_vid(), did);
    let source = DidSource::peer(&did);
    let sig = OwnerSignature {
        signer: did.clone(),
        signature: key.sign(&source.import_request().unwrap()).unwrap(),
    };
    let out = store.import_did(&source, &sig, NOW).unwrap();
    assert_eq!(out.outcome, ImportOutcome::Imported);
    assert_eq!(out.did.as_deref(), Some(did.as_str()));
    assert_eq!(out.records.len(), 1);
    (key, did, store)
}

// @tg: [[openspec:language-bindings#Same API in every language]]
#[test]
fn owner_message_is_admitted_then_existing() {
    let dir = tempfile::tempdir().unwrap();
    let (key, did, store) = owner_store(&dir);
    let m = message(&did);
    let signed = signed_message(&m, &key.sign_message(&m).unwrap(), None).unwrap();
    let inputs = Inputs::from_json(NOTES).unwrap();
    let first = store.ingest(&signed, Some(&inputs), NOW).unwrap();
    assert_eq!(first.outcome, IngestOutcome::Admitted, "{first:?}");
    assert_eq!(first.witness_json.as_deref(), Some(r#"{"t":"owner"}"#));
    let cid = first.record_cid.clone().unwrap();
    assert!(cid.starts_with('b'), "{cid}");
    let again = store.ingest(&signed, Some(&inputs), NOW + 1).unwrap();
    assert_eq!(again.outcome, IngestOutcome::Existing);
    assert_eq!(again.record_cid, Some(cid));
}

#[test]
fn malformed_payload_is_refused_with_a_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&root(&dir), "did:example:owner", OpenMode::Create).unwrap();
    let out = store
        .ingest(
            b"not a message",
            Some(&Inputs::from_json("{}").unwrap()),
            NOW,
        )
        .unwrap();
    assert_eq!(out.outcome, IngestOutcome::Refused);
    assert_eq!(out.stage.as_deref(), Some("admission"));
    assert_eq!(out.rule.as_deref(), Some("malformed-message"));
    assert!(out.receipt.is_some());
    assert_eq!(out.record_cid, None);
}

#[test]
fn import_by_a_non_owner_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (_, _, store) = owner_store(&dir);
    let other = CompositeKey::generate().unwrap();
    let other_did = peer_did(&other.public_multikey()).unwrap();
    let source = DidSource::peer(&other_did);
    let sig = OwnerSignature {
        signer: other_did.clone(),
        signature: other.sign(&source.import_request().unwrap()).unwrap(),
    };
    let out = store.import_did(&source, &sig, NOW).unwrap();
    assert_eq!(out.outcome, ImportOutcome::Refused);
    assert_eq!(out.rule.as_deref(), Some("import-not-owner"));
    assert_eq!(out.stage.as_deref(), Some("admission"));
    assert!(out.receipt.is_some());
}

#[test]
fn store_errors_are_typed() {
    let dir = tempfile::tempdir().unwrap();
    let e = Store::open(&root(&dir), "did:example:nobody", OpenMode::Write).unwrap_err();
    assert_eq!(e.code(), "OwnerNotFound");
    let _writer = Store::open(&root(&dir), "did:example:owner", OpenMode::Create).unwrap();
    let reader = Store::open(&root(&dir), "did:example:owner", OpenMode::Read).unwrap();
    let e = reader
        .import_did(
            &DidSource::peer("did:peer:2.Anot-a-key"),
            &OwnerSignature {
                signer: "did:example:owner".into(),
                signature: "u".into(),
            },
            NOW,
        )
        .unwrap_err();
    assert_eq!(e.code(), "DidInvalid", "{e}");
    // A refusal writes a receipt, which a read-only store refuses.
    let e = reader
        .ingest(b"x", Some(&Inputs::from_json("{}").unwrap()), NOW)
        .unwrap_err();
    assert_eq!(e.code(), "ReadOnly", "{e}");
    let e = peer_did("not a multikey").unwrap_err();
    assert_eq!(e.code(), "MalformedSignature");
}

#[test]
fn inputs_round_trip_and_refuse_bad_documents() {
    let i = Inputs::from_json(
        r#"{"relationships":["did:example:bob"],"host":"relay",
            "types":[{"protocol":"P1","path":["note"],"dataFormats":["application/json"],
                      "retention":{"ttlMs":60000}}]}"#,
    )
    .unwrap();
    let j: serde_json::Value = serde_json::from_str(&i.to_json()).unwrap();
    assert_eq!(j["host"], "relay");
    assert_eq!(j["maxDepth"], 3);
    assert_eq!(j["types"][0]["retention"]["ttlMs"], 60000);
    assert_eq!(
        Inputs::from_json(r#"{"protocol":[]}"#).unwrap_err().code(),
        "DecodeError"
    );
    let too_big = r#"{"types":[{"protocol":"P","path":["x"],"maxSize":67108865}]}"#;
    assert_eq!(
        Inputs::from_json(too_big).unwrap_err().code(),
        "DecodeError"
    );
}

#[test]
fn data_message_needs_a_declared_format() {
    let dir = tempfile::tempdir().unwrap();
    let (key, did, store) = owner_store(&dir);
    let data = br#"{"text":"hello"}"#;
    let mut m: serde_json::Value = serde_json::from_str(&message(&did)).unwrap();
    m["dataCid"] = data_cid(data).into();
    m["dataFormat"] = "application/json".into();
    let m = m.to_string();
    let signed = signed_message(&m, &key.sign_message(&m).unwrap(), Some(data)).unwrap();
    let refused = store
        .ingest(&signed, Some(&Inputs::from_json(NOTES).unwrap()), NOW)
        .unwrap();
    assert_eq!(refused.rule.as_deref(), Some("data-format-mismatch"));
    let inputs = Inputs::from_json(NOTES_JSON).unwrap();
    let out = store.ingest(&signed, Some(&inputs), NOW).unwrap();
    assert_eq!(out.outcome, IngestOutcome::Admitted, "{out:?}");
}
