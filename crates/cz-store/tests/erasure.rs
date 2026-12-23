//! Owner-requested erasure (task 2.9).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod erasure {
    use cz_store::tiramemsu::{Valid, Value};
    use cz_store::{
        ERASE_NOT_OWNER, ERASE_STAGE, EraseOutcome, ErasureRequest, ItemKind, ItemWrite,
        MemoryBackup, NodeTime, OwnerStore, Retention, StoreError, vocab,
    };

    use crate::common::*;

    const VC: &[u8] = br#"{"@context":["https://www.w3.org/ns/credentials/v2"],"type":["VerifiableCredential"],"credentialSubject":{"name":"Alice Example"}}"#;
    const NAME: &str = "urn:test:projected:name";
    const T_ERASE: NodeTime = NodeTime(1_700_000_500_000);

    /// A credential record whose projected literal is sealed under the record's subject key.
    fn credential(store: &OwnerStore) -> Written {
        let cid = message_cid(store.vid(), 1);
        let iri = vocab::record_iri(&cid);
        let graph = Value::iri(vocab::record_graph(&cid));
        let s = Value::iri(iri.clone());
        let report = store
            .commit(
                &[ItemWrite {
                    kind: ItemKind::Record,
                    iri: iri.clone(),
                    data: Some(VC),
                    retention: Retention::Forever,
                    received_at: T0,
                }],
                |tx| {
                    tx.assert(
                        Value::iri(NAME),
                        Value::iri(vocab::SYS_SENSITIVE),
                        Value::Bool(true),
                        Valid::ALWAYS,
                    )?;
                    tx.assert(
                        &s,
                        Value::iri("urn:cz:p:author"),
                        Value::str(store.vid()),
                        Valid::ALWAYS,
                    )?;
                    tx.assert(
                        &s,
                        Value::iri("urn:cz:p:admittedUnder"),
                        Value::str("owner"),
                        Valid::ALWAYS,
                    )?;
                    let e = tx
                        .assert(
                            &s,
                            Value::iri(NAME),
                            Value::str("Alice Example"),
                            Valid::ALWAYS,
                        )?
                        .eid();
                    tx.add_to_graph(e, &graph, Default::default())?;
                    Ok(())
                },
            )
            .unwrap();
        Written {
            cid,
            iri,
            data_cid: report.items[0].data_cid,
            t: report.t,
        }
    }

    // @tg: verifies:: [[openspec:owner-storage#Owner-requested erasure#Owner erases a credential]]
    #[test]
    fn owner_erases_a_credential() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = credential(&store);
        assert_eq!(
            objects(&store.db().now(), &w.iri, NAME),
            vec![Value::str("Alice Example")]
        );
        let signer = Signer::new(ALICE, 1);
        let signed = signer.erase_request(&w.cid);
        let out = store
            .erase(
                &ErasureRequest {
                    requester: ALICE,
                    record: w.cid,
                    signed: &signed,
                },
                T_ERASE,
            )
            .unwrap();
        let request = cz_store::Cid::of(&signed);
        assert!(matches!(out, EraseOutcome::Erased { request: r, .. } if r == request));

        // data reads fail, projected literals read as erased, the blob is gone
        assert_eq!(store.read_data(&w.iri), Err(StoreError::ContentErased));
        let now = store.db().now();
        assert_eq!(objects(&now, &w.iri, NAME), vec![Value::Erased]);
        assert!(!env.blob_path(ALICE, &w.data_cid.unwrap()).exists());
        // provenance stays: CID, author, receivedAt, admittedUnder, erasedAt, request
        let info = store.item(&w.iri).unwrap().unwrap();
        assert_eq!(info.data_cid, w.data_cid);
        assert_eq!(info.received_at, Some(T0));
        assert_eq!(info.erased_at, Some(T_ERASE));
        assert_eq!(info.erasure_request, Some(request));
        assert_eq!(
            objects(&now, &w.iri, "urn:cz:p:author"),
            vec![Value::str(ALICE)]
        );
        assert_eq!(
            objects(&now, &w.iri, "urn:cz:p:admittedUnder"),
            vec![Value::str("owner")]
        );
        // irreversible, and idempotent
        assert_eq!(
            store
                .erase(
                    &ErasureRequest {
                        requester: ALICE,
                        record: w.cid,
                        signed: &signed
                    },
                    T_ERASE
                )
                .unwrap(),
            EraseOutcome::AlreadyErased
        );
        drop(store);
        let store = env.open(ALICE);
        assert_eq!(store.read_data(&w.iri), Err(StoreError::ContentErased));
        assert_eq!(store.open_report().erasures_replayed, 0);
    }

    // @tg: verifies:: [[openspec:owner-storage#Owner-requested erasure#Grantee cannot erase]]
    #[test]
    fn grantee_cannot_erase() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = credential(&store);
        let grantee = "did:webvh:grantee.example";
        let signed = Signer::new(grantee, 2).erase_request(&w.cid);
        let out = store
            .erase(
                &ErasureRequest {
                    requester: grantee,
                    record: w.cid,
                    signed: &signed,
                },
                T_ERASE,
            )
            .unwrap();
        let EraseOutcome::Refused {
            stage,
            rule,
            receipt,
        } = out
        else {
            panic!("{out:?}")
        };
        assert_eq!((stage, rule), (ERASE_STAGE, ERASE_NOT_OWNER));
        assert_eq!((stage, rule), ("admission", "erase-not-owner"));
        // the refusal receipt records who, what, when, stage and rule, and holds no content
        let info = store.item(&receipt).unwrap().unwrap();
        assert_eq!(info.kind, ItemKind::Receipt);
        assert_eq!(info.received_at, Some(T_ERASE));
        assert_eq!(info.data_cid, None);
        let now = store.db().now();
        assert_eq!(
            objects(&now, &receipt, vocab::SENDER),
            vec![Value::str(grantee)]
        );
        assert_eq!(
            objects(&now, &receipt, vocab::STAGE),
            vec![Value::str("admission")]
        );
        assert_eq!(
            objects(&now, &receipt, vocab::RULE),
            vec![Value::str("erase-not-owner")]
        );
        assert_eq!(
            objects(&now, &receipt, vocab::PAYLOAD_CID),
            vec![Value::str(cz_store::Cid::of(&signed).to_string())]
        );
        // nothing was erased, and nothing logged
        assert_eq!(store.read_data(&w.iri).unwrap().unwrap(), VC);
        assert!(store.item(&w.iri).unwrap().unwrap().erased_at.is_none());
        assert!(store.erasure_log().unwrap().is_empty());
    }

    // @tg: verifies:: [[openspec:owner-storage#Owner-requested erasure#Later backups hold no erased content]]
    #[test]
    fn later_backups_hold_no_erased_content() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = credential(&store);
        let other = record(&store, 2, Some(b"unrelated"), Retention::Forever, T0);
        let signer = Signer::new(ALICE, 1);
        let signed = signer.erase_request(&w.cid);
        store
            .erase(
                &ErasureRequest {
                    requester: ALICE,
                    record: w.cid,
                    signed: &signed,
                },
                T_ERASE,
            )
            .unwrap();
        let mut backup = MemoryBackup::new();
        let manifest = store.backup(&mut backup).unwrap();
        // no blob of the erased record, and its key destroyed in the snapshot
        assert!(!backup.blobs().contains_key(&w.data_cid.unwrap()));
        assert_eq!(manifest.blobs, vec![other.data_cid.unwrap()]);
        let log = store.erasure_log().unwrap();

        let env2 = Env::new();
        let restored =
            OwnerStore::restore(env2.host(), ALICE, &backup, &log, &signer.verifier()).unwrap();
        assert_eq!(restored.read_data(&w.iri), Err(StoreError::ContentErased));
        assert_eq!(
            objects(&restored.db().now(), &w.iri, NAME),
            vec![Value::Erased]
        );
        assert_eq!(
            objects(&restored.db().now(), &w.iri, vocab::CONTENT_KEY),
            vec![Value::Erased]
        );
        let keys = restored
            .db()
            .seal_key_status(&Value::iri(w.iri.clone()))
            .unwrap();
        assert!(
            !keys.is_empty() && keys.iter().all(|k| !k.is_live()),
            "{keys:?}"
        );
        assert_eq!(
            restored.read_data(&other.iri).unwrap().unwrap(),
            b"unrelated"
        );
        // even without the erasure log the erased content stays erased
        let env3 = Env::new();
        let bare =
            OwnerStore::restore(env3.host(), ALICE, &backup, &[], &signer.verifier()).unwrap();
        assert_eq!(bare.read_data(&w.iri), Err(StoreError::ContentErased));
    }

    #[test]
    fn erasure_of_an_unknown_record_fails() {
        let env = Env::new();
        let store = env.create(ALICE);
        let cid = message_cid(ALICE, 99);
        let r = store.erase(
            &ErasureRequest {
                requester: ALICE,
                record: cid,
                signed: b"x",
            },
            T0,
        );
        assert!(matches!(r, Err(StoreError::ItemNotFound { .. })), "{r:?}");
        assert!(store.erasure_log().unwrap().is_empty());
    }
}
