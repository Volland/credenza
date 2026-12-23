//! Blob content is encrypted under the record key (task 2.5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod encryption {
    use cz_store::tiramemsu::Value;
    use cz_store::{ItemKind, ItemWrite, Retention, StoreError, vocab};

    use crate::common::*;

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    // @tg: verifies:: [[openspec:owner-storage#Blob content is encrypted under the record key#Blob file holds no plaintext]]
    #[test]
    fn blob_file_holds_no_plaintext() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = record(
            &store,
            1,
            Some(br#"{"name":"Alice Example"}"#),
            Retention::Forever,
            T0,
        );
        let files = env.blob_files(ALICE);
        assert_eq!(files.len(), 1);
        for f in files {
            assert!(!contains(&std::fs::read(f).unwrap(), b"Alice Example"));
        }
        assert_eq!(
            store.read_data(&w.iri).unwrap().unwrap(),
            br#"{"name":"Alice Example"}"#
        );
        // the content key is a sealed literal: the graph file does not hold it in clear
        let key = match &objects(&store.db().now(), &w.iri, vocab::CONTENT_KEY)[..] {
            [Value::Str(k)] => k.clone(),
            other => panic!("{other:?}"),
        };
        drop(store);
        let mut graph = std::fs::read(env.graph_path(ALICE)).unwrap();
        let mut wal = env.graph_path(ALICE).into_os_string();
        wal.push("-wal");
        graph.extend(std::fs::read(wal).unwrap_or_default());
        assert!(!contains(&graph, key.as_bytes()));
    }

    // @tg: verifies:: [[openspec:owner-storage#Blob content is encrypted under the record key#Swapped blob fails authentication]]
    #[test]
    fn swapped_blob_fails_authentication() {
        let env = Env::new();
        let store = env.create(ALICE);
        let a = record(&store, 1, Some(b"first record"), Retention::Forever, T0);
        let b = record(&store, 2, Some(b"second record"), Retention::Forever, T0);
        let (pa, pb) = (
            env.blob_path(ALICE, &a.data_cid.unwrap()),
            env.blob_path(ALICE, &b.data_cid.unwrap()),
        );
        let (fa, fb) = (std::fs::read(&pa).unwrap(), std::fs::read(&pb).unwrap());
        std::fs::write(&pa, &fb).unwrap();
        std::fs::write(&pb, &fa).unwrap();
        assert_eq!(
            store.read_data(&a.iri),
            Err(StoreError::BlobCorrupt {
                cid: a.data_cid.unwrap()
            })
        );
        assert_eq!(
            store.read_data(&b.iri),
            Err(StoreError::BlobCorrupt {
                cid: b.data_cid.unwrap()
            })
        );
    }

    #[test]
    fn encryption_receipt_blob_uses_the_receipt_key() {
        let env = Env::new();
        let store = env.create(ALICE);
        let receipt = vocab::receipt_iri(&message_cid("receipt", 1));
        store
            .commit(
                &[ItemWrite {
                    kind: ItemKind::Receipt,
                    iri: receipt.clone(),
                    data: Some(b"receipt-only content"),
                    retention: Retention::UntilAck,
                    received_at: T0,
                }],
                |_| Ok(()),
            )
            .unwrap();
        assert_eq!(
            store.read_data(&receipt).unwrap().unwrap(),
            b"receipt-only content"
        );
        // shredding the receipt's own subject key makes its blob unreadable
        assert!(store.ack(&receipt, T0).unwrap());
        assert_eq!(store.read_data(&receipt), Err(StoreError::ContentErased));
        assert_eq!(
            objects(&store.db().now(), &receipt, vocab::CONTENT_KEY),
            vec![Value::Erased]
        );
        assert!(env.blob_files(ALICE).is_empty());
    }
}
