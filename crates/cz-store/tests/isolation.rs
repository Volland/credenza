//! One store per owner VID (task 2.1).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod isolation {
    use cz_store::tiramemsu::Value;
    use cz_store::{
        ItemKind, ItemWrite, NodeTime, OpenMode, OwnerStore, Refusal, Retention, StoreError,
        StoreName,
    };
    use proptest::prelude::*;

    use crate::common::*;

    fn ingest_one(store: &OwnerStore, data: &[u8]) -> (String, String) {
        let w = record(store, 1, Some(data), Retention::Forever, T0);
        let receipt = store
            .write_refusal(&Refusal {
                sender: "did:webvh:stranger.example",
                payload: b"refused payload",
                received_at: T0,
                stage: "admission",
                rule: "no-rule-matched",
            })
            .unwrap();
        (w.iri, receipt)
    }

    // @tg: verifies:: [[openspec:owner-storage#One store per owner VID#Two owners are isolated]]
    #[test]
    fn two_owners_are_isolated() {
        let env = Env::new();
        let a = env.create("did:webvh:a");
        let b = env.create("did:webvh:b");
        let (rec_a, rcpt_a) = ingest_one(&a, b"data of a");
        let (rec_b, rcpt_b) = ingest_one(&b, b"data of b");

        let mut items_a = a.items().unwrap();
        items_a.sort();
        let mut want_a = vec![rec_a.clone(), rcpt_a.clone()];
        want_a.sort();
        assert_eq!(items_a, want_a);
        let mut items_b = b.items().unwrap();
        items_b.sort();
        let mut want_b = vec![rec_b.clone(), rcpt_b];
        want_b.sort();
        assert_eq!(items_b, want_b);

        // exactly one blob each, and each store reads only its own data
        assert_eq!(env.blob_files("did:webvh:a").len(), 1);
        assert_eq!(env.blob_files("did:webvh:b").len(), 1);
        assert_eq!(a.read_data(&rec_a).unwrap().unwrap(), b"data of a");
        assert!(matches!(
            a.read_data(&rec_b),
            Err(StoreError::ItemNotFound { .. })
        ));

        // a query over every statement of a's store finds nothing written by b
        let all_a = statements(&a.db().now());
        assert!(!all_a.is_empty());
        for s in &all_a {
            assert!(!s.contains("did:webvh:b"), "{s}");
            assert!(!s.contains(&rec_b), "{s}");
        }
        assert_ne!(env.graph_path("did:webvh:a"), env.graph_path("did:webvh:b"));
    }

    // @tg: verifies:: [[openspec:owner-storage#One store per owner VID#Unknown owner is not created implicitly]]
    #[test]
    fn unknown_owner_is_not_created_implicitly() {
        let env = Env::new();
        for mode in [OpenMode::Write, OpenMode::Read] {
            let r = OwnerStore::open(env.host(), "did:webvh:nobody", mode);
            assert!(matches!(r, Err(StoreError::OwnerNotFound)), "{r:?}");
        }
        // no file or directory was created, not even the host root
        assert!(!env.native.root().exists());
        assert!(!env.graph_path("did:webvh:nobody").exists());
        assert!(!env.blob_dir("did:webvh:nobody").exists());
    }

    // @tg: verifies:: [[openspec:owner-storage#One store per owner VID#Store names do not depend on VID syntax]]
    #[test]
    fn isolation_names_do_not_depend_on_vid_syntax() {
        let env = Env::new();
        let vid = "did:webvh:QmSCID:example.com%3A8443:users/alice";
        let store = env.create(vid);
        record(&store, 1, Some(b"x"), Retention::Forever, T0);
        for p in [env.graph_path(vid), env.blob_dir(vid)] {
            assert!(p.exists(), "{}", p.display());
            let name = p.file_name().unwrap().to_str().unwrap().to_string();
            assert_eq!(name.len(), 64);
            assert!(
                name.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
                "{name}"
            );
        }
        assert_eq!(
            StoreName::for_vid(vid).as_hex(),
            env.graph_path(vid).file_name().unwrap().to_str().unwrap()
        );
    }

    proptest! {
        // @tg: verifies:: [[openspec:owner-storage#One store per owner VID#Store names do not depend on VID syntax]]
        #[test]
        fn isolation_names_are_64_lowercase_hex(vid in "[a-zA-Z0-9:/%.?#@ _-]{0,200}") {
            let hex = StoreName::for_vid(&vid).as_hex();
            prop_assert_eq!(hex.len(), 64);
            prop_assert!(hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
            prop_assert!(!hex.contains('/') && !hex.contains('\\'));
        }
    }

    #[test]
    fn isolation_records_have_a_store_each_in_one_process() {
        // the same record id in two stores stays two records
        let env = Env::new();
        let a = env.create(ALICE);
        let b = env.create(BOB);
        let cid = message_cid("shared", 1);
        for s in [&a, &b] {
            s.commit(
                &[ItemWrite {
                    kind: ItemKind::Record,
                    iri: cz_store::vocab::record_iri(&cid),
                    data: Some(s.vid().as_bytes()),
                    retention: Retention::Forever,
                    received_at: NodeTime(1),
                }],
                |_| Ok(()),
            )
            .unwrap();
        }
        let iri = cz_store::vocab::record_iri(&cid);
        assert_eq!(a.read_data(&iri).unwrap().unwrap(), ALICE.as_bytes());
        assert_eq!(b.read_data(&iri).unwrap().unwrap(), BOB.as_bytes());
        assert_eq!(
            objects(
                &a.db().now(),
                cz_store::vocab::STORE,
                cz_store::vocab::OWNER_VID
            ),
            vec![Value::str(ALICE)]
        );
    }
}
