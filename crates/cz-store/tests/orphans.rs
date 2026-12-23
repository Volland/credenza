//! Orphan blobs are collected on open (task 2.7).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod orphans {
    use cz_store::{Cid, OpenMode, OpenReport, OwnerStore, Retention, StoreName};

    use crate::common::*;

    // @tg: verifies:: [[openspec:owner-storage#Orphan blobs are collected on open#Orphan is removed]]
    #[test]
    fn orphan_is_removed() {
        let env = Env::new();
        let store = env.create(ALICE);
        let kept = record(&store, 1, Some(b"referenced"), Retention::Forever, T0);
        drop(store);
        // a 4 KiB blob that no statement references
        let orphan = Cid::of(b"never committed");
        let blobs = env.host().blobs(&StoreName::for_vid(ALICE)).unwrap();
        blobs.put(&orphan.to_string(), &[0xab; 4096]).unwrap();
        assert_eq!(env.blob_files(ALICE).len(), 2);

        // a reader does not collect
        let reader = OwnerStore::open(env.host(), ALICE, OpenMode::Read).unwrap();
        assert_eq!(reader.open_report(), OpenReport::default());
        drop(reader);
        assert_eq!(env.blob_files(ALICE).len(), 2);

        let store = env.open(ALICE);
        let r = store.open_report();
        assert_eq!((r.orphans_collected, r.bytes), (1, 4096));
        assert!(!env.blob_path(ALICE, &orphan).exists());
        assert_eq!(store.read_data(&kept.iri).unwrap().unwrap(), b"referenced");
    }

    // @tg: verifies:: [[openspec:owner-storage#Orphan blobs are collected on open#Referenced blobs survive collection]]
    #[test]
    fn referenced_blobs_survive_collection() {
        let env = Env::new();
        let store = env.create(ALICE);
        let written: Vec<_> = (0..50u64)
            .map(|n| {
                record(
                    &store,
                    n,
                    Some(format!("blob {n}").as_bytes()),
                    Retention::Forever,
                    T0,
                )
            })
            .collect();
        drop(store);
        let store = env.open(ALICE);
        assert_eq!(store.open_report().orphans_collected, 0);
        assert_eq!(store.open_report().bytes, 0);
        assert_eq!(env.blob_files(ALICE).len(), 50);
        for (n, w) in written.iter().enumerate() {
            assert_eq!(
                store.read_data(&w.iri).unwrap().unwrap(),
                format!("blob {n}").as_bytes()
            );
        }
    }
}
