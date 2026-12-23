//! Backups are consistent units (task 2.11).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod backup {
    use std::sync::Arc;

    use cz_store::tiramemsu::TimeRef;
    use cz_store::{MemoryBackup, NodeTime, OwnerStore, Retention, StoreError, StoreName};

    use crate::common::*;

    // @tg: verifies:: [[openspec:owner-storage#Backups are consistent units#Blob missing from backup]]
    #[test]
    fn backup_blob_missing_from_backup() {
        let env = Env::new();
        let store = env.create(ALICE);
        let written: Vec<_> = (0..5u64)
            .map(|n| {
                record(
                    &store,
                    n,
                    Some(format!("payload {n}").as_bytes()),
                    Retention::Forever,
                    T0,
                )
            })
            .collect();
        let mut backup = MemoryBackup::new();
        let manifest = store.backup(&mut backup).unwrap();
        assert_eq!(manifest.t, store.last_t().unwrap());
        assert_eq!(manifest.blobs.len(), 5);
        let gone = written[3].data_cid.unwrap();
        backup.remove_blob(&gone).unwrap();

        let env2 = Env::new();
        let signer = Signer::new(ALICE, 1);
        let r = OwnerStore::restore(env2.host(), ALICE, &backup, &[], &signer.verifier());
        assert_eq!(
            r.err(),
            Some(StoreError::BackupIncomplete {
                missing: vec![gone]
            })
        );
        // the restored store was not opened, and nothing of it is left
        let name = StoreName::for_vid(ALICE);
        assert!(!env2.host().exists(&name).unwrap());
        assert!(!env2.host().exists(&name.staging()).unwrap());
        assert!(matches!(
            OwnerStore::open(env2.host(), ALICE, cz_store::OpenMode::Write),
            Err(StoreError::OwnerNotFound)
        ));
        // a corrupt blob counts as missing too
        let mut corrupt = MemoryBackup::new();
        store.backup(&mut corrupt).unwrap();
        let bad = written[1].data_cid.unwrap();
        let mut file = corrupt.blob(&bad);
        file[20] ^= 0xff;
        cz_store::BackupSink::put_blob(&mut corrupt, &bad, &file).unwrap();
        let r = OwnerStore::restore(env2.host(), ALICE, &corrupt, &[], &signer.verifier());
        assert_eq!(
            r.err(),
            Some(StoreError::BackupIncomplete { missing: vec![bad] })
        );
        // the complete backup restores
        let mut full = MemoryBackup::new();
        store.backup(&mut full).unwrap();
        let restored =
            OwnerStore::restore(env2.host(), ALICE, &full, &[], &signer.verifier()).unwrap();
        for (n, w) in written.iter().enumerate() {
            assert_eq!(
                restored.read_data(&w.iri).unwrap().unwrap(),
                format!("payload {n}").as_bytes()
            );
        }
        // restoring over an existing store is refused
        let again = OwnerStore::restore(env2.host(), ALICE, &full, &[], &signer.verifier());
        assert_eq!(again.err(), Some(StoreError::StoreExists));
    }

    /// Whether item `iri` existed as of `t` with data, and whether it was shredded then.
    fn graph_item(store: &OwnerStore, iri: &str, t: u64) -> Option<(bool, bool)> {
        let view = store.db().as_of(TimeRef::Tx(t));
        if objects(&view, iri, cz_store::vocab::KIND).is_empty() {
            return None;
        }
        let data = !objects(&view, iri, cz_store::vocab::DATA_CID).is_empty();
        let shredded = !objects(&view, iri, cz_store::vocab::EXPIRED_AT).is_empty();
        Some((data, shredded))
    }

    trait BlobOf {
        fn blob(&self, cid: &cz_store::Cid) -> Vec<u8>;
    }
    impl BlobOf for MemoryBackup {
        fn blob(&self, cid: &cz_store::Cid) -> Vec<u8> {
            self.blobs()[cid].clone()
        }
    }

    // @tg: verifies:: [[openspec:owner-storage#Backups are consistent units#Backup during writes]]
    #[test]
    fn backup_during_writes() {
        let env = Env::new();
        let store = Arc::new(env.create(ALICE));
        let writer = {
            let store = store.clone();
            std::thread::spawn(move || {
                for n in 0..1000u64 {
                    let retention = if n % 7 == 0 {
                        Retention::Ttl(std::time::Duration::from_millis(1))
                    } else {
                        Retention::Forever
                    };
                    record(
                        &store,
                        n,
                        Some(format!("message {n}").as_bytes()),
                        retention,
                        NodeTime(T0.0 + n as i64),
                    );
                    if n % 50 == 49 {
                        store.sweep_expired(NodeTime(T0.0 + n as i64)).unwrap();
                    }
                }
            })
        };
        // take the backup while the writer runs
        while store.last_t().unwrap() < 300 {
            std::thread::yield_now();
        }
        let mut backup = MemoryBackup::new();
        let manifest = store.backup(&mut backup).unwrap();
        writer.join().unwrap();
        assert!(manifest.t >= 300, "{}", manifest.t);
        assert!(
            store.last_t().unwrap() > manifest.t,
            "the writer kept writing after the backup"
        );

        let env2 = Env::new();
        let restored = OwnerStore::restore(
            env2.host(),
            ALICE,
            &backup,
            &[],
            &Signer::new(ALICE, 1).verifier(),
        )
        .unwrap();
        assert_eq!(restored.last_t().unwrap(), manifest.t);
        let source_then = statements(&store.db().as_of(TimeRef::Tx(manifest.t)));
        let restored_now = statements(&restored.db().now());
        assert_eq!(restored_now.len(), source_then.len());
        // statement for statement equal, except the content keys the source shredded after t:
        // the source reads those as erased in every view, past ones included
        let mut shredded_later = 0;
        for (r, s) in restored_now.iter().zip(&source_then) {
            if r != s {
                assert!(
                    s.contains("urn:cz:p:contentKey") && s.contains(" Erased t"),
                    "{r} != {s}"
                );
                assert_eq!(r.split(" Str(").next(), s.split(" Erased").next());
                shredded_later += 1;
            }
        }
        let expired_after_t = store
            .items()
            .unwrap()
            .into_iter()
            .filter(|i| {
                let then = graph_item(&store, i, manifest.t);
                then.is_some_and(|(data, shredded)| data && !shredded)
                    && store.item(i).unwrap().unwrap().expired_at.is_some()
            })
            .count();
        assert_eq!(shredded_later, expired_after_t);
        // every live item's data reads back
        let mut readable = 0;
        for iri in restored.items().unwrap() {
            match restored.read_data(&iri) {
                Ok(Some(_)) => readable += 1,
                Err(StoreError::ContentErased) => {}
                other => panic!("{iri}: {other:?}"),
            }
        }
        assert_eq!(readable, manifest.blobs.len());
    }
}
