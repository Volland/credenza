//! Erasures survive restore (task 2.12).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod erasure_log {
    use cz_store::{
        ErasureRequest, MemoryBackup, NodeTime, OwnerStore, Retention, StoreError, StoreName,
        parse_erasure_log,
    };

    use crate::common::*;

    // @tg: verifies:: [[openspec:owner-storage#Erasures survive restore#Backup older than an erasure]]
    #[test]
    fn erasure_log_backup_older_than_an_erasure() {
        let env = Env::new();
        let store = env.create(ALICE);
        let signer = Signer::new(ALICE, 3);
        let target = record(&store, 0, Some(b"to be erased"), Retention::Forever, T0);
        let mut n = 1;
        while store.last_t().unwrap() < 100 {
            record(
                &store,
                n,
                Some(format!("filler {n}").as_bytes()),
                Retention::Forever,
                T0,
            );
            n += 1;
        }
        let mut backup = MemoryBackup::new();
        assert_eq!(store.backup(&mut backup).unwrap().t, 100);
        while store.last_t().unwrap() < 119 {
            record(
                &store,
                n,
                Some(format!("filler {n}").as_bytes()),
                Retention::Forever,
                T0,
            );
            n += 1;
        }
        let erased_at = NodeTime(T0.0 + 120_000);
        let signed = signer.erase_request(&target.cid);
        let out = store
            .erase(
                &ErasureRequest {
                    requester: ALICE,
                    record: target.cid,
                    signed: &signed,
                },
                erased_at,
            )
            .unwrap();
        assert!(
            matches!(out, cz_store::EraseOutcome::Erased { t: 120, .. }),
            "{out:?}"
        );
        let log = store.erasure_log().unwrap();
        assert_eq!(parse_erasure_log(&log).unwrap().len(), 1);

        // the backup alone would bring the content back
        let env_bare = Env::new();
        let bare =
            OwnerStore::restore(env_bare.host(), ALICE, &backup, &[], &signer.verifier()).unwrap();
        assert_eq!(
            bare.read_data(&target.iri).unwrap().unwrap(),
            b"to be erased"
        );

        // with the log it stays erased, with the original erasedAt
        let env2 = Env::new();
        let restored =
            OwnerStore::restore(env2.host(), ALICE, &backup, &log, &signer.verifier()).unwrap();
        assert_eq!(
            restored.read_data(&target.iri),
            Err(StoreError::ContentErased)
        );
        let info = restored.item(&target.iri).unwrap().unwrap();
        assert_eq!(info.erased_at, Some(erased_at));
        assert_eq!(info.erasure_request, Some(cz_store::Cid::of(&signed)));
        assert!(!env2.blob_path(ALICE, &target.data_cid.unwrap()).exists());
        // the restored store keeps the log for the next restore
        assert_eq!(restored.erasure_log().unwrap(), log);
        assert_eq!(
            restored.read_data(&record_iri_of(1)).unwrap().unwrap(),
            b"filler 1"
        );
    }

    fn record_iri_of(n: u64) -> String {
        cz_store::vocab::record_iri(&message_cid(ALICE, n))
    }

    /// A store with two erasures; returns its pre-erasure backup and its log.
    fn two_erasures(
        signer: &Signer,
        forged: Option<&Signer>,
    ) -> (MemoryBackup, Vec<u8>, Vec<Written>) {
        let env = Env::new();
        let store = env.create(ALICE);
        let w: Vec<_> = (0..3u64)
            .map(|n| {
                record(
                    &store,
                    n,
                    Some(format!("r{n}").as_bytes()),
                    Retention::Forever,
                    T0,
                )
            })
            .collect();
        let mut backup = MemoryBackup::new();
        store.backup(&mut backup).unwrap();
        for (i, rec) in w.iter().take(2).enumerate() {
            let who = if i == 1 {
                forged.unwrap_or(signer)
            } else {
                signer
            };
            let signed = who.erase_request(&rec.cid);
            store
                .erase(
                    &ErasureRequest {
                        requester: ALICE,
                        record: rec.cid,
                        signed: &signed,
                    },
                    NodeTime(T0.0 + i as i64),
                )
                .unwrap();
        }
        (backup, store.erasure_log().unwrap(), w)
    }

    // @tg: verifies:: [[openspec:owner-storage#Erasures survive restore#Tampered erasure log]]
    #[test]
    fn erasure_log_tampered_entry_is_refused() {
        let signer = Signer::new(ALICE, 4);
        let (backup, log, w) = two_erasures(&signer, None);
        let entries = parse_erasure_log(&log).unwrap();
        assert_eq!(entries.len(), 2);
        let first_len = log.len() - (4 + 4 + 8 + 36 + entries[1].signed.len() + 32);
        // a modified byte anywhere in the second entry: magic, length, erasedAt, record, request, chain
        for offset in [0, 5, 9, 20, 60, 200, log.len() - first_len - 1] {
            let mut bad = log.clone();
            bad[first_len + offset] ^= 0x01;
            let env = Env::new();
            let r = OwnerStore::restore(env.host(), ALICE, &backup, &bad, &signer.verifier());
            assert_eq!(
                r.err(),
                Some(StoreError::ErasureLogInvalid { entry: 1 }),
                "offset {offset}"
            );
            let name = StoreName::for_vid(ALICE);
            assert!(!env.host().exists(&name).unwrap());
            assert!(!env.host().exists(&name.staging()).unwrap());
        }
        // a modified byte in the first entry names entry 0
        let mut bad = log.clone();
        bad[30] ^= 0x80;
        let env = Env::new();
        let r = OwnerStore::restore(env.host(), ALICE, &backup, &bad, &signer.verifier());
        assert_eq!(r.err(), Some(StoreError::ErasureLogInvalid { entry: 0 }));
        // the intact log restores with both erasures
        let env = Env::new();
        let ok = OwnerStore::restore(env.host(), ALICE, &backup, &log, &signer.verifier()).unwrap();
        assert_eq!(ok.read_data(&w[0].iri), Err(StoreError::ContentErased));
        assert_eq!(ok.read_data(&w[1].iri), Err(StoreError::ContentErased));
        assert_eq!(ok.read_data(&w[2].iri).unwrap().unwrap(), b"r2");
    }

    #[test]
    fn erasure_log_entry_with_a_bad_signature_is_refused() {
        // a well-chained entry whose request is signed by another key
        let signer = Signer::new(ALICE, 5);
        let forger = Signer::new(ALICE, 6);
        let (backup, log, _) = two_erasures(&signer, Some(&forger));
        let env = Env::new();
        let r = OwnerStore::restore(env.host(), ALICE, &backup, &log, &signer.verifier());
        assert_eq!(r.err(), Some(StoreError::ErasureLogInvalid { entry: 1 }));
        // and an entry signed by someone other than the owner
        let mallory = Signer::new("did:webvh:mallory.example", 7);
        let (backup, log, _) = two_erasures(&mallory, None);
        let r = OwnerStore::restore(env.host(), ALICE, &backup, &log, &mallory.verifier());
        assert_eq!(r.err(), Some(StoreError::ErasureLogInvalid { entry: 0 }));
    }

    #[test]
    fn erasure_log_is_replayed_on_open_after_a_crash() {
        // the log entry is durable before the graph commit; the next open re-applies it
        let env = Env::new();
        let store = env.create(ALICE);
        let w = record(&store, 1, Some(b"erase me"), Retention::Forever, T0);
        let signed = Signer::new(ALICE, 8).erase_request(&w.cid);
        store
            .erase(
                &ErasureRequest {
                    requester: ALICE,
                    record: w.cid,
                    signed: &signed,
                },
                NodeTime(9),
            )
            .unwrap();
        let log = store.erasure_log().unwrap();
        drop(store);
        // a second store whose log holds the entry but whose graph does not reflect it
        let env2 = Env::new();
        let s2 = env2.create(ALICE);
        let w2 = record(&s2, 1, Some(b"erase me"), Retention::Forever, T0);
        assert_eq!(w2.iri, w.iri);
        drop(s2);
        std::fs::create_dir_all(
            env2.native
                .erasure_log_path(&StoreName::for_vid(ALICE))
                .parent()
                .unwrap(),
        )
        .unwrap();
        std::fs::write(
            env2.native.erasure_log_path(&StoreName::for_vid(ALICE)),
            &log,
        )
        .unwrap();
        let s2 = env2.open(ALICE);
        assert_eq!(s2.open_report().erasures_replayed, 1);
        assert_eq!(s2.read_data(&w.iri), Err(StoreError::ContentErased));
        assert_eq!(
            s2.item(&w.iri).unwrap().unwrap().erased_at,
            Some(NodeTime(9))
        );
        assert_eq!(
            s2.open_report().orphans_collected,
            0,
            "the blob was deleted with the erasure"
        );
    }
}
