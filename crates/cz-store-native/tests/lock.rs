//! Single writer per owner store (task 2.3): the flock lock across processes and serialized
//! writes within one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod lock {
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use cz_store::tiramemsu::{TimeRef, Valid, Value};
    use cz_store::{
        Cid, ItemKind, ItemWrite, NodeTime, OpenMode, OwnerStore, Retention, StoreError, StoreHost,
        vocab,
    };
    use cz_store_native::NativeHost;

    const VID: &str = "did:webvh:writer.example";
    const CHILD_ENV: &str = "CZ_STORE_LOCK_CHILD_ROOT";

    fn host(root: &Path) -> Arc<dyn StoreHost> {
        Arc::new(NativeHost::new(root))
    }

    fn write(store: &OwnerStore, n: u64) -> u64 {
        let cid = Cid::of(format!("{}:{n}", store.vid()).as_bytes());
        store
            .commit(
                &[ItemWrite {
                    kind: ItemKind::Record,
                    iri: vocab::record_iri(&cid),
                    data: Some(format!("data {n}").as_bytes()),
                    retention: Retention::Forever,
                    received_at: NodeTime(n as i64),
                }],
                |_| Ok(()),
            )
            .unwrap()
            .t
    }

    fn wait_for(path: &Path) {
        let start = Instant::now();
        while !path.exists() {
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "timed out waiting for {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The child half of `second_writer_process_is_refused`: a no-op unless the parent started
    /// this test binary with the child environment variable.
    #[test]
    fn lock_child_process_helper() {
        let Ok(root) = std::env::var(CHILD_ENV) else {
            return;
        };
        let root = PathBuf::from(root);
        let store = OwnerStore::open(host(&root.join("stores")), VID, OpenMode::Create).unwrap();
        write(&store, 1);
        std::fs::write(root.join("ready"), b"").unwrap();
        wait_for(&root.join("go"));
        // A keeps writing after B was refused
        for n in 2..=5 {
            write(&store, n);
        }
        std::fs::write(root.join("done"), store.last_t().unwrap().to_string()).unwrap();
    }

    // @tg: verifies:: [[openspec:owner-storage#Single writer per owner store#Second writer process is refused]]
    #[test]
    fn lock_second_writer_process_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "lock::lock_child_process_helper",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_ENV, dir.path())
            .spawn()
            .unwrap();
        wait_for(&dir.path().join("ready"));

        let start = Instant::now();
        let r = OwnerStore::open(host(&dir.path().join("stores")), VID, OpenMode::Write);
        let elapsed = start.elapsed();
        assert_eq!(r.err(), Some(StoreError::StoreLocked));
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        // a reader is not blocked
        let reader =
            OwnerStore::open(host(&dir.path().join("stores")), VID, OpenMode::Read).unwrap();
        assert!(reader.last_t().unwrap() >= 3);
        drop(reader);

        std::fs::write(dir.path().join("go"), b"").unwrap();
        assert!(child.wait().unwrap().success());
        let last: u64 = std::fs::read_to_string(dir.path().join("done"))
            .unwrap()
            .parse()
            .unwrap();
        // the child's writes all landed, and the lock is free again
        let store =
            OwnerStore::open(host(&dir.path().join("stores")), VID, OpenMode::Write).unwrap();
        assert_eq!(store.last_t().unwrap(), last);
        assert_eq!(store.items().unwrap().len(), 5);
    }

    #[test]
    fn lock_second_writer_in_process_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let h = host(dir.path());
        let a = OwnerStore::open(h.clone(), VID, OpenMode::Create).unwrap();
        let start = Instant::now();
        assert_eq!(
            OwnerStore::open(h.clone(), VID, OpenMode::Write).err(),
            Some(StoreError::StoreLocked)
        );
        assert!(start.elapsed() < Duration::from_secs(5));
        // a read-only store refuses writes
        let r = OwnerStore::open(h.clone(), VID, OpenMode::Read).unwrap();
        assert_eq!(
            r.sweep_expired(NodeTime(0)).err(),
            Some(StoreError::ReadOnly)
        );
        drop(a);
        OwnerStore::open(h, VID, OpenMode::Write).unwrap();
    }

    // @tg: verifies:: [[openspec:owner-storage#Single writer per owner store#Concurrent writers in one process serialize]]
    #[test]
    fn lock_concurrent_writers_in_one_process_serialize() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(OwnerStore::open(host(dir.path()), VID, OpenMode::Create).unwrap());
        let tasks: Vec<_> = (0..2u64)
            .map(|k| {
                let store = store.clone();
                std::thread::spawn(move || {
                    (0..100u64)
                        .map(|n| write(&store, k * 1000 + n))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        let mut all = Vec::new();
        for t in tasks {
            let ts = t.join().unwrap();
            assert!(
                ts.windows(2).all(|w| w[0] < w[1]),
                "per-task numbers increase"
            );
            all.extend(ts);
        }
        assert_eq!(all.len(), 200);
        all.sort_unstable();
        assert!(
            all.windows(2).all(|w| w[0] < w[1]),
            "every commit has its own transaction number"
        );
        assert_eq!(store.items().unwrap().len(), 200);
        assert_eq!(store.last_t().unwrap(), *all.last().unwrap());
    }

    // @tg: verifies:: [[openspec:owner-storage#Single writer per owner store#Reader sees whole transactions]]
    #[test]
    fn lock_reader_sees_whole_transactions() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(OwnerStore::open(host(dir.path()), VID, OpenMode::Create).unwrap());
        let writer = {
            let store = store.clone();
            std::thread::spawn(move || {
                for n in 0..200u64 {
                    let cid = Cid::of(format!("whole:{n}").as_bytes());
                    let graph = Value::iri(vocab::record_graph(&cid));
                    let subject = Value::iri(format!("did:example:subject:{n}"));
                    store
                        .commit(
                            &[ItemWrite {
                                kind: ItemKind::Record,
                                iri: vocab::record_iri(&cid),
                                data: Some(b"{}"),
                                retention: Retention::Forever,
                                received_at: NodeTime(n as i64),
                            }],
                            |tx| {
                                for k in 0..5 {
                                    let e = tx
                                        .assert(
                                            &subject,
                                            Value::iri(format!("urn:test:p{k}")),
                                            Value::Int(k),
                                            Valid::ALWAYS,
                                        )?
                                        .eid();
                                    tx.add_to_graph(e, &graph, Default::default())?;
                                }
                                Ok(())
                            },
                        )
                        .unwrap();
                }
            })
        };
        let mut checks = 0;
        while !writer.is_finished() || checks == 0 {
            // one snapshot: as of the last committed transaction
            let t = store.last_t().unwrap();
            let view = store.db().as_of(TimeRef::Tx(t));
            let Some(kind) = view.encode(&Value::iri(vocab::KIND)).unwrap() else {
                continue;
            };
            for row in view.triples(None, Some(kind), None).unwrap() {
                let Value::Iri(record) = view.decode(row.s).unwrap() else {
                    continue;
                };
                let Some(graph) = view.encode(&Value::iri(record.clone())).unwrap() else {
                    panic!()
                };
                // the record node and its whole projected graph, or neither
                assert_eq!(
                    view.graph_members(graph).unwrap().len(),
                    5,
                    "{record} at t{t}"
                );
            }
            checks += 1;
        }
        writer.join().unwrap();
        assert!(checks > 0);
    }
}

mod isolation {
    use std::sync::Arc;

    use cz_store::{OpenMode, OwnerStore, StoreError, StoreHost, StoreName};
    use cz_store_native::NativeHost;

    // @tg: verifies:: [[openspec:owner-storage#One store per owner VID#Unknown owner is not created implicitly]]
    #[test]
    fn isolation_native_unknown_owner_creates_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(dir.path()));
        assert_eq!(
            OwnerStore::open(host, "did:webvh:x", OpenMode::Write).err(),
            Some(StoreError::OwnerNotFound)
        );
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    // @tg: verifies:: [[openspec:owner-storage#One store per owner VID#Store names do not depend on VID syntax]]
    #[test]
    fn isolation_native_paths_are_named_by_hash() {
        let dir = tempfile::tempdir().unwrap();
        let native = NativeHost::new(dir.path());
        let vid = "did:webvh:a/b:c%2Fd";
        let host: Arc<dyn StoreHost> = Arc::new(native.clone());
        let _store = OwnerStore::open(host, vid, OpenMode::Create).unwrap();
        let name = StoreName::for_vid(vid).as_hex();
        for sub in ["graphs", "blobs", "locks"] {
            let names: Vec<String> = std::fs::read_dir(dir.path().join(sub))
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .filter(|n| !n.ends_with("-wal") && !n.ends_with("-shm"))
                .collect();
            assert_eq!(names, vec![name.clone()], "{sub}");
        }
    }
}
