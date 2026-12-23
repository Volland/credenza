//! Blob before graph (task 2.6): crash injection at every write point.
#![cfg(feature = "failpoints")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod crash {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use cz_store::failpoints::{self, POINTS};
    use cz_store::{
        Cid, ErasureRequest, ItemKind, ItemWrite, NodeTime, OpenMode, OwnerStore, Retention,
        StoreError, StoreName, vocab,
    };

    use crate::common::*;

    fn crashed(r: &Result<impl std::fmt::Debug, StoreError>, point: &str) -> bool {
        match r {
            Err(StoreError::InjectedCrash { point: p }) => {
                assert_eq!(*p, point);
                true
            }
            Ok(_) => false,
            Err(e) => panic!("{point}: unexpected {e:?}"),
        }
    }

    // @tg: verifies:: [[openspec:owner-storage#Blob before graph#Crash after blob write]]
    #[test]
    fn crash_after_blob_write() {
        let env = Env::new();
        let store = env.create(ALICE);
        let cid = message_cid(ALICE, 1);
        let data = b"flushed but never committed";
        failpoints::arm("commit:after-blob");
        let r = store.commit(
            &[ItemWrite {
                kind: ItemKind::Record,
                iri: vocab::record_iri(&cid),
                data: Some(data),
                retention: Retention::Forever,
                received_at: T0,
            }],
            |_| Ok(()),
        );
        assert!(crashed(&r, "commit:after-blob"));
        let t = store.last_t().unwrap();
        drop(store);
        // the blob is on disk, and no statement references it
        let blob = env.blob_path(ALICE, &Cid::of(data));
        assert!(blob.exists());
        let store = env.open(ALICE);
        assert_eq!(store.last_t().unwrap(), t);
        assert!(store.items().unwrap().is_empty());
        assert!(store.item(&vocab::record_iri(&cid)).unwrap().is_none());
        let view = store.db().now();
        let p = view
            .encode(&cz_store::tiramemsu::Value::iri(vocab::DATA_CID))
            .unwrap();
        assert!(p.is_none_or(|p| view.triples(None, Some(p), None).unwrap().is_empty()));
        // it was an orphan, and the open collected it
        assert_eq!(store.open_report().orphans_collected, 1);
        assert!(!blob.exists());
    }

    #[derive(Clone, Debug, PartialEq)]
    enum State {
        Live,
        Shredded,
    }

    struct Model {
        items: BTreeMap<String, (Vec<u8>, State, Option<NodeTime>)>,
        /// The item the last erasure acted on.
        last: Option<String>,
    }

    /// A small deterministic generator, so a failing iteration can be replayed.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            self.0 >> 33
        }
    }

    /// Commits one more record without any failpoint (the state the armed operation acts on).
    fn setup_record(
        store: &OwnerStore,
        model: &mut Model,
        next_record: &mut u64,
        data: Vec<u8>,
        received_at: NodeTime,
        ttl: Option<Duration>,
    ) {
        *next_record += 1;
        let iri = vocab::record_iri(&message_cid(ALICE, *next_record));
        let retention = ttl.map_or(Retention::Forever, Retention::Ttl);
        store
            .commit(
                &[ItemWrite {
                    kind: ItemKind::Record,
                    iri: iri.clone(),
                    data: Some(&data),
                    retention,
                    received_at,
                }],
                |_| Ok(()),
            )
            .unwrap();
        let expires = ttl.map(|d| received_at.plus(d));
        model.items.insert(iri, (data, State::Live, expires));
    }

    // @tg: verifies:: [[openspec:owner-storage#Blob before graph#Committed references always resolve]]
    #[test]
    fn crash_committed_references_always_resolve() {
        let env = Env::new();
        let mut store = env.create(ALICE);
        let mut model = Model {
            items: BTreeMap::new(),
            last: None,
        };
        let mut rng = Lcg(0x5eed);
        let mut clock = T0.0;
        let mut next_record = 0u64;
        let mut crashes: BTreeMap<&str, usize> = BTreeMap::new();
        for i in 0..1000usize {
            let point = POINTS[i % POINTS.len()];
            clock += 1000;
            let now = NodeTime(clock);
            let crashed_here = match point.split(':').next().unwrap() {
                "commit" => {
                    next_record += 1;
                    let cid = message_cid(ALICE, next_record);
                    let iri = vocab::record_iri(&cid);
                    // a small pool of payloads exercises shared blobs
                    let data = format!("payload {}", rng.next() % 40).into_bytes();
                    let ttl = rng.next().is_multiple_of(3);
                    let retention = if ttl {
                        Retention::Ttl(Duration::from_millis(1500))
                    } else {
                        Retention::Forever
                    };
                    failpoints::arm(point);
                    let r = store.commit(
                        &[ItemWrite {
                            kind: ItemKind::Record,
                            iri: iri.clone(),
                            data: Some(&data),
                            retention,
                            received_at: now,
                        }],
                        |_| Ok(()),
                    );
                    let c = crashed(&r, point);
                    if !c || point == "commit:after-graph-commit" {
                        let expires = ttl.then(|| NodeTime(clock + 1500));
                        model.items.insert(iri, (data, State::Live, expires));
                    }
                    c
                }
                "erase" => {
                    let data = format!("payload {}", rng.next() % 40).into_bytes();
                    setup_record(&store, &mut model, &mut next_record, data, now, None);
                    let live: Vec<String> = model
                        .items
                        .iter()
                        .filter(|(_, (_, s, _))| *s == State::Live)
                        .map(|(k, _)| k.clone())
                        .collect();
                    let iri = live[(rng.next() as usize) % live.len()].clone();
                    let record = Cid::parse(iri.trim_start_matches("urn:cz:record:")).unwrap();
                    let signed = format!("erase {iri} at {clock}").into_bytes();
                    failpoints::arm(point);
                    let r = store.erase(
                        &ErasureRequest {
                            requester: ALICE,
                            record,
                            signed: &signed,
                        },
                        now,
                    );
                    let c = crashed(&r, point);
                    // the log entry is durable before the graph commit: the erasure always lands,
                    // on the next open at the latest
                    model.items.get_mut(&iri).unwrap().1 = State::Shredded;
                    model.last = Some(iri);
                    c
                }
                "expire" => {
                    let data = format!("payload {}", rng.next() % 40).into_bytes();
                    let past = NodeTime(clock - 2000);
                    setup_record(
                        &store,
                        &mut model,
                        &mut next_record,
                        data,
                        past,
                        Some(Duration::from_millis(1500)),
                    );
                    failpoints::arm(point);
                    let r = store.sweep_expired(now);
                    let c = match &r {
                        Ok(rep) if rep.expired.is_empty() => {
                            failpoints::disarm();
                            false
                        }
                        _ => crashed(&r, point),
                    };
                    for (_, (_, s, exp)) in model.items.iter_mut() {
                        if *s == State::Live && exp.is_some_and(|e| e <= now) {
                            *s = State::Shredded;
                        }
                    }
                    c
                }
                "open" => {
                    // two orphans; the open crashes between their deletions
                    let blobs = env.host().blobs(&StoreName::for_vid(ALICE)).unwrap();
                    for k in 0..2 {
                        let c = Cid::of(format!("orphan {i} {k}").as_bytes());
                        blobs.put(&c.to_string(), &[0u8; 64]).unwrap();
                    }
                    drop(store);
                    failpoints::arm(point);
                    let r = OwnerStore::open(env.host(), ALICE, OpenMode::Write);
                    assert!(crashed(&r, point));
                    store = env.open(ALICE);
                    true
                }
                other => panic!("{other}"),
            };
            failpoints::disarm();
            if crashed_here {
                *crashes.entry(point).or_default() += 1;
            }
            // reopen, as after a restart, and check every committed reference
            drop(store);
            store = env.open(ALICE);
            let mut stored = store.items().unwrap();
            stored.sort();
            let expected: Vec<String> = model.items.keys().cloned().collect();
            assert_eq!(stored, expected, "iteration {i} at {point}");
            // every CID a committed, non-erased record references resolves to its bytes (one read
            // per distinct blob, every item each 100 iterations and at the end)
            let full = i % 100 == 99;
            let mut live_cids = std::collections::BTreeSet::new();
            for (iri, (data, state, _)) in &model.items {
                match state {
                    State::Live => {
                        if live_cids.insert(Cid::of(data).to_string()) || full {
                            assert_eq!(
                                &store.read_data(iri).unwrap().unwrap(),
                                data,
                                "iteration {i} at {point}"
                            );
                        }
                    }
                    State::Shredded => {
                        if full || iri == model.last.as_deref().unwrap_or_default() {
                            assert_eq!(
                                store.read_data(iri),
                                Err(StoreError::ContentErased),
                                "iteration {i}"
                            );
                        }
                    }
                }
            }
            // no orphan survives the open, and no referenced blob is missing
            let on_disk: std::collections::BTreeSet<String> = env
                .blob_files(ALICE)
                .iter()
                .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
                .collect();
            assert_eq!(on_disk, live_cids, "iteration {i} at {point}");
        }
        // every write point was reached and crashed many times
        assert_eq!(crashes.len(), POINTS.len(), "{crashes:?}");
        assert!(crashes.values().all(|&n| n >= 25), "{crashes:?}");
        assert!(crashes.values().sum::<usize>() >= 700, "{crashes:?}");
    }
}
