//! Store layout is versioned (task 2.2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod layout {
    use cz_store::tiramemsu::{Db, OpenOptions, TxOptions, Valid, Value};
    use cz_store::{LAYOUT_VERSION, OpenMode, OwnerStore, Retention, StoreError, vocab};

    use crate::common::*;

    /// A fixture store that records layout `n`: created by this core (layout 1), then rewritten
    /// with tiramemsu directly.
    fn fixture(env: &Env, vid: &str, n: i64) -> u64 {
        let store = env.create(vid);
        record(&store, 1, Some(b"payload"), Retention::Forever, T0);
        drop(store);
        let db = Db::open(env.graph_path(vid), OpenOptions::default()).unwrap();
        if n != 1 {
            db.transact(TxOptions::default(), |tx| {
                let s = tx.encode(Value::iri(vocab::STORE))?;
                let p = tx.encode(Value::iri(vocab::LAYOUT_VERSION))?;
                tx.retract_matching(Some(s), Some(p), None)?;
                tx.assert(
                    Value::iri(vocab::STORE),
                    Value::iri(vocab::LAYOUT_VERSION),
                    Value::Int(n),
                    Valid::ALWAYS,
                )?;
                Ok(())
            })
            .unwrap();
        }
        db.last_t().unwrap()
    }

    // @tg: verifies:: [[openspec:owner-storage#Store layout is versioned#Newer layout is refused]]
    #[test]
    fn newer_layout_is_refused() {
        let env = Env::new();
        let before = fixture(&env, ALICE, 2);
        for mode in [OpenMode::Write, OpenMode::Read, OpenMode::Create] {
            let r = OwnerStore::open(env.host(), ALICE, mode);
            assert_eq!(
                r.err(),
                Some(StoreError::UnsupportedLayout {
                    found: 2,
                    supported: 1
                })
            );
        }
        // nothing was written
        let db = Db::open(env.graph_path(ALICE), OpenOptions::default()).unwrap();
        assert_eq!(db.last_t().unwrap(), before);
    }

    #[test]
    fn layout_1_fixture_opens() {
        let env = Env::new();
        let before = fixture(&env, ALICE, 1);
        let store = env.open(ALICE);
        assert_eq!(store.last_t().unwrap(), before);
        assert_eq!(LAYOUT_VERSION, 1);
    }

    // @tg: verifies:: [[openspec:owner-storage#Store layout is versioned#New store records its layout]]
    #[test]
    fn new_store_records_its_layout() {
        let env = Env::new();
        let store = env.create(ALICE);
        let view = store.db().history();
        let first: Vec<_> = view
            .triples(None, None, None)
            .unwrap()
            .into_iter()
            .filter(|t| t.t_add.0 == 1)
            .map(|t| {
                (
                    view.decode(t.s).unwrap(),
                    view.decode(t.p).unwrap(),
                    view.decode(t.o).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            first,
            vec![(
                Value::iri(vocab::STORE),
                Value::iri(vocab::LAYOUT_VERSION),
                Value::Int(1)
            )]
        );
    }
}
