//! Retention expiry erases content only (task 2.8).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod retention {
    use std::time::Duration;

    use cz_store::tiramemsu::Value;
    use cz_store::{NodeTime, Retention, StoreError, vocab};

    use crate::common::*;

    const HOUR: Duration = Duration::from_secs(3600);

    // @tg: verifies:: [[openspec:owner-storage#Retention expiry erases content only#TTL expiry]]
    #[test]
    fn ttl_expiry() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = record(&store, 1, Some(b"ephemeral"), Retention::Ttl(HOUR), T0);
        let cid = w.data_cid.unwrap();
        assert!(env.blob_path(ALICE, &cid).exists());

        let at = T0.plus(HOUR);
        let report = store.sweep_expired(at).unwrap();
        assert_eq!(report.expired, vec![w.iri.clone()]);

        // blob deleted, key shredded, expiredAt recorded
        assert!(!env.blob_path(ALICE, &cid).exists());
        let now = store.db().now();
        assert_eq!(
            objects(&now, &w.iri, vocab::CONTENT_KEY),
            vec![Value::Erased]
        );
        assert_eq!(store.read_data(&w.iri), Err(StoreError::ContentErased));
        let info = store.item(&w.iri).unwrap().unwrap();
        assert_eq!(info.expired_at, Some(at));
        // the record node, its CID and its admittedUnder layer are still there
        assert_eq!(info.data_cid, Some(cid));
        assert_eq!(info.received_at, Some(T0));
        assert_eq!(
            objects(&now, &w.iri, "urn:cz:p:admittedUnder"),
            vec![Value::str("owner")]
        );
        assert_eq!(
            objects(&now, &w.iri, "urn:cz:p:author"),
            vec![Value::str(ALICE)]
        );
        // a second sweep finds nothing
        assert_eq!(
            store.sweep_expired(at.plus(HOUR)).unwrap().expired,
            Vec::<String>::new()
        );
    }

    // @tg: verifies:: [[openspec:owner-storage#Retention expiry erases content only#Not yet expired]]
    #[test]
    fn retention_not_yet_expired() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = record(&store, 1, Some(b"ephemeral"), Retention::Ttl(HOUR), T0);
        let before = statements(&store.db().history());
        let t = store.last_t().unwrap();
        let report = store
            .sweep_expired(T0.plus(Duration::from_secs(59 * 60)))
            .unwrap();
        assert!(report.expired.is_empty());
        assert_eq!(report.t, None);
        assert_eq!(store.last_t().unwrap(), t);
        assert_eq!(statements(&store.db().history()), before);
        assert_eq!(store.read_data(&w.iri).unwrap().unwrap(), b"ephemeral");
    }

    // @tg: verifies:: [[openspec:owner-storage#Retention expiry erases content only#Forever is never swept]]
    #[test]
    fn retention_forever_is_never_swept() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = record(&store, 1, Some(b"kept"), Retention::Forever, T0);
        let ten_years = NodeTime(T0.0 + 10 * 366 * 24 * 3600 * 1000);
        let t = store.last_t().unwrap();
        assert!(store.sweep_expired(ten_years).unwrap().expired.is_empty());
        assert_eq!(store.last_t().unwrap(), t);
        assert!(env.blob_path(ALICE, &w.data_cid.unwrap()).exists());
        assert_eq!(store.read_data(&w.iri).unwrap().unwrap(), b"kept");
        assert!(matches!(
            &objects(&store.db().now(), &w.iri, vocab::CONTENT_KEY)[..],
            [Value::Str(_)]
        ));
    }

    #[test]
    fn retention_until_ack_expires_on_ack() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = record(&store, 1, Some(b"deliver once"), Retention::UntilAck, T0);
        let forever = record(&store, 2, Some(b"other"), Retention::Forever, T0);
        // sweeping never expires until-ack items
        assert!(
            store
                .sweep_expired(NodeTime(i64::MAX))
                .unwrap()
                .expired
                .is_empty()
        );
        assert!(!store.ack(&forever.iri, T0).unwrap());
        let at = NodeTime(T0.0 + 5);
        assert!(store.ack(&w.iri, at).unwrap());
        assert!(!store.ack(&w.iri, at).unwrap());
        let info = store.item(&w.iri).unwrap().unwrap();
        assert_eq!((info.acked_at, info.expired_at), (Some(at), Some(at)));
        assert_eq!(store.read_data(&w.iri), Err(StoreError::ContentErased));
        assert!(!env.blob_path(ALICE, &w.data_cid.unwrap()).exists());
        assert_eq!(store.read_data(&forever.iri).unwrap().unwrap(), b"other");
    }

    #[test]
    fn retention_shared_blob_outlives_one_expiry() {
        let env = Env::new();
        let store = env.create(ALICE);
        let short = record(&store, 1, Some(b"same bytes"), Retention::Ttl(HOUR), T0);
        let long = record(&store, 2, Some(b"same bytes"), Retention::Forever, T0);
        store.sweep_expired(T0.plus(HOUR)).unwrap();
        assert_eq!(store.read_data(&short.iri), Err(StoreError::ContentErased));
        assert_eq!(store.read_data(&long.iri).unwrap().unwrap(), b"same bytes");
    }
}
