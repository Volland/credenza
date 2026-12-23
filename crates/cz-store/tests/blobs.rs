//! Blobs are content addressed (task 2.4).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

mod blobs {
    use cz_store::{Cid, Retention, StoreError};

    use crate::common::*;

    /// CIDv1 `raw` sha2-256 base32 vectors (multiformats; `ipfs add --cid-version 1 --raw-leaves`).
    #[test]
    fn blobs_cid_vectors() {
        let vectors: &[(&[u8], &str)] = &[
            (
                b"",
                "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            ),
            (
                b"hello world",
                "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e",
            ),
        ];
        for (bytes, want) in vectors {
            let cid = Cid::of(bytes);
            assert_eq!(cid.to_string(), *want);
            assert_eq!(Cid::parse(want).unwrap(), cid);
            assert_eq!(Cid::from_binary(&cid.to_bytes()).unwrap(), cid);
        }
        for bad in [
            "",
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyk",
            "BAFKREIHDWDCEFGH4DQKJV67UZCMW7OJEE6XEDZDETOJUZJEVTENXQUVYKU",
            // CIDv0 and a dag-pb CIDv1 name other shapes
            "QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR",
            "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
            // the last character's spare bits are not zero
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvykv",
        ] {
            assert!(Cid::parse(bad).is_err(), "{bad}");
        }
    }

    // @tg: verifies:: [[openspec:owner-storage#Blobs are content addressed#Duplicate blob write is a no-op]]
    #[test]
    fn duplicate_blob_write_is_a_no_op() {
        let env = Env::new();
        let store = env.create(ALICE);
        let payload: Vec<u8> = (0..10 * 1024u32).map(|i| (i % 251) as u8).collect();
        let a = record(&store, 1, Some(&payload), Retention::Forever, T0);
        let file = std::fs::read(env.blob_path(ALICE, &a.data_cid.unwrap())).unwrap();
        let b = record(&store, 2, Some(&payload), Retention::Forever, T0);
        assert_eq!(a.data_cid, b.data_cid);
        assert_eq!(a.data_cid, Some(Cid::of(&payload)));
        assert_eq!(env.blob_files(ALICE).len(), 1);
        // the second write did not touch the stored file
        assert_eq!(
            std::fs::read(env.blob_path(ALICE, &a.data_cid.unwrap())).unwrap(),
            file
        );
        assert_eq!(store.read_data(&a.iri).unwrap().unwrap(), payload);
        assert_eq!(store.read_data(&b.iri).unwrap().unwrap(), payload);
    }

    // @tg: verifies:: [[openspec:owner-storage#Blobs are content addressed#Corrupted blob is detected]]
    #[test]
    fn corrupted_blob_is_detected() {
        let env = Env::new();
        let store = env.create(ALICE);
        let w = record(&store, 1, Some(b"some record data"), Retention::Forever, T0);
        let cid = w.data_cid.unwrap();
        let path = env.blob_path(ALICE, &cid);
        let bytes = std::fs::read(&path).unwrap();
        for i in [0, 12, bytes.len() / 2, bytes.len() - 1] {
            let mut flipped = bytes.clone();
            flipped[i] ^= 0x01;
            std::fs::write(&path, &flipped).unwrap();
            assert_eq!(
                store.read_data(&w.iri),
                Err(StoreError::BlobCorrupt { cid }),
                "byte {i}"
            );
        }
        // a missing blob is corrupt too, and the intact one reads again
        std::fs::remove_file(&path).unwrap();
        assert_eq!(
            store.read_data(&w.iri),
            Err(StoreError::BlobCorrupt { cid })
        );
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(
            store.read_data(&w.iri).unwrap().unwrap(),
            b"some record data"
        );
    }
}
