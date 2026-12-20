//! The X-Wing seal (m0-hybrid-crypto task 5.8): round trip and every tampering fails with
//! `OpenFailed`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::rng;
use cz_crypto::seal::{
    ENC_LEN, PUBLIC_KEY_LEN, SealError, SealPrivateKey, SealPublicKey, open, seal,
};

const MSG: &[u8] = b"change set #42: three records";
const AAD: &[u8] = b"did:example:owner|relay|v1";

fn sealed() -> (SealPrivateKey, Vec<u8>) {
    let sk = SealPrivateKey::generate(&mut rng(9));
    let ct = seal(&sk.public_key(), MSG, AAD, &mut rng(10)).unwrap();
    (sk, ct)
}

// @tg: verifies:: [[openspec:hybrid-signatures#X-Wing seal#Round trip]]
#[test]
fn xwing_round_trip() {
    let (sk, ct) = sealed();
    assert!(ct.len() > ENC_LEN + MSG.len());
    assert_eq!(open(&sk, &ct, AAD).unwrap(), MSG);
    // The public key survives its encoding.
    let pk = sk.public_key().to_bytes();
    assert_eq!(pk.len(), PUBLIC_KEY_LEN);
    let again = seal(
        &SealPublicKey::from_bytes(&pk).unwrap(),
        b"",
        b"",
        &mut rng(11),
    )
    .unwrap();
    assert_eq!(open(&sk, &again, b"").unwrap(), b"");
}

// @tg: verifies:: [[openspec:hybrid-signatures#X-Wing seal#Tampered ciphertext]]
#[test]
fn xwing_tampered_ciphertext() {
    let (sk, ct) = sealed();
    for i in [ENC_LEN, ENC_LEN + 5, ct.len() - 1] {
        let mut bad = ct.clone();
        bad[i] ^= 0x01;
        assert_eq!(open(&sk, &bad, AAD), Err(SealError::OpenFailed), "byte {i}");
    }
    assert_eq!(
        open(&sk, &ct[..ct.len() - 1], AAD),
        Err(SealError::OpenFailed)
    );
    assert_eq!(
        open(&sk, &ct[..ENC_LEN - 1], AAD),
        Err(SealError::OpenFailed)
    );
}

#[test]
fn xwing_modified_encapsulated_key() {
    let (sk, ct) = sealed();
    for i in [0usize, 500, ENC_LEN - 32, ENC_LEN - 1] {
        let mut bad = ct.clone();
        bad[i] ^= 0x01;
        assert_eq!(open(&sk, &bad, AAD), Err(SealError::OpenFailed), "byte {i}");
    }
}

// @tg: verifies:: [[openspec:hybrid-signatures#X-Wing seal#Wrong recipient key]]
#[test]
fn xwing_wrong_recipient_key() {
    let (_, ct) = sealed();
    let other = SealPrivateKey::generate(&mut rng(12));
    assert_eq!(open(&other, &ct, AAD), Err(SealError::OpenFailed));
}

// @tg: verifies:: [[openspec:hybrid-signatures#X-Wing seal#Modified associated data]]
#[test]
fn xwing_modified_associated_data() {
    let (sk, ct) = sealed();
    let mut aad = AAD.to_vec();
    aad[3] ^= 0x01;
    assert_eq!(open(&sk, &ct, &aad), Err(SealError::OpenFailed));
    assert_eq!(open(&sk, &ct, b""), Err(SealError::OpenFailed));
}
