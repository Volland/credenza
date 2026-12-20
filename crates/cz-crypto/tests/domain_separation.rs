//! Domain separation (m0-hybrid-crypto task 5.7): a composite half never stands alone over the bare
//! payload, and a stand-alone signature never passes as a half.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::{frame, key, multibase, rng};
use cz_crypto::composite::{CODES, CryptoError, check, decode_composite_signature, verify};
use cz_crypto::jcs::canonicalize;
use ed25519_dalek::Verifier as _;
use ml_dsa::{Keypair as _, MlDsa65, SigningKey};

const PAYLOAD: &[u8] = br#"{"b":[1,2],"a":"x"}"#;

// @tg: verifies:: [[openspec:hybrid-signatures#Domain separation#Lifted Ed25519 half]]
#[test]
fn domain_separation_lifted_ed25519_half() {
    let k = key(5);
    let s = k.sign(PAYLOAD, &CODES, &mut rng(1)).unwrap();
    let d = decode_composite_signature(&s, &CODES).unwrap();
    let bare = canonicalize(PAYLOAD).unwrap();
    let pk = k.public_key();
    let sig = ed25519_dalek::Signature::from_bytes(&d.ed25519);
    assert!(pk.ed25519().verify(&bare, &sig).is_err());
    assert!(pk.ed25519().verify_strict(&bare, &sig).is_err());
}

// @tg: verifies:: [[openspec:hybrid-signatures#Domain separation#Stand-alone signature as a half]]
#[test]
fn domain_separation_stand_alone_signature_as_half() {
    let k = key(6);
    let s = k.sign(PAYLOAD, &CODES, &mut rng(2)).unwrap();
    let d = decode_composite_signature(&s, &CODES).unwrap();
    let bare = canonicalize(PAYLOAD).unwrap();
    // The same ML-DSA key signs the bare JCS payload, stand-alone.
    let ml: SigningKey<MlDsa65> = SigningKey::from_seed(&[106u8; 32].into());
    assert_eq!(&ml.verifying_key(), k.public_key().ml_dsa_65());
    let alone = ml
        .expanded_key()
        .sign_randomized(&bare, b"", &mut rng(3))
        .unwrap();
    let mut raw = frame(CODES.ed25519_sig, &d.ed25519);
    raw.extend(frame(CODES.ml_dsa_65_sig, alone.encode().as_slice()));
    let framed = multibase(&raw);
    assert!(
        !check(&k.public_key(), PAYLOAD, &framed, &CODES)
            .unwrap()
            .ml_dsa_65
    );
    assert_eq!(
        verify(&k.public_key(), PAYLOAD, &framed, &CODES),
        Err(CryptoError::SignatureInvalid)
    );
}
