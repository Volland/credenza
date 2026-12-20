//! Composite signatures: round trip, JCS independence, corrupted halves (m0-hybrid-crypto task 5.6),
//! strict decoding (task 5.5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::{Counting, frame, key, multibase, multibase_u, rng};
use cz_crypto::accept::CompositeCheck;
use cz_crypto::composite::{
    CODES, COMPOSITE_SIG_LEN, CompositeSignature, CryptoError, check, check_with,
    decode_composite_key, decode_composite_signature, verify,
};

const PAYLOAD: &[u8] = br#"{"type":"Grant","scope":{"path":["notes"],"actions":["read"]},"n":3}"#;

fn signed() -> (cz_crypto::composite::CompositeSigningKey, String) {
    let k = key(1);
    let s = k.sign(PAYLOAD, &mut rng(7)).unwrap();
    (k, s)
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite signature encoding#Round trip]]
#[test]
fn composite_round_trip() {
    let (k, s) = signed();
    assert!(s.starts_with('u'));
    let d = decode_composite_signature(&s).unwrap();
    assert_eq!(d.ml_dsa_65.len(), 3309);
    assert_eq!(d.to_bytes().len(), COMPOSITE_SIG_LEN);
    assert_eq!(d.encode(), s);
    let pk = k.public_key();
    assert_eq!(
        check(&pk, PAYLOAD, &s).unwrap(),
        CompositeCheck {
            ed25519: true,
            ml_dsa_65: true
        }
    );
    verify(&pk, PAYLOAD, &s).unwrap();
    // The key round-trips through its encoding and through the RFC 10073 form.
    let enc = pk.encode(&CODES);
    assert_eq!(decode_composite_key(&enc, &CODES).unwrap(), pk);
    assert_eq!(
        cz_crypto::composite::CompositePublicKey::from_rfc10073(&pk.to_rfc10073()).unwrap(),
        pk
    );
    // Hedged signing: a second signature differs and also verifies.
    let s2 = k.sign(PAYLOAD, &mut rng(8)).unwrap();
    assert_ne!(s, s2);
    verify(&pk, PAYLOAD, &s2).unwrap();
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite signature encoding#Key order does not matter]]
#[test]
fn composite_key_order_does_not_matter() {
    let (k, s) = signed();
    let reordered = br#"{ "n" : 3, "scope": {"actions":["read"], "path":["notes"]},
        "type": "Grant" }"#;
    verify(&k.public_key(), reordered, &s).unwrap();
    let changed = br#"{"type":"Grant","scope":{"path":["notes"],"actions":["read"]},"n":4}"#;
    assert_eq!(
        verify(&k.public_key(), changed, &s),
        Err(CryptoError::SignatureInvalid)
    );
}

fn with_halves(ml: &[u8], ed: &[u8]) -> String {
    multibase_u(&[ml, ed].concat())
}

// @tg: verifies:: [[openspec:hybrid-signatures#Both halves must verify#Corrupted classical half]]
#[test]
fn composite_corrupted_classical_half() {
    let (k, s) = signed();
    let d = decode_composite_signature(&s).unwrap();
    let mut ed = d.ed25519;
    ed[10] ^= 0x01;
    let bad = with_halves(&d.ml_dsa_65, &ed);
    assert_eq!(
        check(&k.public_key(), PAYLOAD, &bad).unwrap(),
        CompositeCheck {
            ed25519: false,
            ml_dsa_65: true
        }
    );
    assert_eq!(
        verify(&k.public_key(), PAYLOAD, &bad),
        Err(CryptoError::SignatureInvalid)
    );
}

// @tg: verifies:: [[openspec:hybrid-signatures#Both halves must verify#Corrupted post-quantum half]]
#[test]
fn composite_corrupted_post_quantum_half() {
    let (k, s) = signed();
    let d = decode_composite_signature(&s).unwrap();
    for i in [0usize, 100, 3308] {
        let mut ml = d.ml_dsa_65.clone();
        ml[i] ^= 0x01;
        let bad = with_halves(&ml, &d.ed25519);
        assert!(
            !check(&k.public_key(), PAYLOAD, &bad).unwrap().ml_dsa_65,
            "byte {i}"
        );
        assert_eq!(
            verify(&k.public_key(), PAYLOAD, &bad),
            Err(CryptoError::SignatureInvalid)
        );
    }
}

#[test]
fn composite_wrong_key() {
    let (_, s) = signed();
    assert_eq!(
        verify(&key(2).public_key(), PAYLOAD, &s),
        Err(CryptoError::SignatureInvalid)
    );
}

/// Every malformed shape fails decoding, and nothing reaches a verifier.
fn assert_malformed(name: &str, sig: &str) {
    let (k, _) = signed();
    let mut v = Counting::default();
    let r = check_with(&mut v, &k.public_key(), PAYLOAD, sig);
    assert!(
        matches!(r, Err(CryptoError::MalformedSignature(_))),
        "{name}: {r:?}"
    );
    assert_eq!(v.calls, 0, "{name}: a verifier was called");
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite decoding is strict#Malformed encoding]]
#[test]
fn decode_composite_malformed_encoding() {
    let (_, s) = signed();
    let d = decode_composite_signature(&s).unwrap();
    let raw = d.to_bytes();
    // not multibase `u`
    assert_malformed("base58btc prefix", &format!("z{}", &s[1..]));
    assert_malformed("no prefix", &s[1..]);
    // not base64url: the standard alphabet, padding, a stray character
    use base64ct::{Base64, Encoding as _};
    assert_malformed(
        "standard alphabet",
        &format!("u{}", Base64::encode_string(&raw)),
    );
    assert_malformed("padding", &format!("{s}="));
    assert_malformed("alphabet", &format!("{}*", &s[..s.len() - 1]));
    // non-canonical: the unused low bits of the last character set
    let last = s.as_bytes()[s.len() - 1];
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let idx = alphabet.iter().position(|&c| c == last).unwrap();
    let tweaked = alphabet[idx ^ 1] as char;
    assert_malformed("non-canonical", &format!("{}{tweaked}", &s[..s.len() - 1]));
    assert_malformed("empty", "u");
    assert_malformed("one byte short", &multibase_u(&raw[..raw.len() - 1]));
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite decoding is strict#Stripped post-quantum half]]
#[test]
fn decode_composite_stripped_post_quantum_half() {
    let (_, s) = signed();
    let d = decode_composite_signature(&s).unwrap();
    assert_malformed("stripped", &multibase_u(&d.ed25519));
    assert_malformed("classical half alone, 64 bytes", &multibase_u(&[0u8; 64]));
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite decoding is strict#Trailing bytes]]
#[test]
fn decode_composite_trailing_bytes() {
    let (_, s) = signed();
    let mut raw = decode_composite_signature(&s).unwrap().to_bytes();
    raw.push(0);
    assert_malformed("trailing", &multibase_u(&raw));
    assert!(matches!(
        CompositeSignature::from_bytes(&raw),
        Err(CryptoError::MalformedSignature(_))
    ));
}

#[test]
fn decode_composite_key_strict() {
    let pk = key(3).public_key();
    let enc = pk.encode(&CODES);
    let mut raw = bs58::decode(&enc[1..]).into_vec().unwrap();
    raw.push(1);
    assert!(matches!(
        decode_composite_key(&multibase(&raw), &CODES),
        Err(CryptoError::MalformedSignature(_))
    ));
    let mut raw = bs58::decode(&enc[1..]).into_vec().unwrap();
    raw.truncate(raw.len() - 1);
    assert!(matches!(
        decode_composite_key(&multibase(&raw), &CODES),
        Err(CryptoError::MalformedSignature(_))
    ));
    // frames in the classical-first order of the old encoding
    let mut swapped = frame(CODES.ed25519_pub, pk.ed25519().as_bytes());
    swapped.extend(frame(
        CODES.ml_dsa_65_pub,
        pk.ml_dsa_65().encode().as_slice(),
    ));
    assert!(matches!(
        decode_composite_key(&multibase(&swapped), &CODES),
        Err(CryptoError::MalformedSignature(_))
    ));
    // an Ed25519 half that is not a curve point
    let not_a_point = (0u8..=255)
        .map(|b| {
            let mut y = [0u8; 32];
            y[0] = b;
            y[1] = 1;
            y
        })
        .find(|y| ed25519_dalek::VerifyingKey::from_bytes(y).is_err())
        .expect("some y has no x");
    let mut bad = frame(CODES.ml_dsa_65_pub, pk.ml_dsa_65().encode().as_slice());
    bad.extend(frame(CODES.ed25519_pub, &not_a_point));
    let r = decode_composite_key(&multibase(&bad), &CODES);
    assert!(
        matches!(r, Err(CryptoError::MalformedSignature(_))),
        "{r:?}"
    );
}
