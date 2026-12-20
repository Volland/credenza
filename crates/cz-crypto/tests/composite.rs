//! Composite signatures: round trip, JCS independence, corrupted halves (m0-hybrid-crypto task 5.6),
//! strict decoding (task 5.5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::{Counting, frame, key, multibase, rng, uvarint};
use cz_crypto::accept::CompositeCheck;
use cz_crypto::composite::{
    CODES, CryptoError, check, check_with, decode_composite_key, decode_composite_signature, verify,
};

const PAYLOAD: &[u8] = br#"{"type":"Grant","scope":{"path":["notes"],"actions":["read"]},"n":3}"#;

fn signed() -> (cz_crypto::composite::CompositeSigningKey, String) {
    let k = key(1);
    let s = k.sign(PAYLOAD, &CODES, &mut rng(7)).unwrap();
    (k, s)
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite signature encoding#Round trip]]
#[test]
fn composite_round_trip() {
    let (k, s) = signed();
    assert!(s.starts_with('z'));
    let d = decode_composite_signature(&s, &CODES).unwrap();
    assert_eq!(d.ml_dsa_65.len(), 3309);
    let pk = k.public_key();
    assert_eq!(
        check(&pk, PAYLOAD, &s, &CODES).unwrap(),
        CompositeCheck {
            ed25519: true,
            ml_dsa_65: true
        }
    );
    verify(&pk, PAYLOAD, &s, &CODES).unwrap();
    // The key round-trips through its encoding too.
    let enc = pk.encode(&CODES);
    assert_eq!(decode_composite_key(&enc, &CODES).unwrap(), pk);
    // Hedged signing: a second signature differs and also verifies.
    let s2 = k.sign(PAYLOAD, &CODES, &mut rng(8)).unwrap();
    assert_ne!(s, s2);
    verify(&pk, PAYLOAD, &s2, &CODES).unwrap();
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite signature encoding#Key order does not matter]]
#[test]
fn composite_key_order_does_not_matter() {
    let (k, s) = signed();
    let reordered = br#"{ "n" : 3, "scope": {"actions":["read"], "path":["notes"]},
        "type": "Grant" }"#;
    verify(&k.public_key(), reordered, &s, &CODES).unwrap();
    let changed = br#"{"type":"Grant","scope":{"path":["notes"],"actions":["read"]},"n":4}"#;
    assert_eq!(
        verify(&k.public_key(), changed, &s, &CODES),
        Err(CryptoError::SignatureInvalid)
    );
}

fn with_halves(ed: &[u8], ml: &[u8]) -> String {
    let mut raw = frame(CODES.ed25519_sig, ed);
    raw.extend(frame(CODES.ml_dsa_65_sig, ml));
    multibase(&raw)
}

// @tg: verifies:: [[openspec:hybrid-signatures#Both halves must verify#Corrupted classical half]]
#[test]
fn composite_corrupted_classical_half() {
    let (k, s) = signed();
    let d = decode_composite_signature(&s, &CODES).unwrap();
    let mut ed = d.ed25519;
    ed[10] ^= 0x01;
    let bad = with_halves(&ed, &d.ml_dsa_65);
    assert_eq!(
        check(&k.public_key(), PAYLOAD, &bad, &CODES).unwrap(),
        CompositeCheck {
            ed25519: false,
            ml_dsa_65: true
        }
    );
    assert_eq!(
        verify(&k.public_key(), PAYLOAD, &bad, &CODES),
        Err(CryptoError::SignatureInvalid)
    );
}

// @tg: verifies:: [[openspec:hybrid-signatures#Both halves must verify#Corrupted post-quantum half]]
#[test]
fn composite_corrupted_post_quantum_half() {
    let (k, s) = signed();
    let d = decode_composite_signature(&s, &CODES).unwrap();
    for i in [0usize, 100, 3308] {
        let mut ml = d.ml_dsa_65.clone();
        ml[i] ^= 0x01;
        let bad = with_halves(&d.ed25519, &ml);
        assert!(
            !check(&k.public_key(), PAYLOAD, &bad, &CODES)
                .unwrap()
                .ml_dsa_65,
            "byte {i}"
        );
        assert_eq!(
            verify(&k.public_key(), PAYLOAD, &bad, &CODES),
            Err(CryptoError::SignatureInvalid)
        );
    }
}

#[test]
fn composite_wrong_key() {
    let (_, s) = signed();
    assert_eq!(
        verify(&key(2).public_key(), PAYLOAD, &s, &CODES),
        Err(CryptoError::SignatureInvalid)
    );
}

/// Every malformed shape fails decoding, and nothing reaches a verifier.
fn assert_malformed(name: &str, sig: &str) {
    let (k, _) = signed();
    let mut v = Counting::default();
    let r = check_with(&mut v, &k.public_key(), PAYLOAD, sig, &CODES);
    assert!(
        matches!(r, Err(CryptoError::MalformedSignature(_))),
        "{name}: {r:?}"
    );
    assert_eq!(v.calls, 0, "{name}: a verifier was called");
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite decoding is strict#Malformed framing]]
#[test]
fn decode_composite_malformed_framing() {
    let (_, s) = signed();
    let d = decode_composite_signature(&s, &CODES).unwrap();
    // truncated length prefix: the ML-DSA frame stops inside its length varint
    let mut raw = frame(CODES.ed25519_sig, &d.ed25519);
    raw.extend(uvarint(CODES.ml_dsa_65_sig));
    raw.push(0x80 | (3309 & 0x7f) as u8);
    assert_malformed("truncated length", &multibase(&raw));
    // unknown code
    let mut raw = frame(0x1a44, &d.ed25519);
    raw.extend(frame(CODES.ml_dsa_65_sig, &d.ml_dsa_65));
    assert_malformed("unknown code", &multibase(&raw));
    // frames in the wrong order
    let mut raw = frame(CODES.ml_dsa_65_sig, &d.ml_dsa_65);
    raw.extend(frame(CODES.ed25519_sig, &d.ed25519));
    assert_malformed("wrong order", &multibase(&raw));
    // a length other than the fixed size
    assert_malformed(
        "short Ed25519",
        &with_halves(&d.ed25519[..63], &d.ml_dsa_65),
    );
    assert_malformed(
        "long ML-DSA",
        &with_halves(&d.ed25519, &[d.ml_dsa_65.clone(), vec![0]].concat()),
    );
    // overlong (non-minimal) varint for the Ed25519 length
    let mut raw = uvarint(CODES.ed25519_sig);
    raw.extend([0x80 | 64, 0x00]);
    raw.extend_from_slice(&d.ed25519);
    raw.extend(frame(CODES.ml_dsa_65_sig, &d.ml_dsa_65));
    assert_malformed("overlong varint", &multibase(&raw));
    // not base58btc multibase
    assert_malformed("prefix", &format!("u{}", &s[1..]));
    assert_malformed("alphabet", &format!("{s}0"));
    assert_malformed("empty", "z");
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite decoding is strict#Stripped post-quantum half]]
#[test]
fn decode_composite_stripped_post_quantum_half() {
    let (_, s) = signed();
    let d = decode_composite_signature(&s, &CODES).unwrap();
    assert_malformed(
        "stripped",
        &multibase(&frame(CODES.ed25519_sig, &d.ed25519)),
    );
}

// @tg: verifies:: [[openspec:hybrid-signatures#Composite decoding is strict#Trailing bytes]]
#[test]
fn decode_composite_trailing_bytes() {
    let (_, s) = signed();
    let mut raw = bs58::decode(&s[1..]).into_vec().unwrap();
    raw.push(0);
    assert_malformed("trailing", &multibase(&raw));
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
    // signature codes are not key codes
    let mut raw = bs58::decode(&enc[1..]).into_vec().unwrap();
    raw.truncate(raw.len() - 1);
    assert!(matches!(
        decode_composite_key(&multibase(&raw), &CODES),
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
    let mut bad = frame(CODES.ed25519_pub, &not_a_point);
    bad.extend(frame(
        CODES.ml_dsa_65_pub,
        pk.ml_dsa_65().encode().as_slice(),
    ));
    let r = decode_composite_key(&multibase(&bad), &CODES);
    assert!(
        matches!(r, Err(CryptoError::MalformedSignature(_))),
        "{r:?}"
    );
}
