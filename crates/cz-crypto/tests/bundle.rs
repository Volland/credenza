//! Bundle acceptance is key-driven and never downgrades a composite signer (design D3), and
//! Credenza's own bundles are `/2` composite.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{key, rng};
use cz_crypto::bundle::{
    ALG_CLASSICAL, ALG_COMPOSITE, BundleError, Envelope, FORMAT_V1, FORMAT_V2, SignerKey, Strength,
    accept_bundle, decode_bundle_envelope, sign_bundle,
};

fn env(format: &str, alg: &str) -> Envelope {
    Envelope {
        format: format.into(),
        alg: alg.into(),
    }
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Bundle signatures are never downgraded#Classical envelope from a composite signer]] {level: unit}
#[test]
fn accept_table_of_signer_kind_by_envelope() {
    use SignerKey::{Classical, Composite};
    let v1 = env(FORMAT_V1, ALG_CLASSICAL);
    let v2 = env(FORMAT_V2, ALG_COMPOSITE);
    let v2_single = env(FORMAT_V2, ALG_CLASSICAL);
    // a composite signer: only `/2` with the composite `alg`
    assert_eq!(
        accept_bundle(&v2, &Composite).unwrap().strength,
        Strength::Composite
    );
    assert_eq!(
        accept_bundle(&v1, &Composite),
        Err(BundleError::ProofTooWeak)
    );
    assert_eq!(
        accept_bundle(&v2_single, &Composite),
        Err(BundleError::ProofTooWeak)
    );
    // a classical legacy peer: `/1`, tagged classical
    assert_eq!(
        accept_bundle(&v1, &Classical).unwrap().strength,
        Strength::Classical
    );
    assert_eq!(
        accept_bundle(&v2, &Classical),
        Err(BundleError::KeyMismatch)
    );
    assert_eq!(
        accept_bundle(&v2_single, &Classical),
        Err(BundleError::ProofTooWeak)
    );
    // nothing else gets through
    for s in [Composite, Classical] {
        assert_eq!(
            accept_bundle(&env("tiramemsu-signed-bundle/3", ALG_COMPOSITE), &s),
            Err(BundleError::UnknownFormat)
        );
    }
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Bundle signatures are never downgraded#Credenza's own bundles]] {level: unit}
#[test]
fn credenzas_own_bundles_are_v2_composite() {
    let bundle = br#"{"format":"tiramemsu-bundle/1","root":1,"statements":[]}"#;
    let text = sign_bundle(bundle, &key(3), 1_700_000_000_000, &mut rng(9)).unwrap();
    let header = decode_bundle_envelope(text.as_bytes()).unwrap();
    assert_eq!(header, env(FORMAT_V2, ALG_COMPOSITE));
    assert!(accept_bundle(&header, &SignerKey::Composite).is_ok());
}

#[test]
fn the_envelope_header_is_read_strictly() {
    for bad in [
        &b""[..],
        b"[]",
        b"{}",
        br#"{"format":1}"#,
        br#"{"format":"x"}"#,
        br#"{"format":"x","signature":{}}"#,
    ] {
        assert_eq!(
            decode_bundle_envelope(bad),
            Err(BundleError::Malformed),
            "{bad:?}"
        );
    }
    assert_eq!(
        decode_bundle_envelope(br#"{"format":"a","signature":{"alg":"b"}}"#).unwrap(),
        env("a", "b")
    );
}

// @tg: verifies:: [[openspec:owner-sync#Import trusts exactly the peer's key#Differential trust policy]] {level: unit}
#[test]
fn verify_bundle_accepts_only_the_pinned_key_and_an_intact_bundle() {
    use cz_crypto::bundle::verify_bundle;
    let a = key(1);
    let b = key(2);
    let text = sign_bundle(
        br#"{"format":"x","n":1}"#,
        &a,
        1_700_000_000_000,
        &mut rng(7),
    )
    .unwrap();
    let got = verify_bundle(text.as_bytes(), &a.public_key()).unwrap();
    assert_eq!(got, r#"{"format":"x","n":1}"#);
    assert_eq!(
        verify_bundle(text.as_bytes(), &b.public_key()),
        Err(BundleError::KeyMismatch),
        "a valid signature by another key is not the peer's"
    );
    let tampered = text.replace(r#""n":1"#, r#""n":2"#);
    assert_eq!(
        verify_bundle(tampered.as_bytes(), &a.public_key()),
        Err(BundleError::SigningFailed),
        "a changed bundle does not verify"
    );
    let downgraded = text.replace(FORMAT_V2, FORMAT_V1);
    assert!(verify_bundle(downgraded.as_bytes(), &a.public_key()).is_err());
}
