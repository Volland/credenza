//! Task 2.5: composite `/2` signed bundles verify only with both halves, and `/1` envelopes keep
//! verifying with the same key id.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::*;
use serde_json::{Value as J, json};
use tiramemsu::{CompositeSigningKey, Error, SignedBundle, SignedBundleV2};

/// Flips the first base64url character of a field, which changes the decoded bytes.
fn corrupt(j: &mut J, obj: &str, name: &str) {
    let mut b = j["signature"][obj][name]
        .as_str()
        .unwrap()
        .to_string()
        .into_bytes();
    b[0] = if b[0] == b'A' { b'B' } else { b'A' };
    j["signature"][obj][name] = J::String(String::from_utf8(b).unwrap());
}

fn composite_key() -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[11; 32], &[22; 32])
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Composite signed bundles#v2 with one bad half]] {level: integration}
#[test]
fn signed_bundle_v2_with_one_bad_half() {
    let f = fixture(tiramemsu::Backend::Sqlite);
    let bundle = f.src.now().bundle(f.g1_a).unwrap();
    let signed = SignedBundleV2::sign(&bundle, &composite_key(), 1_700_000_000_000).unwrap();
    signed.verify().expect("both halves intact");
    for half in ["ed25519", "mlDsa65"] {
        let mut j = signed.to_json();
        corrupt(&mut j, "sig", half);
        let got = SignedBundleV2::from_json(&j).unwrap().verify();
        assert!(
            matches!(got, Err(Error::SignatureInvalid { .. })),
            "the {half} half corrupted must fail with SignatureInvalid, got {got:?}"
        );
    }
    // a `/2` envelope that names another `alg` is not a composite envelope
    let mut j = signed.to_json();
    j["signature"]["alg"] = json!("Ed25519");
    assert!(SignedBundleV2::from_json(&j).is_err());
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Composite signed bundles#v1 still verifiable]] {level: integration}
#[test]
fn signed_bundle_v1_still_verifiable() {
    // an envelope written by tiramemsu's `/1` code and kept as a file, so a later change to the
    // `/1` verifier shows here against bytes that did not move
    let text = include_str!("corpus/signed-bundle-v1.json");
    let j: J = serde_json::from_str(text).unwrap();
    assert_eq!(j["format"], "tiramemsu-signed-bundle/1");
    let signed = SignedBundle::from_json(&j).unwrap();
    assert_eq!(
        signed.verify().unwrap(),
        "urn:tiramemsu:key:ed25519:ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c",
        "the same key id as when the envelope was written"
    );
    // and `/1` is not accepted by the composite parser, nor `/2` by the `/1` parser
    assert!(SignedBundleV2::from_json(&j).is_err());
    let f = fixture(tiramemsu::Backend::Sqlite);
    let bundle = f.src.now().bundle(f.g1_a).unwrap();
    let v2 = SignedBundleV2::sign(&bundle, &composite_key(), 1)
        .unwrap()
        .to_json();
    assert!(SignedBundle::from_json(&v2).is_err());
}
