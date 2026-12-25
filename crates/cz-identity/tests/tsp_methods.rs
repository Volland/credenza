//! TSP envelope methods in DID documents (m2-tsp-identity notes N8): the SDK's ML-DSA-65 envelope
//! key beside the composite author key, its X-Wing sealing key as `#key-2`, and a `TSPTransport`
//! endpoint, read alike from a Credenza-created document and a `did:peer:2`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

mod common;

use common::*;
use cz_crypto::seal::SealPrivateKey;
use cz_identity::{
    IdentityError, MLDSA65_PUB_CODE, MLDSA65_PUB_LEN, composite_multikey, hybrid_document,
    hybrid_keys, mldsa65_from_multikey, mldsa65_multikey, peer_did, peer_did_tsp, peer_document,
    tsp_methods, with_tsp,
};
use serde_json::json;

/// An ML-DSA-65 verifying key's bytes (the codec checks only the length; the SDK checks the key).
fn envelope_key(b: u8) -> Vec<u8> {
    vec![b; MLDSA65_PUB_LEN]
}

#[test]
fn mldsa65_multikey_is_strict() {
    let mk = mldsa65_multikey(&envelope_key(7)).unwrap();
    let raw = bs58::decode(mk.strip_prefix('z').unwrap())
        .into_vec()
        .unwrap();
    assert_eq!(&raw[..2], &[0x91, 0x24], "uvarint({MLDSA65_PUB_CODE:#x})");
    assert_eq!(mldsa65_from_multikey(&mk).unwrap(), envelope_key(7));
    // Wrong lengths, a composite key and a non-multibase string are not ML-DSA-65 Multikeys.
    assert!(mldsa65_multikey(&[0u8; 32]).is_none());
    assert!(mldsa65_from_multikey(&composite_multikey(&composite(1).public_key())).is_none());
    assert!(mldsa65_from_multikey(&mk[1..]).is_none());
}

#[test]
fn tsp_methods_from_a_credenza_document() {
    let did = "did:web:relay.example.com";
    let seal = SealPrivateKey::from_seed(&[3; 32]).public_key();
    let mut doc = hybrid_document(did, &composite(1).public_key(), &seal);
    with_tsp(&mut doc, &envelope_key(9), "https://relay.example.com/tsp").unwrap();
    let m = tsp_methods(&doc).unwrap();
    assert_eq!(m.envelope_key_id, format!("{did}#key-3"));
    assert_eq!(m.envelope_key, envelope_key(9));
    assert_eq!(m.seal_key_id, format!("{did}#key-2"));
    assert_eq!(m.seal_key, seal);
    assert_eq!(m.endpoint, "https://relay.example.com/tsp");
    // The composite author key is still the hybrid authentication key.
    let h = hybrid_keys(&doc).unwrap();
    assert_eq!(h.authentication.id, format!("{did}#key-1"));
    assert_eq!(h.key_agreement, seal);
    // Adding the methods again replaces the endpoint, not the first service.
    with_tsp(&mut doc, &envelope_key(9), "https://relay.example.com/v2").unwrap();
    assert_eq!(
        tsp_methods(&doc).unwrap().endpoint,
        "https://relay.example.com/v2"
    );
    assert_eq!(doc["service"].as_array().unwrap().len(), 1);
}

#[test]
fn tsp_methods_missing_is_refused() {
    let did = "did:web:relay.example.com";
    let seal = SealPrivateKey::from_seed(&[3; 32]).public_key();
    let doc = hybrid_document(did, &composite(1).public_key(), &seal);
    // Hybrid keys only: no envelope key and no endpoint.
    assert_eq!(tsp_methods(&doc).unwrap_err(), IdentityError::NoTspMethods);
    let mut no_endpoint = doc.clone();
    with_tsp(&mut no_endpoint, &envelope_key(9), "tcp://x:1").unwrap();
    no_endpoint["service"] = json!([]);
    assert_eq!(
        tsp_methods(&no_endpoint).unwrap_err(),
        IdentityError::NoTspMethods
    );
    let mut bad = doc;
    assert_eq!(
        with_tsp(&mut bad, &[0u8; 32], "tcp://x:1").unwrap_err(),
        IdentityError::NoTspMethods
    );
}

#[test]
fn tsp_peer_did_resolves_locally() {
    let author = composite(1).public_key();
    let seal = SealPrivateKey::from_seed(&[4; 32]).public_key();
    let did = peer_did_tsp(
        &author,
        &seal,
        &envelope_key(5),
        "https://relay.example.com/tsp",
    )
    .unwrap();
    assert!(did.starts_with(&peer_did(&author, &seal)));
    let doc = peer_document(&did).unwrap();
    let m = tsp_methods(&doc).unwrap();
    assert_eq!(m.seal_key_id, format!("{did}#key-2"));
    assert_eq!(m.envelope_key_id, format!("{did}#key-3"));
    assert_eq!(m.envelope_key, envelope_key(5));
    assert_eq!(m.endpoint, "https://relay.example.com/tsp");
    assert_eq!(doc["service"][0]["id"], json!(format!("{did}#service")));
    // The envelope key authenticates envelopes only: it is no assertion method.
    assert!(
        doc["authentication"]
            .as_array()
            .unwrap()
            .contains(&json!(format!("{did}#key-3")))
    );
    assert!(
        !doc["assertionMethod"]
            .as_array()
            .unwrap()
            .contains(&json!(format!("{did}#key-3")))
    );
    assert_eq!(
        hybrid_keys(&doc).unwrap().authentication.id,
        format!("{did}#key-1")
    );
}

#[test]
fn peer_services_are_decoded() {
    let base = peer_did(
        &composite(1).public_key(),
        &SealPrivateKey::from_seed(&[4; 32]).public_key(),
    );
    // DIDComm's abbreviated form: `dm` expands, a second service is `#service-1`.
    use base64ct::{Base64UrlUnpadded, Encoding as _};
    let enc = |v: serde_json::Value| Base64UrlUnpadded::encode_string(v.to_string().as_bytes());
    let did = format!(
        "{base}.S{}.S{}",
        enc(json!({"t": "dm", "s": {"uri": "https://a.example"}})),
        enc(json!({"t": "TSPTransport", "s": "tcp://b.example:1"}))
    );
    let doc = peer_document(&did).unwrap();
    assert_eq!(doc["service"][0]["type"], json!("DIDCommMessaging"));
    assert_eq!(doc["service"][1]["id"], json!(format!("{did}#service-1")));
    assert_eq!(tsp_methods(&doc).unwrap_err(), IdentityError::NoTspMethods); // no envelope key
    // A service element that is base64url but not a service object is refused.
    for s in [
        enc(json!(["x"])),
        enc(json!({"t": "x"})),
        "AAAA".to_string(),
    ] {
        assert!(matches!(
            peer_document(&format!("{base}.S{s}")),
            Err(IdentityError::DidInvalid { .. })
        ));
    }
}
