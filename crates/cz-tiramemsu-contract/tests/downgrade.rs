//! Task 3.3: bundle acceptance against the pinned tiramemsu verifier, not mocks.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use chacha20::ChaCha20Rng;
use common::*;
use cz_crypto::bundle::{
    BundleError, SignerKey, Strength, accept_bundle, decode_bundle_envelope, sign_bundle,
};
use cz_crypto::composite::CompositeSigningKey;
use rand_core::SeedableRng;
use tiramemsu::{SignedBundle, SignedBundleV2, SigningKey};

const ED_SEED: [u8; 32] = [31; 32];
const ML_SEED: [u8; 32] = [32; 32];

// @tg: verifies:: [[openspec:tiramemsu-contract#Bundle signatures are never downgraded#Classical envelope from a composite signer]] {level: integration}
#[test]
fn downgrade_classical_envelope_from_a_composite_signer() {
    let f = fixture(tiramemsu::Backend::Sqlite);
    let bundle = f.src.now().bundle(f.g1_a).unwrap();
    // a valid `/1` envelope signed with the Ed25519 half of a peer whose composite key we hold
    let classical = SignedBundle::sign(&bundle, &SigningKey::from_bytes(&ED_SEED), 1).unwrap();
    classical
        .verify()
        .expect("the classical envelope is valid on its own");
    let text = serde_json::to_string(&classical.to_json()).unwrap();
    let header = decode_bundle_envelope(text.as_bytes()).unwrap();
    assert_eq!(
        accept_bundle(&header, &SignerKey::Composite),
        Err(BundleError::ProofTooWeak),
        "a composite signer's classical envelope is refused before verification"
    );
    // the same envelope from a legacy peer is accepted and tagged classical
    assert_eq!(
        accept_bundle(&header, &SignerKey::Classical)
            .unwrap()
            .strength,
        Strength::Classical
    );
}

// @tg: verifies:: [[openspec:tiramemsu-contract#Bundle signatures are never downgraded#Credenza's own bundles]] {level: integration}
#[test]
fn downgrade_credenzas_own_bundles_verify_under_tiramemsu() {
    let f = fixture(tiramemsu::Backend::Sqlite);
    let bundle = f.src.now().bundle(f.g1_a).unwrap();
    let key = CompositeSigningKey::from_seeds(&ED_SEED, &ML_SEED);
    let bundle_json = serde_json::to_vec(&tiramemsu::BundleFormat::to_json(&bundle)).unwrap();
    let mut rng = ChaCha20Rng::from_seed([5; 32]);
    let text = sign_bundle(&bundle_json, &key, 1_700_000_000_000, &mut rng).unwrap();
    // Credenza's rule lets it through ...
    let header = decode_bundle_envelope(text.as_bytes()).unwrap();
    assert_eq!(
        accept_bundle(&header, &SignerKey::Composite)
            .unwrap()
            .strength,
        Strength::Composite
    );
    // ... and tiramemsu's own verifier accepts it, with both halves checked
    let parsed = SignedBundleV2::from_json(&serde_json::from_str(&text).unwrap()).unwrap();
    parsed
        .verify()
        .expect("a Credenza-signed /2 envelope verifies under tiramemsu");
    assert_eq!(parsed.bundle, bundle);
}
