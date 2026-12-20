//! Secret key hygiene (m0-hybrid-crypto task 5.11, adr:0014): private keys zeroize on drop, never
//! print their bytes, are compared in constant time and have no serialization.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code

use core::fmt::Display;
use cz_crypto::composite::CompositeSigningKey;
use cz_crypto::seal::SealPrivateKey;
use ml_dsa::MlDsa65;
use static_assertions::{assert_impl_all, assert_not_impl_any};
use subtle::ConstantTimeEq;
use zeroize::ZeroizeOnDrop;

// Every private-key type, and the halves our own types rely on to zeroize.
assert_impl_all!(CompositeSigningKey: ZeroizeOnDrop, ConstantTimeEq);
assert_impl_all!(SealPrivateKey: ZeroizeOnDrop, ConstantTimeEq);
assert_impl_all!(ed25519_dalek::SigningKey: ZeroizeOnDrop);
assert_impl_all!(ml_dsa::SigningKey<MlDsa65>: ZeroizeOnDrop);
assert_impl_all!(x_wing::DecapsulationKey: ZeroizeOnDrop);
// No serialization and no `Display` of private keys.
assert_not_impl_any!(CompositeSigningKey: serde::Serialize, Display);
assert_not_impl_any!(SealPrivateKey: serde::Serialize, Display);

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// @tg: verifies:: [[openspec:hybrid-signatures#Secret key hygiene#Debug output of a key]]
#[test]
fn secret_hygiene_debug_has_no_key_bytes() {
    let (ed, ml) = ([0xab_u8; 32], [0xcd_u8; 32]);
    let k = CompositeSigningKey::from_seeds(&ed, &ml);
    let shown = format!("{k:?} {k:#?}");
    let ed_secret = ed25519_dalek::SigningKey::from_bytes(&ed);
    for secret in [hex(&ed), hex(&ml), hex(&ed_secret.to_scalar_bytes())] {
        assert!(!shown.contains(&secret[..16]), "Debug shows key bytes");
    }
    assert!(!shown.contains("171, 171, 171") && !shown.contains("205, 205, 205"));
    let s = SealPrivateKey::from_seed(&[0xef; 32]);
    let shown = format!("{s:?}");
    assert!(
        !shown.contains("efefefef") && !shown.contains("239, 239"),
        "{shown}"
    );
}

// @tg: verifies:: [[openspec:hybrid-signatures#Secret key hygiene#Zeroize on drop]]
#[test]
fn secret_hygiene_zeroize_and_constant_time_eq() {
    // The static assertions above are the proof; this test also exercises the comparisons.
    let a = CompositeSigningKey::from_seeds(&[1; 32], &[2; 32]);
    let b = CompositeSigningKey::from_seeds(&[1; 32], &[2; 32]);
    let c = CompositeSigningKey::from_seeds(&[1; 32], &[3; 32]);
    assert!(bool::from(a.ct_eq(&b)));
    assert!(!bool::from(a.ct_eq(&c)));
    let s = SealPrivateKey::from_seed(&[4; 32]);
    assert!(bool::from(s.ct_eq(&SealPrivateKey::from_seed(&[4; 32]))));
    assert!(!bool::from(s.ct_eq(&SealPrivateKey::from_seed(&[5; 32]))));
}
