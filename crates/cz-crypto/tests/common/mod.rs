//! Helpers shared by the cz-crypto integration tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test code
#![allow(dead_code)] // each test file uses part of it

use chacha20::ChaCha20Rng;
use cz_crypto::composite::{CompositeSigningKey, ED25519_SIG_LEN, HalfVerifier};
use ml_dsa::MlDsa65;
use rand_core::SeedableRng;

pub fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

pub fn key(seed: u8) -> CompositeSigningKey {
    CompositeSigningKey::from_seeds(&[seed; 32], &[seed.wrapping_add(100); 32])
}

pub fn uvarint(mut x: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let low = (x & 0x7f) as u8;
        x >>= 7;
        if x == 0 {
            out.push(low);
            return out;
        }
        out.push(low | 0x80);
    }
}

pub fn frame(code: u64, body: &[u8]) -> Vec<u8> {
    let mut v = uvarint(code);
    v.extend(uvarint(body.len() as u64));
    v.extend_from_slice(body);
    v
}

pub fn multibase(raw: &[u8]) -> String {
    format!("z{}", bs58::encode(raw).into_string())
}

/// Multibase `u`: base64url without padding (composite signatures, RFC 10073 values).
pub fn multibase_u(raw: &[u8]) -> String {
    use base64ct::{Base64UrlUnpadded, Encoding as _};
    format!("u{}", Base64UrlUnpadded::encode_string(raw))
}

/// Counts verification calls; answers `true`.
#[derive(Default)]
pub struct Counting {
    pub calls: usize,
}

impl HalfVerifier for Counting {
    fn ed25519(
        &mut self,
        _: &ed25519_dalek::VerifyingKey,
        _: &[u8],
        _: &[u8; ED25519_SIG_LEN],
    ) -> bool {
        self.calls += 1;
        true
    }
    fn ml_dsa_65(&mut self, _: &ml_dsa::VerifyingKey<MlDsa65>, _: &[u8], _: &[u8]) -> bool {
        self.calls += 1;
        true
    }
}

pub fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// An RNG that replays fixed bytes (known-answer tests of randomized algorithms).
pub struct Replay(pub Vec<u8>);

impl rand_core::TryRng for Replay {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        rand_core::utils::next_word_via_fill(self)
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        let n = dest.len();
        dest.copy_from_slice(&self.0[..n]);
        self.0.drain(..n);
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Replay {}
