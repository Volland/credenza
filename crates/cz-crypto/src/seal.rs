//! The X-Wing seal (m0-hybrid-crypto design D3, adr:0016): HPKE base mode (RFC 9180) with the
//! X-Wing KEM (`draft-connolly-cfrg-xwing-kem-06`, through RustCrypto `x-wing` 0.1.1 in `hpke`
//! 0.15.3), HKDF-SHA256 and ChaCha20-Poly1305. It is the application-level seal of TSP payloads
//! and change sets; it opens no transport.
//!
//! A sealed value is `enc ‖ ciphertext`: the 1120-byte X-Wing encapsulation, then the AEAD output.
//! Every way opening can fail is the one error [`SealError::OpenFailed`], so a failure says nothing
//! about which part was wrong.

use alloc::vec::Vec;
use core::fmt;
use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable as _, Kem as _, OpModeR, OpModeS, Serializable as _};
use rand_core::CryptoRng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::ZeroizeOnDrop;

type Pk = <XWing as hpke::Kem>::PublicKey;
type Sk = <XWing as hpke::Kem>::PrivateKey;
type Enc = <XWing as hpke::Kem>::EncappedKey;

/// HPKE `info`: binds every seal to this construction and version.
pub const INFO: &[u8] = b"credenza/seal/v1";
/// Size of the X-Wing encapsulation that starts a sealed value.
pub const ENC_LEN: usize = 1120;
/// Size of an X-Wing public key.
pub const PUBLIC_KEY_LEN: usize = 1216;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// Wrong recipient key, or a modified encapsulation, ciphertext or associated data.
    #[error("sealed payload could not be opened")]
    OpenFailed,
    #[error("sealing failed")]
    SealFailed,
    #[error("not an X-Wing public key")]
    InvalidPublicKey,
}

/// A recipient's X-Wing public key.
#[derive(Clone, PartialEq, Eq)]
pub struct SealPublicKey(Pk);

impl fmt::Debug for SealPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealPublicKey(..)")
    }
}

impl SealPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, SealError> {
        Pk::from_bytes(b)
            .map(Self)
            .map_err(|_| SealError::InvalidPublicKey)
    }
}

/// A recipient's X-Wing private key (the 32-byte decapsulation seed). Zeroizes on drop through the
/// `x-wing` key it wraps; no `Serialize`, no byte export, `Debug` without the key.
// @tg: implements:: [[openspec:hybrid-signatures#Secret key hygiene]]
pub struct SealPrivateKey(Sk);

// `hpke::kem::xwing::PrivateKey` wraps `x_wing::DecapsulationKey: ZeroizeOnDrop`.
impl ZeroizeOnDrop for SealPrivateKey {}

impl fmt::Debug for SealPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealPrivateKey(..)")
    }
}

impl ConstantTimeEq for SealPrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.ct_eq(&other.0)
    }
}

impl SealPrivateKey {
    /// A fresh key from the caller's CSPRNG (X-Wing `GenerateKeyPair`: a random 32-byte seed).
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        let k = Self::from_seed(&seed);
        zeroize::Zeroize::zeroize(&mut seed);
        k
    }

    /// The key of a 32-byte X-Wing decapsulation seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        // A 32-byte input always has the right length.
        match Sk::from_bytes(seed) {
            Ok(sk) => Self(sk),
            Err(_) => Self(XWing::derive_keypair(seed).0),
        }
    }

    pub fn public_key(&self) -> SealPublicKey {
        SealPublicKey(XWing::sk_to_pk(&self.0))
    }
}

/// Seal `plaintext` to `to`, bound to `aad`.
// @tg: implements:: [[openspec:hybrid-signatures#X-Wing seal]]
pub fn seal<R: CryptoRng>(
    to: &SealPublicKey,
    plaintext: &[u8],
    aad: &[u8],
    rng: &mut R,
) -> Result<Vec<u8>, SealError> {
    let (enc, ct) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeS::Base,
        &to.0,
        INFO,
        plaintext,
        aad,
        rng,
    )
    .map_err(|_| SealError::SealFailed)?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Open a sealed value with the recipient's key and the same `aad`.
pub fn open(with: &SealPrivateKey, sealed: &[u8], aad: &[u8]) -> Result<Vec<u8>, SealError> {
    let (enc, ct) = sealed
        .split_at_checked(ENC_LEN)
        .ok_or(SealError::OpenFailed)?;
    let enc = Enc::from_bytes(enc).map_err(|_| SealError::OpenFailed)?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &with.0,
        &enc,
        INFO,
        ct,
        aad,
    )
    .map_err(|_| SealError::OpenFailed)
}
