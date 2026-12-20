//! Composite Ed25519 + ML-DSA-65 signatures and keys (m0-hybrid-crypto design D2, adr:0016).
//!
//! - Message bytes: `M = "credenza/composite/v1\0" ‖ JCS(payload)`.
//! - Halves: pure Ed25519 (RFC 8032) and pure ML-DSA-65 (FIPS 204) with an empty context,
//!   hedged (randomized) signing.
//! - Encoding: `multibase('z', frame(ed) ‖ frame(ml))`, `frame(c, b) = uvarint(c) ‖ uvarint(len b) ‖ b`.
//!   Decoding is strict: exactly two frames in that order, the algorithms' fixed lengths, minimal
//!   varints, no trailing bytes; anything else is [`CryptoError::MalformedSignature`], before any
//!   verification.
//! - Verification returns a [`CompositeCheck`]; [`crate::accept::accept_composite`] decides.

use crate::accept::{CompositeCheck, accept_composite};
use crate::jcs;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, KeyExport as _, Keypair as _, MlDsa65};
use rand_core::CryptoRng;
use subtle::{Choice, ConstantTimeEq};
use zeroize::ZeroizeOnDrop;

/// The domain-separation prefix of every composite signature.
pub const DOMAIN: &[u8] = b"credenza/composite/v1\0";
pub const ED25519_PUB_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const ML_DSA_65_PUB_LEN: usize = 1952;
pub const ML_DSA_65_SIG_LEN: usize = 3309;

/// The multicodec range reserved for private use; never frozen or persisted (design D2).
pub const PRIVATE_USE: core::ops::RangeInclusive<u64> = 0x30_0000..=0x3f_ffff;

/// The frame codes of composite keys and signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeTable {
    pub ed25519_pub: u64,
    pub ml_dsa_65_pub: u64,
    pub ed25519_sig: u64,
    pub ml_dsa_65_sig: u64,
}

impl CodeTable {
    /// The codes in the multicodec private-use range, if any, by name.
    pub fn private_use(&self) -> Vec<(&'static str, u64)> {
        [
            ("ed25519-pub", self.ed25519_pub),
            ("mldsa-65-pub", self.ml_dsa_65_pub),
            ("ed25519-sig", self.ed25519_sig),
            ("mldsa-65-sig", self.ml_dsa_65_sig),
        ]
        .into_iter()
        .filter(|(_, c)| PRIVATE_USE.contains(c))
        .collect()
    }
}

/// The codes in use (design "Pinned code table", multicodec table commit `7765808c`): keys use
/// `ed25519-pub` (0xed) and `mldsa-65-pub` (0x1211), the Ed25519 half the varsig `eddsa` (0xd0ed).
/// The table has no ML-DSA signature code: the ML-DSA half stays private-use until the proposed
/// `mldsa-65-sig` (0xd01211) is registered, and no vector using it is frozen.
pub const CODES: CodeTable = CodeTable {
    ed25519_pub: 0xed,
    ml_dsa_65_pub: 0x1211,
    ed25519_sig: 0xd0ed,
    ml_dsa_65_sig: 0x30_1211,
};

/// Failures of composite signatures. Variants carry no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The encoding is not exactly two well-formed frames (strict decoding).
    #[error("malformed composite signature or key: {0}")]
    MalformedSignature(&'static str),
    /// A half did not verify (`acceptComposite` is false).
    #[error("composite signature invalid")]
    SignatureInvalid,
    /// The payload has no JCS form.
    #[error("payload has no canonical form")]
    NonCanonicalPayload,
    /// The RNG failed or a primitive refused to sign.
    #[error("signing failed")]
    SigningFailed,
}

// --- framing -------------------------------------------------------------------------------------

fn put_uvarint(out: &mut Vec<u8>, mut x: u64) {
    loop {
        let low = u8::try_from(x & 0x7f).unwrap_or(0);
        x >>= 7;
        if x == 0 {
            out.push(low);
            return;
        }
        out.push(low | 0x80);
    }
}

/// A minimal unsigned varint of at most 9 bytes (multiformats unsigned-varint).
fn take_uvarint(bytes: &[u8], at: &mut usize) -> Result<u64, CryptoError> {
    let mut x: u64 = 0;
    for i in 0..9u32 {
        let b = *bytes
            .get(*at)
            .ok_or(CryptoError::MalformedSignature("truncated varint"))?;
        *at = at.saturating_add(1);
        x |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            if b == 0 && i > 0 {
                return Err(CryptoError::MalformedSignature("overlong varint"));
            }
            return Ok(x);
        }
    }
    Err(CryptoError::MalformedSignature(
        "varint longer than 9 bytes",
    ))
}

fn put_frame(out: &mut Vec<u8>, code: u64, body: &[u8]) {
    put_uvarint(out, code);
    put_uvarint(out, u64::try_from(body.len()).unwrap_or(u64::MAX));
    out.extend_from_slice(body);
}

fn take_frame<'a>(
    bytes: &'a [u8],
    at: &mut usize,
    code: u64,
    len: usize,
) -> Result<&'a [u8], CryptoError> {
    let c = take_uvarint(bytes, at)?;
    if c != code {
        return Err(CryptoError::MalformedSignature("unexpected frame code"));
    }
    let n = take_uvarint(bytes, at)?;
    if usize::try_from(n).ok() != Some(len) {
        return Err(CryptoError::MalformedSignature("frame length"));
    }
    let end = at
        .checked_add(len)
        .ok_or(CryptoError::MalformedSignature("frame length"))?;
    let body = bytes
        .get(*at..end)
        .ok_or(CryptoError::MalformedSignature("truncated frame"))?;
    *at = end;
    Ok(body)
}

fn encode_two(codes: (u64, u64), a: &[u8], b: &[u8]) -> String {
    let mut raw = Vec::with_capacity(a.len().saturating_add(b.len()).saturating_add(12));
    put_frame(&mut raw, codes.0, a);
    put_frame(&mut raw, codes.1, b);
    let mut s = String::from("z");
    s.push_str(&bs58::encode(raw).into_string());
    s
}

fn decode_two(s: &str, codes: (u64, u64), lens: (usize, usize)) -> Result<Vec<u8>, CryptoError> {
    let body = s.strip_prefix('z').ok_or(CryptoError::MalformedSignature(
        "multibase prefix is not 'z'",
    ))?;
    let raw = bs58::decode(body)
        .into_vec()
        .map_err(|_| CryptoError::MalformedSignature("base58btc"))?;
    let mut at = 0usize;
    take_frame(&raw, &mut at, codes.0, lens.0)?;
    take_frame(&raw, &mut at, codes.1, lens.1)?;
    if at != raw.len() {
        return Err(CryptoError::MalformedSignature("trailing bytes"));
    }
    Ok(raw)
}

// --- keys and signatures -------------------------------------------------------------------------

/// A decoded composite signature: the two halves, framing already checked.
#[derive(Clone, PartialEq, Eq)]
pub struct CompositeSignature {
    pub ed25519: [u8; ED25519_SIG_LEN],
    pub ml_dsa_65: Vec<u8>,
}

impl fmt::Debug for CompositeSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeSignature").finish_non_exhaustive()
    }
}

/// Strictly decode a composite signature (`"Composite decoding is strict"`).
// @tg: implements:: [[openspec:hybrid-signatures#Composite decoding is strict]]
pub fn decode_composite_signature(
    s: &str,
    codes: &CodeTable,
) -> Result<CompositeSignature, CryptoError> {
    let raw = decode_two(
        s,
        (codes.ed25519_sig, codes.ml_dsa_65_sig),
        (ED25519_SIG_LEN, ML_DSA_65_SIG_LEN),
    )?;
    // Frames are re-read rather than sliced by offset: lengths are fixed, the varint widths are not.
    let mut at = 0usize;
    let e = take_frame(&raw, &mut at, codes.ed25519_sig, ED25519_SIG_LEN)?;
    let m = take_frame(&raw, &mut at, codes.ml_dsa_65_sig, ML_DSA_65_SIG_LEN)?;
    let mut ed25519 = [0u8; ED25519_SIG_LEN];
    ed25519.copy_from_slice(e);
    Ok(CompositeSignature {
        ed25519,
        ml_dsa_65: m.to_vec(),
    })
}

/// A composite public key: Ed25519 then ML-DSA-65.
#[derive(Clone, PartialEq)]
pub struct CompositePublicKey {
    ed25519: ed25519_dalek::VerifyingKey,
    ml_dsa_65: ml_dsa::VerifyingKey<MlDsa65>,
}

impl fmt::Debug for CompositePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CompositePublicKey({})", self.encode(&CODES))
    }
}

impl CompositePublicKey {
    /// The multibase encoding with the key codes of `codes`.
    pub fn encode(&self, codes: &CodeTable) -> String {
        encode_two(
            (codes.ed25519_pub, codes.ml_dsa_65_pub),
            self.ed25519.as_bytes(),
            self.ml_dsa_65.encode().as_slice(),
        )
    }

    pub fn ed25519(&self) -> &ed25519_dalek::VerifyingKey {
        &self.ed25519
    }

    pub fn ml_dsa_65(&self) -> &ml_dsa::VerifyingKey<MlDsa65> {
        &self.ml_dsa_65
    }
}

/// Strictly decode a composite public key; an Ed25519 half that is not a curve point is malformed.
// @tg: implements:: [[openspec:hybrid-signatures#Composite decoding is strict]] {note: "keys"}
pub fn decode_composite_key(s: &str, codes: &CodeTable) -> Result<CompositePublicKey, CryptoError> {
    let raw = decode_two(
        s,
        (codes.ed25519_pub, codes.ml_dsa_65_pub),
        (ED25519_PUB_LEN, ML_DSA_65_PUB_LEN),
    )?;
    let mut at = 0usize;
    let e = take_frame(&raw, &mut at, codes.ed25519_pub, ED25519_PUB_LEN)?;
    let m = take_frame(&raw, &mut at, codes.ml_dsa_65_pub, ML_DSA_65_PUB_LEN)?;
    let e: [u8; ED25519_PUB_LEN] = e
        .try_into()
        .map_err(|_| CryptoError::MalformedSignature("key"))?;
    let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(&e)
        .map_err(|_| CryptoError::MalformedSignature("Ed25519 key is not a curve point"))?;
    let m = EncodedVerifyingKey::<MlDsa65>::try_from(m)
        .map_err(|_| CryptoError::MalformedSignature("ML-DSA-65 key"))?;
    Ok(CompositePublicKey {
        ed25519,
        ml_dsa_65: ml_dsa::VerifyingKey::<MlDsa65>::decode(&m),
    })
}

/// A composite private key. Both halves zeroize on drop; it has no `Serialize`, and `Debug` shows
/// only the public key.
// @tg: implements:: [[openspec:hybrid-signatures#Secret key hygiene]]
pub struct CompositeSigningKey {
    ed25519: ed25519_dalek::SigningKey,
    ml_dsa_65: ml_dsa::SigningKey<MlDsa65>,
}

// Both fields zeroize themselves on drop (`ed25519_dalek::SigningKey: ZeroizeOnDrop`,
// `ml_dsa::SigningKey: ZeroizeOnDrop` with its `zeroize` feature); asserted in tests.
impl ZeroizeOnDrop for CompositeSigningKey {}

impl fmt::Debug for CompositeSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeSigningKey")
            .field("public", &self.public_key())
            .finish_non_exhaustive()
    }
}

impl ConstantTimeEq for CompositeSigningKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        let a = self.ed25519.as_bytes().ct_eq(other.ed25519.as_bytes());
        let b = self
            .ml_dsa_65
            .to_bytes()
            .as_slice()
            .ct_eq(other.ml_dsa_65.to_bytes().as_slice());
        a & b
    }
}

impl CompositeSigningKey {
    /// A fresh key from the caller's CSPRNG.
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut ed = [0u8; 32];
        let mut ml = [0u8; 32];
        rng.fill_bytes(&mut ed);
        rng.fill_bytes(&mut ml);
        let k = Self::from_seeds(&ed, &ml);
        zeroize::Zeroize::zeroize(&mut ed);
        zeroize::Zeroize::zeroize(&mut ml);
        k
    }

    /// The key of two 32-byte seeds (RFC 8032 secret key, FIPS 204 ξ).
    pub fn from_seeds(ed25519: &[u8; 32], ml_dsa_65: &[u8; 32]) -> Self {
        Self {
            ed25519: ed25519_dalek::SigningKey::from_bytes(ed25519),
            ml_dsa_65: ml_dsa::SigningKey::<MlDsa65>::from_seed(&(*ml_dsa_65).into()),
        }
    }

    pub fn public_key(&self) -> CompositePublicKey {
        CompositePublicKey {
            ed25519: self.ed25519.verifying_key(),
            ml_dsa_65: self.ml_dsa_65.verifying_key(),
        }
    }

    /// Sign a JSON payload: JCS, the domain prefix, both halves, the composite encoding.
    // @tg: implements:: [[openspec:hybrid-signatures#Composite signature encoding]]
    pub fn sign<R: CryptoRng + ?Sized>(
        &self,
        payload_json: &[u8],
        codes: &CodeTable,
        rng: &mut R,
    ) -> Result<String, CryptoError> {
        let m = message(payload_json)?;
        self.sign_message(&m, codes, rng)
    }

    /// Sign already domain-separated message bytes (used by [`Self::sign`] and the vector tests).
    fn sign_message<R: CryptoRng + ?Sized>(
        &self,
        m: &[u8],
        codes: &CodeTable,
        rng: &mut R,
    ) -> Result<String, CryptoError> {
        let ed = self.ed25519.sign(m);
        let ml = self
            .ml_dsa_65
            .expanded_key()
            .sign_randomized(m, b"", rng)
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(encode_two(
            (codes.ed25519_sig, codes.ml_dsa_65_sig),
            &ed.to_bytes(),
            ml.encode().as_slice(),
        ))
    }
}

/// `"credenza/composite/v1\0" ‖ JCS(payload)`.
// @tg: implements:: [[openspec:hybrid-signatures#Domain separation]]
pub fn message(payload_json: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let c = jcs::canonicalize(payload_json).map_err(|_| CryptoError::NonCanonicalPayload)?;
    let mut m = Vec::with_capacity(DOMAIN.len().saturating_add(c.len()));
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(&c);
    Ok(m)
}

/// The two half verifications; [`Primitives`] is the real one, tests count calls with a mock.
pub trait HalfVerifier {
    fn ed25519(
        &mut self,
        key: &ed25519_dalek::VerifyingKey,
        m: &[u8],
        sig: &[u8; ED25519_SIG_LEN],
    ) -> bool;
    fn ml_dsa_65(&mut self, key: &ml_dsa::VerifyingKey<MlDsa65>, m: &[u8], sig: &[u8]) -> bool;
}

/// Strict Ed25519 (`verify_strict`) and ML-DSA-65 with an empty context.
pub struct Primitives;

impl HalfVerifier for Primitives {
    fn ed25519(
        &mut self,
        key: &ed25519_dalek::VerifyingKey,
        m: &[u8],
        sig: &[u8; ED25519_SIG_LEN],
    ) -> bool {
        key.verify_strict(m, &ed25519_dalek::Signature::from_bytes(sig))
            .is_ok()
    }

    fn ml_dsa_65(&mut self, key: &ml_dsa::VerifyingKey<MlDsa65>, m: &[u8], sig: &[u8]) -> bool {
        let Ok(enc) = EncodedSignature::<MlDsa65>::try_from(sig) else {
            return false;
        };
        match ml_dsa::Signature::<MlDsa65>::decode(&enc) {
            Some(s) => key.verify_with_context(m, b"", &s),
            None => false,
        }
    }
}

/// Decode strictly, then check both halves over the domain-separated payload.
pub fn check_with(
    v: &mut impl HalfVerifier,
    key: &CompositePublicKey,
    payload_json: &[u8],
    sig: &str,
    codes: &CodeTable,
) -> Result<CompositeCheck, CryptoError> {
    let s = decode_composite_signature(sig, codes)?;
    let m = message(payload_json)?;
    Ok(CompositeCheck {
        ed25519: v.ed25519(&key.ed25519, &m, &s.ed25519),
        ml_dsa_65: v.ml_dsa_65(&key.ml_dsa_65, &m, &s.ml_dsa_65),
    })
}

/// The half checks of a composite signature over a JSON payload.
pub fn check(
    key: &CompositePublicKey,
    payload_json: &[u8],
    sig: &str,
    codes: &CodeTable,
) -> Result<CompositeCheck, CryptoError> {
    check_with(&mut Primitives, key, payload_json, sig, codes)
}

/// Verify a composite signature: both halves must verify (`acceptComposite`).
// @tg: implements:: [[openspec:hybrid-signatures#Both halves must verify]] {note: "primitives feed acceptComposite"}
pub fn verify(
    key: &CompositePublicKey,
    payload_json: &[u8],
    sig: &str,
    codes: &CodeTable,
) -> Result<(), CryptoError> {
    if accept_composite(check(key, payload_json, sig, codes)?) {
        Ok(())
    } else {
        Err(CryptoError::SignatureInvalid)
    }
}
