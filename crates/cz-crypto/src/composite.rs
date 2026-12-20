//! Composite ML-DSA-65 + Ed25519 signatures and keys (m0-hybrid-crypto design D2, adr:0016).
//!
//! - Signature algorithm: RFC 10073 `id-MLDSA65-Ed25519-SHA512` (OID 1.3.6.1.5.5.7.6.48), with the
//!   message `M = JCS(payload)` and the application context [`CTX`]:
//!   `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`; ML-DSA-65 signs `M'` with context
//!   `Label` (hedged), Ed25519 signs `M'` (RFC 8032), and the value is `mldsaSig ‖ ed25519Sig`
//!   (3309 + 64 bytes), written as multibase `u` (base64url, no padding).
//! - Keys: RFC 10073 order, two Multikeys framed as
//!   `multibase('z', frame(mldsa-65-pub) ‖ frame(ed25519-pub))`,
//!   `frame(c, b) = uvarint(c) ‖ uvarint(len b) ‖ b`, both codes registered in multicodec.
//! - Decoding is strict: the multibase prefix, canonical base64url, the fixed lengths, two key
//!   frames in order with minimal varints, no trailing bytes; anything else is
//!   [`CryptoError::MalformedSignature`], before any verification.
//! - Verification returns a [`CompositeCheck`]; [`crate::accept::accept_composite`] decides.

use crate::accept::{CompositeCheck, accept_composite};
use crate::jcs;
use alloc::string::String;
use alloc::vec::Vec;
use base64ct::{Base64UrlUnpadded, Encoding as _};
use core::fmt;
use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, KeyExport as _, Keypair as _, MlDsa65};
use rand_core::CryptoRng;
use sha2::{Digest as _, Sha512};
use subtle::{Choice, ConstantTimeEq};
use zeroize::ZeroizeOnDrop;

/// RFC 10073 prefix: ASCII "CompositeAlgorithmSignatures2025".
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label of `id-MLDSA65-Ed25519-SHA512`; also the ML-DSA context string.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Credenza's application context (domain separation from other users of the algorithm).
pub const CTX: &[u8] = b"credenza/v1";
pub const ED25519_PUB_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const ML_DSA_65_PUB_LEN: usize = 1952;
pub const ML_DSA_65_SIG_LEN: usize = 3309;
/// `mldsaSig ‖ ed25519Sig`.
pub const COMPOSITE_SIG_LEN: usize = ML_DSA_65_SIG_LEN + ED25519_SIG_LEN;

/// The multicodec range reserved for private use; never frozen or persisted (design D2).
pub const PRIVATE_USE: core::ops::RangeInclusive<u64> = 0x30_0000..=0x3f_ffff;

/// The frame codes of composite keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeTable {
    pub ed25519_pub: u64,
    pub ml_dsa_65_pub: u64,
}

impl CodeTable {
    /// The codes in the multicodec private-use range, if any, by name.
    pub fn private_use(&self) -> Vec<(&'static str, u64)> {
        [
            ("ed25519-pub", self.ed25519_pub),
            ("mldsa-65-pub", self.ml_dsa_65_pub),
        ]
        .into_iter()
        .filter(|(_, c)| PRIVATE_USE.contains(c))
        .collect()
    }
}

/// The key codes (design "Pinned code table", multicodec table commit `7765808c`): `ed25519-pub`
/// (0xed) and `mldsa-65-pub` (0x1211). Signatures carry no codes: RFC 10073 fixes the layout.
pub const CODES: CodeTable = CodeTable {
    ed25519_pub: 0xed,
    ml_dsa_65_pub: 0x1211,
};

/// The frame codes of an encoded composite key, in order, whatever the code table: what a
/// frozen-vector or persistence check inspects before it trusts an encoding.
// @tg: implements:: [[openspec:hybrid-signatures#Frozen vectors use pinned codes]]
pub fn key_frame_codes(s: &str) -> Result<[u64; 2], CryptoError> {
    let body = s.strip_prefix('z').ok_or(CryptoError::MalformedSignature(
        "multibase prefix is not 'z'",
    ))?;
    let raw = bs58::decode(body)
        .into_vec()
        .map_err(|_| CryptoError::MalformedSignature("base58btc"))?;
    let mut at = 0usize;
    let mut codes = [0u64; 2];
    for c in &mut codes {
        *c = take_uvarint(&raw, &mut at)?;
        let n = usize::try_from(take_uvarint(&raw, &mut at)?)
            .map_err(|_| CryptoError::MalformedSignature("frame length"))?;
        at = at
            .checked_add(n)
            .filter(|&e| e <= raw.len())
            .ok_or(CryptoError::MalformedSignature("truncated frame"))?;
    }
    if at != raw.len() {
        return Err(CryptoError::MalformedSignature("trailing bytes"));
    }
    Ok(codes)
}

/// Failures of composite signatures. Variants carry no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The encoding is not canonical (strict decoding).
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

/// A decoded composite signature: the two halves, layout already checked.
#[derive(Clone, PartialEq, Eq)]
pub struct CompositeSignature {
    pub ml_dsa_65: Vec<u8>,
    pub ed25519: [u8; ED25519_SIG_LEN],
}

impl fmt::Debug for CompositeSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeSignature").finish_non_exhaustive()
    }
}

impl CompositeSignature {
    /// The RFC 10073 signature value, `mldsaSig ‖ ed25519Sig`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(COMPOSITE_SIG_LEN);
        b.extend_from_slice(&self.ml_dsa_65);
        b.extend_from_slice(&self.ed25519);
        b
    }

    /// Split an RFC 10073 signature value of exactly [`COMPOSITE_SIG_LEN`] bytes.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, CryptoError> {
        if raw.len() != COMPOSITE_SIG_LEN {
            return Err(CryptoError::MalformedSignature("signature length"));
        }
        let (m, e) = raw.split_at(ML_DSA_65_SIG_LEN);
        let ed25519: [u8; ED25519_SIG_LEN] = e
            .try_into()
            .map_err(|_| CryptoError::MalformedSignature("signature length"))?;
        Ok(Self {
            ml_dsa_65: m.to_vec(),
            ed25519,
        })
    }

    /// Multibase `u` (base64url, no padding).
    pub fn encode(&self) -> String {
        let mut s = String::from("u");
        s.push_str(&Base64UrlUnpadded::encode_string(&self.to_bytes()));
        s
    }
}

/// Strictly decode a composite signature (`"Composite decoding is strict"`).
// @tg: implements:: [[openspec:hybrid-signatures#Composite decoding is strict]]
pub fn decode_composite_signature(s: &str) -> Result<CompositeSignature, CryptoError> {
    let body = s.strip_prefix('u').ok_or(CryptoError::MalformedSignature(
        "multibase prefix is not 'u'",
    ))?;
    let raw = Base64UrlUnpadded::decode_vec(body)
        .map_err(|_| CryptoError::MalformedSignature("base64url"))?;
    // Canonical form only: one encoding per signature value.
    if Base64UrlUnpadded::encode_string(&raw) != body {
        return Err(CryptoError::MalformedSignature("non-canonical base64url"));
    }
    CompositeSignature::from_bytes(&raw)
}

/// A composite public key: ML-DSA-65 then Ed25519 (RFC 10073 order).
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
            (codes.ml_dsa_65_pub, codes.ed25519_pub),
            self.ml_dsa_65.encode().as_slice(),
            self.ed25519.as_bytes(),
        )
    }

    /// The RFC 10073 public key, `mldsaPK ‖ ed25519PK`.
    pub fn to_rfc10073(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(ML_DSA_65_PUB_LEN + ED25519_PUB_LEN);
        b.extend_from_slice(self.ml_dsa_65.encode().as_slice());
        b.extend_from_slice(self.ed25519.as_bytes());
        b
    }

    /// Parse an RFC 10073 public key, `mldsaPK ‖ ed25519PK`.
    pub fn from_rfc10073(raw: &[u8]) -> Result<Self, CryptoError> {
        if raw.len() != ML_DSA_65_PUB_LEN + ED25519_PUB_LEN {
            return Err(CryptoError::MalformedSignature("key length"));
        }
        let (m, e) = raw.split_at(ML_DSA_65_PUB_LEN);
        Self::from_halves(m, e)
    }

    fn from_halves(m: &[u8], e: &[u8]) -> Result<Self, CryptoError> {
        let e: [u8; ED25519_PUB_LEN] = e
            .try_into()
            .map_err(|_| CryptoError::MalformedSignature("key"))?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(&e)
            .map_err(|_| CryptoError::MalformedSignature("Ed25519 key is not a curve point"))?;
        let m = EncodedVerifyingKey::<MlDsa65>::try_from(m)
            .map_err(|_| CryptoError::MalformedSignature("ML-DSA-65 key"))?;
        Ok(Self {
            ed25519,
            ml_dsa_65: ml_dsa::VerifyingKey::<MlDsa65>::decode(&m),
        })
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
        (codes.ml_dsa_65_pub, codes.ed25519_pub),
        (ML_DSA_65_PUB_LEN, ED25519_PUB_LEN),
    )?;
    // Frames are re-read rather than sliced by offset: lengths are fixed, the varint widths are not.
    let mut at = 0usize;
    let m = take_frame(&raw, &mut at, codes.ml_dsa_65_pub, ML_DSA_65_PUB_LEN)?;
    let e = take_frame(&raw, &mut at, codes.ed25519_pub, ED25519_PUB_LEN)?;
    CompositePublicKey::from_halves(m, e)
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

    /// The key of an RFC 10073 private key, `mldsaSeed ‖ ed25519SK` (64 bytes).
    pub fn from_rfc10073(sk: &[u8; 64]) -> Self {
        let (m, e) = sk.split_at(32);
        let mut ml = [0u8; 32];
        let mut ed = [0u8; 32];
        ml.copy_from_slice(m);
        ed.copy_from_slice(e);
        let k = Self::from_seeds(&ed, &ml);
        zeroize::Zeroize::zeroize(&mut ed);
        zeroize::Zeroize::zeroize(&mut ml);
        k
    }

    pub fn public_key(&self) -> CompositePublicKey {
        CompositePublicKey {
            ed25519: self.ed25519.verifying_key(),
            ml_dsa_65: self.ml_dsa_65.verifying_key(),
        }
    }

    /// Sign a JSON payload: `M = JCS(payload)`, RFC 10073 with context [`CTX`].
    // @tg: implements:: [[openspec:hybrid-signatures#Composite signature encoding]]
    pub fn sign<R: CryptoRng + ?Sized>(
        &self,
        payload_json: &[u8],
        rng: &mut R,
    ) -> Result<String, CryptoError> {
        let m = jcs::canonicalize(payload_json).map_err(|_| CryptoError::NonCanonicalPayload)?;
        Ok(self.sign_rfc10073(&m, CTX, rng)?.encode())
    }

    /// RFC 10073 `Composite-ML-DSA.Sign(sk, M, ctx)` (hedged ML-DSA).
    pub fn sign_rfc10073<R: CryptoRng + ?Sized>(
        &self,
        m: &[u8],
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<CompositeSignature, CryptoError> {
        let mp = representative(m, ctx)?;
        let ml = self
            .ml_dsa_65
            .expanded_key()
            .sign_randomized(&mp, LABEL, rng)
            .map_err(|_| CryptoError::SigningFailed)?;
        let ed = self.ed25519.sign(&mp);
        Ok(CompositeSignature {
            ml_dsa_65: ml.encode().as_slice().to_vec(),
            ed25519: ed.to_bytes(),
        })
    }
}

/// RFC 10073 message representative `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`; the
/// prefix and label keep each half from verifying as a stand-alone signature over `M`.
// @tg: implements:: [[openspec:hybrid-signatures#Domain separation]]
pub fn representative(m: &[u8], ctx: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let n = u8::try_from(ctx.len()).map_err(|_| CryptoError::SigningFailed)?;
    let mut mp = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    mp.extend_from_slice(PREFIX);
    mp.extend_from_slice(LABEL);
    mp.push(n);
    mp.extend_from_slice(ctx);
    mp.extend_from_slice(&Sha512::digest(m));
    Ok(mp)
}

/// Credenza's representative of a JSON payload: `M = JCS(payload)`, context [`CTX`].
pub fn message(payload_json: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let m = jcs::canonicalize(payload_json).map_err(|_| CryptoError::NonCanonicalPayload)?;
    representative(&m, CTX)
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

/// Strict Ed25519 (`verify_strict`) and ML-DSA-65 with the RFC 10073 label as context.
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
            Some(s) => key.verify_with_context(m, LABEL, &s),
            None => false,
        }
    }
}

/// The half checks of an RFC 10073 signature over `M` with context `ctx`.
pub fn check_rfc10073(
    v: &mut impl HalfVerifier,
    key: &CompositePublicKey,
    m: &[u8],
    ctx: &[u8],
    s: &CompositeSignature,
) -> Result<CompositeCheck, CryptoError> {
    let mp = representative(m, ctx)?;
    Ok(CompositeCheck {
        ed25519: v.ed25519(&key.ed25519, &mp, &s.ed25519),
        ml_dsa_65: v.ml_dsa_65(&key.ml_dsa_65, &mp, &s.ml_dsa_65),
    })
}

/// Decode strictly, then check both halves over the payload's representative.
pub fn check_with(
    v: &mut impl HalfVerifier,
    key: &CompositePublicKey,
    payload_json: &[u8],
    sig: &str,
) -> Result<CompositeCheck, CryptoError> {
    let s = decode_composite_signature(sig)?;
    let m = jcs::canonicalize(payload_json).map_err(|_| CryptoError::NonCanonicalPayload)?;
    check_rfc10073(v, key, &m, CTX, &s)
}

/// The half checks of a composite signature over a JSON payload.
pub fn check(
    key: &CompositePublicKey,
    payload_json: &[u8],
    sig: &str,
) -> Result<CompositeCheck, CryptoError> {
    check_with(&mut Primitives, key, payload_json, sig)
}

/// Verify a composite signature: both halves must verify (`acceptComposite`).
// @tg: implements:: [[openspec:hybrid-signatures#Both halves must verify]] {note: "primitives feed acceptComposite"}
pub fn verify(key: &CompositePublicKey, payload_json: &[u8], sig: &str) -> Result<(), CryptoError> {
    if accept_composite(check(key, payload_json, sig)?) {
        Ok(())
    } else {
        Err(CryptoError::SignatureInvalid)
    }
}
