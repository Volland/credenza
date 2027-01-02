//! Tiramemsu signed-bundle envelopes at the edge of Credenza (m0-tiramemsu-contract, design D3).
//!
//! - [`accept_bundle`]: the strength rule, driven by the signer's key. A composite signer is only
//!   accepted on `tiramemsu-signed-bundle/2` with `alg = "Ed25519+ML-DSA-65"`, anything else from
//!   it is [`BundleError::ProofTooWeak`]; a classical (legacy) signer is accepted on `/1` and the
//!   result is tagged [`Strength::Classical`]. The signature itself is verified by tiramemsu's
//!   verifier; this rule decides which envelopes may reach it.
//! - [`sign_bundle`]: always a `/2` composite envelope, signed over the same RFC 8785 object and
//!   with the same RFC 10073 context as tiramemsu's own signer, so tiramemsu's verifier accepts it.
//!   No function here signs with a classical key.
//! - [`decode_bundle_envelope`]: strict reading of the envelope header that the rule looks at.

use crate::composite::{CompositePublicKey, CompositeSigningKey, ED25519_PUB_LEN};
use crate::jcs;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use base64ct::{Base64UrlUnpadded, Encoding as _};
use core::fmt::Write as _;
use rand_core::CryptoRng;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// The format of a classical envelope.
pub const FORMAT_V1: &str = "tiramemsu-signed-bundle/1";
/// The format of a composite envelope.
pub const FORMAT_V2: &str = "tiramemsu-signed-bundle/2";
/// The `alg` of a classical envelope.
pub const ALG_CLASSICAL: &str = "Ed25519";
/// The `alg` of a composite envelope.
pub const ALG_COMPOSITE: &str = "Ed25519+ML-DSA-65";
/// The RFC 10073 context of a `/2` envelope: its format string, as in tiramemsu.
pub const CTX: &[u8] = FORMAT_V2.as_bytes();

/// What the signer's key is, as Credenza holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerKey {
    /// A composite ML-DSA-65 + Ed25519 key: the peer can never be downgraded.
    Composite,
    /// A classical Ed25519 key of a legacy peer.
    Classical,
}

/// The header of an envelope that acceptance looks at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// The `format` of the envelope.
    pub format: String,
    /// The `signature.alg` of the envelope.
    pub alg: String,
}

/// How strong the accepted proof is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strength {
    /// Both halves of a composite signature.
    Composite,
    /// A classical signature from a legacy peer.
    Classical,
}

/// An envelope the rule lets through to verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// The strength tag carried with the result.
    pub strength: Strength,
}

/// Why an envelope was refused or could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    /// A composite signer's envelope that is not a `/2` composite one (no downgrade).
    #[error("proof too weak for this signer")]
    ProofTooWeak,
    /// A composite envelope from a signer Credenza holds only as a classical key.
    #[error("the envelope needs a composite key the signer does not have")]
    KeyMismatch,
    /// A format or `alg` this version does not know.
    #[error("unknown envelope format or algorithm")]
    UnknownFormat,
    /// Not the envelope shape.
    #[error("malformed envelope")]
    Malformed,
    /// The bundle or the signing payload cannot be canonicalised, or signing failed.
    #[error("signing failed")]
    SigningFailed,
}

/// `accept_bundle`: may this envelope, from a signer whose key is `signer`, go on to verification?
// @tg: implements:: [[openspec:tiramemsu-contract#Bundle signatures are never downgraded]]
pub fn accept_bundle(env: &Envelope, signer: &SignerKey) -> Result<Verified, BundleError> {
    let known = |f: &str| f == FORMAT_V1 || f == FORMAT_V2;
    if !known(&env.format) {
        return Err(BundleError::UnknownFormat);
    }
    match signer {
        SignerKey::Composite => {
            if env.format == FORMAT_V2 && env.alg == ALG_COMPOSITE {
                Ok(Verified {
                    strength: Strength::Composite,
                })
            } else {
                Err(BundleError::ProofTooWeak)
            }
        }
        SignerKey::Classical => {
            if env.format == FORMAT_V1 && env.alg == ALG_CLASSICAL {
                Ok(Verified {
                    strength: Strength::Classical,
                })
            } else if env.format == FORMAT_V2 && env.alg == ALG_COMPOSITE {
                Err(BundleError::KeyMismatch)
            } else {
                Err(BundleError::ProofTooWeak)
            }
        }
    }
}

/// Reads the `format` and `signature.alg` of an envelope; nothing else is trusted or kept.
///
/// Strict: UTF-8 JSON, an object with a string `format` and a `signature` object with a string
/// `alg`; anything else is [`BundleError::Malformed`].
pub fn decode_bundle_envelope(text: &[u8]) -> Result<Envelope, BundleError> {
    let v: Value = serde_json::from_slice(text).map_err(|_| BundleError::Malformed)?;
    let format = v
        .get("format")
        .and_then(Value::as_str)
        .ok_or(BundleError::Malformed)?;
    let alg = v
        .get("signature")
        .and_then(|s| s.get("alg"))
        .and_then(Value::as_str)
        .ok_or(BundleError::Malformed)?;
    Ok(Envelope {
        format: format.to_string(),
        alg: alg.to_string(),
    })
}

/// `urn:tiramemsu:key:ed25519-mldsa65:<hex of SHA-256(ed25519 ‖ ml_dsa_65)>`.
fn key_id(ed25519: &[u8], ml_dsa_65: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(ed25519);
    h.update(ml_dsa_65);
    let mut s = String::from("urn:tiramemsu:key:ed25519-mldsa65:");
    for b in h.finalize() {
        // writing to a String cannot fail
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// The ML-DSA-65 and Ed25519 public keys, in that order (RFC 10073).
fn halves(key: &CompositePublicKey) -> (Vec<u8>, [u8; ED25519_PUB_LEN]) {
    let raw = key.to_rfc10073();
    let (ml, ed) = raw.split_at(raw.len() - ED25519_PUB_LEN);
    let mut e = [0u8; ED25519_PUB_LEN];
    e.copy_from_slice(ed);
    (ml.to_vec(), e)
}

/// `sign_bundle`: a `tiramemsu-signed-bundle/2` envelope over `bundle_json` (a `tiramemsu-bundle/1`
/// object), signed by `key` at `signed_at` epoch milliseconds, as JSON text.
///
/// There is no variant that takes a classical key: Credenza's own bundles are always composite.
// @tg: implements:: [[openspec:tiramemsu-contract#Bundle signatures are never downgraded]]
pub fn sign_bundle<R: CryptoRng + ?Sized>(
    bundle_json: &[u8],
    key: &CompositeSigningKey,
    signed_at: i64,
    rng: &mut R,
) -> Result<String, BundleError> {
    let bundle: Value = serde_json::from_slice(bundle_json).map_err(|_| BundleError::Malformed)?;
    let (ml, ed) = halves(&key.public_key());
    let id = key_id(&ed, &ml);
    let payload = json!({
        "alg": ALG_COMPOSITE,
        "bundle": &bundle,
        "keyId": id,
        "signedAt": signed_at,
    });
    let m = jcs::canonicalize_value(&payload).map_err(|_| BundleError::SigningFailed)?;
    let sig = key
        .sign_rfc10073(&m, CTX, rng)
        .map_err(|_| BundleError::SigningFailed)?;
    let b64 = |b: &[u8]| Base64UrlUnpadded::encode_string(b);
    let envelope = json!({
        "format": FORMAT_V2,
        "bundle": bundle,
        "signature": {
            "alg": ALG_COMPOSITE,
            "publicKey": { "ed25519": b64(&ed), "mlDsa65": b64(&ml) },
            "keyId": id,
            "signedAt": signed_at,
            "sig": { "ed25519": b64(&sig.ed25519), "mlDsa65": b64(&sig.ml_dsa_65) },
        },
    });
    serde_json::to_string(&envelope).map_err(|_| BundleError::SigningFailed)
}
