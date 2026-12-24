//! The detached composite author signature (tsp-messaging "Messages carry a detached composite
//! author signature"): Ed25519 + ML-DSA-65 by the `author` VID over
//! `"credenza/message/v1\0" ‖ JCS(M)`, encoded as in hybrid-signatures. Ingest verifies it against
//! the author key valid at the message's node time before `decide` runs; the result is the model's
//! `authorSigOk`.

use cz_crypto::accept::accept_composite;
use cz_crypto::composite::{
    CTX, CompositePublicKey, CompositeSigningKey, CryptoError, Primitives, check_rfc10073,
    decode_composite_signature,
};
use cz_model::wire::{MessageBody, Payload, signing_input};
use rand_core::CryptoRng;

/// Why a message could not be signed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignError {
    #[error("message has no JCS form")]
    NonCanonical,
    #[error("signing failed: {0}")]
    Crypto(#[from] CryptoError),
}

/// `JCS(M)`.
///
/// # Errors
///
/// [`SignError::NonCanonical`].
pub fn message_jcs(m: &MessageBody) -> Result<Vec<u8>, SignError> {
    let v = serde_json::to_value(m).map_err(|_| SignError::NonCanonical)?;
    serde_json_canonicalizer::to_vec(&v).map_err(|_| SignError::NonCanonical)
}

/// The detached composite signature of `m` by `key` (multibase `u`).
///
/// # Errors
///
/// [`SignError`] when `m` has no JCS form or a primitive refuses.
// @tg: implements:: [[openspec:tsp-messaging#Messages carry a detached composite author signature]]
pub fn sign<R: CryptoRng + ?Sized>(
    key: &CompositeSigningKey,
    m: &MessageBody,
    rng: &mut R,
) -> Result<String, SignError> {
    let input = signing_input(&message_jcs(m)?);
    Ok(key.sign_rfc10073(&input, CTX, rng)?.encode())
}

/// `authorSigOk` of a decoded payload against `key`.
///
/// # Errors
///
/// [`CryptoError::MalformedSignature`] when the signature does not decode strictly (a stripped
/// half, a non-canonical encoding); the message is then refused with `author-signature`.
pub fn verify(key: &CompositePublicKey, p: &Payload) -> Result<bool, CryptoError> {
    let sig = decode_composite_signature(&p.author_sig)?;
    Ok(
        check_rfc10073(&mut Primitives, key, &p.signing_input(), CTX, &sig)
            .is_ok_and(accept_composite),
    )
}
