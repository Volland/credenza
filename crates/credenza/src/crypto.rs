//! Keys as opaque handles (design D1): composite Ed25519 + ML-DSA-65 signing keys and X-Wing seal
//! keys. Seeds are generated inside the facade from the OS generator, held in `SecretBox`, and
//! leave only sealed under a data-encryption key (`wrap`).

use crate::CredenzaError;
use crate::keywrap::{self, KeyEncryptionKey, KeyKind};
use cz_crypto::composite::{self, CODES, CompositeSigningKey};
use cz_crypto::seal::{SealPrivateKey, SealPublicKey};
use rand_core::SeedableRng as _;
use secrecy::{ExposeSecret as _, SecretBox};

/// A CSPRNG for one operation: ChaCha20 seeded from the OS generator.
pub(crate) fn rng() -> Result<chacha20::ChaCha20Rng, CredenzaError> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice())
        .map_err(|e| CredenzaError::InternalError(format!("OS random generator: {e}")))?;
    Ok(chacha20::ChaCha20Rng::from_seed(*seed))
}

pub(crate) fn random<const N: usize>() -> Result<zeroize::Zeroizing<[u8; N]>, CredenzaError> {
    let mut out = zeroize::Zeroizing::new([0u8; N]);
    getrandom::fill(out.as_mut_slice())
        .map_err(|e| CredenzaError::InternalError(format!("OS random generator: {e}")))?;
    Ok(out)
}

/// A composite Ed25519 + ML-DSA-65 signing key (RFC 10073 `id-MLDSA65-Ed25519-SHA512`).
// @tg: implements:: [[openspec:language-bindings#Secret key bytes never cross the boundary]]
pub struct CompositeKey {
    /// Ed25519 seed ‖ ML-DSA-65 seed, kept only to export the key wrapped.
    seeds: SecretBox<[u8; 64]>,
    key: CompositeSigningKey,
}

impl core::fmt::Debug for CompositeKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CompositeKey").finish_non_exhaustive()
    }
}

impl CompositeKey {
    fn from_seeds(seeds: SecretBox<[u8; 64]>) -> Self {
        let s = seeds.expose_secret();
        let (mut ed, mut ml) = ([0u8; 32], [0u8; 32]);
        ed.copy_from_slice(s.get(..32).unwrap_or(&[0; 32]));
        ml.copy_from_slice(s.get(32..).unwrap_or(&[0; 32]));
        let key = CompositeSigningKey::from_seeds(&ed, &ml);
        zeroize::Zeroize::zeroize(&mut ed);
        zeroize::Zeroize::zeroize(&mut ml);
        Self { seeds, key }
    }

    /// A fresh key from the OS generator.
    pub fn generate() -> Result<Self, CredenzaError> {
        let seeds = random::<64>()?;
        Ok(Self::from_seeds(SecretBox::new(Box::new(*seeds))))
    }

    /// The composite public key as a multikey (`z…`, ML-DSA-65 then Ed25519 frames).
    pub fn public_multikey(&self) -> String {
        self.key.public_key().encode(&CODES)
    }

    /// Sign a JSON payload: JCS, RFC 10073 with context `credenza/v1`; multibase `u` signature.
    pub fn sign(&self, payload_json: &str) -> Result<String, CredenzaError> {
        Ok(self.key.sign(payload_json.as_bytes(), &mut rng()?)?)
    }

    /// Sign a message as its author (record-ingest, design D9): RFC 10073 over
    /// `"credenza/message/v1\0" ‖ JCS(message)` with context `credenza/v1`; multibase `u`.
    pub fn sign_message(&self, message_json: &str) -> Result<String, CredenzaError> {
        let m = cz_ingest::signing_input(message_json.as_bytes())
            .map_err(|e| CredenzaError::DecodeError(e.to_string()))?;
        Ok(self
            .key
            .sign_rfc10073(&m, composite::CTX, &mut rng()?)?
            .encode())
    }

    /// The signing key, for proofs the facade builds (grant credentials); never leaves the crate.
    pub(crate) fn signing_key(&self) -> &CompositeSigningKey {
        &self.key
    }

    /// The key sealed for storage; the data-encryption key goes only to `kek.wrap`.
    pub fn export_wrapped(&self, kek: &dyn KeyEncryptionKey) -> Result<Vec<u8>, CredenzaError> {
        keywrap::export(KeyKind::Composite, self.seeds.expose_secret(), kek)
    }

    /// A key from a blob made by [`CompositeKey::export_wrapped`] under the same keystore key.
    pub fn import_wrapped(blob: &[u8], kek: &dyn KeyEncryptionKey) -> Result<Self, CredenzaError> {
        let secret = keywrap::import(KeyKind::Composite, blob, kek)?;
        let mut seeds = Box::new([0u8; 64]);
        if secret.len() != 64 {
            return Err(CredenzaError::KeyUnwrapFailed("wrong key length".into()));
        }
        seeds.copy_from_slice(&secret);
        Ok(Self::from_seeds(SecretBox::new(seeds)))
    }
}

/// Verify a composite signature over a JSON payload under a composite multikey.
pub fn verify_composite(
    public_multikey: &str,
    payload_json: &str,
    signature: &str,
) -> Result<(), CredenzaError> {
    let key = composite::decode_composite_key(public_multikey, &CODES)?;
    Ok(composite::verify(&key, payload_json.as_bytes(), signature)?)
}

/// Inbound proof acceptance (hybrid-signatures): the strength of a proof set, given as the
/// oracle's JSON array of proofs, if it meets `required`.
pub fn accept_inbound(
    required: cz_model::Strength,
    proofs_json: &str,
) -> Result<cz_model::Strength, CredenzaError> {
    let proofs: Vec<cz_model::Proof> = crate::model::from_json(proofs_json)?;
    Ok(cz_crypto::accept::accept_inbound(required, &proofs)?)
}

/// RFC 8785 canonical form of a JSON text (the bindings compare results with it).
pub fn jcs(json: &str) -> Result<String, CredenzaError> {
    let c = cz_crypto::jcs::canonicalize(json.as_bytes())?;
    String::from_utf8(c).map_err(|e| CredenzaError::InternalError(e.to_string()))
}

/// Multibase `u` (base64url, no padding) of bytes, the encoding of X-Wing public keys here.
fn multibase_u(b: &[u8]) -> String {
    use base64ct::Encoding as _;
    format!("u{}", base64ct::Base64UrlUnpadded::encode_string(b))
}

fn decode_multibase_u(s: &str) -> Result<Vec<u8>, CredenzaError> {
    use base64ct::Encoding as _;
    let body = s
        .strip_prefix('u')
        .ok_or_else(|| CredenzaError::DecodeError("expected multibase 'u'".into()))?;
    base64ct::Base64UrlUnpadded::decode_vec(body)
        .map_err(|e| CredenzaError::DecodeError(e.to_string()))
}

/// Seal `plaintext` to an X-Wing public key (multibase `u`), bound to `aad`.
pub fn seal(
    recipient_public: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CredenzaError> {
    let to = SealPublicKey::from_bytes(&decode_multibase_u(recipient_public)?)?;
    Ok(cz_crypto::seal::seal(&to, plaintext, aad, &mut rng()?)?)
}

/// An X-Wing (X25519 + ML-KEM-768) decapsulation key.
pub struct XWingKey {
    seed: SecretBox<[u8; 32]>,
    key: SealPrivateKey,
}

impl core::fmt::Debug for XWingKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("XWingKey").finish_non_exhaustive()
    }
}

impl XWingKey {
    fn from_seed(seed: SecretBox<[u8; 32]>) -> Self {
        let key = SealPrivateKey::from_seed(seed.expose_secret());
        Self { seed, key }
    }

    /// A fresh key from the OS generator.
    pub fn generate() -> Result<Self, CredenzaError> {
        let seed = random::<32>()?;
        Ok(Self::from_seed(SecretBox::new(Box::new(*seed))))
    }

    /// The public key, multibase `u`.
    pub fn public_key(&self) -> String {
        multibase_u(&self.key.public_key().to_bytes())
    }

    /// The public key, for documents the facade builds (owner DIDs).
    pub(crate) fn seal_public(&self) -> SealPublicKey {
        self.key.public_key()
    }

    /// Open a value sealed to this key with the same `aad`.
    pub fn open(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CredenzaError> {
        Ok(cz_crypto::seal::open(&self.key, sealed, aad)?)
    }

    /// The key sealed for storage; the data-encryption key goes only to `kek.wrap`.
    pub fn export_wrapped(&self, kek: &dyn KeyEncryptionKey) -> Result<Vec<u8>, CredenzaError> {
        keywrap::export(KeyKind::XWing, self.seed.expose_secret(), kek)
    }

    /// A key from a blob made by [`XWingKey::export_wrapped`] under the same keystore key.
    pub fn import_wrapped(blob: &[u8], kek: &dyn KeyEncryptionKey) -> Result<Self, CredenzaError> {
        let secret = keywrap::import(KeyKind::XWing, blob, kek)?;
        let mut seed = Box::new([0u8; 32]);
        if secret.len() != 32 {
            return Err(CredenzaError::KeyUnwrapFailed("wrong key length".into()));
        }
        seed.copy_from_slice(&secret);
        Ok(Self::from_seed(SecretBox::new(seed)))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn sign_verify_round_trip() {
        let k = CompositeKey::generate().unwrap();
        let sig = k.sign(r#"{"b":[1,2],"a":"x"}"#).unwrap();
        // The signature is over JCS(payload): key order does not matter.
        verify_composite(&k.public_multikey(), r#"{"a":"x","b":[1,2]}"#, &sig).unwrap();
        let e = verify_composite(&k.public_multikey(), r#"{"a":"y","b":[1,2]}"#, &sig).unwrap_err();
        assert_eq!(e.code(), "SignatureInvalid");
    }

    #[test]
    fn malformed_signature_is_typed() {
        let k = CompositeKey::generate().unwrap();
        let sig = k.sign("{}").unwrap();
        let e = verify_composite(&k.public_multikey(), "{}", &sig[..sig.len() - 4]).unwrap_err();
        assert_eq!(e.code(), "MalformedSignature");
    }

    #[test]
    fn accept_inbound_errors_are_typed() {
        let weak = r#"[{"check":"verified","cls":"classical","suite":"eddsa-rdfc-2022"}]"#;
        assert_eq!(
            accept_inbound(cz_model::Strength::Classical, weak).unwrap(),
            cz_model::Strength::Classical
        );
        assert_eq!(
            accept_inbound(cz_model::Strength::Hybrid, weak)
                .unwrap_err()
                .code(),
            "ProofTooWeak"
        );
        let none = r#"[{"check":"unsupported","cls":"postQuantum","suite":"s"}]"#;
        assert_eq!(
            accept_inbound(cz_model::Strength::Classical, none)
                .unwrap_err()
                .code(),
            "NoVerifiedProof"
        );
    }

    #[test]
    fn seal_open() {
        let k = XWingKey::generate().unwrap();
        let sealed = seal(&k.public_key(), b"aad", b"m").unwrap();
        assert_eq!(k.open(b"aad", &sealed).unwrap(), b"m");
        assert_eq!(k.open(b"x", &sealed).unwrap_err().code(), "OpenFailed");
    }

    #[test]
    fn debug_shows_no_key_material() {
        let k = CompositeKey::generate().unwrap();
        assert_eq!(format!("{k:?}"), "CompositeKey { .. }");
        assert_eq!(
            format!("{:?}", XWingKey::generate().unwrap()),
            "XWingKey { .. }"
        );
    }
}
