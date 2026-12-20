//! Key persistence (design D1, option "hardware wrap"): the core seals a private key under a fresh
//! per-key data-encryption key with AES-256-GCM-SIV; the host's keystore wraps only that
//! data-encryption key with a non-exportable platform key.
//!
//! Blob: `"CZKW"` ‖ version 1 ‖ kind ‖ u16 BE length ‖ wrapped data-encryption key ‖ 12-byte
//! nonce ‖ ciphertext with tag. The first six bytes are the associated data.

use crate::{CredenzaError, HostError};
use aes_gcm_siv::aead::{Aead as _, Payload};
use aes_gcm_siv::{Aes256GcmSiv, KeyInit as _, Nonce};
use zeroize::Zeroizing;

/// The host's keystore (Keychain/Secure Enclave, Android Keystore, OS keychain). `wrap` protects a
/// data-encryption key with a key that never leaves the keystore; `unwrap` reverses it.
// @tg: implements:: [[openspec:language-bindings#Secret key bytes never cross the boundary]]
pub trait KeyEncryptionKey: Send + Sync {
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, HostError>;
    fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, HostError>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyKind {
    Composite = 1,
    XWing = 2,
}

const MAGIC: &[u8; 4] = b"CZKW";
const VERSION: u8 = 1;

fn header(kind: KeyKind) -> [u8; 6] {
    [MAGIC[0], MAGIC[1], MAGIC[2], MAGIC[3], VERSION, kind as u8]
}

fn unwrap_failed(why: impl Into<String>) -> CredenzaError {
    CredenzaError::KeyUnwrapFailed(why.into())
}

pub(crate) fn export(
    kind: KeyKind,
    secret: &[u8],
    kek: &dyn KeyEncryptionKey,
) -> Result<Vec<u8>, CredenzaError> {
    let dek = crate::crypto::random::<32>()?;
    let nonce = crate::crypto::random::<12>()?;
    let head = header(kind);
    let cipher = Aes256GcmSiv::new_from_slice(dek.as_slice())
        .map_err(|e| CredenzaError::InternalError(e.to_string()))?;
    let ct = cipher
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: secret,
                aad: &head,
            },
        )
        .map_err(|e| CredenzaError::InternalError(e.to_string()))?;
    let wrapped = kek
        .wrap(dek.as_slice())
        .map_err(|e| CredenzaError::InternalError(format!("keystore wrap failed: {}", e.0)))?;
    let len = u16::try_from(wrapped.len())
        .map_err(|_| CredenzaError::InternalError("wrapped key longer than 65535 bytes".into()))?;
    let mut out = Vec::with_capacity(head.len() + 2 + wrapped.len() + 12 + ct.len());
    out.extend_from_slice(&head);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&wrapped);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&ct);
    Ok(out)
}

pub(crate) fn import(
    kind: KeyKind,
    blob: &[u8],
    kek: &dyn KeyEncryptionKey,
) -> Result<Zeroizing<Vec<u8>>, CredenzaError> {
    let head = header(kind);
    let rest = blob
        .strip_prefix(head.as_slice())
        .ok_or_else(|| unwrap_failed("not a wrapped key of this kind"))?;
    let (len, rest) = rest
        .split_at_checked(2)
        .ok_or_else(|| unwrap_failed("truncated"))?;
    let len = usize::from(u16::from_be_bytes([
        len.first().copied().unwrap_or(0),
        len.get(1).copied().unwrap_or(0),
    ]));
    let (wrapped, rest) = rest
        .split_at_checked(len)
        .ok_or_else(|| unwrap_failed("truncated"))?;
    let (nonce, ct) = rest
        .split_at_checked(12)
        .ok_or_else(|| unwrap_failed("truncated"))?;
    let dek = Zeroizing::new(
        kek.unwrap(wrapped)
            .map_err(|e| unwrap_failed(format!("keystore unwrap failed: {}", e.0)))?,
    );
    let cipher = Aes256GcmSiv::new_from_slice(dek.as_slice())
        .map_err(|_| unwrap_failed("keystore returned a key of the wrong length"))?;
    let nonce = Nonce::try_from(nonce).map_err(|_| unwrap_failed("bad nonce"))?;
    let secret = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ct,
                aad: &head,
            },
        )
        .map_err(|_| unwrap_failed("wrong keystore key or modified blob"))?;
    Ok(Zeroizing::new(secret))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use crate::CompositeKey;

    // The handles' secret fields zeroize on drop.
    static_assertions::assert_impl_all!(secrecy::SecretBox<[u8; 64]>: zeroize::ZeroizeOnDrop);
    static_assertions::assert_impl_all!(secrecy::SecretBox<[u8; 32]>: zeroize::ZeroizeOnDrop);
    static_assertions::assert_impl_all!(zeroize::Zeroizing<Vec<u8>>: zeroize::ZeroizeOnDrop);

    /// XOR with a one-byte platform key plus a check byte: enough to tell keystores apart.
    struct Keystore(u8);

    impl KeyEncryptionKey for Keystore {
        fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, HostError> {
            let mut w: Vec<u8> = dek.iter().map(|b| b ^ self.0).collect();
            w.push(self.0);
            Ok(w)
        }
        fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, HostError> {
            match wrapped.split_last() {
                Some((&k, body)) if k == self.0 => Ok(body.iter().map(|b| b ^ self.0).collect()),
                _ => Err(HostError("not wrapped by this keystore".into())),
            }
        }
    }

    #[test]
    fn wrapped_round_trip() {
        let k = CompositeKey::generate().unwrap();
        let public = k.public_multikey();
        let blob = k.export_wrapped(&Keystore(0x5a)).unwrap();
        drop(k);
        let k = CompositeKey::import_wrapped(&blob, &Keystore(0x5a)).unwrap();
        assert_eq!(k.public_multikey(), public);
        let sig = k.sign("{}").unwrap();
        crate::verify_composite(&public, "{}", &sig).unwrap();
        // The host sees only the header, the wrapped data-encryption key and ciphertext.
        assert!(blob.starts_with(b"CZKW\x01\x01"));
    }

    #[test]
    fn wrong_kek_fails() {
        let blob = CompositeKey::generate()
            .unwrap()
            .export_wrapped(&Keystore(1))
            .unwrap();
        let e = CompositeKey::import_wrapped(&blob, &Keystore(2)).unwrap_err();
        assert_eq!(e.code(), "KeyUnwrapFailed");
        let mut bad = blob.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            CompositeKey::import_wrapped(&bad, &Keystore(1))
                .unwrap_err()
                .code(),
            "KeyUnwrapFailed"
        );
        assert_eq!(
            CompositeKey::import_wrapped(&blob[..10], &Keystore(1))
                .unwrap_err()
                .code(),
            "KeyUnwrapFailed"
        );
    }
}
