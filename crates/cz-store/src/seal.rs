//! Blob encryption (design D2, notes N3): ChaCha20-Poly1305 under the item's 256-bit content key,
//! with the blob's CID string as associated data. A blob file is `nonce (12) ‖ ciphertext ‖ tag`.

use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use zeroize::Zeroizing;

use crate::cid::Cid;
use crate::error::StoreError;

pub(crate) const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// A content key; zeroed on drop.
pub(crate) type ContentKey = Zeroizing<[u8; KEY_LEN]>;

pub(crate) fn encrypt(
    key: &ContentKey,
    nonce: &[u8; NONCE_LEN],
    cid: &Cid,
    plaintext: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let aead = ChaCha20Poly1305::new_from_slice(key.as_slice())
        .map_err(|_| StoreError::Inconsistent("content key length".into()))?;
    let aad = cid.to_string();
    let ct = aead
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| StoreError::Inconsistent("blob encryption failed".into()))?;
    let mut out = Vec::with_capacity(NONCE_LEN + ct.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts a blob file and checks that the plaintext hashes to `cid`; any failure is
/// `BlobCorrupt`, and no bytes are returned.
pub(crate) fn decrypt(key: &ContentKey, cid: &Cid, file: &[u8]) -> Result<Vec<u8>, StoreError> {
    let corrupt = || StoreError::BlobCorrupt { cid: *cid };
    let (nonce, ct) = file.split_at_checked(NONCE_LEN).ok_or_else(corrupt)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| corrupt())?;
    let aead = ChaCha20Poly1305::new_from_slice(key.as_slice()).map_err(|_| corrupt())?;
    let aad = cid.to_string();
    let plain = aead
        .decrypt(
            &Nonce::from(nonce),
            Payload {
                msg: ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| corrupt())?;
    if !cid.matches(&plain) {
        return Err(corrupt());
    }
    Ok(plain)
}

pub(crate) fn key_to_hex(key: &ContentKey) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = Zeroizing::new(String::with_capacity(KEY_LEN * 2));
    for b in key.iter() {
        for nibble in [b >> 4, b & 0x0f] {
            s.push(char::from(
                HEX.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    s
}

pub(crate) fn key_from_slice(b: &[u8]) -> Option<ContentKey> {
    let arr: [u8; KEY_LEN] = b.try_into().ok()?;
    Some(Zeroizing::new(arr))
}

pub(crate) fn key_from_hex(s: &str) -> Option<ContentKey> {
    let bytes = s.as_bytes();
    if bytes.len() != KEY_LEN * 2 {
        return None;
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    for (out, pair) in key.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = nibble(*pair.first()?)?;
        let lo = nibble(*pair.get(1)?)?;
        *out = (hi << 4) | lo;
    }
    Some(key)
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}
