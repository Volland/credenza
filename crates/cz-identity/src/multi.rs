//! Multiformats used by did:webvh: base58btc SHA-256 multihashes, Ed25519 and composite
//! Multikeys, and `did:key` verification-method references.

use alloc::string::String;
use alloc::vec::Vec;
use cz_crypto::composite::{CODES, CompositePublicKey, decode_composite_key};
use sha2::{Digest as _, Sha256};

/// Multicodec header of `ed25519-pub` (0xed as an unsigned varint).
const ED25519_PUB_HEADER: [u8; 2] = [0xed, 0x01];
/// Multihash header of a 32-byte SHA2-256 digest.
const SHA256_MULTIHASH_HEADER: [u8; 2] = [0x12, 0x20];

/// `base58btc(multihash(data, sha2-256))`, without a multibase prefix (`Qm…`).
pub fn sha256_multihash(data: &[u8]) -> String {
    let mut mh = Vec::with_capacity(34);
    mh.extend_from_slice(&SHA256_MULTIHASH_HEADER);
    mh.extend_from_slice(&Sha256::digest(data));
    bs58::encode(mh).into_string()
}

/// Whether `s` is a base58btc SHA2-256 multihash, the only hash did:webvh 1.0 permits.
pub fn is_sha256_multihash(s: &str) -> bool {
    match bs58::decode(s).into_vec() {
        Ok(raw) => {
            raw.len() == 34
                && raw.starts_with(&SHA256_MULTIHASH_HEADER)
                && bs58::encode(&raw).into_string() == s
        }
        Err(_) => false,
    }
}

/// The pre-rotation hash of a Multikey: `base58btc(multihash(multikey))` over its UTF-8 bytes.
pub fn key_hash(multikey: &str) -> String {
    sha256_multihash(multikey.as_bytes())
}

/// An Ed25519 Multikey (`z6Mk…`), strictly: multibase `z`, header `0xed01`, 32 bytes, a curve
/// point, and canonical base58.
pub fn ed25519_from_multikey(s: &str) -> Option<ed25519_dalek::VerifyingKey> {
    let body = s.strip_prefix('z')?;
    let raw = bs58::decode(body).into_vec().ok()?;
    if bs58::encode(&raw).into_string() != body {
        return None;
    }
    let key = raw.strip_prefix(&ED25519_PUB_HEADER)?;
    let key: [u8; 32] = key.try_into().ok()?;
    ed25519_dalek::VerifyingKey::from_bytes(&key).ok()
}

/// The Multikey of an Ed25519 public key.
pub fn ed25519_multikey(key: &ed25519_dalek::VerifyingKey) -> String {
    let mut raw = Vec::with_capacity(34);
    raw.extend_from_slice(&ED25519_PUB_HEADER);
    raw.extend_from_slice(key.as_bytes());
    let mut s = String::from("z");
    s.push_str(&bs58::encode(raw).into_string());
    s
}

/// A composite ML-DSA-65 + Ed25519 Multikey (adr:0023), decoded strictly by `cz-crypto`.
pub fn composite_from_multikey(s: &str) -> Option<CompositePublicKey> {
    decode_composite_key(s, &CODES).ok()
}

/// The Multikey of a composite public key.
pub fn composite_multikey(key: &CompositePublicKey) -> String {
    key.encode(&CODES)
}

/// The Multikey of a `did:key:<mk>#<mk>` verification method. Body and fragment must be
/// byte-for-byte equal (spec "Witness DIDs and Reputation"): the body defines the key, and a
/// diverging fragment would let a proof claim one key while signing with another.
pub fn did_key_vm(vm: &str) -> Option<&str> {
    let rest = vm.strip_prefix("did:key:")?;
    let (body, fragment) = rest.split_once('#')?;
    (!body.is_empty() && body == fragment).then_some(body)
}

/// The Multikey of a bare `did:key:<mk>` DID (a witness id).
pub fn did_key_id(id: &str) -> Option<&str> {
    let body = id.strip_prefix("did:key:")?;
    (!body.is_empty() && !body.contains(['#', '/', '?'])).then_some(body)
}

/// Multicodec `mlkem-768-x25519-pub` (0x120e, "ML-KEM 768 with X25519 (X-Wing) public key"),
/// multiformats/multicodec table at commit `78028759`; outside the private-use range, so it may be
/// published (hybrid-signatures "Frozen vectors use pinned codes").
pub const XWING_PUB_CODE: u64 = 0x120e;
/// `uvarint(0x120e)`.
const XWING_PUB_HEADER: [u8; 2] = [0x8e, 0x24];

/// The Multikey of an X-Wing public key: `z` ‖ base58btc(`uvarint(0x120e)` ‖ 1216 bytes).
pub fn xwing_multikey(key: &cz_crypto::seal::SealPublicKey) -> String {
    let mut raw = Vec::with_capacity(2 + cz_crypto::seal::PUBLIC_KEY_LEN);
    raw.extend_from_slice(&XWING_PUB_HEADER);
    raw.extend_from_slice(&key.to_bytes());
    let mut s = String::from("z");
    s.push_str(&bs58::encode(raw).into_string());
    s
}

/// An X-Wing Multikey, strictly: multibase `z`, canonical base58, header `0x120e`, exactly 1216
/// key bytes that decode as an X-Wing public key.
pub fn xwing_from_multikey(s: &str) -> Option<cz_crypto::seal::SealPublicKey> {
    let body = s.strip_prefix('z')?;
    // 1218 bytes are at most 1663 base58 characters; refuse longer input before decoding.
    if body.len() > 1700 {
        return None;
    }
    let raw = bs58::decode(body).into_vec().ok()?;
    if bs58::encode(&raw).into_string() != body {
        return None;
    }
    let key = raw.strip_prefix(&XWING_PUB_HEADER)?;
    if key.len() != cz_crypto::seal::PUBLIC_KEY_LEN {
        return None;
    }
    cz_crypto::seal::SealPublicKey::from_bytes(key).ok()
}

/// Multicodec `mldsa-65-pub` (0x1211), the code the composite key's ML-DSA-65 frame already uses
/// (`cz_crypto::composite::CODES`): the TSP envelope key (adr:0022) as a Multikey of its own.
pub const MLDSA65_PUB_CODE: u64 = 0x1211;
/// `uvarint(0x1211)`.
const MLDSA65_PUB_HEADER: [u8; 2] = [0x91, 0x24];
/// The length of an ML-DSA-65 verifying key.
pub const MLDSA65_PUB_LEN: usize = 1952;

/// The Multikey of an ML-DSA-65 verifying key: `z` ‖ base58btc(`uvarint(0x1211)` ‖ 1952 bytes).
/// `None` when `key` is not 1952 bytes.
pub fn mldsa65_multikey(key: &[u8]) -> Option<String> {
    if key.len() != MLDSA65_PUB_LEN {
        return None;
    }
    let mut raw = Vec::with_capacity(2 + MLDSA65_PUB_LEN);
    raw.extend_from_slice(&MLDSA65_PUB_HEADER);
    raw.extend_from_slice(key);
    let mut s = String::from("z");
    s.push_str(&bs58::encode(raw).into_string());
    Some(s)
}

/// An ML-DSA-65 Multikey, strictly: multibase `z`, canonical base58, header `0x1211` and exactly
/// 1952 key bytes. A composite Multikey (two frames) is not one.
pub fn mldsa65_from_multikey(s: &str) -> Option<Vec<u8>> {
    let body = s.strip_prefix('z')?;
    // 1954 bytes are at most 2668 base58 characters; refuse longer input before decoding.
    if body.len() > 2700 {
        return None;
    }
    let raw = bs58::decode(body).into_vec().ok()?;
    if bs58::encode(&raw).into_string() != body {
        return None;
    }
    let key = raw.strip_prefix(&MLDSA65_PUB_HEADER)?;
    (key.len() == MLDSA65_PUB_LEN).then(|| key.to_vec())
}
