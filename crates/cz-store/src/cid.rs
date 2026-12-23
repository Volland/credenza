//! CIDv1 of raw bytes: codec `raw` (0x55), multihash sha2-256 (0x12, 32 bytes), multibase base32
//! lower (prefix `b`, RFC 4648 alphabet, no padding). The only CID shape Credenza stores.

use core::fmt;

use sha2::{Digest as _, Sha256};

const VERSION: u8 = 0x01;
const RAW: u8 = 0x55;
const SHA2_256: u8 = 0x12;
const DIGEST_LEN: u8 = 0x20;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
/// Length of the encoded string: `b` and 58 base32 characters of the 36 binary bytes.
const ENCODED_LEN: usize = 59;

/// A CIDv1 (`raw`, sha2-256), compared and ordered by its digest.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cid {
    digest: [u8; 32],
}

/// A string that is not a CIDv1 `raw` sha2-256 in base32 lower.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a CIDv1 raw sha2-256 base32 string")]
pub struct CidParseError;

impl Cid {
    /// The CID of `bytes`.
    pub fn of(bytes: &[u8]) -> Cid {
        Cid {
            digest: Sha256::digest(bytes).into(),
        }
    }

    /// The sha2-256 digest the CID names.
    pub fn digest(&self) -> &[u8; 32] {
        &self.digest
    }

    /// True when `bytes` hash to this CID.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        Cid::of(bytes) == *self
    }

    /// The binary CID: version, codec, multihash code, digest length, digest.
    pub fn to_bytes(&self) -> [u8; 36] {
        let mut out = [0u8; 36];
        let (head, tail) = out.split_at_mut(4);
        head.copy_from_slice(&[VERSION, RAW, SHA2_256, DIGEST_LEN]);
        tail.copy_from_slice(&self.digest);
        out
    }

    /// Parses the 36-byte binary form ([`Cid::to_bytes`]).
    ///
    /// # Errors
    ///
    /// [`CidParseError`] for any other version, codec, hash or length.
    pub fn from_binary(bytes: &[u8]) -> Result<Cid, CidParseError> {
        let (head, digest) = bytes.split_at_checked(4).ok_or(CidParseError)?;
        if head != [VERSION, RAW, SHA2_256, DIGEST_LEN] {
            return Err(CidParseError);
        }
        Ok(Cid {
            digest: digest.try_into().map_err(|_| CidParseError)?,
        })
    }

    /// Parses the base32-lower string form.
    ///
    /// # Errors
    ///
    /// [`CidParseError`] for any other multibase, version, codec, hash or length.
    pub fn parse(s: &str) -> Result<Cid, CidParseError> {
        let body = s.strip_prefix('b').ok_or(CidParseError)?;
        if s.len() != ENCODED_LEN {
            return Err(CidParseError);
        }
        let mut bytes = Vec::with_capacity(36);
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for c in body.bytes() {
            let v = ALPHABET.iter().position(|&a| a == c).ok_or(CidParseError)?;
            acc = (acc << 5) | u32::try_from(v).map_err(|_| CidParseError)?;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                bytes.push(u8::try_from((acc >> bits) & 0xff).map_err(|_| CidParseError)?);
            }
        }
        // the trailing bits of the last character must be zero (canonical encoding)
        if acc & ((1 << bits) - 1) != 0 {
            return Err(CidParseError);
        }
        Cid::from_binary(&bytes)
    }
}

impl fmt::Display for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut out = String::with_capacity(ENCODED_LEN);
        out.push('b');
        let mut acc: u32 = 0;
        let mut bits: u32 = 0;
        for b in self.to_bytes() {
            acc = (acc << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(char::from(base32((acc >> bits) & 0x1f)));
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(char::from(base32((acc << (5 - bits)) & 0x1f)));
        }
        f.write_str(&out)
    }
}

fn base32(v: u32) -> u8 {
    ALPHABET
        .get(usize::try_from(v).unwrap_or(0))
        .copied()
        .unwrap_or(b'a')
}

impl fmt::Debug for Cid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Cid({self})")
    }
}

impl core::str::FromStr for Cid {
    type Err = CidParseError;
    fn from_str(s: &str) -> Result<Cid, CidParseError> {
        Cid::parse(s)
    }
}
