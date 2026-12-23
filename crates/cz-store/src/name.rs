//! Store names (design D1): the lowercase hex SHA-256 of the owner VID string.

use core::fmt;

use sha2::{Digest as _, Sha256};

/// The name of an owner store: 64 lowercase hex characters, the SHA-256 of the owner VID. Hosts
/// name the owner's graph file and blob directory with it, so names are fixed-length, carry no path
/// separator and reveal nothing about the VID in a directory listing.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StoreName([u8; 32]);

impl StoreName {
    /// The store name of `vid`.
    // @tg: implements:: [[openspec:owner-storage#One store per owner VID]]
    pub fn for_vid(vid: &str) -> StoreName {
        StoreName(Sha256::digest(vid.as_bytes()).into())
    }

    /// The staging name a restore writes to before it renames the result to `self`.
    pub fn staging(&self) -> StoreName {
        let mut h = Sha256::new();
        h.update(b"credenza/restore-staging\0");
        h.update(self.0);
        StoreName(h.finalize().into())
    }

    /// The 64-character lowercase hex form.
    pub fn as_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in self.0 {
            for nibble in [b >> 4, b & 0x0f] {
                s.push(char::from(
                    HEX.get(usize::from(nibble)).copied().unwrap_or(b'0'),
                ));
            }
        }
        s
    }
}

impl fmt::Display for StoreName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.as_hex())
    }
}

impl fmt::Debug for StoreName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StoreName({})", self.as_hex())
    }
}
