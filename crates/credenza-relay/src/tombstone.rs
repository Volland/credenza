//! Tombstones of deleted owners (relay-host "Offboarded owners leave only a tombstone", design
//! D7).
//!
//! When an owner's grace period ends, [`Relay::sweep_offboarded`](crate::Relay::sweep_offboarded)
//! replaces its registry, routing and count entries in the system file with one tombstone: the
//! `HMAC-SHA-256` of the owner VID under the relay tombstone key, kept in the node keystore, with
//! the offboarding and deletion node times. The file never holds the VID in clear, and without
//! the key no one can tell which VID a tombstone is for.
//!
//! Only the operator reads tombstones ([`Relay::departure`]): no routing, refusal or quota
//! decision does, so a message for an offboarded VID is refused exactly as for a VID never
//! hosted. The tombstone is pseudonymous, not erased; design D7 accepts that against the right
//! to erasure, for operator accountability.

use hmac::{KeyInit as _, Mac as _};
use zeroize::Zeroizing;

use crate::keystore::NodeKeystore;
use crate::{Relay, RelayError};

/// The relay tombstone key: 32 secret bytes.
pub struct TombstoneKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for TombstoneKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TombstoneKey(..)")
    }
}

impl TombstoneKey {
    /// A fresh random key.
    ///
    /// # Errors
    ///
    /// A random-generator failure.
    pub fn generate() -> Result<TombstoneKey, RelayError> {
        let mut k = Zeroizing::new([0u8; 32]);
        getrandom::fill(k.as_mut_slice()).map_err(|e| RelayError::Keys(e.to_string()))?;
        Ok(TombstoneKey(k))
    }

    /// The key with these bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> TombstoneKey {
        TombstoneKey(Zeroizing::new(bytes))
    }

    /// `HMAC-SHA-256(key, owner_vid)` in lowercase hex: the name of `owner_vid`'s tombstone.
    // @tg: implements:: [[openspec:relay-host#Offboarded owners leave only a tombstone]] {note: "the keyed tag"}
    pub fn tag(&self, owner_vid: &str) -> String {
        let Ok(mut mac) = hmac::Hmac::<sha2::Sha256>::new_from_slice(self.0.as_slice()) else {
            // a 32-byte key is always a valid HMAC key
            return String::new();
        };
        mac.update(owner_vid.as_bytes());
        hex(&mac.finalize().into_bytes())
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// A deleted owner's tombstone: its keyed tag and its offboarding and deletion node times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    pub tag: String,
    pub offboarded_at: i64,
    pub deleted_at: i64,
}

impl Relay {
    /// The operator's check of a departure: whether `owner_vid` offboarded from this relay and
    /// was deleted, and when, from its tombstone under `keys`' tombstone key. No message path
    /// calls it.
    ///
    /// # Errors
    ///
    /// Keys that are not this node's, or a system-file failure.
    // @tg: implements:: [[openspec:relay-host#Offboarded owners leave only a tombstone]] {note: "operator check"}
    pub fn departure(
        &self,
        keys: &NodeKeystore,
        owner_vid: &str,
    ) -> Result<Option<Tombstone>, RelayError> {
        self.check_keys(keys)?;
        self.system.tombstone(&keys.tombstone_key().tag(owner_vid))
    }

    /// Refuses a keystore that is not this node's.
    pub(crate) fn check_keys(&self, keys: &NodeKeystore) -> Result<(), RelayError> {
        if keys.node_vid() == self.node_vid {
            Ok(())
        } else {
            Err(RelayError::Keys("the keystore is not this node's".into()))
        }
    }
}
