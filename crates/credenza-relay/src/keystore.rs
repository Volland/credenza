//! The relay keystore (relay-host "The relay never holds owner keys", design D1, "Rust shape"):
//! node VID keys only.
//!
//! The keystore is made for one node VID and holds exactly that VID's keys: its composite author
//! key (`#key-1`), and its TSP party (ML-DSA-65 envelope key and X-Wing sealing key, inside the
//! SDK's secure area). There is no constructor that takes key material, and no owner-key type in
//! this crate or its dependencies: an owner's key can neither be offered to the relay nor stored by
//! it, and no code path here opens an owner-custody inner message (it is held as opaque bytes).

use cz_crypto::composite::CompositeSigningKey;
use cz_tsp::keys::Party;
use rand_core::SeedableRng as _;
use serde_json::Value;

use crate::RelayError;

/// What a listed key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPurpose {
    /// The composite author key, `#key-1`.
    Author,
    /// The X-Wing sealing key (`keyAgreement`).
    Seal,
    /// The ML-DSA-65 envelope key.
    Envelope,
}

/// A key pair in the keystore, by its public half (multibase, as the DID document publishes it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyEntry {
    pub purpose: KeyPurpose,
    pub public_multibase: String,
}

/// The node's keys.
pub struct NodeKeystore {
    author: CompositeSigningKey,
    party: Party,
    tombstone: crate::tombstone::TombstoneKey,
}

impl std::fmt::Debug for NodeKeystore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeKeystore")
            .field("node", &self.party.vid())
            .finish_non_exhaustive()
    }
}

fn key_error(e: impl std::fmt::Display) -> RelayError {
    RelayError::Keys(e.to_string())
}

fn rng() -> Result<chacha20::ChaCha20Rng, RelayError> {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(seed.as_mut_slice()).map_err(key_error)?;
    Ok(chacha20::ChaCha20Rng::from_seed(*seed))
}

impl NodeKeystore {
    /// Fresh keys for node VID `node_vid` (a `did:web` or `did:webvh`) reached at `endpoint`.
    ///
    /// # Errors
    ///
    /// An endpoint that is not a URL, or a failure to make a key.
    pub fn generate(node_vid: &str, endpoint: &str) -> Result<NodeKeystore, RelayError> {
        let url = url::Url::parse(endpoint).map_err(key_error)?;
        let author = CompositeSigningKey::generate(&mut rng()?);
        let party = Party::generate(node_vid, url);
        if !party.public().post_quantum() {
            return Err(key_error("node keys are not the post-quantum suites"));
        }
        Ok(NodeKeystore {
            author,
            party,
            tombstone: crate::tombstone::TombstoneKey::generate()?,
        })
    }

    pub fn node_vid(&self) -> &str {
        self.party.vid()
    }

    /// The node's TSP party: seals, opens and signs the node's own envelopes.
    pub fn party(&self) -> &Party {
        &self.party
    }

    /// The node's DID document, publishing every key in the keystore.
    ///
    /// # Errors
    ///
    /// A failure to build the document.
    pub fn document(&self) -> Result<Value, RelayError> {
        self.party
            .document(&self.author.public_key())
            .map_err(key_error)
    }

    /// The relay tombstone key (design D7): symmetric, so it has no public half and is not
    /// listed by [`NodeKeystore::list`].
    pub fn tombstone_key(&self) -> &crate::tombstone::TombstoneKey {
        &self.tombstone
    }

    /// The public half of the node's composite author key (`#key-1`).
    pub fn author_public(&self) -> cz_crypto::composite::CompositePublicKey {
        self.author.public_key()
    }

    /// Signs the JSON `payload_json` (canonicalized first) with the node's composite author key.
    ///
    /// # Errors
    ///
    /// A payload that is not JSON, or a random-generator failure.
    pub fn sign(&self, payload_json: &[u8]) -> Result<String, RelayError> {
        self.author
            .sign(payload_json, &mut rng()?)
            .map_err(key_error)
    }

    /// Every key pair in the keystore, by its public half.
    // @tg: implements:: [[openspec:relay-host#The relay never holds owner keys]]
    pub fn list(&self) -> Vec<KeyEntry> {
        let keys = self.party.public();
        let mut out = vec![KeyEntry {
            purpose: KeyPurpose::Author,
            public_multibase: cz_identity::composite_multikey(&self.author.public_key()),
        }];
        if let Ok(seal) = cz_crypto::seal::SealPublicKey::from_bytes(&keys.encryption_key) {
            out.push(KeyEntry {
                purpose: KeyPurpose::Seal,
                public_multibase: cz_identity::xwing_multikey(&seal),
            });
        }
        if let Some(mk) = cz_identity::mldsa65_multikey(&keys.verifying_key) {
            out.push(KeyEntry {
                purpose: KeyPurpose::Envelope,
                public_multibase: mk,
            });
        }
        out
    }
}
