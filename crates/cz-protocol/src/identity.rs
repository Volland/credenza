//! Protocol identity (protocol-definitions "Protocol identity is URI plus hash", design D1): the
//! multibase base58btc multihash sha2-256 of `JCS(document)` with its `proof` member removed.
//! Re-signing and re-serializing leave it unchanged; a protocol is never resolved by URI alone.

use serde_json::Value;
use sha2::{Digest as _, Sha256};

/// Multihash code of sha2-256 and its digest length.
const SHA2_256: [u8; 2] = [0x12, 0x20];

/// The document without its top-level `proof` member.
pub fn without_proof(doc: &Value) -> Value {
    let mut d = doc.clone();
    if let Value::Object(m) = &mut d {
        m.remove("proof");
    }
    d
}

/// `JCS(document − proof)`: the bytes a protocol hash is taken over.
pub fn canonical_bytes(doc: &Value) -> Option<Vec<u8>> {
    cz_crypto::jcs::canonicalize_value(&without_proof(doc)).ok()
}

/// `z` + base58btc(multihash(sha2-256, bytes)).
pub fn multihash_z(bytes: &[u8]) -> String {
    let mut mh = Vec::with_capacity(34);
    mh.extend_from_slice(&SHA2_256);
    mh.extend_from_slice(&Sha256::digest(bytes));
    let mut s = String::from("z");
    s.push_str(&bs58::encode(mh).into_string());
    s
}

/// The protocol hash of a document: `z…` over `JCS(document − proof)`, or `None` when the
/// document has no canonical form (a number JCS cannot represent).
// @tg: implements:: [[openspec:protocol-definitions#Protocol identity is URI plus hash]]
pub fn protocol_hash(doc: &Value) -> Option<String> {
    canonical_bytes(doc).map(|b| multihash_z(&b))
}

/// A protocol's identity: its URI and hash.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolId {
    pub uri: String,
    pub hash: String,
}
