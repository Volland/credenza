//! `did:peer:2` identifiers (design D1, D18): agents and pairwise relationships. The core
//! generates them with fresh composite and X-Wing keys, whose private parts never leave the
//! returned [`PeerKeys`] (no byte export, `Debug` without key material), and resolves them from
//! the identifier alone, without any network.
//!
//! Elements follow numalgo 2: `V` (authentication) and `A` (assertion) keys sign, `E` keys agree,
//! keys are numbered `#key-1`, `#key-2`, … in order, and `S` services are decoded (base64url JSON,
//! `t`/`s` abbreviations) and listed as `#service`, `#service-1`, …. A Credenza pairwise VID that
//! speaks TSP is `did:peer:2.V<composite>.E<X-Wing>.V<ML-DSA-65>.S<TSPTransport>` ([`peer_did_tsp`],
//! notes N8): `#key-1` signs as author, `#key-2` is the SDK's sealing key and `#key-3` its
//! envelope key.

use crate::IdentityError;
use crate::multi;
use alloc::string::String;
use alloc::vec::Vec;
use base64ct::{Base64UrlUnpadded, Encoding as _};
use core::fmt;
use cz_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use cz_crypto::seal::{SealPrivateKey, SealPublicKey};
use rand_core::CryptoRng;
use serde_json::{Value, json};

/// The longest `did:peer:2` accepted (a composite and an X-Wing key are ~4.4 KB).
pub const MAX_PEER_DID_BYTES: usize = 64 * 1024;

fn bad(reason: &'static str) -> IdentityError {
    IdentityError::DidInvalid { reason }
}

/// The `did:peer:2` of a composite signing key and an X-Wing key-agreement key:
/// `did:peer:2.V<composite multikey>.E<X-Wing multikey>`.
pub fn peer_did(signing: &CompositePublicKey, agreement: &SealPublicKey) -> String {
    let mut s = String::from("did:peer:2.V");
    s.push_str(&multi::composite_multikey(signing));
    s.push_str(".E");
    s.push_str(&multi::xwing_multikey(agreement));
    s
}

/// The `did:peer:2` of a TSP party: the composite author key, the SDK's X-Wing sealing key and
/// ML-DSA-65 envelope key, and a `TSPTransport` service at `endpoint`. `None` when
/// `envelope_key` is not 1952 bytes.
pub fn peer_did_tsp(
    signing: &CompositePublicKey,
    agreement: &SealPublicKey,
    envelope_key: &[u8],
    endpoint: &str,
) -> Option<String> {
    let mut s = peer_did(signing, agreement);
    s.push_str(".V");
    s.push_str(&multi::mldsa65_multikey(envelope_key)?);
    let service = json!({"t": crate::TSP_TRANSPORT, "s": endpoint});
    s.push_str(".S");
    s.push_str(&Base64UrlUnpadded::encode_string(
        &serde_json::to_vec(&service).ok()?,
    ));
    Some(s)
}

/// A numalgo 2 service element: base64url (unpadded) JSON with the abbreviations `t` (type),
/// `s` (serviceEndpoint), `r` (routingKeys), `a` (accept) and `dm` (DIDCommMessaging).
fn peer_service(did: &str, value: &str, index: usize) -> Result<Value, IdentityError> {
    let raw = Base64UrlUnpadded::decode_vec(value)
        .map_err(|_| bad("did:peer:2 service is not base64url"))?;
    let v: Value =
        serde_json::from_slice(&raw).map_err(|_| bad("did:peer:2 service is not JSON"))?;
    let obj = v
        .as_object()
        .ok_or(bad("did:peer:2 service is not an object"))?;
    let mut out = serde_json::Map::new();
    for (k, val) in obj {
        let key = match k.as_str() {
            "t" => "type",
            "s" => "serviceEndpoint",
            "r" => "routingKeys",
            "a" => "accept",
            other => other,
        };
        let val = match (key, val) {
            ("type", Value::String(t)) if t == "dm" => {
                Value::String(String::from("DIDCommMessaging"))
            }
            _ => val.clone(),
        };
        out.insert(String::from(key), val);
    }
    if !out.get("type").is_some_and(Value::is_string) || !out.contains_key("serviceEndpoint") {
        return Err(bad("did:peer:2 service without a type and an endpoint"));
    }
    if !out.contains_key("id") {
        let id = if index == 0 {
            alloc::format!("{did}#service")
        } else {
            alloc::format!("{did}#service-{index}")
        };
        out.insert(String::from("id"), Value::String(id));
    }
    Ok(Value::Object(out))
}

fn is_base64url(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The DID document of a `did:peer:2`, resolved from the identifier: every key under
/// `verificationMethod` as a `Multikey`, `V` and `A` keys (Ed25519 or composite) under
/// `authentication` and `assertionMethod`, `E` keys under `keyAgreement`. A malformed identifier
/// is `DidInvalid`.
// @tg: implements:: [[openspec:identity-resolution#Pairwise identifiers come from the handshake]] {note: "resolved without network"}
pub fn peer_document(did: &str) -> Result<Value, IdentityError> {
    if did.len() > MAX_PEER_DID_BYTES {
        return Err(IdentityError::DocumentTooLarge);
    }
    let rest = did
        .strip_prefix("did:peer:2")
        .ok_or(bad("not did:peer:2"))?;
    let body = rest
        .strip_prefix('.')
        .ok_or(bad("did:peer:2 element without '.'"))?;
    let mut vms = Vec::new();
    let mut signing = Vec::new();
    let mut agreement = Vec::new();
    let mut services = Vec::new();
    let mut envelope = Vec::new();
    let mut n = 0usize;
    for el in body.split('.') {
        let mut chars = el.chars();
        let purpose = chars.next().ok_or(bad("empty did:peer:2 element"))?;
        let value = chars.as_str();
        match purpose {
            'A' | 'V' | 'E' | 'I' | 'D' => {
                if !value.starts_with('z') || value.len() < 2 {
                    return Err(bad("did:peer:2 key is not multibase base58btc"));
                }
                n += 1;
                let id = alloc::format!("{did}#key-{n}");
                match purpose {
                    'A' | 'V' => {
                        if multi::ed25519_from_multikey(value).is_some()
                            || multi::composite_from_multikey(value).is_some()
                        {
                            signing.push(Value::String(id.clone()));
                        } else if purpose == 'V' && multi::mldsa65_from_multikey(value).is_some() {
                            // A TSP envelope key (notes N8): it authenticates envelopes and never
                            // signs a Credenza message or credential.
                            envelope.push(Value::String(id.clone()));
                        } else {
                            return Err(bad(
                                "did:peer:2 signing key is not Ed25519, composite or ML-DSA-65",
                            ));
                        }
                    }
                    'E' => agreement.push(Value::String(id.clone())),
                    _ => {}
                }
                vms.push(json!({
                    "id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": value,
                }));
            }
            'S' => {
                if value.is_empty() || !is_base64url(value) {
                    return Err(bad("did:peer:2 service is not base64url"));
                }
                services.push(peer_service(did, value, services.len())?);
            }
            _ => return Err(bad("did:peer:2 element with an unknown purpose")),
        }
    }
    if signing.is_empty() {
        return Err(bad("did:peer:2 without a signing key"));
    }
    let mut doc = json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": vms,
        "authentication": signing.iter().chain(&envelope).cloned().collect::<Vec<_>>(),
        "assertionMethod": signing,
        "keyAgreement": agreement,
    });
    if !services.is_empty()
        && let Some(obj) = doc.as_object_mut()
    {
        obj.insert(String::from("service"), Value::Array(services));
    }
    Ok(doc)
}

/// The private keys of a generated `did:peer:2`: a composite signing key and an X-Wing
/// decapsulation key. Both zeroize on drop; neither can be exported as bytes, and `Debug` shows
/// only the DID's public keys. They go into the keystore of the core that generated them.
pub struct PeerKeys {
    signing: CompositeSigningKey,
    agreement: SealPrivateKey,
}

impl fmt::Debug for PeerKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerKeys")
            .field("signing", &self.signing.public_key())
            .finish_non_exhaustive()
    }
}

impl PeerKeys {
    /// The composite key that signs as `#key-1`.
    pub fn signing(&self) -> &CompositeSigningKey {
        &self.signing
    }

    /// The X-Wing key that opens what is sealed to `#key-2`.
    pub fn agreement(&self) -> &SealPrivateKey {
        &self.agreement
    }
}

/// A `did:peer:2` generated by the core for an agent or one pairwise relationship (identity
/// resolution "Pairwise identifiers come from the handshake"). The TSP handshake calls
/// [`PeerDid::generate`] when the owner forms a relationship; the caller stores the DID under
/// `credenza:dids` on first use and keeps [`PeerKeys`] in its keystore.
#[derive(Debug)]
pub struct PeerDid {
    did: String,
    keys: PeerKeys,
}

impl PeerDid {
    /// A fresh identifier: a new composite key and a new X-Wing key from `rng`.
    // @tg: implements:: [[openspec:identity-resolution#Pairwise identifiers come from the handshake]]
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let signing = CompositeSigningKey::generate(rng);
        let agreement = SealPrivateKey::generate(rng);
        Self::from_keys(signing, agreement)
    }

    /// The identifier of keys the keystore already holds.
    pub fn from_keys(signing: CompositeSigningKey, agreement: SealPrivateKey) -> Self {
        let did = peer_did(&signing.public_key(), &agreement.public_key());
        Self {
            did,
            keys: PeerKeys { signing, agreement },
        }
    }

    /// The DID string.
    pub fn did(&self) -> &str {
        &self.did
    }

    /// The private keys, for the keystore.
    pub fn keys(&self) -> &PeerKeys {
        &self.keys
    }

    /// Hand the private keys to the keystore.
    pub fn into_keys(self) -> PeerKeys {
        self.keys
    }

    /// The DID document, resolved locally.
    pub fn document(&self) -> Result<Value, IdentityError> {
        peer_document(&self.did)
    }
}
