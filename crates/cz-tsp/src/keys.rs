//! VIDs as TSP sees them: the private VIDs this host holds ([`Party`]), the public TSP keys of
//! the others ([`TspKeys`]), and the resolver seam identity resolution fills ([`Resolver`]).
//!
//! `cz-tsp` never fetches a DID document itself. [`crate::resolve::DidResolver`] implements
//! [`Resolver`] over `cz-resolve`: it returns, for a VID at a node time, the envelope keys from the
//! DID document valid then and, for an owner, the `CredenzaTSPRoute` intermediaries in order
//! (design D7). Tests use [`StaticResolver`].
//!
//! The SDK holds a party's envelope keys in its own secure area (adr:0022), apart from the
//! composite author key `cz-crypto` keeps (adr:0014). A document publishes both
//! ([`Party::document`], notes N8): `#key-1` the composite author key, `#key-2` the SDK's X-Wing
//! sealing key, `#key-3` its ML-DSA-65 envelope key and a `TSPTransport` endpoint.

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use cz_crypto::composite::{CompositePublicKey, CompositeSigningKey};
use cz_crypto::seal::SealPublicKey;
use cz_model::Time;
use rand_core::CryptoRng;
use serde_json::Value;
use tsp_sdk::definitions::{
    PublicKeyData, PublicVerificationKeyData, VerifiedVid as _, VidEncryptionKeyType,
    VidSignatureKeyType,
};
use tsp_sdk::{KeyType, OwnedVid, SecureArea as _, SoftwareSecureArea, Vid};
use url::Url;

/// The length of an ML-DSA-65 verifying key.
pub const ML_DSA_65_PUBLIC_LEN: usize = 1952;
/// The length of an X-Wing (MLKEM768-X25519) public key.
pub const X_WING_PUBLIC_LEN: usize = 1216;

/// The signature suite of an envelope (tsp-messaging "Sealing follows custody").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureSuite {
    /// ML-DSA-65, the only suite Credenza accepts (adr:0022).
    MlDsa65,
    /// Ed25519 alone: classical, refused with `signature-suite`.
    Ed25519,
}

/// The sealing suite of an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SealSuite {
    /// HPKE-Base with the X-Wing KEM (MLKEM768-X25519, `0x647a`), the only suite Credenza accepts.
    XWing,
    /// HPKE-Base or the sealed box with X25519 alone: classical, refused with `seal-suite`.
    X25519,
}

impl From<VidSignatureKeyType> for SignatureSuite {
    fn from(t: VidSignatureKeyType) -> Self {
        match t {
            VidSignatureKeyType::MlDsa65 => SignatureSuite::MlDsa65,
            VidSignatureKeyType::Ed25519 => SignatureSuite::Ed25519,
        }
    }
}

impl From<SignatureSuite> for VidSignatureKeyType {
    fn from(s: SignatureSuite) -> Self {
        match s {
            SignatureSuite::MlDsa65 => VidSignatureKeyType::MlDsa65,
            SignatureSuite::Ed25519 => VidSignatureKeyType::Ed25519,
        }
    }
}

impl From<VidEncryptionKeyType> for SealSuite {
    fn from(t: VidEncryptionKeyType) -> Self {
        match t {
            VidEncryptionKeyType::MlKem768X25519 => SealSuite::XWing,
            VidEncryptionKeyType::X25519 => SealSuite::X25519,
        }
    }
}

impl From<SealSuite> for VidEncryptionKeyType {
    fn from(s: SealSuite) -> Self {
        match s {
            SealSuite::XWing => VidEncryptionKeyType::MlKem768X25519,
            SealSuite::X25519 => VidEncryptionKeyType::X25519,
        }
    }
}

/// The public TSP keys of a VID: what its DID document publishes for envelopes. The envelope
/// keys are separate from the composite author key, which signs the inner message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TspKeys {
    pub vid: String,
    /// The TSP endpoint (`tcp`, `tls`, `quic`, `http` or `https`).
    pub endpoint: Url,
    pub signature: SignatureSuite,
    /// The envelope verifying key (ML-DSA-65: 1952 bytes).
    pub verifying_key: Vec<u8>,
    pub seal: SealSuite,
    /// The sealing public key (X-Wing: 1216 bytes).
    pub encryption_key: Vec<u8>,
}

impl TspKeys {
    /// The SDK's verified VID for these keys.
    pub fn to_sdk(&self) -> Vid {
        Vid::new(
            self.vid.clone(),
            self.endpoint.clone(),
            self.signature.into(),
            PublicVerificationKeyData::from(self.verifying_key.clone()),
            self.seal.into(),
            PublicKeyData::from(self.encryption_key.clone()),
        )
    }

    /// Whether both suites are the post-quantum ones and the keys have their lengths.
    pub fn post_quantum(&self) -> bool {
        self.signature == SignatureSuite::MlDsa65
            && self.seal == SealSuite::XWing
            && self.verifying_key.len() == ML_DSA_65_PUBLIC_LEN
            && self.encryption_key.len() == X_WING_PUBLIC_LEN
    }
}

/// A private VID this host holds: envelope signing and opening keys, inside the SDK's software
/// secure area (keys never leave it).
#[derive(Clone)]
pub struct Party {
    owned: OwnedVid,
}

impl std::fmt::Debug for Party {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Party").field("vid", &self.vid()).finish()
    }
}

impl Party {
    /// A fresh post-quantum VID (ML-DSA-65 signing key, X-Wing sealing key) named `vid`, reached
    /// at `endpoint`.
    pub fn generate(vid: &str, endpoint: Url) -> Party {
        Party::generate_with(vid, endpoint, SignatureSuite::MlDsa65, SealSuite::XWing)
    }

    /// A fresh VID with explicit suites. Classical suites exist only to build the refusal
    /// fixtures of `signature-suite` and `seal-suite`.
    pub fn generate_with(
        vid: &str,
        endpoint: Url,
        signature: SignatureSuite,
        seal: SealSuite,
    ) -> Party {
        Party {
            owned: OwnedVid::bind_with_key_types(vid, endpoint, signature.into(), seal.into()),
        }
    }

    /// The same identifier with another set of fresh keys (a key rotation, or a sender whose
    /// view of a VID's keys is stale).
    pub fn rekeyed(&self, signature: SignatureSuite, seal: SealSuite) -> Party {
        Party::generate_with(self.vid(), self.endpoint().clone(), signature, seal)
    }

    pub fn vid(&self) -> &str {
        self.owned.identifier()
    }

    pub fn endpoint(&self) -> &Url {
        self.owned.endpoint()
    }

    /// The public keys, as the VID's DID document publishes them.
    pub fn public(&self) -> TspKeys {
        TspKeys {
            vid: self.vid().to_string(),
            endpoint: self.endpoint().clone(),
            signature: self.owned.signature_key_type().into(),
            verifying_key: self.owned.verifying_key().as_ref().to_vec(),
            seal: self.owned.encryption_key_type().into(),
            encryption_key: self.owned.encryption_key().as_ref().to_vec(),
        }
    }

    pub(crate) fn owned(&self) -> &OwnedVid {
        &self.owned
    }

    /// A fresh post-quantum party named by a `did:peer:2` (identity-resolution "Pairwise
    /// identifiers come from the handshake"): the SDK makes the ML-DSA-65 envelope key and the
    /// X-Wing sealing key in its secure area, and the identifier is
    /// `did:peer:2.V<author>.E<X-Wing>.V<ML-DSA-65>.S<TSPTransport endpoint>`. The private keys
    /// stay in the area; only public halves leave it.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the area fails to make a key or the SDK's X-Wing key is not one
    /// `cz-crypto` reads.
    pub fn generate_peer(author: &CompositePublicKey, endpoint: Url) -> Result<Party, KeyError> {
        let area = Arc::new(SoftwareSecureArea::new());
        let sig = area
            .create_key(KeyType::MlDsa65)
            .map_err(|e| KeyError(e.to_string()))?;
        let enc = area
            .create_key(KeyType::MlKem768X25519)
            .map_err(|e| KeyError(e.to_string()))?;
        let seal = SealPublicKey::from_bytes(&enc.public)
            .map_err(|e| KeyError(format!("SDK X-Wing key: {e}")))?;
        let did = cz_identity::peer_did_tsp(author, &seal, &sig.public, endpoint.as_str())
            .ok_or_else(|| KeyError("SDK ML-DSA-65 key is not 1952 bytes".into()))?;
        let vid = Vid::new(
            did,
            endpoint,
            VidSignatureKeyType::MlDsa65,
            PublicVerificationKeyData::from(sig.public),
            VidEncryptionKeyType::MlKem768X25519,
            PublicKeyData::from(enc.public),
        );
        let owned = OwnedVid::in_area(vid, area).map_err(|e| KeyError(e.to_string()))?;
        Ok(Party { owned })
    }

    /// A fresh `did:peer:4` with the post-quantum suites, for a nested relationship (TSP nested
    /// mode): TSP introduces such a VID by its long form and both sides name it by its short form,
    /// which is this party's VID. The owner's core makes one to nest its own relationship with a
    /// peer over the peer's relationship with the node VID (m2-relay-relationships design D9).
    pub fn generate_nested(endpoint: Url) -> Party {
        Party {
            owned: OwnedVid::new_did_peer_with_key_types(
                endpoint,
                VidSignatureKeyType::MlDsa65,
                VidEncryptionKeyType::MlKem768X25519,
            ),
        }
    }

    /// The DID document this party publishes, with `author` as its composite `#key-1`: for a
    /// `did:peer:2`, the document resolved from the identifier; otherwise the hybrid methods
    /// with the envelope key and the `TSPTransport` endpoint added (notes N8), for a `did:web`
    /// `did.json` or a `did:webvh` log entry's state.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the party's keys are not the post-quantum suites, or a `did:peer:2`
    /// identifier does not resolve.
    pub fn document(&self, author: &CompositePublicKey) -> Result<Value, KeyError> {
        let keys = self.public();
        if !keys.post_quantum() {
            return Err(KeyError(
                "a document publishes post-quantum keys only".into(),
            ));
        }
        if self.vid().starts_with("did:peer:2") {
            return cz_identity::peer_document(self.vid()).map_err(|e| KeyError(e.to_string()));
        }
        let seal = SealPublicKey::from_bytes(&keys.encryption_key)
            .map_err(|e| KeyError(format!("SDK X-Wing key: {e}")))?;
        let mut doc = cz_identity::hybrid_document(self.vid(), author, &seal);
        cz_identity::with_tsp(&mut doc, &keys.verifying_key, self.endpoint().as_str())
            .map_err(|e| KeyError(e.to_string()))?;
        Ok(doc)
    }
}

/// Why a party's keys could not be made or published.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("TSP keys: {0}")]
pub struct KeyError(pub String);

/// A pairwise party the core generates when the owner forms a relationship (identity resolution
/// "Pairwise identifiers come from the handshake"): a fresh composite author key in `cz-crypto`
/// and fresh envelope keys in the SDK's area, under one `did:peer:2`. No private key byte leaves
/// either; `Debug` shows only the identifier.
pub struct Pairwise {
    party: Party,
    author: CompositeSigningKey,
}

impl std::fmt::Debug for Pairwise {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pairwise")
            .field("vid", &self.party.vid())
            .finish_non_exhaustive()
    }
}

impl Pairwise {
    /// A fresh pairwise identifier reached at `endpoint` (the owner's relay endpoint).
    ///
    /// # Errors
    ///
    /// [`KeyError`], from [`Party::generate_peer`].
    // @tg: implements:: [[openspec:identity-resolution#Pairwise identifiers come from the handshake]] {note: "TSP party with SDK envelope keys (notes N8)"}
    pub fn generate<R: CryptoRng + ?Sized>(rng: &mut R, endpoint: Url) -> Result<Self, KeyError> {
        let author = CompositeSigningKey::generate(rng);
        let party = Party::generate_peer(&author.public_key(), endpoint)?;
        Ok(Pairwise { party, author })
    }

    pub fn vid(&self) -> &str {
        self.party.vid()
    }

    /// The TSP party: seals, opens and signs envelopes.
    pub fn party(&self) -> &Party {
        &self.party
    }

    /// The composite key that signs inner messages as `#key-1`.
    pub fn author(&self) -> &CompositeSigningKey {
        &self.author
    }

    /// The DID document, resolved from the identifier.
    ///
    /// # Errors
    ///
    /// [`KeyError`] when the identifier does not resolve.
    pub fn document(&self) -> Result<Value, KeyError> {
        self.party.document(&self.author.public_key())
    }
}

/// What identity resolution returns for a VID at a node time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVid {
    pub keys: TspKeys,
    /// The `CredenzaTSPRoute` intermediaries of an owner's DID document, in order; the last one
    /// is the owner's node (its relay). Empty for VIDs that publish no route.
    pub route: Vec<String>,
}

impl ResolvedVid {
    /// The TSP keys and route a DID document publishes: its ML-DSA-65 envelope key, its X-Wing
    /// `keyAgreement` key, its `TSPTransport` endpoint and its `CredenzaTSPRoute` (notes N8).
    ///
    /// # Errors
    ///
    /// [`ResolveFailure`] when the document has no TSP methods, no `id`, or an endpoint that is
    /// not a URL.
    pub fn from_document(document: &Value) -> Result<ResolvedVid, ResolveFailure> {
        let vid = document
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let fail = |reason: String| ResolveFailure {
            vid: vid.clone(),
            reason,
        };
        let m = cz_identity::tsp_methods(document).map_err(|e| fail(e.to_string()))?;
        let endpoint = Url::parse(&m.endpoint).map_err(|e| fail(format!("TSP endpoint: {e}")))?;
        Ok(ResolvedVid {
            keys: TspKeys {
                vid: vid.clone(),
                endpoint,
                signature: SignatureSuite::MlDsa65,
                verifying_key: m.envelope_key,
                seal: SealSuite::XWing,
                encryption_key: m.seal_key.to_bytes(),
            },
            route: cz_identity::route_of(document).unwrap_or_default(),
        })
    }
}

/// Why a VID could not be resolved (the identity-resolution side's `IdentityError`, as text).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{vid}: {reason}")]
pub struct ResolveFailure {
    pub vid: String,
    pub reason: String,
}

/// The seam to identity resolution (m2-tsp-identity group 2): the TSP keys and route of `vid`
/// from the DID document version valid at node time `at`. `refresh` asks for a fresh resolution
/// past any cache (after a relay answered that it no longer hosts an owner).
pub trait Resolver {
    /// # Errors
    ///
    /// [`ResolveFailure`] when the VID cannot be resolved at `at`.
    fn resolve(&self, vid: &str, at: Time, refresh: bool) -> Result<ResolvedVid, ResolveFailure>;
}

/// Each VID's document versions, `(valid from, document)`.
type Documents = BTreeMap<String, Vec<(Time, ResolvedVid)>>;

/// A resolver over fixed documents (tests, fixtures and pre-created relationships, design D19).
/// Each VID has a history of `(from, document)` versions, the latest whose `from <= at` applies.
/// Cloning shares the documents.
#[derive(Debug, Clone, Default)]
pub struct StaticResolver {
    docs: Arc<RwLock<Documents>>,
    /// Every `(vid, refresh)` asked, in order.
    asked: Arc<RwLock<Vec<(String, bool)>>>,
}

impl StaticResolver {
    pub fn new() -> StaticResolver {
        StaticResolver::default()
    }

    /// Publishes `keys` with `route` from node time 0.
    pub fn publish(&self, keys: TspKeys, route: Vec<String>) {
        self.publish_at(0, keys, route);
    }

    /// Publishes a new document version valid from node time `from`.
    pub fn publish_at(&self, from: Time, keys: TspKeys, route: Vec<String>) {
        if let Ok(mut d) = self.docs.write() {
            let versions = d.entry(keys.vid.clone()).or_default();
            versions.push((from, ResolvedVid { keys, route }));
            versions.sort_by_key(|(t, _)| *t);
        }
    }

    /// Every `(vid, refresh)` resolved so far.
    pub fn asked(&self) -> Vec<(String, bool)> {
        self.asked.read().map(|a| a.clone()).unwrap_or_default()
    }
}

impl Resolver for StaticResolver {
    fn resolve(&self, vid: &str, at: Time, refresh: bool) -> Result<ResolvedVid, ResolveFailure> {
        if let Ok(mut a) = self.asked.write() {
            a.push((vid.to_string(), refresh));
        }
        let fail = |reason: &str| ResolveFailure {
            vid: vid.to_string(),
            reason: reason.to_string(),
        };
        let docs = self.docs.read().map_err(|_| fail("poisoned"))?;
        docs.get(vid)
            .and_then(|v| v.iter().rev().find(|(from, _)| *from <= at))
            .map(|(_, r)| r.clone())
            .ok_or_else(|| fail("not found"))
    }
}
