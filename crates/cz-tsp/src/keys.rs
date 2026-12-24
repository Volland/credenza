//! VIDs as TSP sees them: the private VIDs this host holds ([`Party`]), the public TSP keys of
//! the others ([`TspKeys`]), and the resolver seam identity resolution fills ([`Resolver`]).
//!
//! `cz-tsp` never resolves a DID itself. The identity-resolution side (`cz-resolve` and
//! `cz-identity`, m2-tsp-identity group 2) implements [`Resolver`]: it returns, for a VID at a
//! node time, the envelope keys from the DID document valid then and, for an owner, the
//! `CredenzaTSPRoute` intermediaries in order (design D7). Tests use [`StaticResolver`].

use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

use cz_model::Time;
use tsp_sdk::definitions::{
    PublicKeyData, PublicVerificationKeyData, VerifiedVid as _, VidEncryptionKeyType,
    VidSignatureKeyType,
};
use tsp_sdk::{OwnedVid, Vid};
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
}

/// What identity resolution returns for a VID at a node time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedVid {
    pub keys: TspKeys,
    /// The `CredenzaTSPRoute` intermediaries of an owner's DID document, in order; the last one
    /// is the owner's node (its relay). Empty for VIDs that publish no route.
    pub route: Vec<String>,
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
