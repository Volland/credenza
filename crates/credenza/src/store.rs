//! Owner storage and ingest (m1-storage-ingest task 5.17): an owner [`Store`] on the native
//! filesystem host, [`Store::ingest`] (the only write path) and [`Store::import_did`] (owner-seeded
//! author DIDs), with binding-friendly results.
//!
//! - The store is `cz-store`'s `OwnerStore` over `cz-store-native`'s `NativeHost`: the bindings
//!   target native platforms, so a host passes only a root directory.
//! - Compiled inputs (design D18) are an opaque [`Inputs`] built from JSON in the oracle format,
//!   until `m1-protocols-grants-policy` compiles them from protocol documents.
//! - Results are flat records: the outcome as an enum and its parts as optional strings, so every
//!   generator carries them unchanged.

use std::sync::Arc;

use cz_ingest::{InputsBuilder, StaticInputs, TypeRules};
use cz_model::{Grant, Hash, Host, Policy, Protocol, Strength, Time, Vid};
use cz_store::{NodeTime, OwnerStore, StoreHost};
use cz_store_native::NativeHost;
use serde::{Deserialize, Serialize};

use crate::CredenzaError;
use crate::model::{from_json, to_json};

/// How [`Store::open`] opens an owner's store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    /// Read only: no lock, every write refused with `ReadOnly`.
    Read,
    /// Read and write an existing store; `OwnerNotFound` when there is none.
    Write,
    /// Like `Write`, creating the store when there is none.
    Create,
}

impl From<OpenMode> for cz_store::OpenMode {
    fn from(m: OpenMode) -> Self {
        match m {
            OpenMode::Read => Self::Read,
            OpenMode::Write => Self::Write,
            OpenMode::Create => Self::Create,
        }
    }
}

/// What became of an ingested message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IngestOutcome {
    /// The message became a record, admitted under a witness.
    Admitted,
    /// The record was already admitted; nothing was written.
    Existing,
    /// The message was refused; only a receipt was written.
    Refused,
    /// On a relay, an owner-custody message kept as a receipt only.
    ReceiptOnly,
}

/// The result of [`Store::ingest`]. Fields that do not apply to the outcome are `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestResult {
    pub outcome: IngestOutcome,
    /// The record's CID (`Admitted`, `Existing`).
    pub record_cid: Option<String>,
    /// The JCS of the admission witness in the oracle format, such as `{"t":"owner"}` (`Admitted`).
    pub witness_json: Option<String>,
    /// The refusing stage: `envelope`, `admission` or `post` (`Refused`).
    pub stage: Option<String>,
    /// The refusal rule id, such as `malformed-message` (`Refused`).
    pub rule: Option<String>,
    /// The receipt's IRI (`Refused`, `ReceiptOnly`).
    pub receipt: Option<String>,
    /// The expansion error variant of a `projection-failed` refusal.
    pub error: Option<String>,
}

/// What became of a DID import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportOutcome {
    /// The DID's new versions were stored (none when the stored log was already complete).
    Imported,
    /// The request was refused; only a receipt was written.
    Refused,
}

/// The result of [`Store::import_did`]. Fields that do not apply to the outcome are `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportResult {
    pub outcome: ImportOutcome,
    /// The imported DID (`Imported`).
    pub did: Option<String>,
    /// The CIDs of the records stored by this import, one per new version (`Imported`).
    pub records: Vec<String>,
    /// The refusing stage (`Refused`).
    pub stage: Option<String>,
    /// The refusal rule id, such as `import-not-owner` (`Refused`).
    pub rule: Option<String>,
    /// The receipt's IRI (`Refused`).
    pub receipt: Option<String>,
}

/// The owner's composite signature over [`DidSource::import_request`], and the signer's VID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnerSignature {
    pub signer: String,
    pub signature: String,
}

/// What an owner imports: a did:webvh log (with its witness file when the log needs one), or a
/// `did:peer:2` identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DidSource {
    Webvh {
        log: Vec<u8>,
        witness: Option<Vec<u8>>,
    },
    Peer(String),
}

impl DidSource {
    /// A did:webvh log (JSON Lines) and its witness file, if any.
    pub fn webvh(log: &[u8], witness: Option<&[u8]>) -> Self {
        Self::Webvh {
            log: log.to_vec(),
            witness: witness.map(<[u8]>::to_vec),
        }
    }

    /// A `did:peer:2` identifier.
    pub fn peer(did: &str) -> Self {
        Self::Peer(did.to_owned())
    }

    fn core(&self) -> cz_ingest::DidSource<'_> {
        match self {
            Self::Webvh { log, witness } => cz_ingest::DidSource::Webvh {
                log,
                witness: witness.as_deref(),
            },
            Self::Peer(did) => cz_ingest::DidSource::Peer(did),
        }
    }

    /// The JSON request the owner signs with `CompositeKey::sign` to import this source.
    pub fn import_request(&self) -> Result<String, CredenzaError> {
        String::from_utf8(cz_ingest::import_request(&self.core()))
            .map_err(|e| CredenzaError::InternalError(e.to_string()))
    }
}

/// A type's rules in an [`Inputs`] document; omitted fields take `TypeRules::default`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TypeDoc {
    protocol: Hash,
    path: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    data_formats: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    contexts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retention: Option<RetentionDoc>,
    #[serde(default)]
    allow_unverified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    required_strength: Option<Strength>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum RetentionDoc {
    Forever,
    UntilAck,
    /// Expires this many milliseconds after `receivedAt`.
    TtlMs(u64),
}

impl From<RetentionDoc> for cz_store::Retention {
    fn from(r: RetentionDoc) -> Self {
        match r {
            RetentionDoc::Forever => Self::Forever,
            RetentionDoc::UntilAck => Self::UntilAck,
            RetentionDoc::TtlMs(ms) => Self::Ttl(std::time::Duration::from_millis(ms)),
        }
    }
}

/// A JSON-LD context document the inputs pin by the SHA-256 of its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextDoc {
    url: String,
    document: String,
}

fn default_max_depth() -> u64 {
    3
}

/// The JSON form of [`Inputs`]: the compiled values of `cz-ingest`'s `CompiledInputs` in the
/// oracle format (the owner and records come from the store), plus per-type rules and contexts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InputsDoc {
    #[serde(default)]
    protocols: Vec<Protocol>,
    #[serde(default)]
    grants: Vec<Grant>,
    #[serde(default)]
    revoked: Vec<(Hash, Time)>,
    #[serde(default)]
    relationships: Vec<Vid>,
    #[serde(default)]
    facts: Vec<(String, Vid)>,
    #[serde(default = "default_max_depth")]
    max_depth: u64,
    #[serde(default)]
    policy: Policy,
    #[serde(default = "default_host")]
    host: Host,
    #[serde(default)]
    types: Vec<TypeDoc>,
    #[serde(default)]
    contexts: Vec<ContextDoc>,
}

fn default_host() -> Host {
    Host::Core
}

/// The compiled protocol, grant and policy inputs one ingest decides under (design D18).
///
/// Until `m1-protocols-grants-policy` compiles them from protocol documents and grant credentials,
/// a host builds them from JSON with [`Inputs::from_json`]: every field optional, `{}` meaning no
/// protocol, grant or policy, `maxDepth` 3, the core host and the built-in contexts.
///
/// ```json
/// {"protocols": [..], "grants": [..], "revoked": [["g1", 5]], "relationships": ["did:.."],
///  "facts": [["kyc", "did:.."]], "maxDepth": 3, "policy": [..], "host": "core",
///  "types": [{"protocol": "P1", "path": ["post"], "dataFormats": ["application/json"],
///             "contexts": [..], "maxSize": 1048576, "retention": "forever",
///             "allowUnverified": false, "requiredStrength": "classical"}],
///  "contexts": [{"url": "https://..", "document": "{..}"}]}
/// ```
///
/// Model values use the differential-oracle format; a type's custody is its protocol rule's.
#[derive(Debug, Clone)]
pub struct Inputs {
    doc: InputsDoc,
    inner: StaticInputs,
}

impl Inputs {
    /// Decode and check an inputs document.
    pub fn from_json(json: &str) -> Result<Self, CredenzaError> {
        let doc: InputsDoc = from_json(json)?;
        let mut b = InputsBuilder::new().max_depth(doc.max_depth).host(doc.host);
        for p in &doc.protocols {
            b = b.protocol(p.clone());
        }
        for g in &doc.grants {
            b = b.grant(g.clone());
        }
        for (id, at) in &doc.revoked {
            b = b.revoke(id, *at);
        }
        for v in &doc.relationships {
            b = b.relationship(v);
        }
        for (pred, v) in &doc.facts {
            b = b.fact(pred, v);
        }
        for r in &doc.policy {
            b = b.policy_rule(r.clone());
        }
        for c in &doc.contexts {
            b = b.context(&c.url, c.document.as_bytes());
        }
        for t in &doc.types {
            let custody = doc
                .protocols
                .iter()
                .filter(|p| p.hash == t.protocol)
                .flat_map(|p| &p.rules)
                .find(|r| r.path == t.path)
                .map_or(cz_model::Custody::Node, |r| r.custody);
            let d = TypeRules::default();
            let rules = TypeRules {
                data_formats: t.data_formats.clone(),
                contexts: t.contexts.clone(),
                max_size: t.max_size.unwrap_or(d.max_size),
                retention: t.retention.map_or(d.retention, Into::into),
                custody,
                allow_unverified: t.allow_unverified,
                required_strength: t.required_strength.unwrap_or(d.required_strength),
            };
            let path: Vec<&str> = t.path.iter().map(String::as_str).collect();
            b = b.rules(&t.protocol, &path, rules);
        }
        let inner = b
            .build()
            .map_err(|e| CredenzaError::DecodeError(e.to_string()))?;
        Ok(Self { doc, inner })
    }

    /// The JCS form of the inputs document, defaults filled in.
    pub fn to_json(&self) -> String {
        to_json(&self.doc)
    }
}

fn node_time(now_ms: i64) -> NodeTime {
    NodeTime(now_ms)
}

/// One owner's store on the native filesystem: `<root>/graphs`, `<root>/blobs`, `<root>/locks`
/// and `<root>/erasure-logs`, every file named by the hash of the owner VID. A writer holds the
/// store's lock until the handle is dropped.
// @tg: implements:: [[openspec:language-bindings#Same API in every language]] {note: "Store, ingest and import_did (m1-storage-ingest 5.17)"}
pub struct Store {
    inner: OwnerStore,
}

impl core::fmt::Debug for Store {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Store")
            .field("owner_vid", &self.inner.vid())
            .finish_non_exhaustive()
    }
}

impl Store {
    /// Open the store of `owner_vid` under the directory `root`.
    pub fn open(root: &str, owner_vid: &str, mode: OpenMode) -> Result<Self, CredenzaError> {
        let host: Arc<dyn StoreHost> = Arc::new(NativeHost::new(root));
        Ok(Self {
            inner: OwnerStore::open(host, owner_vid, mode.into())?,
        })
    }

    /// The owner's VID.
    pub fn owner_vid(&self) -> String {
        self.inner.vid().to_owned()
    }

    /// Ingest a signed message (`{"type":"credenza/message/v1","message":M,"authorSig":S,"data"?}`,
    /// local entry: the sender is the author) under `inputs` at node time `now_ms` (epoch ms).
    /// A refusal is a result, not an error: it names the stage, the rule and the receipt.
    pub fn ingest(
        &self,
        signed_message: &[u8],
        inputs: &Inputs,
        now_ms: i64,
    ) -> Result<IngestResult, CredenzaError> {
        let signed = cz_ingest::SignedMessage::local(signed_message.to_vec());
        let out = cz_ingest::ingest(&self.inner, signed, &inputs.inner, node_time(now_ms))?;
        let none = IngestResult {
            outcome: IngestOutcome::Existing,
            record_cid: None,
            witness_json: None,
            stage: None,
            rule: None,
            receipt: None,
            error: None,
        };
        Ok(match out {
            cz_ingest::IngestOutcome::Admitted { record, witness } => IngestResult {
                outcome: IngestOutcome::Admitted,
                record_cid: Some(record.to_string()),
                witness_json: Some(to_json(&witness)),
                ..none
            },
            cz_ingest::IngestOutcome::Existing { record } => IngestResult {
                record_cid: Some(record.to_string()),
                ..none
            },
            cz_ingest::IngestOutcome::Refused {
                stage,
                rule,
                receipt,
                error,
            } => IngestResult {
                outcome: IngestOutcome::Refused,
                stage: Some(cz_ingest::stage_name(stage).to_owned()),
                rule: Some(rule),
                receipt: Some(receipt),
                error,
                ..none
            },
            cz_ingest::IngestOutcome::ReceiptOnly { receipt } => IngestResult {
                outcome: IngestOutcome::ReceiptOnly,
                receipt: Some(receipt),
                ..none
            },
        })
    }

    /// Import an author's DID (did:webvh log or `did:peer:2`), signed by the owner, at node time
    /// `now_ms`. The owner's first import of its own DID takes its key from the imported document.
    pub fn import_did(
        &self,
        source: &DidSource,
        owner_signature: &OwnerSignature,
        now_ms: i64,
    ) -> Result<ImportResult, CredenzaError> {
        let sig = cz_ingest::OwnerSignature {
            signer: &owner_signature.signer,
            signature: &owner_signature.signature,
        };
        let out = cz_ingest::import_did(&self.inner, &sig, &source.core(), node_time(now_ms))?;
        Ok(match out {
            cz_ingest::ImportOutcome::Imported { did, records } => ImportResult {
                outcome: ImportOutcome::Imported,
                did: Some(did),
                records: records.iter().map(ToString::to_string).collect(),
                stage: None,
                rule: None,
                receipt: None,
            },
            cz_ingest::ImportOutcome::Refused {
                stage,
                rule,
                receipt,
            } => ImportResult {
                outcome: ImportOutcome::Refused,
                did: None,
                records: Vec::new(),
                stage: Some(cz_ingest::stage_name(stage).to_owned()),
                rule: Some(rule),
                receipt: Some(receipt),
            },
        })
    }
}

/// The `did:peer:2` of a composite public key (multikey `z…`), as a store owner or author VID.
pub fn peer_did(public_multikey: &str) -> Result<String, CredenzaError> {
    let key =
        cz_crypto::composite::decode_composite_key(public_multikey, &cz_crypto::composite::CODES)?;
    Ok(cz_ingest::peer_did(&[cz_identity::PublicKey::Composite(
        key,
    )]))
}

/// The signed form `ingest` takes: a message (JSON), its author signature from
/// `CompositeKey::sign_message`, and optional data, which the message binds by `dataCid`.
pub fn signed_message(
    message_json: &str,
    author_sig: &str,
    data: Option<&[u8]>,
) -> Result<Vec<u8>, CredenzaError> {
    let message: serde_json::Value = from_json(message_json)?;
    Ok(cz_ingest::signed_form(&message, author_sig, data))
}

/// The CID (CIDv1, raw, sha2-256, base32) of bytes, as a message's `dataCid` names its data.
pub fn data_cid(data: &[u8]) -> String {
    cz_store::Cid::of(data).to_string()
}
