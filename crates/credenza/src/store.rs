//! Owner storage and ingest (m1-storage-ingest task 5.17): an owner [`Store`] on the native
//! filesystem host, [`Store::ingest`] (the only write path) and [`Store::import_did`] (owner-seeded
//! author DIDs), with binding-friendly results.
//!
//! - The store is `cz-store`'s `OwnerStore` over `cz-store-native`'s `NativeHost`: the bindings
//!   target native platforms, so a host passes only a root directory.
//! - Every ingest decides under the production composition of `m1-protocols-grants-policy` (task
//!   5.13, `cz_core::compose`): the store's installed protocols, its `credenza:grants` grants and
//!   the policy in force, built fresh from the store for each message. An optional [`Inputs`]
//!   document only supplies the base beneath it: relationships, facts, host and extra contexts,
//!   plus protocols, grants and type rules of hashes the store does not hold (test overrides).
//! - Installing protocols, issuing and revoking grants and writing the policy are signed messages
//!   built here and written through the same ingest (task 5.14); keys stay opaque handles.
//! - Results are flat records: the outcome as an enum and its parts as optional strings, so every
//!   generator carries them unchanged.

use std::sync::Arc;

use cz_grants::credential::{CredentialSubject, GRANT_TYPES, GrantCredential, GrantScope};
use cz_ingest::{CompiledInputs, InputsBuilder, StaticInputs, TypeRules};
use cz_model::{Action, Grant, GrantKind, Hash, Host, Policy, Protocol, Strength, Time, Vid};
use cz_store::{NodeTime, OwnerStore, StoreHost};
use cz_store_native::NativeHost;
use serde::{Deserialize, Serialize};

use crate::model::{from_json, to_json};
use crate::{CompositeKey, CredenzaError};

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

/// The base beneath the compiled inputs one ingest decides under (m1-storage-ingest design D18).
///
/// Since `m1-protocols-grants-policy` (task 5.13) protocols, grants and the policy come from the
/// store: [`Store::ingest`] layers the installed protocols, the stored grants and the policy in force
/// over this base. The base keeps what M1 does not compile from the store: relationships (until
/// `m2-relay-relationships`), facts, the host role and extra pinned contexts, plus protocols,
/// grants, revocations and type rules of hashes the store does not hold, which tests use as
/// overrides. Built from JSON with [`Inputs::from_json`]: every field optional, `{}` meaning no
/// relationship, the core host and the built-in contexts. `policy` and `maxDepth` come from the
/// owner's policy record ([`Store::write_policy`]): a non-empty `policy` or a `maxDepth` other
/// than 3 is refused, so no host believes a JSON policy applies.
///
/// ```json
/// {"protocols": [..], "grants": [..], "revoked": [["g1", 5]], "relationships": ["did:.."],
///  "facts": [["kyc", "did:.."]], "host": "core",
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
        if !doc.policy.is_empty() || doc.max_depth != default_max_depth() {
            return Err(CredenzaError::DecodeError(
                "policy and maxDepth come from the owner's policy record (Store.writePolicy)"
                    .into(),
            ));
        }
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

    /// The compiled base, for the records API (`crate::records`).
    pub(crate) fn compiled(&self) -> &StaticInputs {
        &self.inner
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
    /// Chunked uploads received over TSP, assembled per (sender, CID) (`crate::tsp`).
    assembler: std::sync::Mutex<cz_tsp::chunk::Assembler>,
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
            assembler: std::sync::Mutex::new(crate::tsp::assembler()),
        })
    }

    /// The owner's VID.
    pub fn owner_vid(&self) -> String {
        self.inner.vid().to_owned()
    }

    /// The owner store, for the records API (`crate::records`).
    pub(crate) fn owner_store(&self) -> &OwnerStore {
        &self.inner
    }

    /// The chunk assembler of TSP receipt (`crate::tsp`).
    pub(crate) fn assembler(&self) -> &std::sync::Mutex<cz_tsp::chunk::Assembler> {
        &self.assembler
    }

    /// Ingest a signed message (`{"type":"credenza/message/v1","message":M,"authorSig":S,"data"?}`,
    /// local entry: the sender is the author) at node time `now_ms` (epoch ms), under the store's
    /// installed protocols, grants and policy in force over `inputs` (no relationship, core host
    /// when `None`). A refusal is a result, not an error: it names the stage, the rule and the
    /// receipt.
    // @tg: implements:: [[openspec:language-bindings#Same API in every language]] {note: "ingest under the composed inputs (m1-protocols-grants-policy 5.13)"}
    pub fn ingest(
        &self,
        signed_message: &[u8],
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<IngestResult, CredenzaError> {
        self.ingest_signed(signed_message.to_vec(), inputs, now_ms)
    }

    /// Ingests a signed form under the composed inputs over `inputs` (or an empty base).
    pub(crate) fn ingest_signed(
        &self,
        signed_message: Vec<u8>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<IngestResult, CredenzaError> {
        let empty = cz_core::Base::new();
        let base: &dyn CompiledInputs = match inputs {
            Some(i) => &i.inner,
            None => &empty,
        };
        let signed = cz_ingest::SignedMessage::local(signed_message);
        let out = cz_core::ingest(&self.inner, signed, base, None, node_time(now_ms))?;
        Ok(result_of(out))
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

impl Store {
    /// Install a protocol document (JSON-LD under `urn:credenza:context:protocol:v1`) as the owner:
    /// a `credenza:protocols` record carrying the document, signed with `owner_key` and written
    /// through ingest at node time `now_ms`. An invalid document is a refusal (`invalid-protocol`,
    /// `unsupported-shape`), another author `install-not-owner`. Messages under the protocol name
    /// the hash [`protocol_hash`] gives.
    // @tg: implements:: [[openspec:protocol-definitions#Protocols are owner-signed records]] {note: "facade (m1-protocols-grants-policy 5.14)"}
    pub fn install_protocol(
        &self,
        owner_key: &CompositeKey,
        document_json: &str,
        now_ms: i64,
    ) -> Result<IngestResult, CredenzaError> {
        let w = Write {
            author: self.inner.vid(),
            protocol: (cz_protocol::PROTOCOLS_URI, cz_protocol::PROTOCOLS_HASH),
            path: cz_protocol::system::PROTOCOL_PATH,
            parent: None,
            data: document_json.as_bytes(),
            format: cz_protocol::system::PROTOCOL_MEDIA_TYPE,
        };
        self.ingest_signed(w.sign(owner_key, now_ms)?, None, now_ms)
    }

    /// Issue a grant: a `CredenzaGrant` credential from `spec.issuer` to `spec.grantee` with the
    /// scope `spec.scope_json` (`protocol`, `protocolPath`, `actions`, `validFrom`, optional
    /// `validUntil`, `filter`, `conditions`, `mayDelegate`, `history`), proven with `issuer_key` as
    /// `<issuer>#key-1` and written by the issuer under `credenza:grants` path `grant`, over
    /// `inputs` (a delegating grantee needs its relationship there). The result carries the grant
    /// id messages name in `grant`; a write the issuer may not make is a refusal (`no-authority`,
    /// `grant-not-narrower`, …).
    // @tg: implements:: [[openspec:grant-lifecycle#Grants are stored under credenza:grants]] {note: "facade (m1-protocols-grants-policy 5.14)"}
    pub fn issue_grant(
        &self,
        issuer_key: &CompositeKey,
        spec: &GrantSpec,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<GrantResult, CredenzaError> {
        let (grant_id, signed) = signed_grant_write(issuer_key, spec, now_ms)?;
        let result = self.ingest_signed(signed, inputs, now_ms)?;
        Ok(GrantResult { grant_id, result })
    }

    /// Revoke grant `grant_id` (with every grant delegated from it): a `credenza:grants` record at
    /// path `revocation` written by `revoker` (the owner, or the grant's issuer) with
    /// `revoker_key`, over `inputs`. Anyone else is refused.
    // @tg: implements:: [[openspec:grant-lifecycle#Revocation is a recorded retraction]] {note: "facade (m1-protocols-grants-policy 5.14)"}
    pub fn revoke_grant(
        &self,
        revoker: &str,
        revoker_key: &CompositeKey,
        grant_id: &str,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> Result<IngestResult, CredenzaError> {
        let data = cz_grants::RevocationDoc::of(grant_id).to_bytes();
        let w = Write::grants(revoker, cz_grants::protocol::PATH_REVOCATION, &data);
        self.ingest_signed(w.sign(revoker_key, now_ms)?, inputs, now_ms)
    }

    /// Write the owner's policy (a JSON-LD `PolicyDocument` under
    /// `urn:credenza:context:policy:v1`) as a `credenza:policy` record signed with `owner_key`:
    /// a `create` when no policy is in force at `now_ms`, otherwise an `update` of the current
    /// version. It decides messages from its node time on; a document that does not compile is
    /// refused with `policy-invalid`.
    // @tg: implements:: [[openspec:policy-records#Policy is an owner-signed record]] {note: "facade (m1-protocols-grants-policy 5.14)"}
    pub fn write_policy(
        &self,
        owner_key: &CompositeKey,
        policy_json: &str,
        now_ms: i64,
    ) -> Result<IngestResult, CredenzaError> {
        let at = u64::try_from(now_ms).unwrap_or(0);
        let current = cz_core::version_at(&self.inner, at)?
            .filter(|v| v.op != Action::Delete)
            .and_then(|v| cz_ingest::vocab::record_id(&v.record).map(str::to_owned));
        let w = Write {
            author: self.inner.vid(),
            protocol: (cz_policy::POLICY_PROTOCOL, cz_protocol::POLICY_HASH),
            path: cz_policy::POLICY_PATH,
            parent: current.as_deref(),
            data: policy_json.as_bytes(),
            format: cz_policy::POLICY_MEDIA_TYPE,
        };
        self.ingest_signed(w.sign(owner_key, now_ms)?, None, now_ms)
    }
}

/// What [`Store::issue_grant`] issues: issuer and grantee VIDs, the scope as JSON and, for a
/// delegated grant, the id of the grant it narrows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantSpec {
    pub issuer: String,
    pub grantee: String,
    pub scope_json: String,
    pub parent: Option<String>,
}

/// The result of [`Store::issue_grant`]: the grant's id (`zQm…`, the hash of its credential) and
/// the ingest result of the record carrying it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantResult {
    pub grant_id: String,
    pub result: IngestResult,
}

/// One record write built by the facade: `create` (or `update` of `parent`) of `data` at `path`.
struct Write<'a> {
    author: &'a str,
    protocol: (&'a str, &'a str),
    path: &'a str,
    parent: Option<&'a str>,
    data: &'a [u8],
    format: &'a str,
}

impl<'a> Write<'a> {
    fn grants(author: &'a str, path: &'a str, data: &'a [u8]) -> Self {
        Write {
            author,
            protocol: (cz_grants::GRANTS_PROTOCOL, cz_protocol::GRANTS_HASH),
            path,
            parent: None,
            data,
            format: cz_grants::GRANTS_MEDIA_TYPE,
        }
    }

    /// The signed form, signed by `key`, created at `now_ms`.
    fn sign(&self, key: &CompositeKey, now_ms: i64) -> Result<Vec<u8>, CredenzaError> {
        let mut m = serde_json::json!({
            "op": if self.parent.is_some() { "update" } else { "create" },
            "author": self.author,
            "protocol": {"uri": self.protocol.0, "hash": self.protocol.1},
            "path": [self.path],
            "dateCreated": rfc3339(now_ms)?,
            "dataCid": data_cid(self.data),
            "dataFormat": self.format,
        });
        if let (Some(p), Some(o)) = (self.parent, m.as_object_mut()) {
            o.insert("parent".into(), p.into());
        }
        let sig = key.sign_message(&m.to_string())?;
        Ok(cz_ingest::signed_form(&m, &sig, Some(self.data)))
    }
}

/// A grant issued by `spec.issuer` with `issuer_key` at node time `now_ms`, as the signed
/// `credenza:grants` write (path `grant`) that carries it, with the grant id. This is what
/// [`Store::issue_grant`] ingests, and what an owner sends a relay to onboard (relay-host "Owners
/// onboard over TSP with a node delegation": a delegation to the node VID with `process` and
/// `read`).
///
/// # Errors
///
/// A scope that does not parse, or a signing failure.
pub fn signed_grant_write(
    issuer_key: &CompositeKey,
    spec: &GrantSpec,
    now_ms: i64,
) -> Result<(String, Vec<u8>), CredenzaError> {
    let scope: GrantScope = from_json(&spec.scope_json)?;
    let credential = GrantCredential {
        context: vec![
            cz_grants::CREDENTIALS_V2.to_owned(),
            cz_grants::GRANTS_CONTEXT.to_owned(),
        ],
        types: GRANT_TYPES.iter().map(|t| (*t).to_owned()).collect(),
        issuer: spec.issuer.clone(),
        subject: CredentialSubject {
            id: spec.grantee.clone(),
        },
        kind: GrantKind::Delegation,
        parent: spec.parent.clone(),
        scope,
        proof: None,
    };
    let signed = cz_grants::sign_document(
        &credential.to_value(),
        issuer_key.signing_key(),
        &format!("{}#key-1", spec.issuer),
        &rfc3339(now_ms)?,
        cz_grants::proof::ASSERTION,
        &mut crate::crypto::rng()?,
    )?;
    let grant_id = GrantCredential::from_value(signed.clone())
        .map_err(|e| CredenzaError::DecodeError(e.to_string()))?
        .id;
    let data =
        serde_json::to_vec(&signed).map_err(|e| CredenzaError::InternalError(e.to_string()))?;
    let w = Write::grants(&spec.issuer, cz_grants::protocol::PATH_GRANT, &data);
    Ok((grant_id, w.sign(issuer_key, now_ms)?))
}

/// A signed `credenza:grants` revocation write of grant `grant_id` by `revoker`, signed with
/// `revoker_key`: what an owner sends a relay to revoke its node delegation when it offboards.
///
/// # Errors
///
/// A signing failure.
pub fn signed_revocation_write(
    revoker: &str,
    revoker_key: &CompositeKey,
    grant_id: &str,
    now_ms: i64,
) -> Result<Vec<u8>, CredenzaError> {
    let data = cz_grants::RevocationDoc::of(grant_id).to_bytes();
    Write::grants(revoker, cz_grants::protocol::PATH_REVOCATION, &data).sign(revoker_key, now_ms)
}

/// The RFC 3339 instant of node time `now_ms`.
pub(crate) fn rfc3339(now_ms: i64) -> Result<String, CredenzaError> {
    u64::try_from(now_ms)
        .ok()
        .and_then(cz_grants::credential::rfc3339_of_ms)
        .ok_or_else(|| CredenzaError::DecodeError(format!("{now_ms} is not a node time")))
}

/// The hash (`zQm…`) of a protocol document: what messages under it name as `protocol.hash`.
pub fn protocol_hash(document_json: &str) -> Result<String, CredenzaError> {
    let doc: serde_json::Value = from_json(document_json)?;
    cz_protocol::protocol_hash(&doc)
        .ok_or_else(|| CredenzaError::DecodeError("document has no canonical form".into()))
}

pub(crate) fn result_of(out: cz_ingest::IngestOutcome) -> IngestResult {
    let none = IngestResult {
        outcome: IngestOutcome::Existing,
        record_cid: None,
        witness_json: None,
        stage: None,
        rule: None,
        receipt: None,
        error: None,
    };
    match out {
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
