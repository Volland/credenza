//! UniFFI bindings over the `credenza` facade: Swift, Kotlin and Python from one interface
//! (m0-bindings design D2, adr:0021). Thin by rule: every export converts arguments, calls the
//! facade inside `credenza::contain` and converts the result. No decision, cryptographic or
//! canonicalization logic lives here, and no `unsafe` is written by hand (it is only in the code
//! UniFFI's macros expand). No transport: party-to-party communication is TSP (adr:0020).
// @tg: implements:: [[openspec:language-bindings#Binding crates are thin and unsafe only by generation]]
// @tg: implements:: [[openspec:language-bindings#No transport in bindings]]

use credenza::{
    CanonHash, Custody, ExpandOptions, FetchFailure, FetchResponse, GrantResult, GrantSpec, Host,
    ImportOutcome, ImportResult, IngestOutcome, IngestResult, Limits, OpenMode, OwnerSignature,
    ReceiveOutcome, ReceiveResult, RecordOp, RecordWrite, RelationshipResult, ResolvedVid, Sealed,
    Strength,
};
use std::sync::Arc;

uniffi::setup_scaffolding!();

// --- errors ---------------------------------------------------------------------------------

/// A facade error. Every variant carries `code`, equal to the variant name, and `detail`, the
/// human-readable text. The field is not called `message`: UniFFI's Kotlin errors extend `Exception`,
/// whose `message` a field of that name would clash with.
// @tg: implements:: [[openspec:language-bindings#Errors are typed and panics do not cross]]
#[derive(Debug, uniffi::Error)]
pub enum CredenzaError {
    MalformedSignature { code: String, detail: String },
    SignatureInvalid { code: String, detail: String },
    OpenFailed { code: String, detail: String },
    ProofTooWeak { code: String, detail: String },
    NoVerifiedProof { code: String, detail: String },
    ContextMismatch { code: String, detail: String },
    UnknownContext { code: String, detail: String },
    InputTooLarge { code: String, detail: String },
    CanonicalizationLimit { code: String, detail: String },
    InvalidDocument { code: String, detail: String },
    DecodeError { code: String, detail: String },
    KeyUnwrapFailed { code: String, detail: String },
    OwnerNotFound { code: String, detail: String },
    StoreLocked { code: String, detail: String },
    UnsupportedLayout { code: String, detail: String },
    ReadOnly { code: String, detail: String },
    StorageFull { code: String, detail: String },
    StoreFailed { code: String, detail: String },
    DidLogInvalid { code: String, detail: String },
    DidLogForked { code: String, detail: String },
    DidInvalid { code: String, detail: String },
    Unresolvable { code: String, detail: String },
    NoRoute { code: String, detail: String },
    NotPostQuantum { code: String, detail: String },
    InternalError { code: String, detail: String },
}

impl std::fmt::Display for CredenzaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::MalformedSignature { code, detail }
        | Self::SignatureInvalid { code, detail }
        | Self::OpenFailed { code, detail }
        | Self::ProofTooWeak { code, detail }
        | Self::NoVerifiedProof { code, detail }
        | Self::ContextMismatch { code, detail }
        | Self::UnknownContext { code, detail }
        | Self::InputTooLarge { code, detail }
        | Self::CanonicalizationLimit { code, detail }
        | Self::InvalidDocument { code, detail }
        | Self::DecodeError { code, detail }
        | Self::KeyUnwrapFailed { code, detail }
        | Self::OwnerNotFound { code, detail }
        | Self::StoreLocked { code, detail }
        | Self::UnsupportedLayout { code, detail }
        | Self::ReadOnly { code, detail }
        | Self::StorageFull { code, detail }
        | Self::StoreFailed { code, detail }
        | Self::DidLogInvalid { code, detail }
        | Self::DidLogForked { code, detail }
        | Self::DidInvalid { code, detail }
        | Self::Unresolvable { code, detail }
        | Self::NoRoute { code, detail }
        | Self::NotPostQuantum { code, detail }
        | Self::InternalError { code, detail }) = self;
        write!(f, "{code}: {detail}")
    }
}

impl std::error::Error for CredenzaError {}

impl From<credenza::CredenzaError> for CredenzaError {
    fn from(e: credenza::CredenzaError) -> Self {
        use credenza::CredenzaError as E;
        let code = e.code().to_owned();
        match e {
            E::MalformedSignature(detail) => Self::MalformedSignature { code, detail },
            E::SignatureInvalid(detail) => Self::SignatureInvalid { code, detail },
            E::OpenFailed(detail) => Self::OpenFailed { code, detail },
            E::ProofTooWeak(detail) => Self::ProofTooWeak { code, detail },
            E::NoVerifiedProof(detail) => Self::NoVerifiedProof { code, detail },
            E::ContextMismatch(detail) => Self::ContextMismatch { code, detail },
            E::UnknownContext(detail) => Self::UnknownContext { code, detail },
            E::InputTooLarge(detail) => Self::InputTooLarge { code, detail },
            E::CanonicalizationLimit(detail) => Self::CanonicalizationLimit { code, detail },
            E::InvalidDocument(detail) => Self::InvalidDocument { code, detail },
            E::DecodeError(detail) => Self::DecodeError { code, detail },
            E::KeyUnwrapFailed(detail) => Self::KeyUnwrapFailed { code, detail },
            E::OwnerNotFound(detail) => Self::OwnerNotFound { code, detail },
            E::StoreLocked(detail) => Self::StoreLocked { code, detail },
            E::UnsupportedLayout(detail) => Self::UnsupportedLayout { code, detail },
            E::ReadOnly(detail) => Self::ReadOnly { code, detail },
            E::StorageFull(detail) => Self::StorageFull { code, detail },
            E::StoreFailed(detail) => Self::StoreFailed { code, detail },
            E::DidLogInvalid(detail) => Self::DidLogInvalid { code, detail },
            E::DidLogForked(detail) => Self::DidLogForked { code, detail },
            E::DidInvalid(detail) => Self::DidInvalid { code, detail },
            E::Unresolvable(detail) => Self::Unresolvable { code, detail },
            E::NoRoute(detail) => Self::NoRoute { code, detail },
            E::NotPostQuantum(detail) => Self::NotPostQuantum { code, detail },
            E::InternalError(detail) => Self::InternalError { code, detail },
        }
    }
}

/// A failure reported by a host callback.
#[derive(Debug, uniffi::Error)]
pub enum HostError {
    Failed { detail: String },
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self::Failed { detail } = self;
        write!(f, "host error: {detail}")
    }
}

impl std::error::Error for HostError {}

/// UniFFI's callback machinery reports a failed foreign call as this error.
impl From<uniffi::UnexpectedUniFFICallbackError> for HostError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed { detail: e.reason }
    }
}

type Res<T> = Result<T, CredenzaError>;

fn contain<T>(f: impl FnOnce() -> Result<T, credenza::CredenzaError>) -> Res<T> {
    credenza::contain(f).map_err(CredenzaError::from)
}

// --- enums and records ------------------------------------------------------------------------

#[uniffi::remote(Enum)]
pub enum Host {
    Relay,
    Core,
}

#[uniffi::remote(Enum)]
pub enum Strength {
    Classical,
    PostQuantum,
    Hybrid,
}

#[uniffi::remote(Enum)]
pub enum CanonHash {
    Sha256,
    Sha384,
}

#[uniffi::remote(Record)]
pub struct Limits {
    pub max_bytes: u64,
    pub max_depth: u64,
    pub max_contexts: u64,
    pub max_quads: u64,
    pub max_hndq_calls: u64,
}

#[uniffi::remote(Record)]
pub struct ExpandOptions {
    pub base: Option<String>,
    pub expand_context: Option<String>,
    pub json_ld_1_0: bool,
}

/// The default limits (1 MiB, depth 32, 16 contexts, 100,000 quads, 10,000 HNDQ calls).
#[uniffi::export]
pub fn default_limits() -> Limits {
    credenza::Limits::default()
}

// --- model objects ----------------------------------------------------------------------------

macro_rules! object {
    ($name:ident) => {
        #[derive(uniffi::Object)]
        pub struct $name(credenza::$name);

        #[uniffi::export]
        impl $name {
            /// Decode from the oracle JSON format.
            #[uniffi::constructor]
            pub fn from_json(json: String) -> Res<Arc<Self>> {
                contain(|| credenza::$name::from_json(&json)).map(|v| Arc::new(Self(v)))
            }

            /// The JCS form of the value.
            pub fn to_json(&self) -> Res<String> {
                contain(|| Ok(self.0.to_json()))
            }
        }
    };
}

object!(State);
object!(Policy);
object!(Message);
object!(Grant);
object!(Record);
object!(Decision);
object!(Outcome);

// --- authorization ----------------------------------------------------------------------------

#[uniffi::export]
pub fn decide(state: &State, policy: &Policy, message: &Message) -> Res<Arc<Decision>> {
    contain(|| {
        Ok(Arc::new(Decision(credenza::decide(
            &state.0, &policy.0, &message.0,
        ))))
    })
}

#[uniffi::export]
pub fn route(host: Host, state: &State, policy: &Policy, message: &Message) -> Res<Arc<Outcome>> {
    contain(|| {
        Ok(Arc::new(Outcome(credenza::route(
            host, &state.0, &policy.0, &message.0,
        ))))
    })
}

#[uniffi::export]
pub fn visible(state: &State, grant: &Grant, record: &Record, at: u64) -> Res<bool> {
    contain(|| Ok(credenza::visible(&state.0, &grant.0, &record.0, at)))
}

#[uniffi::export]
pub fn policy_wf(policy: &Policy) -> Res<bool> {
    contain(|| Ok(credenza::policy_wf(&policy.0)))
}

#[uniffi::export]
pub fn accept_composite(ed25519: bool, ml_dsa_65: bool) -> Res<bool> {
    contain(|| Ok(credenza::accept_composite(ed25519, ml_dsa_65)))
}

#[uniffi::export]
pub fn accept_inbound(required: Strength, proofs_json: String) -> Res<Strength> {
    contain(|| credenza::accept_inbound(required, &proofs_json))
}

#[uniffi::export]
pub fn jcs(json: String) -> Res<String> {
    contain(|| credenza::jcs(&json))
}

// --- keys ---------------------------------------------------------------------------------------

/// The host keystore: wraps a data-encryption key with a non-exportable platform key.
#[uniffi::export(with_foreign)]
pub trait KeyEncryptionKey: Send + Sync {
    fn wrap(&self, dek: Vec<u8>) -> Result<Vec<u8>, HostError>;
    fn unwrap(&self, wrapped: Vec<u8>) -> Result<Vec<u8>, HostError>;
}

struct Kek(Arc<dyn KeyEncryptionKey>);

impl credenza::KeyEncryptionKey for Kek {
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, credenza::HostError> {
        self.0
            .wrap(dek.to_vec())
            .map_err(|e| credenza::HostError(e.to_string()))
    }
    fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, credenza::HostError> {
        self.0
            .unwrap(wrapped.to_vec())
            .map_err(|e| credenza::HostError(e.to_string()))
    }
}

/// A composite Ed25519 + ML-DSA-65 signing key; its private half never leaves the core.
#[derive(uniffi::Object)]
pub struct CompositeKey(credenza::CompositeKey);

#[uniffi::export]
impl CompositeKey {
    #[uniffi::constructor]
    pub fn generate() -> Res<Arc<Self>> {
        contain(credenza::CompositeKey::generate).map(|k| Arc::new(Self(k)))
    }

    #[uniffi::constructor]
    pub fn import_wrapped(blob: Vec<u8>, kek: Arc<dyn KeyEncryptionKey>) -> Res<Arc<Self>> {
        contain(|| credenza::CompositeKey::import_wrapped(&blob, &Kek(kek)))
            .map(|k| Arc::new(Self(k)))
    }

    pub fn public_multikey(&self) -> Res<String> {
        contain(|| Ok(self.0.public_multikey()))
    }

    pub fn sign(&self, payload_json: String) -> Res<String> {
        contain(|| self.0.sign(&payload_json))
    }

    /// The author signature of a message, for `signed_message`.
    pub fn sign_message(&self, message_json: String) -> Res<String> {
        contain(|| self.0.sign_message(&message_json))
    }

    pub fn export_wrapped(&self, kek: Arc<dyn KeyEncryptionKey>) -> Res<Vec<u8>> {
        contain(|| self.0.export_wrapped(&Kek(kek)))
    }
}

/// An X-Wing seal key; its private half never leaves the core.
#[derive(uniffi::Object)]
pub struct XWingKey(credenza::XWingKey);

#[uniffi::export]
impl XWingKey {
    #[uniffi::constructor]
    pub fn generate() -> Res<Arc<Self>> {
        contain(credenza::XWingKey::generate).map(|k| Arc::new(Self(k)))
    }

    #[uniffi::constructor]
    pub fn import_wrapped(blob: Vec<u8>, kek: Arc<dyn KeyEncryptionKey>) -> Res<Arc<Self>> {
        contain(|| credenza::XWingKey::import_wrapped(&blob, &Kek(kek))).map(|k| Arc::new(Self(k)))
    }

    pub fn public_key(&self) -> Res<String> {
        contain(|| Ok(self.0.public_key()))
    }

    pub fn open(&self, aad: Vec<u8>, sealed: Vec<u8>) -> Res<Vec<u8>> {
        contain(|| self.0.open(&aad, &sealed))
    }

    pub fn export_wrapped(&self, kek: Arc<dyn KeyEncryptionKey>) -> Res<Vec<u8>> {
        contain(|| self.0.export_wrapped(&Kek(kek)))
    }
}

#[uniffi::export]
pub fn verify_composite(
    public_multikey: String,
    payload_json: String,
    signature: String,
) -> Res<()> {
    contain(|| credenza::verify_composite(&public_multikey, &payload_json, &signature))
}

#[uniffi::export]
pub fn seal(recipient_public: String, aad: Vec<u8>, plaintext: Vec<u8>) -> Res<Vec<u8>> {
    contain(|| credenza::seal(&recipient_public, &aad, &plaintext))
}

// --- JSON-LD --------------------------------------------------------------------------------------

/// Context documents from the host; trust comes from the pin manifest.
#[uniffi::export(with_foreign)]
pub trait ContextStore: Send + Sync {
    fn get(&self, url: String) -> Option<Vec<u8>>;
}

struct HostContexts(Arc<dyn ContextStore>);

impl credenza::ContextStore for HostContexts {
    fn get(&self, url: &str) -> Option<Vec<u8>> {
        self.0.get(url.to_owned())
    }
}

#[derive(uniffi::Object)]
pub struct PinManifest(credenza::PinManifest);

#[uniffi::export]
impl PinManifest {
    /// The pins of the compiled-in contexts.
    #[uniffi::constructor]
    pub fn builtin() -> Arc<Self> {
        Arc::new(Self(credenza::PinManifest::builtin()))
    }

    /// A copy with one more pin (64 lowercase hex digits). Not `with`: a keyword in Python.
    pub fn with_pin(&self, url: String, sha256_hex: String) -> Res<Arc<Self>> {
        contain(|| self.0.with(&url, &sha256_hex)).map(|p| Arc::new(Self(p)))
    }
}

#[derive(uniffi::Object)]
pub struct Dataset(credenza::Dataset);

#[uniffi::export]
impl Dataset {
    /// Number of quads.
    pub fn quad_count(&self) -> Res<u64> {
        contain(|| Ok(self.0.len()))
    }
}

#[uniffi::export]
pub fn expand(
    doc: String,
    pins: &PinManifest,
    store: Arc<dyn ContextStore>,
    limits: Limits,
    options: ExpandOptions,
) -> Res<Arc<Dataset>> {
    contain(|| credenza::expand(&doc, &pins.0, &HostContexts(store), limits, &options))
        .map(|d| Arc::new(Dataset(d)))
}

#[uniffi::export]
pub fn canonicalize(dataset: &Dataset, hash: CanonHash, limits: Limits) -> Res<String> {
    contain(|| credenza::canonicalize(&dataset.0, hash, limits))
}

// --- owner storage and ingest ---------------------------------------------------------------------

#[uniffi::remote(Enum)]
pub enum OpenMode {
    Read,
    Write,
    Create,
}

#[uniffi::remote(Enum)]
pub enum IngestOutcome {
    Admitted,
    Existing,
    Refused,
    ReceiptOnly,
}

#[uniffi::remote(Record)]
pub struct IngestResult {
    pub outcome: IngestOutcome,
    pub record_cid: Option<String>,
    pub witness_json: Option<String>,
    pub stage: Option<String>,
    pub rule: Option<String>,
    pub receipt: Option<String>,
    pub error: Option<String>,
}

#[uniffi::remote(Enum)]
pub enum ImportOutcome {
    Imported,
    Refused,
}

#[uniffi::remote(Record)]
pub struct ImportResult {
    pub outcome: ImportOutcome,
    pub did: Option<String>,
    pub records: Vec<String>,
    pub stage: Option<String>,
    pub rule: Option<String>,
    pub receipt: Option<String>,
}

#[uniffi::remote(Record)]
pub struct OwnerSignature {
    pub signer: String,
    pub signature: String,
}

#[uniffi::remote(Record)]
pub struct GrantSpec {
    pub issuer: String,
    pub grantee: String,
    pub scope_json: String,
    pub parent: Option<String>,
}

#[uniffi::remote(Record)]
pub struct GrantResult {
    pub grant_id: String,
    pub result: IngestResult,
}

#[uniffi::remote(Enum)]
pub enum RecordOp {
    Create,
    Update,
    Delete,
}

#[uniffi::remote(Record)]
pub struct RecordWrite {
    pub op: RecordOp,
    pub author: String,
    pub protocol_uri: String,
    pub protocol_hash: String,
    pub path: Vec<String>,
    pub parent: Option<String>,
    pub recipient: Option<String>,
    pub grant: Option<String>,
    pub data: Option<Vec<u8>>,
    pub data_format: Option<String>,
}

/// A local subscription of one store: a pull-based handle, polled with `Store.poll`. No callback
/// crosses the boundary (m1-records-api task 7.1).
#[derive(uniffi::Object)]
pub struct Subscription(credenza::Subscription);

#[uniffi::export]
impl Subscription {
    /// Whether the subscription has ended: no later poll delivers anything.
    pub fn is_ended(&self) -> Res<bool> {
        contain(|| Ok(self.0.is_ended()))
    }
}

/// The base beneath the inputs compiled from the store (relationships, facts, host, contexts, test
/// overrides), from JSON (design D18 of m1-storage-ingest, task 5.13 of m1-protocols-grants-policy).
#[derive(uniffi::Object)]
pub struct Inputs(credenza::Inputs);

#[uniffi::export]
impl Inputs {
    /// Decode an inputs document (`{}`: no protocol, grant or policy).
    #[uniffi::constructor]
    pub fn from_json(json: String) -> Res<Arc<Self>> {
        contain(|| credenza::Inputs::from_json(&json)).map(|v| Arc::new(Self(v)))
    }

    /// The JCS form of the document, defaults filled in.
    pub fn to_json(&self) -> Res<String> {
        contain(|| Ok(self.0.to_json()))
    }
}

/// What an owner imports: a did:webvh log or a `did:peer:2`.
#[derive(uniffi::Object)]
pub struct DidSource(credenza::DidSource);

#[uniffi::export]
impl DidSource {
    /// A did:webvh log (JSON Lines) and its witness file, if any.
    #[uniffi::constructor]
    pub fn webvh(log: Vec<u8>, witness: Option<Vec<u8>>) -> Arc<Self> {
        Arc::new(Self(credenza::DidSource::webvh(&log, witness.as_deref())))
    }

    /// A `did:peer:2` identifier.
    #[uniffi::constructor]
    pub fn peer(did: String) -> Arc<Self> {
        Arc::new(Self(credenza::DidSource::peer(&did)))
    }

    /// The JSON request the owner signs with `CompositeKey.sign`.
    pub fn import_request(&self) -> Res<String> {
        contain(|| self.0.import_request())
    }
}

/// One owner's store under a directory of the native filesystem.
#[derive(uniffi::Object)]
pub struct Store(credenza::Store);

#[uniffi::export]
impl Store {
    #[uniffi::constructor]
    pub fn open(root: String, owner_vid: String, mode: OpenMode) -> Res<Arc<Self>> {
        contain(|| credenza::Store::open(&root, &owner_vid, mode)).map(|s| Arc::new(Self(s)))
    }

    pub fn owner_vid(&self) -> Res<String> {
        contain(|| Ok(self.0.owner_vid()))
    }

    pub fn ingest(
        &self,
        signed_message: Vec<u8>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<IngestResult> {
        contain(|| {
            self.0
                .ingest(&signed_message, inputs.as_deref().map(|i| &i.0), now_ms)
        })
    }

    pub fn install_protocol(
        &self,
        owner_key: &CompositeKey,
        document_json: String,
        now_ms: i64,
    ) -> Res<IngestResult> {
        contain(|| {
            self.0
                .install_protocol(&owner_key.0, &document_json, now_ms)
        })
    }

    pub fn issue_grant(
        &self,
        issuer_key: &CompositeKey,
        spec: GrantSpec,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<GrantResult> {
        contain(|| {
            self.0.issue_grant(
                &issuer_key.0,
                &spec,
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    pub fn revoke_grant(
        &self,
        revoker: String,
        revoker_key: &CompositeKey,
        grant_id: String,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<IngestResult> {
        contain(|| {
            self.0.revoke_grant(
                &revoker,
                &revoker_key.0,
                &grant_id,
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    pub fn write_policy(
        &self,
        owner_key: &CompositeKey,
        policy_json: String,
        now_ms: i64,
    ) -> Res<IngestResult> {
        contain(|| self.0.write_policy(&owner_key.0, &policy_json, now_ms))
    }

    pub fn import_did(
        &self,
        source: &DidSource,
        owner_signature: OwnerSignature,
        now_ms: i64,
    ) -> Res<ImportResult> {
        contain(|| self.0.import_did(&source.0, &owner_signature, now_ms))
    }

    pub fn write_record(
        &self,
        author_key: &CompositeKey,
        write: RecordWrite,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<IngestResult> {
        contain(|| {
            self.0.write_record(
                &author_key.0,
                &write,
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    pub fn query(
        &self,
        request_json: String,
        grant: Option<String>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<String> {
        contain(|| {
            self.0.query(
                &request_json,
                grant.as_deref(),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    pub fn read(
        &self,
        record_id: String,
        grant: Option<String>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<String> {
        contain(|| {
            self.0.read(
                &record_id,
                grant.as_deref(),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    pub fn subscribe(
        &self,
        filter_json: String,
        grant: Option<String>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<Arc<Subscription>> {
        contain(|| {
            self.0.subscribe(
                &filter_json,
                grant.as_deref(),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
        .map(|s| Arc::new(Subscription(s)))
    }

    pub fn poll(
        &self,
        subscription: &Subscription,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<Vec<String>> {
        contain(|| {
            self.0
                .poll(&subscription.0, inputs.as_deref().map(|i| &i.0), now_ms)
        })
    }

    /// Receive a TSP message sealed to the owner (`owner` is the store owner's party).
    pub fn receive(
        &self,
        owner: &TspParty,
        envelope: Vec<u8>,
        resolver: &Resolver,
        fetch: Arc<dyn DidFetch>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<ReceiveResult> {
        contain(|| {
            self.0.receive(
                &owner.0,
                &envelope,
                &resolver.0,
                &HostFetch(fetch),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// Expire chunked uploads whose window ended; the receipts written.
    pub fn expire_uploads(&self, now_ms: i64) -> Res<Vec<String>> {
        contain(|| self.0.expire_uploads(now_ms))
    }

    /// The mailbox entries after `cursor` the owner (`grant` null) or the grantee of `grant` may
    /// pull and `filter_json` matches, at most `limit`: JCS `{"t":"entries","es":[..]}`.
    pub fn mailbox_pull(
        &self,
        cursor: u64,
        filter_json: String,
        limit: u64,
        grant: Option<String>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<String> {
        contain(|| {
            self.0.mailbox_pull(
                cursor,
                &filter_json,
                limit,
                grant.as_deref(),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// Ack `target_json` (`{"t":"one","h":..}` or `{"t":"upTo","seq":..}`): `{"t":"acked","n":..}`.
    pub fn mailbox_ack(
        &self,
        target_json: String,
        grant: Option<String>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<String> {
        contain(|| {
            self.0.mailbox_ack(
                &target_json,
                grant.as_deref(),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// Claim entry `hash` for `duration_ms`: `{"t":"leased","expires":..}` or an error result.
    pub fn mailbox_claim(
        &self,
        hash: String,
        duration_ms: u64,
        grant: Option<String>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<String> {
        contain(|| {
            self.0.mailbox_claim(
                &hash,
                duration_ms,
                grant.as_deref(),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// Release the caller's lease on entry `hash`: `{"t":"released"}`.
    pub fn mailbox_release(
        &self,
        hash: String,
        grant: Option<String>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<String> {
        contain(|| {
            self.0.mailbox_release(
                &hash,
                grant.as_deref(),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// What a mailbox subscription after `cursor` delivers now: `{"entries":[..],"ended":..}`.
    pub fn mailbox_subscribe(
        &self,
        cursor: u64,
        filter_json: String,
        grant: Option<String>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<String> {
        contain(|| {
            self.0.mailbox_subscribe(
                cursor,
                &filter_json,
                grant.as_deref(),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// The state of the owner's relationship with `peer`.
    pub fn relationship_state(&self, peer: String) -> Res<String> {
        contain(|| self.0.relationship_state(&peer))
    }

    /// The owner asks `peer` for a relationship; the TSP request to send.
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_request(
        &self,
        owner: &TspParty,
        peer: String,
        resolver: &Resolver,
        fetch: Arc<dyn DidFetch>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<RelationshipResult> {
        contain(|| {
            self.0.relationship_request(
                &owner.0,
                &peer,
                &resolver.0,
                &HostFetch(fetch),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// Receive `peer`'s relationship request, accept or cancel sent to the owner VID.
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_receive(
        &self,
        owner: &TspParty,
        peer: String,
        envelope: Vec<u8>,
        resolver: &Resolver,
        fetch: Arc<dyn DidFetch>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<RelationshipResult> {
        contain(|| {
            self.0.relationship_receive(
                &owner.0,
                &peer,
                &envelope,
                &resolver.0,
                &HostFetch(fetch),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// The owner approves `peer`'s pending request; the TSP accept to send.
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_approve(
        &self,
        owner: &TspParty,
        peer: String,
        resolver: &Resolver,
        fetch: Arc<dyn DidFetch>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<RelationshipResult> {
        contain(|| {
            self.0.relationship_approve(
                &owner.0,
                &peer,
                &resolver.0,
                &HostFetch(fetch),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// The owner declines `peer`'s pending request; the peer is not told.
    pub fn relationship_decline(
        &self,
        peer: String,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<RelationshipResult> {
        contain(|| {
            self.0
                .relationship_decline(&peer, inputs.as_deref().map(|i| &i.0), now_ms)
        })
    }

    /// The owner cancels its relationship with `peer`; the TSP cancel to send, when it was live.
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_cancel(
        &self,
        owner: &TspParty,
        peer: String,
        resolver: &Resolver,
        fetch: Arc<dyn DidFetch>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<RelationshipResult> {
        contain(|| {
            self.0.relationship_cancel(
                &owner.0,
                &peer,
                &resolver.0,
                &HostFetch(fetch),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// The owner blocks `peer`; the TSP cancel to send, when the relationship was live.
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_block(
        &self,
        owner: &TspParty,
        peer: String,
        resolver: &Resolver,
        fetch: Arc<dyn DidFetch>,
        inputs: Option<Arc<Inputs>>,
        now_ms: i64,
    ) -> Res<RelationshipResult> {
        contain(|| {
            self.0.relationship_block(
                &owner.0,
                &peer,
                &resolver.0,
                &HostFetch(fetch),
                inputs.as_deref().map(|i| &i.0),
                now_ms,
            )
        })
    }
}

#[uniffi::export]
pub fn peer_did(public_multikey: String) -> Res<String> {
    contain(|| credenza::peer_did(&public_multikey))
}

#[uniffi::export]
pub fn signed_message(
    message_json: String,
    author_sig: String,
    data: Option<Vec<u8>>,
) -> Res<Vec<u8>> {
    contain(|| credenza::signed_message(&message_json, &author_sig, data.as_deref()))
}

#[uniffi::export]
pub fn data_cid(data: Vec<u8>) -> Res<String> {
    contain(|| Ok(credenza::data_cid(&data)))
}

#[uniffi::export]
pub fn protocol_hash(document_json: String) -> Res<String> {
    contain(|| credenza::protocol_hash(&document_json))
}

// --- TSP -----------------------------------------------------------------------------------------

#[uniffi::remote(Enum)]
pub enum Custody {
    Node,
    Owner,
}

#[uniffi::remote(Enum)]
pub enum FetchFailure {
    Timeout,
    Tls,
    Transport,
}

#[uniffi::remote(Record)]
pub struct FetchResponse {
    pub status: u16,
    pub location: Option<String>,
    pub body: Vec<u8>,
    pub failure: Option<FetchFailure>,
}

#[uniffi::remote(Record)]
pub struct ResolvedVid {
    pub vid: String,
    pub endpoint: String,
    pub route: Vec<String>,
}

#[uniffi::remote(Record)]
pub struct Sealed {
    pub to: String,
    pub endpoint: String,
    pub bytes: Vec<u8>,
}

#[uniffi::remote(Enum)]
pub enum ReceiveOutcome {
    Admitted,
    Existing,
    Refused,
    ReceiptOnly,
    Pending,
    Mailbox,
}

#[uniffi::remote(Record)]
pub struct ReceiveResult {
    pub outcome: ReceiveOutcome,
    pub sender: Option<String>,
    pub record_cid: Option<String>,
    pub witness_json: Option<String>,
    pub stage: Option<String>,
    pub rule: Option<String>,
    pub receipt: Option<String>,
    pub error: Option<String>,
    pub reply: Option<Vec<u8>>,
}

#[uniffi::remote(Record)]
pub struct RelationshipResult {
    pub peer: String,
    pub applied: bool,
    pub state: String,
    pub rule: Option<String>,
    pub receipt: Option<String>,
    pub envelope: Option<Vec<u8>>,
}

/// The host's HTTPS GET for DID resolution (the one network exception besides push): no
/// cookies, credentials or body, redirects not followed, at most `limit` bytes, `timeout_ms`.
#[uniffi::export(with_foreign)]
pub trait DidFetch: Send + Sync {
    fn get(&self, url: String, limit: u64, timeout_ms: u64) -> Result<FetchResponse, HostError>;
}

struct HostFetch(Arc<dyn DidFetch>);

impl credenza::DidFetch for HostFetch {
    fn get(
        &self,
        url: &str,
        limit: u64,
        timeout_ms: u64,
    ) -> Result<FetchResponse, credenza::HostError> {
        self.0
            .get(url.to_owned(), limit, timeout_ms)
            .map_err(|e| credenza::HostError(e.to_string()))
    }
}

/// A TSP party: a VID whose envelope keys stay in the core.
#[derive(uniffi::Object)]
pub struct TspParty(credenza::TspParty);

#[uniffi::export]
impl TspParty {
    /// A fresh pairwise (or agent) `did:peer:2` party for the author key.
    #[uniffi::constructor]
    pub fn pairwise(author_key: &CompositeKey, endpoint: String) -> Res<Arc<Self>> {
        contain(|| credenza::TspParty::pairwise(&author_key.0, &endpoint))
            .map(|p| Arc::new(Self(p)))
    }

    /// A fresh party for an owner's did:webvh or a node's did:web.
    #[uniffi::constructor]
    pub fn named(vid: String, endpoint: String) -> Res<Arc<Self>> {
        contain(|| credenza::TspParty::named(&vid, &endpoint)).map(|p| Arc::new(Self(p)))
    }

    pub fn vid(&self) -> Res<String> {
        contain(|| Ok(self.0.vid()))
    }

    pub fn endpoint(&self) -> Res<String> {
        contain(|| Ok(self.0.endpoint()))
    }

    /// The JCS of the DID document this party publishes, `author_key` as `#key-1`.
    pub fn document_json(&self, author_key: &CompositeKey) -> Res<String> {
        contain(|| self.0.document_json(&author_key.0))
    }
}

/// DID resolution for TSP, with a node-time cache; the host lends its fetch per call.
#[derive(uniffi::Object)]
pub struct Resolver(credenza::Resolver);

#[uniffi::export]
impl Resolver {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self(credenza::Resolver::new()))
    }

    pub fn resolve(
        &self,
        fetch: Arc<dyn DidFetch>,
        vid: String,
        at_ms: u64,
        refresh: bool,
    ) -> Res<ResolvedVid> {
        contain(|| self.0.resolve(&HostFetch(fetch), &vid, at_ms, refresh))
    }
}

/// An owner's did:webvh DID; its next update key stays inside the handle.
#[derive(uniffi::Object)]
pub struct OwnerDid(credenza::OwnerDid);

#[uniffi::export]
impl OwnerDid {
    #[uniffi::constructor]
    pub fn create(
        location: String,
        assertion_key: &CompositeKey,
        update_key: &CompositeKey,
        key_agreement: &XWingKey,
        now_ms: i64,
    ) -> Res<Arc<Self>> {
        contain(|| {
            credenza::OwnerDid::create(
                &location,
                &assertion_key.0,
                &update_key.0,
                &key_agreement.0,
                now_ms,
            )
        })
        .map(|d| Arc::new(Self(d)))
    }

    pub fn did(&self) -> Res<String> {
        contain(|| Ok(self.0.did()))
    }

    /// The log as `did.jsonl`.
    pub fn log(&self) -> Res<Vec<u8>> {
        contain(|| Ok(self.0.log()))
    }

    /// Publish `party`'s TSP methods and the route in a new version; the new log.
    pub fn onboard(&self, party: &TspParty, route: Vec<String>, now_ms: i64) -> Res<Vec<u8>> {
        contain(|| self.0.onboard(&party.0, &route, now_ms))
    }

    /// The relay's `onboard` payload: the log signed for import and the node delegation write.
    pub fn onboard_payload(
        &self,
        assertion_key: &CompositeKey,
        delegation: GrantSpec,
        now_ms: i64,
    ) -> Res<Vec<u8>> {
        contain(|| {
            self.0
                .onboard_payload(&assertion_key.0, &delegation, now_ms)
        })
    }

    /// The offboarding request: the revocation of the node delegation `grant_id`.
    pub fn offboard_payload(
        &self,
        assertion_key: &CompositeKey,
        grant_id: String,
        now_ms: i64,
    ) -> Res<Vec<u8>> {
        contain(|| self.0.offboard_payload(&assertion_key.0, &grant_id, now_ms))
    }
}

/// Seal `payload` for the owner by custody along its published route; the host sends the bytes.
#[allow(clippy::too_many_arguments)]
#[uniffi::export]
pub fn seal_to_owner(
    custody: Custody,
    sender: &TspParty,
    owner_vid: String,
    resolver: &Resolver,
    fetch: Arc<dyn DidFetch>,
    at_ms: u64,
    refresh: bool,
    payload: Vec<u8>,
) -> Res<Sealed> {
    contain(|| {
        credenza::seal_to_owner(
            custody,
            &sender.0,
            &owner_vid,
            &resolver.0,
            &HostFetch(fetch),
            at_ms,
            refresh,
            &payload,
        )
    })
}

/// The chunk payloads of data above the inline limit (empty when it travels inline).
#[uniffi::export]
pub fn chunk_data(data: Vec<u8>) -> Res<Vec<Vec<u8>>> {
    contain(|| credenza::chunk_data(&data))
}

// --- test only ------------------------------------------------------------------------------------

/// Panics inside the facade; the call must fail with `InternalError` (feature `test-panic`).
#[cfg(feature = "test-panic")]
#[uniffi::export]
pub fn panic_for_test() -> Res<()> {
    contain(credenza::__panic_for_test)
}
