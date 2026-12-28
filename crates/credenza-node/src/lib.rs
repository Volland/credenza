//! napi-rs bindings over the `credenza` facade for Node (m0-bindings design D2, adr:0021). Thin by
//! rule: every export converts arguments, calls the facade inside `credenza::contain` and converts
//! the result; `catch_unwind` is set on every export as a second line. No `unsafe` is written by
//! hand (it is only in napi-rs macro output). No transport: communication is TSP (adr:0020).
//!
//! Errors reject or throw a JS `Error` whose `code` is the `CredenzaError` variant name.
// @tg: implements:: [[openspec:language-bindings#Binding crates are thin and unsafe only by generation]]
// @tg: implements:: [[openspec:language-bindings#No transport in bindings]]

use napi::bindgen_prelude::{Buffer, FnArgs, Function, JsObjectValue as _, Object};
use napi::{Env, Status};
use napi_derive::napi;

// --- errors ---------------------------------------------------------------------------------

/// A thrown JS `Error` whose `code` is the facade error's variant name. napi-rs converts only
/// `Status` codes, so the error is thrown here and the call returns `PendingException`, which
/// napi-rs leaves pending instead of throwing again.
// @tg: implements:: [[openspec:language-bindings#Errors are typed and panics do not cross]]
fn throw(env: &Env, e: &credenza::CredenzaError) -> napi::Error {
    match env.throw_error(&e.to_string(), Some(e.code())) {
        Ok(()) => napi::Error::from_status(Status::PendingException),
        Err(other) => other,
    }
}

fn contain<T>(
    env: &Env,
    f: impl FnOnce() -> Result<T, credenza::CredenzaError>,
) -> napi::Result<T> {
    credenza::contain(f).map_err(|e| throw(env, &e))
}

/// The `code` of every error a call can throw: the facade's `CredenzaError` variant names.
/// `scripts/api-manifest` keeps this list equal to the UniFFI error enum.
#[napi(string_enum)]
pub enum CredenzaError {
    MalformedSignature,
    SignatureInvalid,
    OpenFailed,
    ProofTooWeak,
    NoVerifiedProof,
    ContextMismatch,
    UnknownContext,
    InputTooLarge,
    CanonicalizationLimit,
    InvalidDocument,
    DecodeError,
    KeyUnwrapFailed,
    OwnerNotFound,
    StoreLocked,
    UnsupportedLayout,
    ReadOnly,
    StorageFull,
    StoreFailed,
    DidLogInvalid,
    DidLogForked,
    DidInvalid,
    Unresolvable,
    NoRoute,
    NotPostQuantum,
    InternalError,
}

// --- enums and records ------------------------------------------------------------------------

#[napi(string_enum = "camelCase")]
pub enum Host {
    Relay,
    Core,
}

impl From<Host> for credenza::Host {
    fn from(h: Host) -> Self {
        match h {
            Host::Relay => Self::Relay,
            Host::Core => Self::Core,
        }
    }
}

#[napi(string_enum = "camelCase")]
pub enum Strength {
    Classical,
    PostQuantum,
    Hybrid,
}

impl From<Strength> for credenza::Strength {
    fn from(s: Strength) -> Self {
        match s {
            Strength::Classical => Self::Classical,
            Strength::PostQuantum => Self::PostQuantum,
            Strength::Hybrid => Self::Hybrid,
        }
    }
}

impl From<credenza::Strength> for Strength {
    fn from(s: credenza::Strength) -> Self {
        match s {
            credenza::Strength::Classical => Self::Classical,
            credenza::Strength::PostQuantum => Self::PostQuantum,
            credenza::Strength::Hybrid => Self::Hybrid,
        }
    }
}

#[napi(string_enum = "camelCase")]
pub enum CanonHash {
    Sha256,
    Sha384,
}

impl From<CanonHash> for credenza::CanonHash {
    fn from(h: CanonHash) -> Self {
        match h {
            CanonHash::Sha256 => Self::Sha256,
            CanonHash::Sha384 => Self::Sha384,
        }
    }
}

/// Bounds on one document's work.
#[napi(object)]
pub struct Limits {
    pub max_bytes: u32,
    pub max_depth: u32,
    pub max_contexts: u32,
    pub max_quads: u32,
    pub max_hndq_calls: u32,
}

impl From<Limits> for credenza::Limits {
    fn from(l: Limits) -> Self {
        Self {
            max_bytes: l.max_bytes.into(),
            max_depth: l.max_depth.into(),
            max_contexts: l.max_contexts.into(),
            max_quads: l.max_quads.into(),
            max_hndq_calls: l.max_hndq_calls.into(),
        }
    }
}

#[napi(object)]
pub struct ExpandOptions {
    pub base: Option<String>,
    pub expand_context: Option<String>,
    pub json_ld_1_0: bool,
}

impl From<ExpandOptions> for credenza::ExpandOptions {
    fn from(o: ExpandOptions) -> Self {
        Self {
            base: o.base,
            expand_context: o.expand_context,
            json_ld_1_0: o.json_ld_1_0,
        }
    }
}

/// The default limits (1 MiB, depth 32, 16 contexts, 100,000 quads, 10,000 HNDQ calls).
#[napi(catch_unwind)]
pub fn default_limits() -> Limits {
    let d = credenza::Limits::default();
    let n = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
    Limits {
        max_bytes: n(d.max_bytes),
        max_depth: n(d.max_depth),
        max_contexts: n(d.max_contexts),
        max_quads: n(d.max_quads),
        max_hndq_calls: n(d.max_hndq_calls),
    }
}

// --- model objects ----------------------------------------------------------------------------

macro_rules! object {
    ($name:ident) => {
        #[napi]
        pub struct $name(credenza::$name);

        #[napi]
        impl $name {
            /// Decode from the oracle JSON format.
            #[napi(factory, catch_unwind)]
            pub fn from_json(env: &Env, json: String) -> napi::Result<Self> {
                contain(env, || credenza::$name::from_json(&json)).map(Self)
            }

            /// The JCS form of the value.
            #[napi(catch_unwind)]
            pub fn to_json(&self, env: &Env) -> napi::Result<String> {
                contain(env, || Ok(self.0.to_json()))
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

#[napi(catch_unwind)]
pub fn decide(
    env: &Env,
    state: &State,
    policy: &Policy,
    message: &Message,
) -> napi::Result<Decision> {
    contain(env, || {
        Ok(Decision(credenza::decide(&state.0, &policy.0, &message.0)))
    })
}

#[napi(catch_unwind)]
pub fn route(
    env: &Env,
    host: Host,
    state: &State,
    policy: &Policy,
    message: &Message,
) -> napi::Result<Outcome> {
    contain(env, || {
        Ok(Outcome(credenza::route(
            host.into(),
            &state.0,
            &policy.0,
            &message.0,
        )))
    })
}

#[napi(catch_unwind)]
pub fn visible(
    env: &Env,
    state: &State,
    grant: &Grant,
    record: &Record,
    at: i64,
) -> napi::Result<bool> {
    let at = u64::try_from(at).map_err(|_| {
        throw(
            env,
            &credenza::CredenzaError::DecodeError("at must not be negative".into()),
        )
    })?;
    contain(env, || {
        Ok(credenza::visible(&state.0, &grant.0, &record.0, at))
    })
}

#[napi(catch_unwind)]
pub fn policy_wf(env: &Env, policy: &Policy) -> napi::Result<bool> {
    contain(env, || Ok(credenza::policy_wf(&policy.0)))
}

#[napi(catch_unwind)]
pub fn accept_composite(env: &Env, ed25519: bool, ml_dsa_65: bool) -> napi::Result<bool> {
    contain(env, || Ok(credenza::accept_composite(ed25519, ml_dsa_65)))
}

#[napi(catch_unwind)]
pub fn accept_inbound(
    env: &Env,
    required: Strength,
    proofs_json: String,
) -> napi::Result<Strength> {
    contain(env, || {
        credenza::accept_inbound(required.into(), &proofs_json)
    })
    .map(Strength::from)
}

#[napi(catch_unwind)]
pub fn jcs(env: &Env, json: String) -> napi::Result<String> {
    contain(env, || credenza::jcs(&json))
}

// --- keys ---------------------------------------------------------------------------------------

/// The host keystore object: `wrap` and `unwrap`, called synchronously on the calling thread.
struct Kek<'a>(&'a Object<'a>);

impl Kek<'_> {
    fn call(&self, name: &str, bytes: &[u8]) -> Result<Vec<u8>, credenza::HostError> {
        let host = |e: napi::Error| credenza::HostError(e.reason.clone());
        let f: Function<Buffer, Buffer> = self.0.get_named_property(name).map_err(host)?;
        let out = f
            .apply(self.0, Buffer::from(bytes.to_vec()))
            .map_err(host)?;
        Ok(out.to_vec())
    }
}

impl credenza::KeyEncryptionKey for Kek<'_> {
    fn wrap(&self, dek: &[u8]) -> Result<Vec<u8>, credenza::HostError> {
        self.call("wrap", dek)
    }
    fn unwrap(&self, wrapped: &[u8]) -> Result<Vec<u8>, credenza::HostError> {
        self.call("unwrap", wrapped)
    }
}

/// A composite Ed25519 + ML-DSA-65 signing key; its private half never leaves the core.
#[napi]
pub struct CompositeKey(credenza::CompositeKey);

#[napi]
impl CompositeKey {
    #[napi(factory, catch_unwind)]
    pub fn generate(env: &Env) -> napi::Result<Self> {
        contain(env, credenza::CompositeKey::generate).map(Self)
    }

    #[napi(
        factory,
        catch_unwind,
        ts_args_type = "blob: Buffer, kek: { wrap(dek: Buffer): Buffer; unwrap(wrapped: Buffer): Buffer }"
    )]
    pub fn import_wrapped(env: &Env, blob: Buffer, kek: Object) -> napi::Result<Self> {
        contain(env, || {
            credenza::CompositeKey::import_wrapped(&blob, &Kek(&kek))
        })
        .map(Self)
    }

    #[napi(catch_unwind)]
    pub fn public_multikey(&self, env: &Env) -> napi::Result<String> {
        contain(env, || Ok(self.0.public_multikey()))
    }

    #[napi(catch_unwind)]
    pub fn sign(&self, env: &Env, payload_json: String) -> napi::Result<String> {
        contain(env, || self.0.sign(&payload_json))
    }

    /// The author signature of a message, for `signedMessage`.
    #[napi(catch_unwind)]
    pub fn sign_message(&self, env: &Env, message_json: String) -> napi::Result<String> {
        contain(env, || self.0.sign_message(&message_json))
    }

    #[napi(
        catch_unwind,
        ts_args_type = "kek: { wrap(dek: Buffer): Buffer; unwrap(wrapped: Buffer): Buffer }"
    )]
    pub fn export_wrapped(&self, env: &Env, kek: Object) -> napi::Result<Buffer> {
        contain(env, || self.0.export_wrapped(&Kek(&kek))).map(Buffer::from)
    }
}

/// An X-Wing seal key; its private half never leaves the core.
#[napi]
pub struct XWingKey(credenza::XWingKey);

#[napi]
impl XWingKey {
    #[napi(factory, catch_unwind)]
    pub fn generate(env: &Env) -> napi::Result<Self> {
        contain(env, credenza::XWingKey::generate).map(Self)
    }

    #[napi(
        factory,
        catch_unwind,
        ts_args_type = "blob: Buffer, kek: { wrap(dek: Buffer): Buffer; unwrap(wrapped: Buffer): Buffer }"
    )]
    pub fn import_wrapped(env: &Env, blob: Buffer, kek: Object) -> napi::Result<Self> {
        contain(env, || {
            credenza::XWingKey::import_wrapped(&blob, &Kek(&kek))
        })
        .map(Self)
    }

    #[napi(catch_unwind)]
    pub fn public_key(&self, env: &Env) -> napi::Result<String> {
        contain(env, || Ok(self.0.public_key()))
    }

    #[napi(catch_unwind)]
    pub fn open(&self, env: &Env, aad: Buffer, sealed: Buffer) -> napi::Result<Buffer> {
        contain(env, || self.0.open(&aad, &sealed)).map(Buffer::from)
    }

    #[napi(
        catch_unwind,
        ts_args_type = "kek: { wrap(dek: Buffer): Buffer; unwrap(wrapped: Buffer): Buffer }"
    )]
    pub fn export_wrapped(&self, env: &Env, kek: Object) -> napi::Result<Buffer> {
        contain(env, || self.0.export_wrapped(&Kek(&kek))).map(Buffer::from)
    }
}

#[napi(catch_unwind)]
pub fn verify_composite(
    env: &Env,
    public_multikey: String,
    payload_json: String,
    signature: String,
) -> napi::Result<()> {
    contain(env, || {
        credenza::verify_composite(&public_multikey, &payload_json, &signature)
    })
}

#[napi(catch_unwind)]
pub fn seal(
    env: &Env,
    recipient_public: String,
    aad: Buffer,
    plaintext: Buffer,
) -> napi::Result<Buffer> {
    contain(env, || credenza::seal(&recipient_public, &aad, &plaintext)).map(Buffer::from)
}

// --- JSON-LD --------------------------------------------------------------------------------------

/// The host context store object: `get(url)` returns the document's bytes, or null.
struct HostContexts<'a>(&'a Object<'a>);

impl credenza::ContextStore for HostContexts<'_> {
    fn get(&self, url: &str) -> Option<Vec<u8>> {
        let f: Function<String, Option<Buffer>> = self.0.get_named_property("get").ok()?;
        f.apply(self.0, url.to_owned())
            .ok()
            .flatten()
            .map(|b| b.to_vec())
    }
}

#[napi]
pub struct PinManifest(credenza::PinManifest);

#[napi]
impl PinManifest {
    /// The pins of the compiled-in contexts.
    #[napi(factory, catch_unwind)]
    pub fn builtin() -> Self {
        Self(credenza::PinManifest::builtin())
    }

    /// A copy with one more pin (64 lowercase hex digits).
    #[napi(catch_unwind)]
    pub fn with_pin(
        &self,
        env: &Env,
        url: String,
        sha256_hex: String,
    ) -> napi::Result<PinManifest> {
        contain(env, || self.0.with(&url, &sha256_hex)).map(PinManifest)
    }
}

#[napi]
pub struct Dataset(credenza::Dataset);

#[napi]
impl Dataset {
    /// Number of quads.
    #[napi(catch_unwind)]
    pub fn quad_count(&self, env: &Env) -> napi::Result<u32> {
        contain(env, || Ok(u32::try_from(self.0.len()).unwrap_or(u32::MAX)))
    }
}

#[napi(
    catch_unwind,
    ts_args_type = "doc: string, pins: PinManifest, store: { get(url: string): Buffer | null | undefined }, limits: Limits, options: ExpandOptions"
)]
pub fn expand(
    env: &Env,
    doc: String,
    pins: &PinManifest,
    store: Object,
    limits: Limits,
    options: ExpandOptions,
) -> napi::Result<Dataset> {
    let options = options.into();
    contain(env, || {
        credenza::expand(
            &doc,
            &pins.0,
            &HostContexts(&store),
            limits.into(),
            &options,
        )
    })
    .map(Dataset)
}

#[napi(catch_unwind)]
pub fn canonicalize(
    env: &Env,
    dataset: &Dataset,
    hash: CanonHash,
    limits: Limits,
) -> napi::Result<String> {
    contain(env, || {
        credenza::canonicalize(&dataset.0, hash.into(), limits.into())
    })
}

// --- owner storage and ingest ---------------------------------------------------------------------

#[napi(string_enum = "camelCase")]
pub enum OpenMode {
    Read,
    Write,
    Create,
}

impl From<OpenMode> for credenza::OpenMode {
    fn from(m: OpenMode) -> Self {
        match m {
            OpenMode::Read => Self::Read,
            OpenMode::Write => Self::Write,
            OpenMode::Create => Self::Create,
        }
    }
}

#[napi(string_enum = "camelCase")]
pub enum IngestOutcome {
    Admitted,
    Existing,
    Refused,
    ReceiptOnly,
}

impl From<credenza::IngestOutcome> for IngestOutcome {
    fn from(o: credenza::IngestOutcome) -> Self {
        match o {
            credenza::IngestOutcome::Admitted => Self::Admitted,
            credenza::IngestOutcome::Existing => Self::Existing,
            credenza::IngestOutcome::Refused => Self::Refused,
            credenza::IngestOutcome::ReceiptOnly => Self::ReceiptOnly,
        }
    }
}

/// The result of `Store.ingest`; fields that do not apply to the outcome are absent.
#[napi(object)]
pub struct IngestResult {
    pub outcome: IngestOutcome,
    pub record_cid: Option<String>,
    pub witness_json: Option<String>,
    pub stage: Option<String>,
    pub rule: Option<String>,
    pub receipt: Option<String>,
    pub error: Option<String>,
}

impl From<credenza::IngestResult> for IngestResult {
    fn from(r: credenza::IngestResult) -> Self {
        Self {
            outcome: r.outcome.into(),
            record_cid: r.record_cid,
            witness_json: r.witness_json,
            stage: r.stage,
            rule: r.rule,
            receipt: r.receipt,
            error: r.error,
        }
    }
}

#[napi(string_enum = "camelCase")]
pub enum ImportOutcome {
    Imported,
    Refused,
}

impl From<credenza::ImportOutcome> for ImportOutcome {
    fn from(o: credenza::ImportOutcome) -> Self {
        match o {
            credenza::ImportOutcome::Imported => Self::Imported,
            credenza::ImportOutcome::Refused => Self::Refused,
        }
    }
}

/// The result of `Store.importDid`; fields that do not apply to the outcome are absent.
#[napi(object)]
pub struct ImportResult {
    pub outcome: ImportOutcome,
    pub did: Option<String>,
    pub records: Vec<String>,
    pub stage: Option<String>,
    pub rule: Option<String>,
    pub receipt: Option<String>,
}

impl From<credenza::ImportResult> for ImportResult {
    fn from(r: credenza::ImportResult) -> Self {
        Self {
            outcome: r.outcome.into(),
            did: r.did,
            records: r.records,
            stage: r.stage,
            rule: r.rule,
            receipt: r.receipt,
        }
    }
}

/// The owner's composite signature over `DidSource.importRequest()`, and the signer's VID.
#[napi(object)]
pub struct OwnerSignature {
    pub signer: String,
    pub signature: String,
}

/// What `Store.issueGrant` issues: issuer and grantee VIDs, the scope as JSON and, for a
/// delegated grant, the id of the grant it narrows.
#[napi(object)]
pub struct GrantSpec {
    pub issuer: String,
    pub grantee: String,
    pub scope_json: String,
    pub parent: Option<String>,
}

impl From<GrantSpec> for credenza::GrantSpec {
    fn from(s: GrantSpec) -> Self {
        Self {
            issuer: s.issuer,
            grantee: s.grantee,
            scope_json: s.scope_json,
            parent: s.parent,
        }
    }
}

/// The result of `Store.issueGrant`: the grant id and the ingest result of its record.
#[napi(object)]
pub struct GrantResult {
    pub grant_id: String,
    pub result: IngestResult,
}

impl From<credenza::GrantResult> for GrantResult {
    fn from(r: credenza::GrantResult) -> Self {
        Self {
            grant_id: r.grant_id,
            result: r.result.into(),
        }
    }
}

#[napi(string_enum = "camelCase")]
pub enum RecordOp {
    Create,
    Update,
    Delete,
}

impl From<RecordOp> for credenza::RecordOp {
    fn from(o: RecordOp) -> Self {
        match o {
            RecordOp::Create => Self::Create,
            RecordOp::Update => Self::Update,
            RecordOp::Delete => Self::Delete,
        }
    }
}

/// A record write for `Store.writeRecord`: a message by `author` under the protocol at `path`,
/// carrying `data` as `dataFormat`, acting under `grant` when the author is not the owner.
#[napi(object)]
pub struct RecordWrite {
    pub op: RecordOp,
    pub author: String,
    pub protocol_uri: String,
    pub protocol_hash: String,
    pub path: Vec<String>,
    pub parent: Option<String>,
    pub recipient: Option<String>,
    pub grant: Option<String>,
    pub data: Option<Buffer>,
    pub data_format: Option<String>,
}

impl From<RecordWrite> for credenza::RecordWrite {
    fn from(w: RecordWrite) -> Self {
        Self {
            op: w.op.into(),
            author: w.author,
            protocol_uri: w.protocol_uri,
            protocol_hash: w.protocol_hash,
            path: w.path,
            parent: w.parent,
            recipient: w.recipient,
            grant: w.grant,
            data: w.data.map(|d| d.to_vec()),
            data_format: w.data_format,
        }
    }
}

/// A local subscription of one store: a pull-based handle, polled with `Store.poll`. No callback
/// crosses the boundary (m1-records-api task 7.1).
#[napi]
pub struct Subscription(credenza::Subscription);

#[napi]
impl Subscription {
    /// Whether the subscription has ended: no later poll delivers anything.
    #[napi(catch_unwind)]
    pub fn is_ended(&self, env: &Env) -> napi::Result<bool> {
        contain(env, || Ok(self.0.is_ended()))
    }
}

/// The base beneath the inputs compiled from the store (relationships, facts, host, contexts, test
/// overrides), from JSON (design D18 of m1-storage-ingest, task 5.13 of m1-protocols-grants-policy).
#[napi]
pub struct Inputs(credenza::Inputs);

#[napi]
impl Inputs {
    /// Decode an inputs document (`{}`: no protocol, grant or policy).
    #[napi(factory, catch_unwind)]
    pub fn from_json(env: &Env, json: String) -> napi::Result<Self> {
        contain(env, || credenza::Inputs::from_json(&json)).map(Self)
    }

    /// The JCS form of the document, defaults filled in.
    #[napi(catch_unwind)]
    pub fn to_json(&self, env: &Env) -> napi::Result<String> {
        contain(env, || Ok(self.0.to_json()))
    }
}

/// What an owner imports: a did:webvh log or a `did:peer:2`.
#[napi]
pub struct DidSource(credenza::DidSource);

#[napi]
impl DidSource {
    /// A did:webvh log (JSON Lines) and its witness file, if any.
    #[napi(factory, catch_unwind)]
    pub fn webvh(log: Buffer, witness: Option<Buffer>) -> Self {
        Self(credenza::DidSource::webvh(&log, witness.as_deref()))
    }

    /// A `did:peer:2` identifier.
    #[napi(factory, catch_unwind)]
    pub fn peer(did: String) -> Self {
        Self(credenza::DidSource::peer(&did))
    }

    /// The JSON request the owner signs with `CompositeKey.sign`.
    #[napi(catch_unwind)]
    pub fn import_request(&self, env: &Env) -> napi::Result<String> {
        contain(env, || self.0.import_request())
    }
}

/// One owner's store under a directory of the native filesystem.
#[napi]
pub struct Store(credenza::Store);

#[napi]
impl Store {
    #[napi(factory, catch_unwind)]
    pub fn open(env: &Env, root: String, owner_vid: String, mode: OpenMode) -> napi::Result<Self> {
        contain(env, || {
            credenza::Store::open(&root, &owner_vid, mode.into())
        })
        .map(Self)
    }

    #[napi(catch_unwind)]
    pub fn owner_vid(&self, env: &Env) -> napi::Result<String> {
        contain(env, || Ok(self.0.owner_vid()))
    }

    #[napi(catch_unwind)]
    pub fn ingest(
        &self,
        env: &Env,
        signed_message: Buffer,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<IngestResult> {
        contain(env, || {
            self.0.ingest(&signed_message, inputs.map(|i| &i.0), now_ms)
        })
        .map(IngestResult::from)
    }

    #[napi(catch_unwind)]
    pub fn install_protocol(
        &self,
        env: &Env,
        owner_key: &CompositeKey,
        document_json: String,
        now_ms: i64,
    ) -> napi::Result<IngestResult> {
        contain(env, || {
            self.0
                .install_protocol(&owner_key.0, &document_json, now_ms)
        })
        .map(IngestResult::from)
    }

    #[napi(catch_unwind)]
    pub fn issue_grant(
        &self,
        env: &Env,
        issuer_key: &CompositeKey,
        spec: GrantSpec,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<GrantResult> {
        let spec = credenza::GrantSpec::from(spec);
        contain(env, || {
            self.0
                .issue_grant(&issuer_key.0, &spec, inputs.map(|i| &i.0), now_ms)
        })
        .map(GrantResult::from)
    }

    #[napi(catch_unwind)]
    pub fn revoke_grant(
        &self,
        env: &Env,
        revoker: String,
        revoker_key: &CompositeKey,
        grant_id: String,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<IngestResult> {
        contain(env, || {
            self.0.revoke_grant(
                &revoker,
                &revoker_key.0,
                &grant_id,
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
        .map(IngestResult::from)
    }

    #[napi(catch_unwind)]
    pub fn write_policy(
        &self,
        env: &Env,
        owner_key: &CompositeKey,
        policy_json: String,
        now_ms: i64,
    ) -> napi::Result<IngestResult> {
        contain(env, || {
            self.0.write_policy(&owner_key.0, &policy_json, now_ms)
        })
        .map(IngestResult::from)
    }

    #[napi(catch_unwind)]
    pub fn import_did(
        &self,
        env: &Env,
        source: &DidSource,
        owner_signature: OwnerSignature,
        now_ms: i64,
    ) -> napi::Result<ImportResult> {
        let sig = credenza::OwnerSignature {
            signer: owner_signature.signer,
            signature: owner_signature.signature,
        };
        contain(env, || self.0.import_did(&source.0, &sig, now_ms)).map(ImportResult::from)
    }

    #[napi(catch_unwind)]
    pub fn write_record(
        &self,
        env: &Env,
        author_key: &CompositeKey,
        write: RecordWrite,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<IngestResult> {
        let write = credenza::RecordWrite::from(write);
        contain(env, || {
            self.0
                .write_record(&author_key.0, &write, inputs.map(|i| &i.0), now_ms)
        })
        .map(IngestResult::from)
    }

    #[napi(catch_unwind)]
    pub fn query(
        &self,
        env: &Env,
        request_json: String,
        grant: Option<String>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<String> {
        contain(env, || {
            self.0.query(
                &request_json,
                grant.as_deref(),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
    }

    #[napi(catch_unwind)]
    pub fn read(
        &self,
        env: &Env,
        record_id: String,
        grant: Option<String>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<String> {
        contain(env, || {
            self.0
                .read(&record_id, grant.as_deref(), inputs.map(|i| &i.0), now_ms)
        })
    }

    #[napi(catch_unwind)]
    pub fn subscribe(
        &self,
        env: &Env,
        filter_json: String,
        grant: Option<String>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<Subscription> {
        contain(env, || {
            self.0
                .subscribe(&filter_json, grant.as_deref(), inputs.map(|i| &i.0), now_ms)
        })
        .map(Subscription)
    }

    #[napi(catch_unwind)]
    pub fn poll(
        &self,
        env: &Env,
        subscription: &Subscription,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<Vec<String>> {
        contain(env, || {
            self.0.poll(&subscription.0, inputs.map(|i| &i.0), now_ms)
        })
    }

    /// Receive a TSP message sealed to the owner (`owner` is the store owner's party).
    #[napi(
        catch_unwind,
        ts_args_type = "owner: TspParty, envelope: Buffer, resolver: Resolver, fetch: { get(url: string, limit: number, timeoutMs: number): FetchResponse }, inputs: Inputs | undefined | null, nowMs: number"
    )]
    #[allow(clippy::too_many_arguments)]
    pub fn receive(
        &self,
        env: &Env,
        owner: &TspParty,
        envelope: Buffer,
        resolver: &Resolver,
        fetch: Object,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<ReceiveResult> {
        contain(env, || {
            self.0.receive(
                &owner.0,
                &envelope,
                &resolver.0,
                &HostFetch(&fetch),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
        .map(ReceiveResult::from)
    }

    /// Expire chunked uploads whose window ended; the receipts written.
    #[napi(catch_unwind)]
    pub fn expire_uploads(&self, env: &Env, now_ms: i64) -> napi::Result<Vec<String>> {
        contain(env, || self.0.expire_uploads(now_ms))
    }

    /// The mailbox entries after `cursor` the owner (`grant` null) or the grantee of `grant` may
    /// pull and `filterJson` matches, at most `limit`: JCS `{"t":"entries","es":[..]}`.
    #[napi(catch_unwind)]
    #[allow(clippy::too_many_arguments)]
    pub fn mailbox_pull(
        &self,
        env: &Env,
        cursor: i64,
        filter_json: String,
        limit: i64,
        grant: Option<String>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<String> {
        contain(env, || {
            self.0.mailbox_pull(
                count(cursor, "cursor")?,
                &filter_json,
                count(limit, "limit")?,
                grant.as_deref(),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// Ack `targetJson` (`{"t":"one","h":..}` or `{"t":"upTo","seq":..}`): `{"t":"acked","n":..}`.
    #[napi(catch_unwind)]
    pub fn mailbox_ack(
        &self,
        env: &Env,
        target_json: String,
        grant: Option<String>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<String> {
        contain(env, || {
            self.0
                .mailbox_ack(&target_json, grant.as_deref(), inputs.map(|i| &i.0), now_ms)
        })
    }

    /// Claim entry `hash` for `durationMs`: `{"t":"leased","expires":..}` or an error result.
    #[napi(catch_unwind)]
    pub fn mailbox_claim(
        &self,
        env: &Env,
        hash: String,
        duration_ms: i64,
        grant: Option<String>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<String> {
        contain(env, || {
            self.0.mailbox_claim(
                &hash,
                count(duration_ms, "durationMs")?,
                grant.as_deref(),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// Release the caller's lease on entry `hash`: `{"t":"released"}`.
    #[napi(catch_unwind)]
    pub fn mailbox_release(
        &self,
        env: &Env,
        hash: String,
        grant: Option<String>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<String> {
        contain(env, || {
            self.0
                .mailbox_release(&hash, grant.as_deref(), inputs.map(|i| &i.0), now_ms)
        })
    }

    /// What a mailbox subscription after `cursor` delivers now: `{"entries":[..],"ended":..}`.
    #[napi(catch_unwind)]
    pub fn mailbox_subscribe(
        &self,
        env: &Env,
        cursor: i64,
        filter_json: String,
        grant: Option<String>,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<String> {
        contain(env, || {
            self.0.mailbox_subscribe(
                count(cursor, "cursor")?,
                &filter_json,
                grant.as_deref(),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
    }

    /// The state of the owner's relationship with `peer`.
    #[napi(catch_unwind)]
    pub fn relationship_state(&self, env: &Env, peer: String) -> napi::Result<String> {
        contain(env, || self.0.relationship_state(&peer))
    }

    /// The owner asks `peer` for a relationship; the TSP request to send.
    #[napi(
        catch_unwind,
        ts_args_type = "owner: TspParty, peer: string, resolver: Resolver, fetch: { get(url: string, limit: number, timeoutMs: number): FetchResponse }, inputs: Inputs | undefined | null, nowMs: number"
    )]
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_request(
        &self,
        env: &Env,
        owner: &TspParty,
        peer: String,
        resolver: &Resolver,
        fetch: Object,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<RelationshipResult> {
        contain(env, || {
            self.0.relationship_request(
                &owner.0,
                &peer,
                &resolver.0,
                &HostFetch(&fetch),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
        .map(RelationshipResult::from)
    }

    /// Receive `peer`'s relationship request, accept or cancel sent to the owner VID.
    #[napi(
        catch_unwind,
        ts_args_type = "owner: TspParty, peer: string, envelope: Buffer, resolver: Resolver, fetch: { get(url: string, limit: number, timeoutMs: number): FetchResponse }, inputs: Inputs | undefined | null, nowMs: number"
    )]
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_receive(
        &self,
        env: &Env,
        owner: &TspParty,
        peer: String,
        envelope: Buffer,
        resolver: &Resolver,
        fetch: Object,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<RelationshipResult> {
        contain(env, || {
            self.0.relationship_receive(
                &owner.0,
                &peer,
                &envelope,
                &resolver.0,
                &HostFetch(&fetch),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
        .map(RelationshipResult::from)
    }

    /// The owner approves `peer`'s pending request; the TSP accept to send.
    #[napi(
        catch_unwind,
        ts_args_type = "owner: TspParty, peer: string, resolver: Resolver, fetch: { get(url: string, limit: number, timeoutMs: number): FetchResponse }, inputs: Inputs | undefined | null, nowMs: number"
    )]
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_approve(
        &self,
        env: &Env,
        owner: &TspParty,
        peer: String,
        resolver: &Resolver,
        fetch: Object,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<RelationshipResult> {
        contain(env, || {
            self.0.relationship_approve(
                &owner.0,
                &peer,
                &resolver.0,
                &HostFetch(&fetch),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
        .map(RelationshipResult::from)
    }

    /// The owner declines `peer`'s pending request; the peer is not told.
    #[napi(catch_unwind)]
    pub fn relationship_decline(
        &self,
        env: &Env,
        peer: String,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<RelationshipResult> {
        contain(env, || {
            self.0
                .relationship_decline(&peer, inputs.map(|i| &i.0), now_ms)
        })
        .map(RelationshipResult::from)
    }

    /// The owner cancels its relationship with `peer`; the TSP cancel to send, when it was live.
    #[napi(
        catch_unwind,
        ts_args_type = "owner: TspParty, peer: string, resolver: Resolver, fetch: { get(url: string, limit: number, timeoutMs: number): FetchResponse }, inputs: Inputs | undefined | null, nowMs: number"
    )]
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_cancel(
        &self,
        env: &Env,
        owner: &TspParty,
        peer: String,
        resolver: &Resolver,
        fetch: Object,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<RelationshipResult> {
        contain(env, || {
            self.0.relationship_cancel(
                &owner.0,
                &peer,
                &resolver.0,
                &HostFetch(&fetch),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
        .map(RelationshipResult::from)
    }

    /// The owner blocks `peer`; the TSP cancel to send, when the relationship was live.
    #[napi(
        catch_unwind,
        ts_args_type = "owner: TspParty, peer: string, resolver: Resolver, fetch: { get(url: string, limit: number, timeoutMs: number): FetchResponse }, inputs: Inputs | undefined | null, nowMs: number"
    )]
    #[allow(clippy::too_many_arguments)]
    pub fn relationship_block(
        &self,
        env: &Env,
        owner: &TspParty,
        peer: String,
        resolver: &Resolver,
        fetch: Object,
        inputs: Option<&Inputs>,
        now_ms: i64,
    ) -> napi::Result<RelationshipResult> {
        contain(env, || {
            self.0.relationship_block(
                &owner.0,
                &peer,
                &resolver.0,
                &HostFetch(&fetch),
                inputs.map(|i| &i.0),
                now_ms,
            )
        })
        .map(RelationshipResult::from)
    }
}

#[napi(catch_unwind)]
pub fn peer_did(env: &Env, public_multikey: String) -> napi::Result<String> {
    contain(env, || credenza::peer_did(&public_multikey))
}

#[napi(catch_unwind)]
pub fn signed_message(
    env: &Env,
    message_json: String,
    author_sig: String,
    data: Option<Buffer>,
) -> napi::Result<Buffer> {
    contain(env, || {
        credenza::signed_message(&message_json, &author_sig, data.as_deref())
    })
    .map(Buffer::from)
}

#[napi(catch_unwind)]
pub fn data_cid(env: &Env, data: Buffer) -> napi::Result<String> {
    contain(env, || Ok(credenza::data_cid(&data)))
}

#[napi(catch_unwind)]
pub fn protocol_hash(env: &Env, document_json: String) -> napi::Result<String> {
    contain(env, || credenza::protocol_hash(&document_json))
}

// --- TSP -----------------------------------------------------------------------------------------

#[napi(string_enum = "camelCase")]
pub enum Custody {
    Node,
    Owner,
}

impl From<Custody> for credenza::Custody {
    fn from(c: Custody) -> Self {
        match c {
            Custody::Node => Self::Node,
            Custody::Owner => Self::Owner,
        }
    }
}

#[napi(string_enum = "camelCase")]
pub enum FetchFailure {
    Timeout,
    Tls,
    Transport,
}

impl From<FetchFailure> for credenza::FetchFailure {
    fn from(f: FetchFailure) -> Self {
        match f {
            FetchFailure::Timeout => Self::Timeout,
            FetchFailure::Tls => Self::Tls,
            FetchFailure::Transport => Self::Transport,
        }
    }
}

/// The host's answer to a DID-resolution GET: the HTTP status, a redirect's `location`, the body,
/// or a failure that produced no response.
#[napi(object)]
pub struct FetchResponse {
    pub status: u32,
    pub location: Option<String>,
    pub body: Buffer,
    pub failure: Option<FetchFailure>,
}

/// The host fetch object: `get(url, limit, timeoutMs)`, called synchronously on the calling
/// thread, lent for one call.
struct HostFetch<'a>(&'a Object<'a>);

impl credenza::DidFetch for HostFetch<'_> {
    fn get(
        &self,
        url: &str,
        limit: u64,
        timeout_ms: u64,
    ) -> Result<credenza::FetchResponse, credenza::HostError> {
        let host = |e: napi::Error| credenza::HostError(e.reason.clone());
        let f: Function<FnArgs<(String, u32, u32)>, FetchResponse> =
            self.0.get_named_property("get").map_err(host)?;
        let limit = u32::try_from(limit).unwrap_or(u32::MAX);
        let timeout = u32::try_from(timeout_ms).unwrap_or(u32::MAX);
        let r = f
            .apply(self.0, (url.to_owned(), limit, timeout).into())
            .map_err(host)?;
        Ok(credenza::FetchResponse {
            status: u16::try_from(r.status).unwrap_or(u16::MAX),
            location: r.location,
            body: r.body.to_vec(),
            failure: r.failure.map(Into::into),
        })
    }
}

#[napi(object)]
pub struct ResolvedVid {
    pub vid: String,
    pub endpoint: String,
    pub route: Vec<String>,
}

impl From<credenza::ResolvedVid> for ResolvedVid {
    fn from(r: credenza::ResolvedVid) -> Self {
        Self {
            vid: r.vid,
            endpoint: r.endpoint,
            route: r.route,
        }
    }
}

/// A sealed TSP message: the host sends `bytes` to `endpoint`, the transport of `to`.
#[napi(object)]
pub struct Sealed {
    pub to: String,
    pub endpoint: String,
    pub bytes: Buffer,
}

impl From<credenza::Sealed> for Sealed {
    fn from(s: credenza::Sealed) -> Self {
        Self {
            to: s.to,
            endpoint: s.endpoint,
            bytes: s.bytes.into(),
        }
    }
}

#[napi(string_enum = "camelCase")]
pub enum ReceiveOutcome {
    Admitted,
    Existing,
    Refused,
    ReceiptOnly,
    Pending,
    Mailbox,
}

impl From<credenza::ReceiveOutcome> for ReceiveOutcome {
    fn from(o: credenza::ReceiveOutcome) -> Self {
        match o {
            credenza::ReceiveOutcome::Admitted => Self::Admitted,
            credenza::ReceiveOutcome::Existing => Self::Existing,
            credenza::ReceiveOutcome::Refused => Self::Refused,
            credenza::ReceiveOutcome::ReceiptOnly => Self::ReceiptOnly,
            credenza::ReceiveOutcome::Pending => Self::Pending,
            credenza::ReceiveOutcome::Mailbox => Self::Mailbox,
        }
    }
}

#[napi(object)]
pub struct ReceiveResult {
    pub outcome: ReceiveOutcome,
    pub sender: Option<String>,
    pub record_cid: Option<String>,
    pub witness_json: Option<String>,
    pub stage: Option<String>,
    pub rule: Option<String>,
    pub receipt: Option<String>,
    pub error: Option<String>,
    /// For a mailbox operation: the reply, sealed to the sender, for the host to send.
    pub reply: Option<Buffer>,
}

/// What a relationship step did; `envelope` is the TSP message to send to the peer.
#[napi(object)]
pub struct RelationshipResult {
    pub peer: String,
    pub applied: bool,
    pub state: String,
    pub rule: Option<String>,
    pub receipt: Option<String>,
    pub envelope: Option<Buffer>,
}

impl From<credenza::RelationshipResult> for RelationshipResult {
    fn from(r: credenza::RelationshipResult) -> Self {
        Self {
            peer: r.peer,
            applied: r.applied,
            state: r.state,
            rule: r.rule,
            receipt: r.receipt,
            envelope: r.envelope.map(Buffer::from),
        }
    }
}

impl From<credenza::ReceiveResult> for ReceiveResult {
    fn from(r: credenza::ReceiveResult) -> Self {
        Self {
            outcome: r.outcome.into(),
            sender: r.sender,
            record_cid: r.record_cid,
            witness_json: r.witness_json,
            stage: r.stage,
            rule: r.rule,
            receipt: r.receipt,
            error: r.error,
            reply: r.reply.map(Buffer::from),
        }
    }
}

/// A TSP party: a VID whose envelope keys stay in the core.
#[napi]
pub struct TspParty(credenza::TspParty);

#[napi]
impl TspParty {
    /// A fresh pairwise (or agent) `did:peer:2` party for the author key.
    #[napi(factory, catch_unwind)]
    pub fn pairwise(env: &Env, author_key: &CompositeKey, endpoint: String) -> napi::Result<Self> {
        contain(env, || {
            credenza::TspParty::pairwise(&author_key.0, &endpoint)
        })
        .map(Self)
    }

    /// A fresh party for an owner's did:webvh or a node's did:web.
    #[napi(factory, catch_unwind)]
    pub fn named(env: &Env, vid: String, endpoint: String) -> napi::Result<Self> {
        contain(env, || credenza::TspParty::named(&vid, &endpoint)).map(Self)
    }

    #[napi(catch_unwind)]
    pub fn vid(&self, env: &Env) -> napi::Result<String> {
        contain(env, || Ok(self.0.vid()))
    }

    #[napi(catch_unwind)]
    pub fn endpoint(&self, env: &Env) -> napi::Result<String> {
        contain(env, || Ok(self.0.endpoint()))
    }

    /// The JCS of the DID document this party publishes, `authorKey` as `#key-1`.
    #[napi(catch_unwind)]
    pub fn document_json(&self, env: &Env, author_key: &CompositeKey) -> napi::Result<String> {
        contain(env, || self.0.document_json(&author_key.0))
    }
}

/// DID resolution for TSP, with a node-time cache; the host lends its fetch per call.
#[napi]
pub struct Resolver(credenza::Resolver);

#[napi]
impl Resolver {
    #[napi(factory, catch_unwind)]
    pub fn new(env: &Env) -> napi::Result<Self> {
        contain(env, || Ok(credenza::Resolver::new())).map(Self)
    }

    #[napi(
        catch_unwind,
        ts_args_type = "fetch: { get(url: string, limit: number, timeoutMs: number): FetchResponse }, vid: string, atMs: number, refresh: boolean"
    )]
    pub fn resolve(
        &self,
        env: &Env,
        fetch: Object,
        vid: String,
        at_ms: i64,
        refresh: bool,
    ) -> napi::Result<ResolvedVid> {
        contain(env, || {
            self.0
                .resolve(&HostFetch(&fetch), &vid, node_ms(at_ms)?, refresh)
        })
        .map(ResolvedVid::from)
    }
}

/// A node-time instant for TSP: milliseconds since the epoch, never negative.
/// A non-negative count or sequence from JavaScript.
fn count(v: i64, name: &str) -> Result<u64, credenza::CredenzaError> {
    u64::try_from(v)
        .map_err(|_| credenza::CredenzaError::DecodeError(format!("{name} must not be negative")))
}

fn node_ms(ms: i64) -> Result<u64, credenza::CredenzaError> {
    u64::try_from(ms).map_err(|_| credenza::CredenzaError::InvalidDocument("negative time".into()))
}

/// An owner's did:webvh DID; its next update key stays inside the handle.
#[napi]
pub struct OwnerDid(credenza::OwnerDid);

#[napi]
impl OwnerDid {
    #[napi(factory, catch_unwind)]
    pub fn create(
        env: &Env,
        location: String,
        assertion_key: &CompositeKey,
        update_key: &CompositeKey,
        key_agreement: &XWingKey,
        now_ms: i64,
    ) -> napi::Result<Self> {
        contain(env, || {
            credenza::OwnerDid::create(
                &location,
                &assertion_key.0,
                &update_key.0,
                &key_agreement.0,
                now_ms,
            )
        })
        .map(Self)
    }

    #[napi(catch_unwind)]
    pub fn did(&self, env: &Env) -> napi::Result<String> {
        contain(env, || Ok(self.0.did()))
    }

    /// The log as `did.jsonl`.
    #[napi(catch_unwind)]
    pub fn log(&self, env: &Env) -> napi::Result<Buffer> {
        contain(env, || Ok(self.0.log())).map(Buffer::from)
    }

    /// Publish `party`'s TSP methods and the route in a new version; the new log.
    #[napi(catch_unwind)]
    pub fn onboard(
        &self,
        env: &Env,
        party: &TspParty,
        route: Vec<String>,
        now_ms: i64,
    ) -> napi::Result<Buffer> {
        contain(env, || self.0.onboard(&party.0, &route, now_ms)).map(Buffer::from)
    }

    /// The relay's `onboard` payload: the log signed for import and the node delegation write.
    #[napi(catch_unwind)]
    pub fn onboard_payload(
        &self,
        env: &Env,
        assertion_key: &CompositeKey,
        delegation: GrantSpec,
        now_ms: i64,
    ) -> napi::Result<Buffer> {
        let delegation = credenza::GrantSpec::from(delegation);
        contain(env, || {
            self.0
                .onboard_payload(&assertion_key.0, &delegation, now_ms)
        })
        .map(Buffer::from)
    }

    /// The offboarding request: the revocation of the node delegation `grant_id`.
    #[napi(catch_unwind)]
    pub fn offboard_payload(
        &self,
        env: &Env,
        assertion_key: &CompositeKey,
        grant_id: String,
        now_ms: i64,
    ) -> napi::Result<Buffer> {
        contain(env, || {
            self.0.offboard_payload(&assertion_key.0, &grant_id, now_ms)
        })
        .map(Buffer::from)
    }
}

/// Seal `payload` for the owner by custody along its published route; the host sends the bytes.
#[napi(
    catch_unwind,
    ts_args_type = "custody: Custody, sender: TspParty, ownerVid: string, resolver: Resolver, fetch: { get(url: string, limit: number, timeoutMs: number): FetchResponse }, atMs: number, refresh: boolean, payload: Buffer"
)]
#[allow(clippy::too_many_arguments)]
pub fn seal_to_owner(
    env: &Env,
    custody: Custody,
    sender: &TspParty,
    owner_vid: String,
    resolver: &Resolver,
    fetch: Object,
    at_ms: i64,
    refresh: bool,
    payload: Buffer,
) -> napi::Result<Sealed> {
    contain(env, || {
        credenza::seal_to_owner(
            custody.into(),
            &sender.0,
            &owner_vid,
            &resolver.0,
            &HostFetch(&fetch),
            node_ms(at_ms)?,
            refresh,
            &payload,
        )
    })
    .map(Sealed::from)
}

/// The chunk payloads of data above the inline limit (empty when it travels inline).
#[napi(catch_unwind)]
pub fn chunk_data(env: &Env, data: Buffer) -> napi::Result<Vec<Buffer>> {
    contain(env, || credenza::chunk_data(&data))
        .map(|chunks| chunks.into_iter().map(Buffer::from).collect())
}

// --- test only ------------------------------------------------------------------------------------

/// Panics inside the facade; the call must fail with `InternalError` (feature `test-panic`).
#[cfg(feature = "test-panic")]
#[napi(catch_unwind)]
pub fn panic_for_test(env: &Env) -> napi::Result<()> {
    contain(env, credenza::__panic_for_test)
}
