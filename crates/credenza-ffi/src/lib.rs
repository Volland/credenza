//! UniFFI bindings over the `credenza` facade: Swift, Kotlin and Python from one interface
//! (m0-bindings design D2, adr:0021). Thin by rule: every export converts arguments, calls the
//! facade inside `credenza::contain` and converts the result. No decision, cryptographic or
//! canonicalization logic lives here, and no `unsafe` is written by hand (it is only in the code
//! UniFFI's macros expand). No transport: party-to-party communication is TSP (adr:0020).
// @tg: implements:: [[openspec:language-bindings#Binding crates are thin and unsafe only by generation]]
// @tg: implements:: [[openspec:language-bindings#No transport in bindings]]

use credenza::{CanonHash, ExpandOptions, Host, Limits, Strength};
use std::sync::Arc;

uniffi::setup_scaffolding!();

// --- errors ---------------------------------------------------------------------------------

/// A facade error. Every variant carries `code`, equal to the variant name, and a message.
// @tg: implements:: [[openspec:language-bindings#Errors are typed and panics do not cross]]
#[derive(Debug, uniffi::Error)]
pub enum CredenzaError {
    MalformedSignature { code: String, message: String },
    SignatureInvalid { code: String, message: String },
    OpenFailed { code: String, message: String },
    ProofTooWeak { code: String, message: String },
    NoVerifiedProof { code: String, message: String },
    ContextMismatch { code: String, message: String },
    UnknownContext { code: String, message: String },
    InputTooLarge { code: String, message: String },
    CanonicalizationLimit { code: String, message: String },
    InvalidDocument { code: String, message: String },
    DecodeError { code: String, message: String },
    KeyUnwrapFailed { code: String, message: String },
    InternalError { code: String, message: String },
}

impl std::fmt::Display for CredenzaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::MalformedSignature { code, message }
        | Self::SignatureInvalid { code, message }
        | Self::OpenFailed { code, message }
        | Self::ProofTooWeak { code, message }
        | Self::NoVerifiedProof { code, message }
        | Self::ContextMismatch { code, message }
        | Self::UnknownContext { code, message }
        | Self::InputTooLarge { code, message }
        | Self::CanonicalizationLimit { code, message }
        | Self::InvalidDocument { code, message }
        | Self::DecodeError { code, message }
        | Self::KeyUnwrapFailed { code, message }
        | Self::InternalError { code, message }) = self;
        write!(f, "{code}: {message}")
    }
}

impl std::error::Error for CredenzaError {}

impl From<credenza::CredenzaError> for CredenzaError {
    fn from(e: credenza::CredenzaError) -> Self {
        use credenza::CredenzaError as E;
        let code = e.code().to_owned();
        match e {
            E::MalformedSignature(message) => Self::MalformedSignature { code, message },
            E::SignatureInvalid(message) => Self::SignatureInvalid { code, message },
            E::OpenFailed(message) => Self::OpenFailed { code, message },
            E::ProofTooWeak(message) => Self::ProofTooWeak { code, message },
            E::NoVerifiedProof(message) => Self::NoVerifiedProof { code, message },
            E::ContextMismatch(message) => Self::ContextMismatch { code, message },
            E::UnknownContext(message) => Self::UnknownContext { code, message },
            E::InputTooLarge(message) => Self::InputTooLarge { code, message },
            E::CanonicalizationLimit(message) => Self::CanonicalizationLimit { code, message },
            E::InvalidDocument(message) => Self::InvalidDocument { code, message },
            E::DecodeError(message) => Self::DecodeError { code, message },
            E::KeyUnwrapFailed(message) => Self::KeyUnwrapFailed { code, message },
            E::InternalError(message) => Self::InternalError { code, message },
        }
    }
}

/// A failure reported by a host callback.
#[derive(Debug, uniffi::Error)]
pub enum HostError {
    Failed { message: String },
}

impl std::fmt::Display for HostError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self::Failed { message } = self;
        write!(f, "host error: {message}")
    }
}

impl std::error::Error for HostError {}

/// UniFFI's callback machinery reports a failed foreign call as this error.
impl From<uniffi::UnexpectedUniFFICallbackError> for HostError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed { message: e.reason }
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

struct Store(Arc<dyn ContextStore>);

impl credenza::ContextStore for Store {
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
    contain(|| credenza::expand(&doc, &pins.0, &Store(store), limits, &options))
        .map(|d| Arc::new(Dataset(d)))
}

#[uniffi::export]
pub fn canonicalize(dataset: &Dataset, hash: CanonHash, limits: Limits) -> Res<String> {
    contain(|| credenza::canonicalize(&dataset.0, hash, limits))
}

// --- test only ------------------------------------------------------------------------------------

/// Panics inside the facade; the call must fail with `InternalError` (feature `test-panic`).
#[cfg(feature = "test-panic")]
#[uniffi::export]
pub fn panic_for_test() -> Res<()> {
    contain(credenza::__panic_for_test)
}
