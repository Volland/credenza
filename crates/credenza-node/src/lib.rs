//! napi-rs bindings over the `credenza` facade for Node (m0-bindings design D2, adr:0021). Thin by
//! rule: every export converts arguments, calls the facade inside `credenza::contain` and converts
//! the result; `catch_unwind` is set on every export as a second line. No `unsafe` is written by
//! hand (it is only in napi-rs macro output). No transport: communication is TSP (adr:0020).
//!
//! Errors reject or throw a JS `Error` whose `code` is the `CredenzaError` variant name.
// @tg: implements:: [[openspec:language-bindings#Binding crates are thin and unsafe only by generation]]
// @tg: implements:: [[openspec:language-bindings#No transport in bindings]]

use napi::bindgen_prelude::{Buffer, Function, JsObjectValue as _, Object};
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
struct Store<'a>(&'a Object<'a>);

impl credenza::ContextStore for Store<'_> {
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
        credenza::expand(&doc, &pins.0, &Store(&store), limits.into(), &options)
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

// --- test only ------------------------------------------------------------------------------------

/// Panics inside the facade; the call must fail with `InternalError` (feature `test-panic`).
#[cfg(feature = "test-panic")]
#[napi(catch_unwind)]
pub fn panic_for_test(env: &Env) -> napi::Result<()> {
    contain(env, credenza::__panic_for_test)
}
