//! Pinned JSON-LD (cz-jsonld): expansion with pinned contexts and RDFC-1.0 canonicalization. The
//! dataset is an opaque object, so no N-Quads parser crosses the boundary.

use crate::CredenzaError;
use std::borrow::Cow;

pub use cz_jsonld::{CanonHash, ExpandOptions};

/// Bounds on one document's work (cz-jsonld `Limits`, design D2 of m0-pinned-jsonld), with `u64`
/// fields so every binding can carry them; values beyond the platform's `usize` saturate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: u64,
    pub max_depth: u64,
    pub max_contexts: u64,
    pub max_quads: u64,
    pub max_hndq_calls: u64,
}

impl Default for Limits {
    fn default() -> Self {
        let d = cz_jsonld::Limits::default();
        let w = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
        Self {
            max_bytes: w(d.max_bytes),
            max_depth: w(d.max_depth),
            max_contexts: w(d.max_contexts),
            max_quads: w(d.max_quads),
            max_hndq_calls: w(d.max_hndq_calls),
        }
    }
}

impl From<Limits> for cz_jsonld::Limits {
    fn from(l: Limits) -> Self {
        let n = |v: u64| usize::try_from(v).unwrap_or(usize::MAX);
        Self {
            max_bytes: n(l.max_bytes),
            max_depth: n(l.max_depth),
            max_contexts: n(l.max_contexts),
            max_quads: n(l.max_quads),
            max_hndq_calls: n(l.max_hndq_calls),
        }
    }
}

/// Context documents from the host (bytes only; trust comes from the [`PinManifest`]).
pub trait ContextStore: Send + Sync {
    fn get(&self, url: &str) -> Option<Vec<u8>>;
}

struct HostStore<'a>(&'a dyn ContextStore);

impl cz_jsonld::ContextStore for HostStore<'_> {
    fn get(&self, url: &str) -> Option<Cow<'_, [u8]>> {
        // Built-in contexts first, so a host needs to store only its own.
        cz_jsonld::BuiltinStore
            .get(url)
            .map(|b| Cow::Owned(b.into_owned()))
            .or_else(|| self.0.get(url).map(Cow::Owned))
    }
}

/// URL → SHA-256 of a context's bytes: the built-in pins plus the caller's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinManifest(cz_jsonld::PinManifest);

impl Default for PinManifest {
    fn default() -> Self {
        Self::builtin()
    }
}

impl PinManifest {
    /// The pins of the compiled-in contexts (VC v2, Data Integrity v2).
    pub fn builtin() -> Self {
        Self(cz_jsonld::PinManifest::builtin())
    }

    /// Add or replace a pin; `sha256_hex` is 64 lowercase hex digits.
    pub fn with(&self, url: &str, sha256_hex: &str) -> Result<Self, CredenzaError> {
        let bad = || CredenzaError::DecodeError("pin must be 64 lowercase hex digits".into());
        if sha256_hex.len() != 64 {
            return Err(bad());
        }
        let mut h = [0u8; 32];
        for (i, out) in h.iter_mut().enumerate() {
            let pair = sha256_hex.get(2 * i..2 * i + 2).ok_or_else(bad)?;
            if pair.bytes().any(|c| c.is_ascii_uppercase()) {
                return Err(bad());
            }
            *out = u8::from_str_radix(pair, 16).map_err(|_| bad())?;
        }
        Ok(Self(self.0.clone().with(url, h)))
    }
}

/// An RDF dataset produced by [`expand`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dataset(cz_jsonld::Dataset);

impl Dataset {
    /// Number of quads.
    pub fn len(&self) -> u64 {
        u64::try_from(self.0.quads().len()).unwrap_or(u64::MAX)
    }

    pub fn is_empty(&self) -> bool {
        self.0.quads().is_empty()
    }
}

/// Expand a JSON-LD document with pinned contexts only and convert it to an RDF dataset.
// @tg: implements:: [[openspec:language-bindings#Bindings return what the core returns]]
pub fn expand(
    doc: &str,
    pins: &PinManifest,
    store: &dyn ContextStore,
    limits: Limits,
    options: &ExpandOptions,
) -> Result<Dataset, CredenzaError> {
    let host = HostStore(store);
    let limits = cz_jsonld::Limits::from(limits);
    let expanded = cz_jsonld::expand_document(doc.as_bytes(), &host, &pins.0, &limits, options)?;
    Ok(Dataset(cz_jsonld::to_dataset(expanded, &limits)?))
}

/// RDFC-1.0 canonical N-Quads of a dataset, bounded by `limits.max_hndq_calls`.
pub fn canonicalize(
    dataset: &Dataset,
    hash: CanonHash,
    limits: Limits,
) -> Result<String, CredenzaError> {
    Ok(cz_jsonld::canonicalize(
        &dataset.0,
        hash,
        &cz_jsonld::Limits::from(limits),
    )?)
}
