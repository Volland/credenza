//! Pinned-context JSON-LD expansion and RDFC-1.0 canonicalization (m0-pinned-jsonld, adr:0004).
//!
//! - Contexts come only from a [`ContextStore`] and are accepted only when the SHA-256 of their raw
//!   bytes equals the hash in a [`PinManifest`] kept apart from the store (design D1). Nothing is
//!   fetched: there is no network loader.
//! - Work is bounded by [`Limits`] (design D2): bytes and nesting depth before parsing, distinct
//!   contexts while expanding, quads while converting to RDF, Hash N-Degree Quads calls while
//!   canonicalizing.
//! - Expansion and to-RDF are `json-ld` 0.21, canonicalization is `rdf-canon` 0.15 (spike S1).
//!   Both are deterministic and do the same work on native and wasm32.
#![forbid(unsafe_code)]

mod pins;

pub use pins::{
    BUILTIN_CONTEXTS, BuiltinStore, ContextStore, PROTOCOL_CONTEXT_V1, PinManifest, sha256,
};

use core::cell::RefCell;
use json_ld::syntax::Parse as _;
use json_ld::{JsonLdProcessor as _, RemoteDocument};
use std::collections::BTreeMap;

/// Which limit a document exceeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Bytes,
    Depth,
    Contexts,
    Quads,
}

/// Failures of expansion and canonicalization. Equal inputs give equal errors on every target.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JsonLdError {
    /// A pinned context's stored bytes do not hash to its pin.
    #[error("context {url} does not match its pin")]
    ContextMismatch { url: String },
    /// A context URL is not in the pin manifest, or the store has no bytes for it.
    #[error("context {url} is not pinned")]
    UnknownContext { url: String },
    /// The document exceeds a limit.
    #[error("input exceeds the {limit:?} limit")]
    InputTooLarge { limit: Limit },
    /// RDFC-1.0 needed more Hash N-Degree Quads calls than the bound.
    #[error("canonicalization exceeded {calls} Hash N-Degree Quads calls")]
    CanonicalizationLimit { calls: usize },
    /// The document is not valid JSON-LD; `code` is the W3C error code, or `unsupported: …` for
    /// a construct Credenza refuses.
    #[error("invalid JSON-LD: {code}")]
    InvalidDocument { code: String },
}

/// Bounds on the work one document may cause (design D2). Callers may lower or raise them.
///
/// `max_depth` also bounds stack use: `json-ld` expands recursively, about 18 KiB of stack per
/// object nesting level when optimized, so the default 32 fits a 1 MiB stack (wasm32's default)
/// with room to spare; measured limit 56 (spike S1).
// @tg: implements:: [[decisions-jsonld#JSON-LD limits]]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_contexts: usize,
    pub max_quads: usize,
    pub max_hndq_calls: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_bytes: 1 << 20,
            max_depth: 32,
            max_contexts: 16,
            max_quads: 100_000,
            max_hndq_calls: 10_000,
        }
    }
}

/// The hash RDFC-1.0 labels blank nodes with: SHA-256 (`eddsa-rdfc-2022`, the RDFC-1.0 default)
/// or SHA-384 (`mldsa65-rdfc-2024`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonHash {
    Sha256,
    Sha384,
}

/// An RDF dataset: the quads of an expanded document, blank nodes labelled `b0`, `b1`, … in
/// production order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dataset {
    quads: Vec<oxrdf::Quad>,
}

impl Dataset {
    pub fn from_quads(quads: Vec<oxrdf::Quad>) -> Self {
        Dataset { quads }
    }

    pub fn quads(&self) -> &[oxrdf::Quad] {
        &self.quads
    }
}

fn invalid(code: impl Into<String>) -> JsonLdError {
    JsonLdError::InvalidDocument { code: code.into() }
}

/// The deepest `{`/`[` nesting of JSON text, stopping as soon as it passes `max`.
fn depth_exceeds(bytes: &[u8], max: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &b in bytes {
        if in_string {
            match (escaped, b) {
                (true, _) => escaped = false,
                (false, b'\\') => escaped = true,
                (false, b'"') => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > max {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// Parse a JSON-LD document under the byte and depth limits: both are checked on the raw bytes
/// before the parser runs, so an oversized or deeply nested input costs one bounded scan.
// @tg: implements:: [[openspec:pinned-jsonld#Inputs are bounded]]
pub fn parse_document(
    bytes: &[u8],
    limits: &Limits,
) -> Result<json_ld::syntax::Value, JsonLdError> {
    if bytes.len() > limits.max_bytes {
        return Err(JsonLdError::InputTooLarge {
            limit: Limit::Bytes,
        });
    }
    if depth_exceeds(bytes, limits.max_depth) {
        return Err(JsonLdError::InputTooLarge {
            limit: Limit::Depth,
        });
    }
    let text = core::str::from_utf8(bytes).map_err(|_| invalid("loading document failed"))?;
    let (value, _) =
        json_ld::syntax::Value::parse_str(text).map_err(|_| invalid("loading document failed"))?;
    Ok(value)
}

/// Decode a context document: JSON under the limits, an object with an `@context` entry, and no
/// construct Credenza refuses.
pub fn decode_context(
    bytes: &[u8],
    limits: &Limits,
) -> Result<json_ld::syntax::Value, JsonLdError> {
    let value = parse_document(bytes, limits)?;
    match value.as_object() {
        Some(o) if o.get_unique("@context").ok().flatten().is_some() => {}
        _ => return Err(invalid("invalid remote context")),
    }
    refuse_unsupported(&value, false)?;
    Ok(value)
}

/// Refuse term definitions that combine `@reverse` with a property-based `@index`: `json-ld` 0.21
/// expands them wrongly (W3C expansion test `#t0131`), so Credenza rejects them instead.
fn refuse_unsupported(v: &json_ld::syntax::Value, in_context: bool) -> Result<(), JsonLdError> {
    use json_ld::syntax::Value;
    match v {
        Value::Array(items) => items
            .iter()
            .try_for_each(|i| refuse_unsupported(i, in_context)),
        Value::Object(o) => {
            if in_context
                && o.get_unique("@reverse").ok().flatten().is_some()
                && o.get_unique("@index").ok().flatten().is_some()
            {
                return Err(invalid(
                    "unsupported: @reverse term with a property-based @index",
                ));
            }
            o.iter().try_for_each(|e| {
                let ctx = in_context || e.key.as_str() == "@context";
                refuse_unsupported(&e.value, ctx)
            })
        }
        _ => Ok(()),
    }
}

/// Serves pinned contexts only. The first typed error is kept, because `json-ld` reports loading
/// failures with its own codes.
// @tg: implements:: [[decisions-jsonld#Pin manifest separate from the context store]]
struct PinnedLoader<'a> {
    store: &'a dyn ContextStore,
    pins: &'a PinManifest,
    limits: &'a Limits,
    loaded: RefCell<BTreeMap<String, json_ld::syntax::Value>>,
    error: RefCell<Option<JsonLdError>>,
}

#[derive(Debug)]
struct Refused;

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("context refused")
    }
}

impl std::error::Error for Refused {}

impl PinnedLoader<'_> {
    // @tg: implements:: [[openspec:pinned-jsonld#Contexts are pinned by hash]]
    // @tg: implements:: [[openspec:pinned-jsonld#Unknown contexts are rejected]]
    fn resolve(&self, url: &str) -> Result<json_ld::syntax::Value, JsonLdError> {
        if let Some(v) = self.loaded.borrow().get(url) {
            return Ok(v.clone());
        }
        let unknown = || JsonLdError::UnknownContext { url: url.into() };
        let pin = self.pins.get(url).ok_or_else(unknown)?;
        let bytes = self.store.get(url).ok_or_else(unknown)?;
        if sha256(&bytes) != *pin {
            return Err(JsonLdError::ContextMismatch { url: url.into() });
        }
        if self.loaded.borrow().len() >= self.limits.max_contexts {
            return Err(JsonLdError::InputTooLarge {
                limit: Limit::Contexts,
            });
        }
        let v = decode_context(&bytes, self.limits)?;
        self.loaded.borrow_mut().insert(url.into(), v.clone());
        Ok(v)
    }
}

impl json_ld::Loader for PinnedLoader<'_> {
    async fn load(&self, url: &iref::Iri) -> json_ld::LoadingResult<iref::IriBuf> {
        match self.resolve(url.as_str()) {
            Ok(doc) => Ok(RemoteDocument::new(Some(url.to_owned()), None, doc)),
            Err(e) => {
                self.error.borrow_mut().get_or_insert(e);
                Err(json_ld::LoadError::new(url.to_owned(), Refused))
            }
        }
    }
}

/// Run a future that never waits: the pinned loader answers synchronously, so `json-ld`'s
/// processor finishes in one poll. A pending poll means a bug, reported as an error.
fn run_now<F: core::future::Future>(f: F) -> Option<F::Output> {
    let mut f = core::pin::pin!(f);
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        core::task::Poll::Ready(v) => Some(v),
        core::task::Poll::Pending => None,
    }
}

fn iri(s: &str) -> Result<oxrdf::NamedNode, JsonLdError> {
    oxrdf::NamedNode::new(s).map_err(|_| invalid("invalid IRI"))
}

fn blank(s: &str) -> Result<oxrdf::BlankNode, JsonLdError> {
    oxrdf::BlankNode::new(s.trim_start_matches("_:")).map_err(|_| invalid("invalid blank node"))
}

fn subject(id: &rdf_types::Id) -> Result<oxrdf::Subject, JsonLdError> {
    Ok(match id {
        rdf_types::Id::Iri(i) => iri(i.as_str())?.into(),
        rdf_types::Id::Blank(b) => blank(b.as_str())?.into(),
    })
}

fn object(t: &rdf_types::Term) -> Result<oxrdf::Term, JsonLdError> {
    Ok(match t {
        rdf_types::Term::Id(id) => match subject(id)? {
            oxrdf::Subject::NamedNode(n) => n.into(),
            oxrdf::Subject::BlankNode(b) => b.into(),
            #[allow(unreachable_patterns)]
            _ => return Err(invalid("unsupported: quoted triple")),
        },
        rdf_types::Term::Literal(l) => match &l.type_ {
            rdf_types::LiteralType::Any(ty) => {
                oxrdf::Literal::new_typed_literal(l.value.as_str(), iri(ty.as_str())?).into()
            }
            rdf_types::LiteralType::LangString(tag) => {
                oxrdf::Literal::new_language_tagged_literal(l.value.as_str(), tag.as_str())
                    .map_err(|_| invalid("invalid language-tagged string"))?
                    .into()
            }
        },
    })
}

/// Expansion options: the document's base IRI, an initial context URL (pinned like any other)
/// and the processing mode. The defaults are what Credenza uses: no base, no initial context,
/// JSON-LD 1.1.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpandOptions {
    pub base: Option<String>,
    pub expand_context: Option<String>,
    pub json_ld_1_0: bool,
}

/// The expanded form of a document.
pub type ExpandedDocument = json_ld::ExpandedDocument;

fn options(o: &ExpandOptions) -> Result<json_ld::Options, JsonLdError> {
    let parse = |s: &str| iref::IriBuf::new(s.to_owned()).map_err(|_| invalid("invalid base IRI"));
    let mut out = json_ld::Options::default();
    if let Some(b) = &o.base {
        out.base = Some(parse(b)?);
    }
    if let Some(c) = &o.expand_context {
        out.expand_context = Some(json_ld::RemoteContextReference::iri(parse(c)?));
    }
    if o.json_ld_1_0 {
        out.processing_mode = json_ld::ProcessingMode::JsonLd1_0;
    }
    Ok(out)
}

/// Expand a JSON-LD document with pinned contexts only, under `limits`.
// @tg: implements:: [[openspec:pinned-jsonld#Expansion conformance]]
pub fn expand_document(
    doc: &[u8],
    store: &dyn ContextStore,
    pins: &PinManifest,
    limits: &Limits,
    opts: &ExpandOptions,
) -> Result<ExpandedDocument, JsonLdError> {
    let value = parse_document(doc, limits)?;
    refuse_unsupported(&value, false)?;
    let loader = PinnedLoader {
        store,
        pins,
        limits,
        loaded: RefCell::new(BTreeMap::new()),
        error: RefCell::new(None),
    };
    let remote = RemoteDocument::new(None, None, value);
    let result = run_now(remote.expand_full(
        json_ld::rdf_types::vocabulary::no_vocabulary_mut(),
        &loader,
        options(opts)?,
        (),
    ))
    .ok_or_else(|| invalid("internal: processor waited"))?;
    result.map_err(|e| {
        loader
            .error
            .into_inner()
            .unwrap_or_else(|| invalid(e.code().as_str()))
    })
}

/// An expanded document as an RDF dataset (JSON-LD 1.1 Deserialize JSON-LD to RDF), blank nodes
/// labelled `b0`, `b1`, …, at most `limits.max_quads` quads. Deterministic: no randomness, no
/// hash-map iteration order, so native and wasm32 give the same dataset.
// @tg: implements:: [[openspec:pinned-jsonld#Native and wasm32 agree]]
pub fn to_dataset(mut expanded: ExpandedDocument, limits: &Limits) -> Result<Dataset, JsonLdError> {
    use json_ld::rdf::RdfQuads as _;
    let mut generator = rdf_types::generator::Blank::new_with_prefix("b".to_owned());
    // What `json_ld::ToRdf` does: relabel blank nodes in document order, then emit the quads.
    expanded.relabel_and_canonicalize_with(
        json_ld::rdf_types::vocabulary::no_vocabulary_mut(),
        &mut generator,
    );
    let mut vocabulary = ();
    let mut quads = Vec::new();
    for q in expanded
        .rdf_quads_full(&mut vocabulary, &mut generator, None, false)
        .cloned()
    {
        if quads.len() >= limits.max_quads {
            return Err(JsonLdError::InputTooLarge {
                limit: Limit::Quads,
            });
        }
        let rdf_types::Quad(s, p, o, g) = q;
        let graph = match &g {
            None => oxrdf::GraphName::DefaultGraph,
            Some(rdf_types::Id::Iri(i)) => iri(i.as_str())?.into(),
            Some(rdf_types::Id::Blank(b)) => blank(b.as_str())?.into(),
        };
        let predicate = match &p {
            rdf_types::Id::Iri(i) => iri(i.as_str())?,
            rdf_types::Id::Blank(_) => continue, // generalized RDF is not produced
        };
        quads.push(oxrdf::Quad::new(
            subject(&s)?,
            predicate,
            object(&o)?,
            graph,
        ));
    }
    Ok(Dataset { quads })
}

/// Expand a JSON-LD document with pinned contexts and convert it to an RDF dataset.
pub fn expand(
    doc: &[u8],
    store: &dyn ContextStore,
    pins: &PinManifest,
    limits: &Limits,
) -> Result<Dataset, JsonLdError> {
    to_dataset(
        expand_document(doc, store, pins, limits, &ExpandOptions::default())?,
        limits,
    )
}

fn canon_options(limits: &Limits) -> rdf_canon::CanonicalizationOptions {
    rdf_canon::CanonicalizationOptions {
        hndq_call_limit: Some(limits.max_hndq_calls),
    }
}

fn canon_error(e: rdf_canon::CanonicalizationError) -> JsonLdError {
    match e {
        rdf_canon::CanonicalizationError::HndqCallLimitExceeded(calls) => {
            JsonLdError::CanonicalizationLimit { calls }
        }
        other => invalid(format!("canonicalization: {other:?}")),
    }
}

/// RDFC-1.0 canonical N-Quads, bounded by `limits.max_hndq_calls`.
// @tg: implements:: [[openspec:pinned-jsonld#Canonicalization is bounded]]
// @tg: implements:: [[openspec:pinned-jsonld#Canonicalization conformance]]
pub fn canonicalize(
    dataset: &Dataset,
    hash: CanonHash,
    limits: &Limits,
) -> Result<String, JsonLdError> {
    let o = canon_options(limits);
    match hash {
        CanonHash::Sha256 => {
            rdf_canon::canonicalize_quads_with::<sha2_010::Sha256>(&dataset.quads, &o)
        }
        CanonHash::Sha384 => {
            rdf_canon::canonicalize_quads_with::<sha2_010::Sha384>(&dataset.quads, &o)
        }
    }
    .map_err(canon_error)
}

/// The canonical label issued to each blank node (input label → `c14nN`), without `_:`.
pub fn issued_labels(
    dataset: &Dataset,
    hash: CanonHash,
    limits: &Limits,
) -> Result<BTreeMap<String, String>, JsonLdError> {
    let o = canon_options(limits);
    let map = match hash {
        CanonHash::Sha256 => rdf_canon::issue_quads_with::<sha2_010::Sha256>(&dataset.quads, &o),
        CanonHash::Sha384 => rdf_canon::issue_quads_with::<sha2_010::Sha384>(&dataset.quads, &o),
    }
    .map_err(canon_error)?;
    Ok(map.into_iter().collect())
}

/// Expand with pinned contexts, then canonicalize: the bytes a Data Integrity `rdfc` suite hashes.
pub fn canonical_nquads(
    doc: &[u8],
    store: &dyn ContextStore,
    pins: &PinManifest,
    limits: &Limits,
    hash: CanonHash,
) -> Result<String, JsonLdError> {
    canonicalize(&expand(doc, store, pins, limits)?, hash, limits)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use wasm_bindgen_test::wasm_bindgen_test;

    #[wasm_bindgen_test]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn depth_scan_ignores_brackets_in_strings() {
        assert!(!depth_exceeds(br#"{"a":"[[[[[[["}"#, 2));
        assert!(!depth_exceeds(br#"{"a":"\"[[[["}"#, 2));
        assert!(depth_exceeds(br#"{"a":[[1]]}"#, 2));
    }
}
