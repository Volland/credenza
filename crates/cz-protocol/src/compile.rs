//! The compiler (protocol-definitions "Structure and actions follow DWN semantics", "Compilation to
//! the Lean protocol model", "Custody is declared per type", "Retention is declared per type",
//! "Open inboxes still need a relationship", "Request and response pairs"): a validated document
//! to the M0 `Protocol` that `decide` and `route` take, plus what ingest checks per type.
//!
//! The output depends only on `JCS(document − proof)`: types are visited parents first and
//! siblings in key order, so the same document always compiles to JCS-identical output.

use std::collections::BTreeMap;

use cz_jsonld::PinManifest;
use cz_model::{Action, ActionRule, Custody, Protocol, Strength, TypeRule, Who};

use crate::doc::{ActionDecl, ProtocolDoc, RetentionDecl, TypeDecl, WhoDecl, parse_protocol_doc};
use crate::duration::parse_duration_ms;
use crate::error::{ProtocolError, invalid};
use crate::identity::{canonical_bytes, multihash_z};
use crate::named::{DeclaredQuery, declared_queries};
use crate::predicates::Predicates;
use crate::shapes::Shapes;
use crate::validate::{DEFAULT_MAX_SIZE, validate_with};

/// How long a type's content is kept, in node time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retention {
    Forever,
    /// Expires this many milliseconds after `receivedAt`.
    Ttl(u64),
    UntilAck,
}

/// A type's reply: the child path replies are written at and the deadline after the request's
/// `receivedAt`, in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub path: Vec<String>,
    pub ttl_ms: u64,
}

/// What ingest checks for one type beside the model's action rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeSpec {
    pub custody: Custody,
    pub data_formats: Vec<String>,
    /// The context URLs the type's data may use.
    pub contexts: Vec<String>,
    pub max_size: u64,
    pub retention: Retention,
    pub allow_unverified: bool,
    pub required_strength: Strength,
    pub response: Option<Response>,
    pub shapes: Option<Shapes>,
}

/// A compiled protocol: its identity, the M0 `Protocol`, the per-type specs, its predicates and
/// the version it supersedes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Compiled {
    pub uri: String,
    pub hash: String,
    pub protocol: Protocol,
    pub types: BTreeMap<Vec<String>, TypeSpec>,
    pub supersedes: Option<String>,
    pub allow_custody_change: Vec<Vec<String>>,
    pub predicates: Predicates,
    /// The named queries it declares (m3-named-queries), hashed for approval.
    pub queries: Vec<DeclaredQuery>,
    /// `JCS(document − proof)`.
    pub canonical: Vec<u8>,
}

fn who(r: &ActionDecl) -> Who {
    match (r.who, &r.of, &r.role) {
        (Some(WhoDecl::Author), Some(of), _) => Who::Author { anc: of.clone() },
        (Some(WhoDecl::Recipient), Some(of), _) => Who::Recipient { anc: of.clone() },
        (None, _, Some(role)) => Who::Role { path: role.clone() },
        // `{who: anyone}`; validation refuses every other combination.
        _ => Who::Anyone,
    }
}

/// The model type rule of a declared type: its `$actions` in order, then `{who: anyone, can:
/// [create]}` for `inbox: open`, so explicit rules keep their witness indices. Custody defaults
/// to `owner`.
// @tg: implements:: [[openspec:protocol-definitions#Structure and actions follow DWN semantics]]
// @tg: implements:: [[openspec:protocol-definitions#Open inboxes still need a relationship]]
pub fn type_rule(t: &TypeDecl) -> TypeRule {
    let mut actions: Vec<ActionRule> = t
        .actions
        .iter()
        .map(|r| ActionRule {
            who: who(r),
            can: r.can.clone(),
        })
        .collect();
    if t.inbox_open {
        actions.push(ActionRule {
            who: Who::Anyone,
            can: vec![Action::Create],
        });
    }
    TypeRule {
        path: t.path.clone(),
        custody: custody(t),
        actions,
    }
}

/// A type's custody: `owner` unless it declares `node`.
// @tg: implements:: [[openspec:protocol-definitions#Custody is declared per type]]
pub fn custody(t: &TypeDecl) -> Custody {
    t.custody.unwrap_or(Custody::Owner)
}

/// A type's retention in node-time milliseconds (`forever` when absent).
// @tg: implements:: [[openspec:protocol-definitions#Retention is declared per type]]
pub fn retention(t: &TypeDecl) -> Retention {
    match &t.retention {
        None | Some(RetentionDecl::Forever) => Retention::Forever,
        Some(RetentionDecl::UntilAck) => Retention::UntilAck,
        Some(RetentionDecl::Ttl(d)) => Retention::Ttl(parse_duration_ms(d).unwrap_or(0)),
    }
}

/// A type's reply path and deadline.
// @tg: implements:: [[openspec:protocol-definitions#Request and response pairs]]
pub fn response(t: &TypeDecl) -> Option<Response> {
    t.response.as_ref().map(|r| Response {
        path: r.path.clone(),
        ttl_ms: parse_duration_ms(&r.ttl).unwrap_or(0),
    })
}

fn type_spec(t: &TypeDecl) -> TypeSpec {
    TypeSpec {
        custody: custody(t),
        data_formats: t.data_formats.clone().unwrap_or_default(),
        contexts: t.contexts.iter().map(|(u, _)| u.clone()).collect(),
        max_size: t.max_size.unwrap_or(DEFAULT_MAX_SIZE),
        retention: retention(t),
        allow_unverified: t.allow_unverified,
        required_strength: t.required_strength.unwrap_or(Strength::Classical),
        response: response(t),
        shapes: t.shapes.clone(),
    }
}

/// The M0 `Protocol` of a document (the oracle JSON type): hash, then one type rule per type,
/// parents first and siblings in key order. Deterministic: equal documents give JCS-identical
/// output, on every target.
// @tg: implements:: [[openspec:protocol-definitions#Compilation to the Lean protocol model]]
pub fn compile(doc: &ProtocolDoc) -> Protocol {
    Protocol {
        hash: canonical_bytes(&doc.value)
            .map(|b| multihash_z(&b))
            .unwrap_or_default(),
        rules: doc.types.iter().map(type_rule).collect(),
    }
}

/// Everything ingest needs of a document, without validating it.
///
/// # Errors
///
/// `InvalidProtocol` when the document has no canonical form.
pub fn compile_full(doc: &ProtocolDoc) -> Result<Compiled, ProtocolError> {
    let canonical =
        canonical_bytes(&doc.value).ok_or_else(|| invalid("", "document has no canonical form"))?;
    let hash = multihash_z(&canonical);
    Ok(Compiled {
        uri: doc.uri.clone(),
        queries: declared_queries(doc, &hash),
        hash,
        protocol: compile(doc),
        types: doc
            .types
            .iter()
            .map(|t| (t.path.clone(), type_spec(t)))
            .collect(),
        supersedes: doc.supersedes.clone(),
        allow_custody_change: doc.allow_custody_change.clone(),
        predicates: doc.predicates.clone(),
        canonical,
    })
}

/// Parses, validates (contexts against `pins`) and compiles a document.
///
/// # Errors
///
/// The first `InvalidProtocol` or `UnsupportedShape`.
pub fn check(bytes: &[u8], pins: &PinManifest) -> Result<Compiled, ProtocolError> {
    let doc = parse_protocol_doc(bytes)?;
    validate_with(&doc, pins)?;
    compile_full(&doc)
}

impl Compiled {
    /// The spec of type `path`.
    pub fn type_spec(&self, path: &[String]) -> Option<&TypeSpec> {
        self.types.get(path)
    }
}
