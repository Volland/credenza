//! Projection of JSON-LD data into the record's named graph `urn:cz:record:<cid>` (design D13),
//! with valid time from the content (record-ingest "Valid time comes from content").
//!
//! Erasure (owner-storage, notes N6): tiramemsu seals only literals of `sys:sensitive` predicates,
//! under the key of the statement's data subject, and erasing a record destroys only the record
//! subject's key. So a projected quad `(s, p, o)` is written as:
//!
//! - `(s', p, o')` in the graph, where `s'` and `o'` are `s` and `o` with blank nodes made
//!   record-scoped IRIs `<record>#b<n>`, and a literal `o` replaced by its handle `<record>#l<n>`;
//! - for each literal: `E = (record, literal, handle)` and
//!   `(Stmt(E), literalValue, JSON [lex, datatype, lang])`, whose data subject is the record, so
//!   the value is sealed under the record's key and unreadable once the record is erased.
//!
//! After erasure the graph keeps its structure: IRIs (subjects, predicates, IRI objects, types),
//! the record-scoped node and handle IRIs, valid times and memberships. Every literal value reads
//! as erased. Personal data that must be erasable belongs in literals, as tiramemsu documents.

use std::collections::BTreeMap;

use cz_jsonld::{ContextStore, JsonLdError, Limits, PinManifest};
use cz_store::NodeTime;
use cz_store::tiramemsu::{self, AssertOpts, Eid, OnExisting, Tx, Valid, Value, ViewSpec};
use oxrdf::{GraphName, Quad, Subject, Term};
use serde_json::Value as Json;

use crate::read::iri;
use crate::rules::{Refusal, RefusalRule};
use crate::vocab;

/// The media types whose data is JSON-LD and projected.
pub const JSONLD_TYPES: [&str; 3] = ["application/ld+json", "application/vc", "application/vp"];
/// The media types whose data is a credential or presentation (issuer proofs are verified).
pub const CREDENTIAL_TYPES: [&str; 2] = ["application/vc", "application/vp"];

/// A context store limited to the contexts a type declares: any other URL, pinned or not, is
/// unknown to expansion (`UnknownContext`).
pub(crate) struct TypeContexts<'a> {
    pub inner: &'a dyn ContextStore,
    pub allowed: &'a [String],
}

impl ContextStore for TypeContexts<'_> {
    fn get(&self, url: &str) -> Option<std::borrow::Cow<'_, [u8]>> {
        if self.allowed.iter().any(|a| a == url) {
            self.inner.get(url)
        } else {
            None
        }
    }
}

/// The name of an expansion error variant, as refusals report it.
pub fn error_variant(e: &JsonLdError) -> &'static str {
    match e {
        JsonLdError::ContextMismatch { .. } => "ContextMismatch",
        JsonLdError::UnknownContext { .. } => "UnknownContext",
        JsonLdError::InputTooLarge { .. } => "InputTooLarge",
        JsonLdError::CanonicalizationLimit { .. } => "CanonicalizationLimit",
        JsonLdError::InvalidDocument { .. } => "InvalidDocument",
    }
}

/// The data without the proofs (of the document and of embedded credentials): proofs are kept as
/// `proofResult` layers, not projected.
pub(crate) fn projected_document(doc: &Json) -> Json {
    let mut d = crate::proofs::without_proof(doc);
    if let Some(Json::Object(m)) = Some(&mut d) {
        match m.get_mut("verifiableCredential") {
            Some(Json::Array(a)) => {
                for v in a.iter_mut() {
                    *v = crate::proofs::without_proof(v);
                }
            }
            Some(v @ Json::Object(_)) => *v = crate::proofs::without_proof(v),
            _ => {}
        }
    }
    d
}

/// Expands `doc` (without its proofs) with the type's pinned contexts only.
pub(crate) fn expand(
    doc: &Json,
    contexts: &dyn ContextStore,
    pins: &PinManifest,
) -> Result<Vec<Quad>, Refusal> {
    let bytes = serde_json::to_vec(&projected_document(doc))
        .map_err(|_| Refusal::with_error(RefusalRule::ProjectionFailed, "InvalidDocument"))?;
    cz_jsonld::expand(&bytes, contexts, pins, &Limits::default())
        .map(|d| d.quads().to_vec())
        .map_err(|e| Refusal::with_error(RefusalRule::ProjectionFailed, error_variant(&e)))
}

// @tg: implements:: [[openspec:record-ingest#Valid time comes from content]]
/// The valid-time interval `[validFrom, validUntil)` of the data, or `[receivedAt, ∞)` when it has
/// neither; a bound that is not an RFC 3339 instant, or an interval that is empty, is refused with
/// `invalid-validity`.
pub(crate) fn valid_time(doc: &Json, received_at: NodeTime) -> Result<Valid, Refusal> {
    let bound = |k: &str| -> Result<Option<i64>, Refusal> {
        match doc.get(k) {
            None => Ok(None),
            Some(Json::String(s)) => cz_identity::Timestamp::from_rfc3339(s)
                .map(|t| Some(t.unix_millis()))
                .ok_or(Refusal::by(RefusalRule::InvalidValidity)),
            Some(_) => Err(Refusal::by(RefusalRule::InvalidValidity)),
        }
    };
    match (bound("validFrom")?, bound("validUntil")?) {
        (None, None) => Ok(Valid::from(received_at.0)),
        (Some(f), None) => Ok(Valid::from(f)),
        (None, Some(u)) => Ok(Valid::until(u)),
        (Some(f), Some(u)) if u > f => Ok(Valid::between(f, u)),
        (Some(_), Some(_)) => Err(Refusal::by(RefusalRule::InvalidValidity)),
    }
}

/// Record-scoped terms of the projection.
struct Terms<'a> {
    record: &'a str,
    blanks: BTreeMap<String, String>,
}

impl Terms<'_> {
    fn blank(&mut self, b: &str) -> String {
        let n = self.blanks.len();
        let record = self.record;
        self.blanks
            .entry(b.to_string())
            .or_insert_with(|| format!("{record}#b{n}"))
            .clone()
    }

    fn subject(&mut self, s: &Subject) -> Value {
        match s {
            Subject::NamedNode(n) => iri(n.as_str()),
            Subject::BlankNode(b) => Value::iri(self.blank(b.as_str())),
        }
    }

    fn graph(&mut self, g: &GraphName) -> Option<Value> {
        match g {
            GraphName::DefaultGraph => None,
            GraphName::NamedNode(n) => Some(iri(n.as_str())),
            GraphName::BlankNode(b) => Some(Value::iri(self.blank(b.as_str()))),
        }
    }
}

/// Declares the literal-value predicate `sys:sensitive` (its literals are sealed per data subject)
/// before its first use; the flag is permanent, so later projections find it set.
fn declare_sensitive(tx: &mut Tx<'_>) -> tiramemsu::Result<()> {
    let declared = match (
        tx.lookup(&iri(vocab::LITERAL_VALUE))?,
        tx.lookup(&iri(cz_store::vocab::SYS_SENSITIVE))?,
    ) {
        (Some(s), Some(p)) => !tx.live_rows(Some(s), Some(p), None)?.is_empty(),
        _ => false,
    };
    if !declared {
        tx.assert(
            iri(vocab::LITERAL_VALUE),
            iri(cz_store::vocab::SYS_SENSITIVE),
            Value::Bool(true),
            Valid::ALWAYS,
        )?;
    }
    Ok(())
}

/// Writes the projection of `quads` into the record's graph, every statement and membership
/// valid over `valid`.
pub(crate) fn stage(
    tx: &mut Tx<'_>,
    record: &str,
    quads: &[Quad],
    valid: Valid,
) -> tiramemsu::Result<()> {
    declare_sensitive(tx)?;
    let graph = iri(record);
    let opts = AssertOpts {
        valid,
        on_existing: OnExisting::Return,
    };
    let mut members: Vec<Eid> = Vec::new();
    let mut terms = Terms {
        record,
        blanks: BTreeMap::new(),
    };
    let mut literals = 0usize;
    for q in quads {
        let s = terms.subject(&q.subject);
        let p = iri(q.predicate.as_str());
        let o = match &q.object {
            Term::NamedNode(n) => iri(n.as_str()),
            Term::BlankNode(b) => Value::iri(terms.blank(b.as_str())),
            Term::Literal(l) => {
                let handle = Value::iri(format!("{record}#l{literals}"));
                literals += 1;
                let e = tx.create(iri(record), iri(vocab::LITERAL), handle.clone(), valid)?;
                let json = serde_json::json!([l.value(), l.datatype().as_str(), l.language()]);
                let v = tx.create(
                    Value::Stmt(e),
                    iri(vocab::LITERAL_VALUE),
                    Value::str(json.to_string()),
                    valid,
                )?;
                members.push(e);
                members.push(v);
                handle
            }
        };
        let t = tx.create(s, p, o, valid)?;
        members.push(t);
        if let Some(g) = terms.graph(&q.graph_name) {
            members.push(tx.create(Value::Stmt(t), iri(vocab::SOURCE_GRAPH), g, valid)?);
        }
    }
    for e in members {
        tx.add_to_graph(e, graph.clone(), opts)?;
    }
    Ok(())
}

/// Retracts every current statement of a record's graph (the cascade of an `update` or `delete`),
/// and its memberships. Other graphs, and the record nodes, are untouched.
pub(crate) fn retract_graph(tx: &mut Tx<'_>, record: &str) -> tiramemsu::Result<usize> {
    let Some(g) = tx.lookup(&iri(record))? else {
        return Ok(0);
    };
    let members = tx.read_with(|e| tiramemsu::read::graph_members(e, &ViewSpec::NOW, g))?;
    let mut n = 0;
    for eid in &members {
        if tx.retract(*eid)? {
            n += 1;
        }
    }
    tx.clear_graph(iri(record))?;
    Ok(n)
}
