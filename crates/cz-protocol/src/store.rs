//! The installed protocols of an owner store, the verified graphs predicates run over, and reply
//! deadlines (store reads only; every write goes through `cz-ingest`).

use std::collections::{BTreeMap, BTreeSet};

use cz_ingest::{IngestError, vocab as iv};
use cz_jsonld::PinManifest;
use cz_model::Protocol;
use cz_store::tiramemsu::{ObjectId, Value, View};
use cz_store::{Cid, NodeTime, OwnerStore};
use oxrdf::{Literal, NamedNode, Quad, Term};

use crate::compile::{Compiled, check, compile_full};
use crate::doc::parse_protocol_doc;
use crate::error::ProtocolError;
use crate::predicates::DEFAULT_PREDICATE_BUDGET;
use crate::shapes::DEFAULT_SHAPE_BUDGET;
use crate::system::{PROTOCOLS_HASH, system_protocols};
use crate::versions::check_install;
use crate::vocab;

// --- small reads ------------------------------------------------------------------------------

fn iri(s: &str) -> Value {
    Value::iri(s)
}

fn objects(view: &View<'_>, s: ObjectId, p: &str) -> Result<Vec<Value>, IngestError> {
    let Some(p) = view.encode(&iri(p))? else {
        return Ok(Vec::new());
    };
    view.triples(Some(s), Some(p), None)?
        .into_iter()
        .map(|t| Ok(view.decode(t.o)?))
        .collect()
}

fn one(view: &View<'_>, s: ObjectId, p: &str) -> Result<Option<Value>, IngestError> {
    Ok(objects(view, s, p)?.into_iter().next())
}

fn string(view: &View<'_>, s: ObjectId, p: &str) -> Result<Option<String>, IngestError> {
    Ok(match one(view, s, p)? {
        Some(Value::Str(x)) => Some(x),
        _ => None,
    })
}

fn int(view: &View<'_>, s: ObjectId, p: &str) -> Result<Option<i64>, IngestError> {
    Ok(match one(view, s, p)? {
        Some(Value::Int(x)) => Some(x),
        _ => None,
    })
}

/// The subjects of `(?, p, o)`.
fn subjects(view: &View<'_>, p: &str, o: &Value) -> Result<Vec<ObjectId>, IngestError> {
    let (Some(p), Some(o)) = (view.encode(&iri(p))?, view.encode(o)?) else {
        return Ok(Vec::new());
    };
    Ok(view
        .triples(None, Some(p), Some(o))?
        .into_iter()
        .map(|t| t.s)
        .collect())
}

/// The subjects of `(?, p, ?)`.
fn subjects_of(view: &View<'_>, p: &str) -> Result<Vec<ObjectId>, IngestError> {
    let Some(p) = view.encode(&iri(p))? else {
        return Ok(Vec::new());
    };
    let mut out: Vec<ObjectId> = view
        .triples(None, Some(p), None)?
        .into_iter()
        .map(|t| t.s)
        .collect();
    out.dedup();
    Ok(out)
}

fn iri_of(view: &View<'_>, s: ObjectId) -> Result<Option<String>, IngestError> {
    Ok(match view.decode(s)? {
        Value::Iri(i) => Some(i),
        _ => None,
    })
}

/// Whether a later record superseded or retracted `record`.
fn replaced(view: &View<'_>, record: &str) -> Result<bool, IngestError> {
    Ok(!subjects(view, iv::SUPERSEDES, &iri(record))?.is_empty()
        || !subjects(view, iv::RETRACTS, &iri(record))?.is_empty())
}

/// A stored record as reply checks see it.
pub(crate) struct RecordView {
    pub protocol: String,
    pub path: Vec<String>,
    pub received_at: i64,
    pub timed_out: Option<i64>,
}

/// The stored record with id `id` (`urn:cz:record:<id>`), if it is one ingest wrote.
pub(crate) fn record_view(store: &OwnerStore, id: &str) -> Result<Option<RecordView>, IngestError> {
    let view = store.db().now();
    let Some(s) = view.encode(&iri(&format!("urn:cz:record:{id}")))? else {
        return Ok(None);
    };
    if one(&view, s, iv::OP)?.is_none() {
        return Ok(None);
    }
    let (Some(protocol), Some(path)) = (
        string(&view, s, iv::PROTOCOL_HASH)?,
        string(&view, s, iv::PATH)?,
    ) else {
        return Ok(None);
    };
    let path: Vec<String> = serde_json::from_str(&path)
        .map_err(|_| IngestError::Inconsistent(format!("bad path of record {id}")))?;
    Ok(Some(RecordView {
        protocol,
        path,
        received_at: int(&view, s, cz_store::vocab::RECEIVED_AT)?.unwrap_or(0),
        timed_out: int(&view, s, iv::TIMED_OUT)?,
    }))
}

// --- installed protocols ----------------------------------------------------------------------

/// One installed protocol version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledProtocol {
    /// The install record (`urn:cz:record:<cid>`); `None` for a built-in system protocol.
    pub record: Option<String>,
    /// Node time of the install (0 for system protocols).
    pub received_at: i64,
    pub compiled: Compiled,
}

/// The protocols installed in an owner store: the built-in system protocols, then every
/// installed document in install order; with the hashes a newer version retired.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub protocols: Vec<InstalledProtocol>,
    pub retired: BTreeSet<String>,
    pub shape_budget: u64,
    pub predicate_budget: u64,
}

impl Installed {
    /// Only the system protocols (a store with no install).
    pub fn system_only() -> Installed {
        Installed {
            protocols: system_protocols()
                .iter()
                .map(|c| InstalledProtocol {
                    record: None,
                    received_at: 0,
                    compiled: c.clone(),
                })
                .collect(),
            retired: BTreeSet::new(),
            shape_budget: DEFAULT_SHAPE_BUDGET,
            predicate_budget: DEFAULT_PREDICATE_BUDGET,
        }
    }

    /// The installed protocols of `store`, read now: the system protocols plus every current
    /// (not retracted) install record of `credenza:protocols`, recompiled from its stored
    /// document.
    ///
    /// # Errors
    ///
    /// A store failure, or an install record whose document no longer parses (`Inconsistent`).
    // @tg: implements:: [[openspec:protocol-definitions#Protocols are owner-signed records]] {note: "installed protocols"}
    pub fn load(store: &OwnerStore) -> Result<Installed, IngestError> {
        let mut out = Installed::system_only();
        let view = store.db().now();
        let mut found: Vec<InstalledProtocol> = Vec::new();
        for s in subjects_of(&view, vocab::INSTALLED_PROTOCOL)? {
            let Some(rec) = iri_of(&view, s)? else {
                continue;
            };
            if string(&view, s, iv::ADMITTED_PROTOCOL)?.as_deref() != Some(PROTOCOLS_HASH)
                || replaced(&view, &rec)?
            {
                continue;
            }
            let Some(doc) = string(&view, s, vocab::PROTOCOL_DOCUMENT)? else {
                continue;
            };
            let compiled = parse_protocol_doc(doc.as_bytes())
                .and_then(|d| compile_full(&d))
                .map_err(|e| IngestError::Inconsistent(format!("installed protocol {rec}: {e}")))?;
            found.push(InstalledProtocol {
                record: Some(rec),
                received_at: int(&view, s, cz_store::vocab::RECEIVED_AT)?.unwrap_or(0),
                compiled,
            });
        }
        found.sort_by(|a, b| (a.received_at, &a.record).cmp(&(b.received_at, &b.record)));
        for p in &found {
            if let Some(h) = &p.compiled.supersedes {
                out.retired.insert(h.clone());
            }
        }
        out.protocols.extend(found);
        Ok(out)
    }

    /// The installed version with this hash, current or retired.
    pub fn get(&self, hash: &str) -> Option<&Compiled> {
        self.protocols
            .iter()
            .map(|p| &p.compiled)
            .find(|c| c.hash == hash)
    }

    /// The version of `uri` that accepts writes.
    pub fn current(&self, uri: &str) -> Option<&Compiled> {
        self.protocols
            .iter()
            .map(|p| &p.compiled)
            .find(|c| c.uri == uri && !self.retired.contains(&c.hash))
    }

    pub fn is_retired(&self, hash: &str) -> bool {
        self.retired.contains(hash)
    }

    /// Every installed version's M0 `Protocol` (retired versions too: reads of the records they
    /// admitted continue under them; writes are refused `protocol-retired`).
    pub fn model_protocols(&self) -> Vec<Protocol> {
        self.protocols
            .iter()
            .map(|p| p.compiled.protocol.clone())
            .collect()
    }

    /// Sets the step budget of shape validation (default [`DEFAULT_SHAPE_BUDGET`]).
    #[must_use]
    pub fn with_shape_budget(mut self, budget: u64) -> Installed {
        self.shape_budget = budget;
        for p in &mut self.protocols {
            for t in p.compiled.types.values_mut() {
                if let Some(s) = &mut t.shapes {
                    s.budget = budget;
                }
            }
        }
        self
    }

    /// Parses, validates (contexts against `pins`) and compiles a document, then checks it
    /// against these installed versions: what installing it now would do.
    ///
    /// # Errors
    ///
    /// The first `InvalidProtocol` or `UnsupportedShape`.
    pub fn check_document(
        &self,
        bytes: &[u8],
        pins: &PinManifest,
    ) -> Result<Compiled, ProtocolError> {
        let mut c = check(bytes, pins)?;
        let all: Vec<&Compiled> = self.protocols.iter().map(|p| &p.compiled).collect();
        check_install(&c, &all, &self.retired)?;
        for t in c.types.values_mut() {
            if let Some(s) = &mut t.shapes {
                s.budget = self.shape_budget;
            }
        }
        Ok(c)
    }
}

// --- verified graphs and facts ----------------------------------------------------------------

fn literal(json: &str) -> Option<Term> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let lex = v.get(0)?.as_str()?;
    let dt = v.get(1)?.as_str()?;
    Some(Term::Literal(
        match v.get(2).and_then(serde_json::Value::as_str) {
            Some(lang) => Literal::new_language_tagged_literal(lex, lang).ok()?,
            None => Literal::new_typed_literal(lex, NamedNode::new(dt).ok()?),
        },
    ))
}

/// The quads of every verified credential's current projected graph (records with a proof
/// strength, not superseded, retracted or erased), literals read back from their handles.
/// Predicates are evaluated over these (protocol-definitions "Named predicates are bounded
/// queries": "over the store's verified graphs").
///
/// # Errors
///
/// A store failure.
pub fn verified_quads(store: &OwnerStore) -> Result<Vec<Quad>, IngestError> {
    let view = store.db().now();
    let mut out = Vec::new();
    for s in subjects_of(&view, iv::PROOF_STRENGTH)? {
        let Some(rec) = iri_of(&view, s)? else {
            continue;
        };
        if replaced(&view, &rec)? {
            continue;
        }
        let Some(cid) = iv::record_id(&rec).and_then(|id| Cid::parse(id).ok()) else {
            continue;
        };
        let graph = cz_ingest::inspect::graph(&view, &cid)?;
        let mut handle_of: BTreeMap<String, String> = BTreeMap::new();
        let mut value_of: BTreeMap<String, Term> = BTreeMap::new();
        for st in &graph {
            if matches!(&st.p, Value::Iri(p) if p == iv::LITERAL)
                && let Value::Iri(h) = &st.o
            {
                handle_of.insert(format!("{:?}", st.eid), h.clone());
            }
        }
        for st in &graph {
            if matches!(&st.p, Value::Iri(p) if p == iv::LITERAL_VALUE)
                && let (Value::Stmt(e), Value::Str(json)) = (&st.s, &st.o)
                && let Some(h) = handle_of.get(&format!("{e:?}"))
                && let Some(t) = literal(json)
            {
                value_of.insert(h.clone(), t);
            }
        }
        for st in &graph {
            let (Value::Iri(sub), Value::Iri(p)) = (&st.s, &st.p) else {
                continue;
            };
            if [iv::LITERAL, iv::LITERAL_VALUE, iv::SOURCE_GRAPH].contains(&p.as_str()) {
                continue;
            }
            let o = match &st.o {
                Value::Iri(o) => match value_of.get(o) {
                    Some(lit) => lit.clone(),
                    None => match NamedNode::new(o.as_str()) {
                        Ok(n) => Term::NamedNode(n),
                        Err(_) => continue,
                    },
                },
                _ => continue,
            };
            let (Ok(sn), Ok(pn)) = (NamedNode::new(sub.as_str()), NamedNode::new(p.as_str()))
            else {
                continue;
            };
            out.push(Quad::new(sn, pn, o, oxrdf::GraphName::DefaultGraph));
        }
    }
    Ok(out)
}

/// The facts of every predicate of every current installed protocol over the verified graphs,
/// sorted and each once; a predicate that runs out of budget contributes nothing (fail closed).
///
/// # Errors
///
/// A store failure.
pub fn predicate_facts(
    store: &OwnerStore,
    installed: &Installed,
) -> Result<Vec<(String, String)>, IngestError> {
    let current: Vec<&Compiled> = installed
        .protocols
        .iter()
        .map(|p| &p.compiled)
        .filter(|c| !installed.is_retired(&c.hash) && !c.predicates.predicates.is_empty())
        .collect();
    if current.is_empty() {
        return Ok(Vec::new());
    }
    let quads = verified_quads(store)?;
    let mut facts: BTreeSet<(String, String)> = BTreeSet::new();
    for c in current {
        if let Ok(f) = c.predicates.eval(&quads, installed.predicate_budget) {
            facts.extend(f);
        }
    }
    Ok(facts.into_iter().collect())
}

// --- reply deadlines --------------------------------------------------------------------------

/// The requests whose reply deadline (`receivedAt + ttl`) is at or before `now`, that have no
/// admitted reply and no `timedOut` yet: `(record IRI, deadline)`.
///
/// # Errors
///
/// A store failure.
pub fn timeouts_due(
    store: &OwnerStore,
    installed: &Installed,
    now: NodeTime,
) -> Result<Vec<(String, i64)>, IngestError> {
    let view = store.db().now();
    let mut due = Vec::new();
    for p in &installed.protocols {
        let c = &p.compiled;
        for (path, spec) in &c.types {
            let Some(resp) = &spec.response else {
                continue;
            };
            let path_json = serde_json::to_string(path).unwrap_or_default();
            let reply_json = serde_json::to_string(&resp.path).unwrap_or_default();
            for s in subjects(&view, iv::PROTOCOL_HASH, &Value::str(&*c.hash))? {
                let Some(rec) = iri_of(&view, s)? else {
                    continue;
                };
                if string(&view, s, iv::PATH)?.as_deref() != Some(path_json.as_str())
                    || string(&view, s, iv::OP)?.as_deref() != Some("create")
                    || int(&view, s, iv::TIMED_OUT)?.is_some()
                    || replaced(&view, &rec)?
                {
                    continue;
                }
                let received = int(&view, s, cz_store::vocab::RECEIVED_AT)?.unwrap_or(0);
                let deadline =
                    received.saturating_add(i64::try_from(resp.ttl_ms).unwrap_or(i64::MAX));
                if deadline > now.0 {
                    continue;
                }
                let Some(id) = iv::record_id(&rec) else {
                    continue;
                };
                let mut replied = false;
                for r in subjects(&view, iv::PARENT, &Value::str(id))? {
                    if string(&view, r, iv::PATH)?.as_deref() == Some(reply_json.as_str())
                        && string(&view, r, iv::PROTOCOL_HASH)?.as_deref() == Some(c.hash.as_str())
                    {
                        replied = true;
                    }
                }
                if !replied {
                    due.push((rec, deadline));
                }
            }
        }
    }
    due.sort();
    due.dedup();
    Ok(due)
}

/// Writes `timedOut` on every request whose deadline passed with no admitted reply (through
/// `cz_ingest::record_timeouts`). Returns how many were written.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:protocol-definitions#Request and response pairs]] {note: "timedOut"}
pub fn record_timeouts(
    store: &OwnerStore,
    installed: &Installed,
    now: NodeTime,
) -> Result<u64, IngestError> {
    let due = timeouts_due(store, installed, now)?;
    cz_ingest::record_timeouts(store, &due)
}

/// The owner's current named-query approvals in `store`: `(protocol hash, query id, query hash)`
/// of every approval record not deleted since (m3-named-queries D2), in storage order.
///
/// # Errors
///
/// A store failure.
// @tg: implements:: [[openspec:record-queries#Named queries require approval and the query action]] {note: "stored approval"}
pub fn approved_queries(store: &OwnerStore) -> Result<Vec<(String, String, String)>, IngestError> {
    let view = store.db().now();
    let mut out = Vec::new();
    for s in subjects_of(&view, vocab::APPROVED_QUERY)? {
        let Some(rec) = iri_of(&view, s)? else {
            continue;
        };
        if replaced(&view, &rec)? {
            continue;
        }
        let Some(v) = string(&view, s, vocab::APPROVED_QUERY)? else {
            continue;
        };
        if let Ok([p, i, h]) = serde_json::from_str::<[String; 3]>(&v) {
            out.push((p, i, h));
        }
    }
    Ok(out)
}
