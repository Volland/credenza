//! Small reads over a tiramemsu view: the statements of a subject by predicate, decoded.

use cz_store::tiramemsu::{ObjectId, Value, View};

use crate::IngestError;

pub(crate) fn iri(s: &str) -> Value {
    Value::iri(s)
}

/// The id of a term, when the store has seen it.
pub(crate) fn id(view: &View<'_>, v: &Value) -> Result<Option<ObjectId>, IngestError> {
    Ok(view.encode(v)?)
}

/// The decoded objects of `(s, p, ?)`.
pub(crate) fn objects(view: &View<'_>, s: ObjectId, p: &str) -> Result<Vec<Value>, IngestError> {
    let Some(p) = id(view, &iri(p))? else {
        return Ok(Vec::new());
    };
    view.triples(Some(s), Some(p), None)?
        .into_iter()
        .map(|t| Ok(view.decode(t.o)?))
        .collect()
}

pub(crate) fn one(view: &View<'_>, s: ObjectId, p: &str) -> Result<Option<Value>, IngestError> {
    Ok(objects(view, s, p)?.into_iter().next())
}

pub(crate) fn string(v: Option<Value>) -> Option<String> {
    match v {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

pub(crate) fn int(v: Option<Value>) -> Option<i64> {
    match v {
        Some(Value::Int(n)) => Some(n),
        _ => None,
    }
}

pub(crate) fn iri_of(v: Option<Value>) -> Option<String> {
    match v {
        Some(Value::Iri(s)) => Some(s),
        _ => None,
    }
}

/// The subjects of `(?, p, o)`.
pub(crate) fn subjects(view: &View<'_>, p: &str, o: &Value) -> Result<Vec<ObjectId>, IngestError> {
    let (Some(p), Some(o)) = (id(view, &iri(p))?, id(view, o)?) else {
        return Ok(Vec::new());
    };
    Ok(view
        .triples(None, Some(p), Some(o))?
        .into_iter()
        .map(|t| t.s)
        .collect())
}
