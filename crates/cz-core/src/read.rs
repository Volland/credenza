//! Small reads over the owner store's graph, by the vocabularies of `cz-store` and `cz-ingest`.

use cz_store::OwnerStore;
use cz_store::tiramemsu::{ObjectId, Value, View};

use crate::CoreError;

pub(crate) fn objects(view: &View<'_>, s: ObjectId, p: &str) -> Result<Vec<Value>, CoreError> {
    let Some(p) = view.encode(&Value::iri(p))? else {
        return Ok(Vec::new());
    };
    view.triples(Some(s), Some(p), None)?
        .into_iter()
        .map(|t| Ok(view.decode(t.o)?))
        .collect()
}

pub(crate) fn one(view: &View<'_>, s: ObjectId, p: &str) -> Result<Option<Value>, CoreError> {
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

/// The subjects of `(?, p, o)`.
pub(crate) fn subjects(view: &View<'_>, p: &str, o: &Value) -> Result<Vec<ObjectId>, CoreError> {
    let (Some(p), Some(o)) = (view.encode(&Value::iri(p))?, view.encode(o)?) else {
        return Ok(Vec::new());
    };
    Ok(view
        .triples(None, Some(p), Some(o))?
        .into_iter()
        .map(|t| t.s)
        .collect())
}

/// The IRI of a subject id.
pub(crate) fn iri_of(view: &View<'_>, s: ObjectId) -> Result<Option<String>, CoreError> {
    Ok(match view.decode(s)? {
        Value::Iri(i) => Some(i),
        _ => None,
    })
}

/// Every item (record or receipt) whose sender is `vid`: its `receivedAt` and data size.
pub(crate) fn items_from(store: &OwnerStore, vid: &str) -> Result<Vec<(i64, i64)>, CoreError> {
    let view = store.db().now();
    let mut out = Vec::new();
    for s in subjects(&view, cz_store::vocab::SENDER, &Value::str(vid))? {
        let at = int(one(&view, s, cz_store::vocab::RECEIVED_AT)?).unwrap_or(0);
        let size = int(one(&view, s, cz_ingest::vocab::DATA_SIZE)?).unwrap_or(0);
        out.push((at, size));
    }
    Ok(out)
}
