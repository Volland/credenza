//! The model state `decide` runs on: the compiled inputs plus the records of the owner store that
//! the decision can look at (the message's ancestors and the role records naming its author).

use cz_model::{Message, Record, State};
use cz_store::OwnerStore;
use cz_store::tiramemsu::{Value, View};

use crate::inputs::CompiledInputs;
use crate::read::{self, iri};
use crate::{IngestError, vocab};

/// The model record of a stored record node, when it is one written by ingest.
pub(crate) fn model_record(
    view: &View<'_>,
    record_iri: &str,
) -> Result<Option<Record>, IngestError> {
    let Some(s) = read::id(view, &iri(record_iri))? else {
        return Ok(None);
    };
    let Some(id) = vocab::record_id(record_iri) else {
        return Ok(None);
    };
    let (Some(protocol), Some(path), Some(author)) = (
        read::string(read::one(view, s, vocab::PROTOCOL_HASH)?),
        read::string(read::one(view, s, vocab::PATH)?),
        read::string(read::one(view, s, vocab::AUTHOR)?),
    ) else {
        return Ok(None);
    };
    let path: Vec<String> = serde_json::from_str(&path)
        .map_err(|_| IngestError::Inconsistent(format!("bad path of {record_iri}")))?;
    let added_at = read::int(read::one(view, s, cz_store::vocab::RECEIVED_AT)?).unwrap_or(0);
    Ok(Some(Record {
        id: id.to_string(),
        protocol,
        path,
        author,
        recipient: read::string(read::one(view, s, vocab::RECIPIENT)?),
        parent: read::string(read::one(view, s, vocab::PARENT)?),
        added_at: u64::try_from(added_at).unwrap_or(0),
    }))
}

/// The records `decide` may consult for `m`: its ancestors (as many as its path has segments, the
/// fuel of `ancestorAt`) and every record of its protocol whose recipient is its author (roles).
fn relevant_records(store: &OwnerStore, m: &Message) -> Result<Vec<Record>, IngestError> {
    let view = store.db().now();
    let mut out: Vec<Record> = Vec::new();
    let mut cur = m.parent.clone();
    for _ in 0..m.path.len() {
        let Some(id) = cur else { break };
        let Some(r) = model_record(&view, &format!("urn:cz:record:{id}"))? else {
            break;
        };
        cur = r.parent.clone();
        if !out.iter().any(|x| x.id == r.id) {
            out.push(r);
        }
    }
    for s in read::subjects(&view, vocab::RECIPIENT, &Value::str(m.author.clone()))? {
        let Value::Iri(i) = view.decode(s)? else {
            continue;
        };
        if let Some(r) = model_record(&view, &i)?
            && r.protocol == m.protocol
            && !out.iter().any(|x| x.id == r.id)
        {
            out.push(r);
        }
    }
    Ok(out)
}

/// The model state for `m`: owner from the store, everything else compiled, records from the store.
pub(crate) fn model_state(
    store: &OwnerStore,
    inputs: &dyn CompiledInputs,
    m: &Message,
) -> Result<State, IngestError> {
    Ok(State {
        owner: store.vid().to_string(),
        protocols: inputs.protocols().to_vec(),
        grants: inputs.grants().to_vec(),
        revoked: inputs.revoked().to_vec(),
        records: relevant_records(store, m)?,
        relationships: inputs.relationships().to_vec(),
        facts: inputs.facts().to_vec(),
        max_depth: inputs.max_depth(),
    })
}
