//! Read-back of what ingest wrote: a record's node and layers, and its projected graph.

use cz_store::tiramemsu::{Eid, Value, View};
use cz_store::{Cid, OwnerStore};

use crate::read::{self, iri};
use crate::{IngestError, vocab};

/// A record node and its layers, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StoredRecord {
    pub iri: String,
    pub op: Option<String>,
    pub protocol: Option<String>,
    pub path: Option<String>,
    pub author: Option<String>,
    pub recipient: Option<String>,
    pub parent: Option<String>,
    pub media_type: Option<String>,
    pub data_cid: Option<String>,
    pub signed_message: Option<String>,
    pub author_sig: Option<String>,
    pub author_signature: Option<String>,
    pub verification_method: Option<String>,
    /// `signatureVerifiedAt`: the node time of receipt the author signature was verified at.
    pub signature_verified_at: Option<i64>,
    pub admitted_under: Option<String>,
    pub admitted_protocol: Option<String>,
    pub admitted_grants: Vec<String>,
    pub grant_revoked_at: Option<i64>,
    pub proof_results: Vec<String>,
    pub proof_strength: Option<String>,
    pub verification: Option<String>,
    pub supersedes: Option<String>,
    pub retracts: Option<String>,
    /// The record that supersedes or retracts this one, if any.
    pub replaced_by: Option<String>,
}

fn strings(
    view: &View<'_>,
    s: cz_store::tiramemsu::ObjectId,
    p: &str,
) -> Result<Vec<String>, IngestError> {
    Ok(read::objects(view, s, p)?
        .into_iter()
        .filter_map(|v| match v {
            Value::Str(s) => Some(s),
            _ => None,
        })
        .collect())
}

/// The stored record `cid`, read now.
///
/// # Errors
///
/// A store failure.
pub fn record(store: &OwnerStore, cid: &Cid) -> Result<Option<StoredRecord>, IngestError> {
    let rec = cz_store::vocab::record_iri(cid);
    let view = store.db().now();
    let Some(s) = read::id(&view, &iri(&rec))? else {
        return Ok(None);
    };
    let one = |p: &str| -> Result<Option<String>, IngestError> {
        Ok(read::string(read::one(&view, s, p)?))
    };
    let link = |p: &str| -> Result<Option<String>, IngestError> {
        Ok(read::iri_of(read::one(&view, s, p)?))
    };
    if one(vocab::OP)?.is_none() {
        return Ok(None);
    }
    let mut replaced_by = None;
    for p in [vocab::SUPERSEDES, vocab::RETRACTS] {
        if let Some(by) = read::subjects(&view, p, &iri(&rec))?.into_iter().next()
            && let Value::Iri(i) = view.decode(by)?
        {
            replaced_by = Some(i);
        }
    }
    Ok(Some(StoredRecord {
        iri: rec.clone(),
        op: one(vocab::OP)?,
        protocol: one(vocab::PROTOCOL_HASH)?,
        path: one(vocab::PATH)?,
        author: one(vocab::AUTHOR)?,
        recipient: one(vocab::RECIPIENT)?,
        parent: one(vocab::PARENT)?,
        media_type: one(vocab::MEDIA_TYPE)?,
        data_cid: one(cz_store::vocab::DATA_CID)?,
        signed_message: one(vocab::SIGNED_MESSAGE)?,
        author_sig: one(vocab::AUTHOR_SIG)?,
        author_signature: one(vocab::AUTHOR_SIGNATURE)?,
        verification_method: one(vocab::VERIFICATION_METHOD)?,
        signature_verified_at: read::int(read::one(&view, s, vocab::SIGNATURE_VERIFIED_AT)?),
        admitted_under: one(vocab::ADMITTED_UNDER)?,
        admitted_protocol: one(vocab::ADMITTED_PROTOCOL)?,
        admitted_grants: strings(&view, s, vocab::ADMITTED_GRANT)?,
        grant_revoked_at: read::int(read::one(&view, s, vocab::GRANT_REVOKED_AT)?),
        proof_results: strings(&view, s, vocab::PROOF_RESULT)?,
        proof_strength: one(vocab::PROOF_STRENGTH)?,
        verification: one(vocab::VERIFICATION)?,
        supersedes: link(vocab::SUPERSEDES)?,
        retracts: link(vocab::RETRACTS)?,
        replaced_by,
    }))
}

/// A receipt, as stored: who sent what, when, and the stage and rule that refused it. A receipt
/// holds no payload field, only the payload's CID and size.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StoredReceipt {
    pub iri: String,
    pub sender: Option<String>,
    pub payload_cid: Option<String>,
    pub payload_size: Option<i64>,
    pub received_at: Option<i64>,
    pub stage: Option<String>,
    pub rule: Option<String>,
    /// Every predicate of the receipt node, for checking that nothing else is stored.
    pub predicates: Vec<String>,
}

/// The stored receipt `iri` (as [`crate::IngestOutcome::Refused`] names it), read now.
///
/// # Errors
///
/// A store failure.
pub fn receipt(
    store: &OwnerStore,
    receipt_iri: &str,
) -> Result<Option<StoredReceipt>, IngestError> {
    let view = store.db().now();
    let Some(s) = read::id(&view, &iri(receipt_iri))? else {
        return Ok(None);
    };
    let one = |p: &str| -> Result<Option<Value>, IngestError> { read::one(&view, s, p) };
    let Some(Value::Iri(kind)) = one(cz_store::vocab::KIND)? else {
        return Ok(None);
    };
    if kind != cz_store::vocab::KIND_RECEIPT {
        return Ok(None);
    }
    let mut predicates = Vec::new();
    for t in view.triples(Some(s), None, None)? {
        if let Value::Iri(p) = view.decode(t.p)?
            && !predicates.contains(&p)
        {
            predicates.push(p);
        }
    }
    Ok(Some(StoredReceipt {
        iri: receipt_iri.to_string(),
        sender: read::string(one(cz_store::vocab::SENDER)?),
        payload_cid: read::string(one(cz_store::vocab::PAYLOAD_CID)?),
        payload_size: read::int(one(cz_store::vocab::PAYLOAD_SIZE)?),
        received_at: read::int(one(cz_store::vocab::RECEIVED_AT)?),
        stage: read::string(one(cz_store::vocab::STAGE)?),
        rule: read::string(one(cz_store::vocab::RULE)?),
        predicates,
    }))
}

/// A projected statement of a record's graph: subject, predicate, object (literals as `Value::Str`
/// of the JSON `[lex, datatype, lang]`, or `Value::Erased` after erasure), valid-time bounds.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphStatement {
    pub eid: Eid,
    pub s: Value,
    pub p: Value,
    pub o: Value,
    pub v_from: Option<i64>,
    pub v_to: Option<i64>,
}

/// The current members of the record graph `urn:cz:record:<cid>` in `view`, in eid order. Scans
/// the view's statements (an inspection helper, not a query path).
///
/// # Errors
///
/// A store failure.
pub fn graph(view: &View<'_>, cid: &Cid) -> Result<Vec<GraphStatement>, IngestError> {
    let g = cz_store::vocab::record_graph(cid);
    let Some(gid) = read::id(view, &iri(&g))? else {
        return Ok(Vec::new());
    };
    let members: std::collections::BTreeSet<Eid> = view.graph_members(gid)?.into_iter().collect();
    let mut out = Vec::new();
    for t in view.triples(None, None, None)? {
        if members.contains(&t.eid) {
            out.push(GraphStatement {
                eid: t.eid,
                s: view.decode(t.s)?,
                p: view.decode(t.p)?,
                o: view.decode(t.o)?,
                v_from: t.v_from,
                v_to: t.v_to,
            });
        }
    }
    out.sort_by_key(|t| t.eid);
    Ok(out)
}

/// A record admitted under a grant chain (grant-lifecycle "Grant use is traceable").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedRecord {
    pub record: Cid,
    pub author: String,
    /// The protocol hash it was admitted under.
    pub protocol: String,
    pub path: Vec<String>,
    /// Node time of receipt.
    pub received_at: i64,
    /// The chain of its `grantChain` witness, as `admittedGrant` layers (sorted).
    pub grants: Vec<String>,
    /// When a grant of its chain was revoked, if one was.
    pub grant_revoked_at: Option<i64>,
}

/// The records admitted under any of the grants `ids` (their `admittedGrant` layers), each once,
/// ordered by node time and then by record id.
///
/// # Errors
///
/// A store failure.
pub fn admitted_under(
    store: &OwnerStore,
    ids: &[String],
) -> Result<Vec<AdmittedRecord>, IngestError> {
    let view = store.db().now();
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for id in ids {
        for s in read::subjects(&view, vocab::ADMITTED_GRANT, &Value::str(&**id))? {
            let Value::Iri(rec) = view.decode(s)? else {
                continue;
            };
            if !seen.insert(rec.clone()) {
                continue;
            }
            let Some(cid) = vocab::record_id(&rec).and_then(|c| Cid::parse(c).ok()) else {
                continue;
            };
            let one = |p: &str| -> Result<Option<String>, IngestError> {
                Ok(read::string(read::one(&view, s, p)?))
            };
            let path: Vec<String> = one(vocab::PATH)?
                .and_then(|p| serde_json::from_str(&p).ok())
                .unwrap_or_default();
            let mut grants = strings(&view, s, vocab::ADMITTED_GRANT)?;
            grants.sort();
            out.push(AdmittedRecord {
                record: cid,
                author: one(vocab::AUTHOR)?.unwrap_or_default(),
                protocol: one(vocab::ADMITTED_PROTOCOL)?.unwrap_or_default(),
                path,
                received_at: read::int(read::one(&view, s, cz_store::vocab::RECEIVED_AT)?)
                    .unwrap_or(0),
                grants,
                grant_revoked_at: read::int(read::one(&view, s, vocab::GRANT_REVOKED_AT)?),
            });
        }
    }
    out.sort_by(|a, b| {
        (a.received_at, a.record.to_string()).cmp(&(b.received_at, b.record.to_string()))
    });
    Ok(out)
}

/// The M0 record of stored record `record` (protocol, path, author, recipient, parent, node time
/// added), as `decide` and `visible` see it; `None` when it is not a record ingest wrote.
///
/// # Errors
///
/// A store failure, or a record node ingest cannot read back.
pub fn model_record(
    store: &OwnerStore,
    record: &Cid,
) -> Result<Option<cz_model::Record>, IngestError> {
    let view = store.db().now();
    crate::state::model_record(&view, &cz_store::vocab::record_iri(record))
}
