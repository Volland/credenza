//! Reads and writes of `cz-store`'s own statements, shared by the live store, the open-time
//! replay and restore (which works on a staging file before the store opens).

use std::collections::{BTreeMap, BTreeSet};

use tiramemsu::{Db, ObjectId, TxOptions, Valid, Value, View};

use crate::cid::Cid;
use crate::error::StoreError;
use crate::host::BlobStore;
use crate::part::{AssertIn, PartGraph};
use crate::seal::{self, ContentKey};
use crate::types::{ItemInfo, ItemKind, NodeTime};
use crate::vocab;

pub(crate) fn iri(s: &str) -> Value {
    Value::iri(s)
}

fn id(view: &View<'_>, v: &Value) -> Result<Option<ObjectId>, StoreError> {
    Ok(view.encode(v)?)
}

/// The objects of `(s, p, ?)`, decoded.
pub(crate) fn objects(view: &View<'_>, s: ObjectId, p: &str) -> Result<Vec<Value>, StoreError> {
    let Some(p) = id(view, &iri(p))? else {
        return Ok(Vec::new());
    };
    view.triples(Some(s), Some(p), None)?
        .into_iter()
        .map(|t| Ok(view.decode(t.o)?))
        .collect()
}

pub(crate) fn one(view: &View<'_>, s: ObjectId, p: &str) -> Result<Option<Value>, StoreError> {
    Ok(objects(view, s, p)?.into_iter().next())
}

pub(crate) fn int(v: Option<Value>) -> Option<i64> {
    match v {
        Some(Value::Int(n)) => Some(n),
        _ => None,
    }
}

pub(crate) fn string(v: Option<Value>) -> Option<String> {
    match v {
        Some(Value::Str(s)) => Some(s),
        _ => None,
    }
}

/// The subject id of an item, when the item exists (has a kind).
pub(crate) fn item_id(view: &View<'_>, item_iri: &str) -> Result<Option<ObjectId>, StoreError> {
    let Some(s) = id(view, &iri(item_iri))? else {
        return Ok(None);
    };
    Ok(if one(view, s, vocab::KIND)?.is_some() {
        Some(s)
    } else {
        None
    })
}

/// Whether an item's content was erased or expired.
pub(crate) fn shredded(view: &View<'_>, item: ObjectId) -> Result<bool, StoreError> {
    Ok(one(view, item, vocab::ERASED_AT)?.is_some()
        || one(view, item, vocab::EXPIRED_AT)?.is_some())
}

/// The layout version the store records (0 when none).
pub(crate) fn layout(view: &View<'_>) -> Result<u64, StoreError> {
    let Some(s) = id(view, &iri(vocab::STORE))? else {
        return Ok(0);
    };
    Ok(int(one(view, s, vocab::LAYOUT_VERSION)?)
        .and_then(|n| u64::try_from(n).ok())
        .unwrap_or(0))
}

/// The owner VID the store records.
pub(crate) fn owner(view: &View<'_>) -> Result<Option<String>, StoreError> {
    let Some(s) = id(view, &iri(vocab::STORE))? else {
        return Ok(None);
    };
    Ok(string(one(view, s, vocab::OWNER_VID)?))
}

/// Every item whose content was erased or expired.
pub(crate) fn shredded_items(view: &View<'_>) -> Result<BTreeSet<ObjectId>, StoreError> {
    let mut out = BTreeSet::new();
    for p in [vocab::ERASED_AT, vocab::EXPIRED_AT] {
        if let Some(p) = id(view, &iri(p))? {
            out.extend(view.triples(None, Some(p), None)?.into_iter().map(|t| t.s));
        }
    }
    Ok(out)
}

/// Every CID referenced by a non-erased, non-expired item, with the items referencing it.
pub(crate) fn live_refs(view: &View<'_>) -> Result<BTreeMap<Cid, Vec<ObjectId>>, StoreError> {
    let mut out: BTreeMap<Cid, Vec<ObjectId>> = BTreeMap::new();
    let Some(p) = id(view, &iri(vocab::DATA_CID))? else {
        return Ok(out);
    };
    let shredded = shredded_items(view)?;
    for t in view.triples(None, Some(p), None)? {
        if shredded.contains(&t.s) {
            continue;
        }
        let cid = match view.decode(t.o)? {
            Value::Str(s) => {
                Cid::parse(&s).map_err(|_| StoreError::Inconsistent(format!("bad dataCid {s}")))?
            }
            other => return Err(StoreError::Inconsistent(format!("bad dataCid {other:?}"))),
        };
        out.entry(cid).or_default().push(t.s);
    }
    Ok(out)
}

/// The non-erased, non-expired items referencing `cid`.
pub(crate) fn refs_of(view: &View<'_>, cid: &Cid) -> Result<Vec<ObjectId>, StoreError> {
    let (Some(p), Some(o)) = (
        id(view, &iri(vocab::DATA_CID))?,
        id(view, &Value::str(cid.to_string()))?,
    ) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for t in view.triples(None, Some(p), Some(o))? {
        if !shredded(view, t.s)? {
            out.push(t.s);
        }
    }
    Ok(out)
}

/// An item's content key: `Ok(None)` when it has none, `ContentErased` when it was shredded.
pub(crate) fn content_key(
    view: &View<'_>,
    item: ObjectId,
) -> Result<Option<ContentKey>, StoreError> {
    match one(view, item, vocab::CONTENT_KEY)? {
        None => Ok(None),
        Some(Value::Erased) => Err(StoreError::ContentErased),
        Some(Value::Str(hex)) => seal::key_from_hex(&hex)
            .map(Some)
            .ok_or_else(|| StoreError::Inconsistent("malformed content key".into())),
        Some(_) => Err(StoreError::Inconsistent("malformed content key".into())),
    }
}

/// Decrypts the blob `cid` with the key of one of `items`.
pub(crate) fn read_blob(
    view: &View<'_>,
    blobs: &dyn BlobStore,
    cid: &Cid,
    item: ObjectId,
) -> Result<Vec<u8>, StoreError> {
    let key = content_key(view, item)?.ok_or(StoreError::BlobCorrupt { cid: *cid })?;
    let file = blobs
        .get(&cid.to_string())?
        .ok_or(StoreError::BlobCorrupt { cid: *cid })?;
    seal::decrypt(&key, cid, &file)
}

pub(crate) fn item_info(view: &View<'_>, item_iri: &str) -> Result<Option<ItemInfo>, StoreError> {
    let Some(s) = item_id(view, item_iri)? else {
        return Ok(None);
    };
    let kind = match one(view, s, vocab::KIND)? {
        Some(Value::Iri(k)) if k == vocab::KIND_RECEIPT => ItemKind::Receipt,
        _ => ItemKind::Record,
    };
    let time = |p: &str| -> Result<Option<NodeTime>, StoreError> {
        Ok(int(one(view, s, p)?).map(NodeTime))
    };
    let cid = |p: &str| -> Result<Option<Cid>, StoreError> {
        Ok(string(one(view, s, p)?).and_then(|c| Cid::parse(&c).ok()))
    };
    Ok(Some(ItemInfo {
        iri: item_iri.to_string(),
        kind,
        received_at: time(vocab::RECEIVED_AT)?,
        retention: string(one(view, s, vocab::RETENTION)?),
        expires_at: time(vocab::EXPIRES_AT)?,
        data_cid: cid(vocab::DATA_CID)?,
        expired_at: time(vocab::EXPIRED_AT)?,
        acked_at: time(vocab::ACKED_AT)?,
        erased_at: time(vocab::ERASED_AT)?,
        erasure_request: cid(vocab::ERASURE_REQUEST)?,
    }))
}

/// How an item's content is shredded.
pub(crate) enum Shred {
    /// Owner erasure: `erasedAt` and the request CID.
    Erase { request: Cid, signed: Vec<u8> },
    /// Retention expiry: `expiredAt`.
    Expire,
    /// Acknowledgement of an `until-ack` item: `ackedAt` and `expiredAt`.
    Ack,
}

/// The signed erasure request as a system statement, so the erasure log travels in a change set
/// (`m3-sync` D3): `(urn:cz:erasure:<cid>, signedErasure, hex)`.
fn erasure_statement(
    tx: &mut tiramemsu::Tx<'_>,
    request: &Cid,
    signed: &[u8],
) -> tiramemsu::Result<()> {
    use crate::part::{AssertIn, PartGraph};
    use core::fmt::Write as _;
    let mut hex = String::with_capacity(signed.len() * 2);
    for b in signed {
        let _ = write!(hex, "{b:02x}");
    }
    tx.assert_in(
        PartGraph::System,
        iri(&format!("urn:cz:erasure:{request}")),
        iri(vocab::SIGNED_ERASURE),
        Value::str(hex),
        Valid::ALWAYS,
    )?;
    Ok(())
}

/// Shreds the content of `items` in one transaction (destroys each item's data-subject key and
/// records the time), then deletes every blob no longer referenced. Returns the transaction.
pub(crate) fn shred(
    db: &Db,
    blobs: &dyn BlobStore,
    items: &[String],
    how: &Shred,
    at: NodeTime,
    after_commit: &'static str,
) -> Result<u64, StoreError> {
    // the blobs the items referenced, to delete once nothing else references them
    let mut cids = Vec::new();
    {
        let view = db.now();
        for i in items {
            if let Some(s) = item_id(&view, i)?
                && let Some(c) = string(one(&view, s, vocab::DATA_CID)?)
                && let Ok(c) = Cid::parse(&c)
            {
                cids.push(c);
            }
        }
    }
    let report = db.transact(TxOptions::default(), |tx| {
        for i in items {
            let s = iri(i);
            tx.erase_subject(&s)?;
            match how {
                Shred::Erase { request, signed } => {
                    erasure_statement(tx, request, signed)?;
                    tx.assert_in(
                        PartGraph::ItemOf(i),
                        &s,
                        iri(vocab::ERASED_AT),
                        Value::Int(at.0),
                        Valid::ALWAYS,
                    )?;
                    tx.assert_in(
                        PartGraph::ItemOf(i),
                        &s,
                        iri(vocab::ERASURE_REQUEST),
                        Value::str(request.to_string()),
                        Valid::ALWAYS,
                    )?;
                }
                Shred::Expire => {
                    tx.assert_in(
                        PartGraph::ItemOf(i),
                        &s,
                        iri(vocab::EXPIRED_AT),
                        Value::Int(at.0),
                        Valid::ALWAYS,
                    )?;
                }
                Shred::Ack => {
                    tx.assert_in(
                        PartGraph::ItemOf(i),
                        &s,
                        iri(vocab::ACKED_AT),
                        Value::Int(at.0),
                        Valid::ALWAYS,
                    )?;
                    tx.assert_in(
                        PartGraph::ItemOf(i),
                        &s,
                        iri(vocab::EXPIRED_AT),
                        Value::Int(at.0),
                        Valid::ALWAYS,
                    )?;
                }
            }
        }
        Ok(())
    })?;
    crate::fail_point(after_commit)?;
    delete_unreferenced(db, blobs, &cids)?;
    Ok(report.t.0)
}

/// Deletes each of `cids` that no non-erased, non-expired item references.
pub(crate) fn delete_unreferenced(
    db: &Db,
    blobs: &dyn BlobStore,
    cids: &[Cid],
) -> Result<(), StoreError> {
    let view = db.now();
    for c in cids {
        if refs_of(&view, c)?.is_empty() {
            blobs.delete(&c.to_string())?;
        }
    }
    Ok(())
}
