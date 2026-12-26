//! The relationship book in the owner file, under the system protocol `credenza:relationships`
//! (design D10, "Rust shape" module `store`).
//!
//! Every step writes one receipt item (kind `Receipt`, kept forever) naming the peer, the node
//! time, `applied <state>` or `ignored <rule>`, the event and the host, in the same transaction as
//! the entries and the block list it changed: [`record`], which is
//! `cz_ingest::relationships::record_relationship` (ingest is the only code that writes owner
//! stores). This module reads the book and the history back. Tiramemsu never forgets, so the
//! history of a peer is its receipts and the past values of its entry; nothing is deleted.
//!
//! `mode`, `node_may_accept` and `cooldown` are not stored: they come from the compiled policy
//! record each time the book is loaded.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use cz_store::tiramemsu::{ObjectId, Value, View};
use cz_store::{OwnerStore, StoreError};

use crate::machine::{Book, Entry, Mode, Receipt, StepResult, state_from_name};
use cz_model::Time;

pub use cz_ingest::relationships::{
    AT, BLOCKED, BOOK, DECLINED_AT, ENTRY, EVENT, HOST, OUTER, PEER, PROTOCOL,
    RELATIONSHIPS_PROTOCOL, RESULT, RULE, SEQ, SINCE, STATE, THREAD, entry_iri,
    record_relationship as record, record_thread, thread_hex,
};

fn time(v: &Value) -> Option<Time> {
    match v {
        Value::Int(n) => u64::try_from(*n).ok(),
        _ => None,
    }
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::Str(s) => Some(s.clone()),
        _ => None,
    }
}

fn objects(view: &View<'_>, s: ObjectId, p: &str) -> Result<Vec<Value>, StoreError> {
    let Some(p) = view.encode(&Value::iri(p))? else {
        return Ok(Vec::new());
    };
    view.triples(Some(s), Some(p), None)?
        .into_iter()
        .map(|t| Ok(view.decode(t.o)?))
        .collect()
}

fn one(view: &View<'_>, s: ObjectId, p: &str) -> Result<Option<Value>, StoreError> {
    Ok(objects(view, s, p)?.into_iter().next())
}

/// The book stored in `store` for `owner`, under the policy's settings. Entries come most recent
/// first (by `since`, then by VID); the machine's results do not depend on their order.
///
/// # Errors
///
/// A graph failure, or `Inconsistent` for an entry whose state does not parse.
pub fn load(
    store: &OwnerStore,
    owner: &str,
    mode: Mode,
    node_may_accept: bool,
    cooldown: Time,
) -> Result<Book, StoreError> {
    let view = store.db().now();
    let mut entries = Vec::new();
    let mut blocked = Vec::new();
    if let Some(book) = view.encode(&Value::iri(BOOK))? {
        for s in objects(&view, book, ENTRY)? {
            let Some(sid) = view.encode(&s)? else {
                continue;
            };
            let peer = one(&view, sid, PEER)?.as_ref().and_then(text);
            let state = one(&view, sid, STATE)?.as_ref().and_then(text);
            let (Some(peer), Some(state)) = (peer, state) else {
                continue;
            };
            let state = state_from_name(&state)
                .ok_or_else(|| StoreError::Inconsistent(format!("relationship state {state}")))?;
            let since = one(&view, sid, SINCE)?.as_ref().and_then(time).unwrap_or(0);
            let declined_at = one(&view, sid, DECLINED_AT)?.as_ref().and_then(time);
            let outer = one(&view, sid, OUTER)?.as_ref().and_then(text);
            entries.push((
                peer,
                Entry {
                    state,
                    since,
                    declined_at,
                    outer,
                },
            ));
        }
        blocked = objects(&view, book, BLOCKED)?
            .iter()
            .filter_map(text)
            .collect();
        blocked.sort();
    }
    entries.sort_by(|a, b| b.1.since.cmp(&a.1.since).then_with(|| a.0.cmp(&b.0)));
    entries.dedup_by(|a, b| a.0 == b.0);
    Ok(Book {
        owner: owner.to_string(),
        entries,
        blocked,
        mode,
        node_may_accept,
        cooldown,
    })
}

/// The TSP thread digest recorded for `peer`'s relationship request, if any.
///
/// # Errors
///
/// A graph failure.
pub fn thread_of(store: &OwnerStore, peer: &str) -> Result<Option<[u8; 32]>, StoreError> {
    let view = store.db().now();
    let Some(sid) = view.encode(&Value::iri(entry_iri(peer)))? else {
        return Ok(None);
    };
    Ok(one(&view, sid, THREAD)?
        .as_ref()
        .and_then(text)
        .and_then(|h| parse_thread(&h)))
}

fn parse_thread(h: &str) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if h.len() != 64 {
        return None;
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The receipts of `peer`, in the order they were written.
///
/// # Errors
///
/// A graph failure, or `Inconsistent` for a receipt that does not parse.
pub fn history(store: &OwnerStore, peer: &str) -> Result<Vec<Receipt>, StoreError> {
    let view = store.db().now();
    let (Some(p), Some(o)) = (
        view.encode(&Value::iri(PEER))?,
        view.encode(&Value::str(peer))?,
    ) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for t in view.triples(None, Some(p), Some(o))? {
        if one(&view, t.s, PROTOCOL)?
            .as_ref()
            .and_then(text)
            .as_deref()
            != Some(RELATIONSHIPS_PROTOCOL)
        {
            continue;
        }
        let bad = || StoreError::Inconsistent("relationship receipt".into());
        let at = one(&view, t.s, AT)?
            .as_ref()
            .and_then(time)
            .ok_or_else(bad)?;
        let seq = one(&view, t.s, SEQ)?
            .as_ref()
            .and_then(time)
            .ok_or_else(bad)?;
        let kind = one(&view, t.s, RESULT)?.as_ref().and_then(text);
        let result = match kind.as_deref() {
            Some("applied") => StepResult::Applied {
                s: one(&view, t.s, STATE)?
                    .as_ref()
                    .and_then(text)
                    .and_then(|s| state_from_name(&s))
                    .ok_or_else(bad)?,
            },
            Some("ignored") => StepResult::Ignored {
                rule: one(&view, t.s, RULE)?
                    .as_ref()
                    .and_then(text)
                    .ok_or_else(bad)?,
            },
            _ => return Err(bad()),
        };
        out.push((
            seq,
            Receipt {
                peer: peer.to_string(),
                at,
                result,
            },
        ));
    }
    out.sort_by_key(|(seq, _)| *seq);
    Ok(out.into_iter().map(|(_, r)| r).collect())
}
