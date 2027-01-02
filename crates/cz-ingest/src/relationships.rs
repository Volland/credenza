//! Relationship receipts in the owner file (m2-relay-relationships design D10): the write half
//! of `cz-relationship::store`, here because ingest is the only code that writes owner stores.
//!
//! Every relationship step writes one receipt item (kind `Receipt`, kept forever) naming the peer,
//! the node time, `applied <state>` or `ignored <rule>`, the event and the host, in the same
//! transaction as the entries and the block list it changed. Tiramemsu never forgets, so a peer's
//! history is its receipts and the past values of its entry.

use cz_model::Time;
use cz_model::relationship::{Actor, Book, Entry, Event, RState, Receipt, Result as StepResult};
use cz_store::tiramemsu::{self, Valid, Value};
use cz_store::{AssertIn, Cid, ItemKind, ItemWrite, NodeTime, OwnerStore, PartGraph, Retention};

use crate::IngestError;

/// The system protocol the book belongs to.
pub const RELATIONSHIPS_PROTOCOL: &str = "credenza:relationships";

/// The subject that holds the book's entries and block list.
pub const BOOK: &str = "urn:cz:relationships";
/// Book → entry subject.
pub const ENTRY: &str = "urn:cz:rel:entry";
/// Book → a blocked VID (string).
pub const BLOCKED: &str = "urn:cz:rel:blocked";
/// Entry and receipt → peer VID (string).
pub const PEER: &str = "urn:cz:rel:peer";
/// Entry → state name.
pub const STATE: &str = "urn:cz:rel:state";
/// Entry → node time of the state.
pub const SINCE: &str = "urn:cz:rel:since";
/// Entry → node time of the last decline.
pub const DECLINED_AT: &str = "urn:cz:rel:declinedAt";
/// Entry → outer VID of a nested relationship.
pub const OUTER: &str = "urn:cz:rel:outer";
/// Receipt → `credenza:relationships`.
pub const PROTOCOL: &str = "urn:cz:rel:protocol";
/// Receipt → node time.
pub const AT: &str = "urn:cz:rel:at";
/// Receipt → `applied` or `ignored`.
pub const RESULT: &str = "urn:cz:rel:result";
/// Receipt → rule of an ignored step.
pub const RULE: &str = "urn:cz:rel:rule";
/// Receipt → the event as JSON.
pub const EVENT: &str = "urn:cz:rel:event";
/// Receipt → `owner` or `node`.
pub const HOST: &str = "urn:cz:rel:host";
/// Receipt → the store's transaction number before the write (orders receipts).
pub const SEQ: &str = "urn:cz:rel:seq";
/// Entry → the TSP thread digest of the peer's relationship request (64 hex digits).
pub const THREAD: &str = "urn:cz:rel:thread";

/// The subject of a peer's entry.
pub fn entry_iri(peer: &str) -> String {
    format!("urn:cz:relationship:{peer}")
}

/// The JSON name of a state.
pub fn state_name(s: RState) -> &'static str {
    match s {
        RState::None => "none",
        RState::Requested => "requested",
        RState::Pending => "pending",
        RState::Accepted => "accepted",
        RState::Declined => "declined",
        RState::Cancelled => "cancelled",
    }
}

fn int(t: Time) -> Value {
    Value::Int(i64::try_from(t).unwrap_or(i64::MAX))
}

fn host_name(h: Actor) -> &'static str {
    match h {
        Actor::Owner => "owner",
        Actor::Node => "node",
    }
}

/// Replace every `(s, p, ?)` live now by `o` (none when `o` is `None`).
fn set(tx: &mut tiramemsu::Tx<'_>, s: &Value, p: &str, o: Option<Value>) -> tiramemsu::Result<()> {
    let sid = tx.encode(s)?;
    let pid = tx.encode(Value::iri(p))?;
    tx.retract_matching(Some(sid), Some(pid), None)?;
    if let Some(o) = o {
        tx.assert_in(PartGraph::System, sid, pid, o, Valid::ALWAYS)?;
    }
    Ok(())
}

/// The hex form of a thread digest.
pub fn thread_hex(thread: &[u8; 32]) -> String {
    thread.iter().map(|b| format!("{b:02x}")).collect()
}

/// Record the TSP thread digest of `peer`'s relationship request on its entry, so a later cancel,
/// which names the relationship by that digest, can be checked against it (TSP spec 7.3). The
/// digest is part of the relationship and stays in the owner file.
///
/// # Errors
///
/// A store failure (`ReadOnly`, or a graph failure: nothing is committed).
// @tg: implements:: [[openspec:relationships#Cancel ends a relationship immediately]] {note: "the thread a cancel names"}
pub fn record_thread(store: &OwnerStore, peer: &str, thread: &[u8; 32]) -> Result<(), IngestError> {
    let hex = thread_hex(thread);
    store.commit(&[], |tx| {
        let s = Value::iri(entry_iri(peer));
        set(tx, &s, THREAD, Some(Value::str(hex.as_str())))
    })?;
    Ok(())
}

/// Record the step that took `before` through `e` on host `h` to `after` with receipt `r`: the
/// receipt item, and the entries and block list that changed, in one transaction. Returns the
/// receipt's IRI.
///
/// # Errors
///
/// A store failure (`ReadOnly`, or a graph failure: nothing is committed).
// @tg: implements:: [[openspec:relationships#Every relationship event is recorded at node time]] {note: "store"}
pub fn record_relationship(
    store: &OwnerStore,
    h: Actor,
    e: &Event,
    before: &Book,
    after: &Book,
    r: &Receipt,
) -> Result<String, IngestError> {
    let seq = store.last_t()?;
    let event_json =
        serde_json::to_string(e).map_err(|x| IngestError::Inconsistent(x.to_string()))?;
    // the transaction number makes a retransmitted event's receipt a receipt of its own
    let id_bytes = serde_json::to_vec(&(seq, host_name(h), e, r))
        .map_err(|x| IngestError::Inconsistent(x.to_string()))?;
    let iri = cz_store::vocab::receipt_iri(&Cid::of(&id_bytes));
    let changed: Vec<&(String, Entry)> = after
        .entries
        .iter()
        .filter(|(p, en)| before.entries.iter().find(|(k, _)| k == p).map(|(_, x)| x) != Some(en))
        .collect();
    let blocked_changed = after.blocked != before.blocked;
    let receipt = Value::iri(&iri);
    store.commit(
        &[ItemWrite {
            kind: ItemKind::Receipt,
            iri: iri.clone(),
            data: None,
            retention: Retention::Forever,
            received_at: NodeTime(i64::try_from(r.at).unwrap_or(i64::MAX)),
        }],
        |tx| {
            let put = |tx: &mut tiramemsu::Tx<'_>, p: &str, o: Value| {
                tx.assert_in(
                    PartGraph::Receipt,
                    &receipt,
                    Value::iri(p),
                    o,
                    Valid::ALWAYS,
                )
                .map(|_| ())
            };
            put(tx, PROTOCOL, Value::str(RELATIONSHIPS_PROTOCOL))?;
            put(tx, PEER, Value::str(r.peer.as_str()))?;
            put(tx, AT, int(r.at))?;
            put(tx, SEQ, int(seq))?;
            put(tx, HOST, Value::str(host_name(h)))?;
            put(tx, EVENT, Value::str(event_json.as_str()))?;
            match &r.result {
                StepResult::Applied { s } => {
                    put(tx, RESULT, Value::str("applied"))?;
                    put(tx, STATE, Value::str(state_name(*s)))?;
                }
                StepResult::Ignored { rule } => {
                    put(tx, RESULT, Value::str("ignored"))?;
                    put(tx, RULE, Value::str(rule.as_str()))?;
                }
            }
            let book = Value::iri(BOOK);
            for (p, en) in &changed {
                let s = Value::iri(entry_iri(p));
                tx.assert_in(
                    PartGraph::System,
                    &book,
                    Value::iri(ENTRY),
                    &s,
                    Valid::ALWAYS,
                )?;
                set(tx, &s, PEER, Some(Value::str(p.as_str())))?;
                set(tx, &s, STATE, Some(Value::str(state_name(en.state))))?;
                set(tx, &s, SINCE, Some(int(en.since)))?;
                set(tx, &s, DECLINED_AT, en.declined_at.map(int))?;
                set(tx, &s, OUTER, en.outer.as_deref().map(Value::str))?;
            }
            if blocked_changed {
                let bid = tx.encode(&book)?;
                let pid = tx.encode(Value::iri(BLOCKED))?;
                tx.retract_matching(Some(bid), Some(pid), None)?;
                for v in &after.blocked {
                    tx.assert_in(
                        PartGraph::System,
                        bid,
                        pid,
                        Value::str(v.as_str()),
                        Valid::ALWAYS,
                    )?;
                }
            }
            Ok(())
        },
    )?;
    Ok(iri)
}
