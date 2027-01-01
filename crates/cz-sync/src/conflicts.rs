//! Resolution and conflicts (design D1, "Origin precedence"): the resolved partition, where the
//! owner's value wins, and the conflicts with their evidence. Mirrors `Credenza.Sync`
//! ("Resolution and conflicts") definition by definition. Provenance is the `bundle` of each
//! [`Merged`] (the `tm:mergedFrom` bundle hash), set by `merge`.

use alloc::string::String;
use alloc::vec::Vec;
use cz_model::Hash;
use cz_model::sync::{Conflict, Merged, Op, Origin, Part, Resolved, Side};

/// `newer`: by `(originTx, sid)`.
#[must_use]
pub fn newer(a: &Merged, b: &Merged) -> bool {
    (a.stmt.origin_tx, &a.stmt.sid) > (b.stmt.origin_tx, &b.stmt.sid)
}

/// `newest`: the newest of the writes by `(originTx, sid)`, the first on a tie.
#[must_use]
pub fn newest<'a>(ms: &[&'a Merged]) -> Option<&'a Merged> {
    let (first, rest) = ms.split_first()?;
    Some(
        rest.iter()
            .fold(*first, |acc, x| if newer(x, acc) { x } else { acc }),
    )
}

/// `shreddedIn`: a shred statement covers graph `g`.
#[must_use]
pub fn shredded_in(ms: &[Merged], g: &str) -> bool {
    ms.iter()
        .any(|m| m.stmt.graph == g && m.stmt.op == Op::Shred)
}

fn key_of(op: &Op) -> Option<&str> {
    match op {
        Op::Assert { key, .. } | Op::Retract { key } => Some(key),
        Op::Shred => None,
    }
}

fn value_of(op: &Op) -> Option<&String> {
    match op {
        Op::Assert { val, .. } => Some(val),
        _ => None,
    }
}

/// `writesOf`: the writes to one key of one graph, in order.
#[must_use]
pub fn writes_of<'a>(ms: &'a [Merged], g: &str, k: &str) -> Vec<&'a Merged> {
    ms.iter()
        .filter(|m| m.stmt.graph == g && key_of(&m.stmt.op) == Some(k))
        .collect()
}

/// `keysOf`: every `(graph, key)` written, once each, each kept at its last occurrence (the Lean
/// `dedupKeys` drops an element that occurs again later), so the order is by last write.
#[must_use]
pub fn keys_of(ms: &[Merged]) -> Vec<(Hash, String)> {
    let all: Vec<(Hash, String)> = ms
        .iter()
        .filter_map(|m| key_of(&m.stmt.op).map(|k| (m.stmt.graph.clone(), String::from(k))))
        .collect();
    let mut out: Vec<(Hash, String)> = Vec::new();
    for (i, gk) in all.iter().enumerate() {
        if !all.get(i + 1..).unwrap_or_default().contains(gk) {
            out.push(gk.clone());
        }
    }
    out
}

/// `sortedKeys`: [`keys_of`], sorted by graph then key.
#[must_use]
pub fn sorted_keys(ms: &[Merged]) -> Vec<(Hash, String)> {
    let mut ks = keys_of(ms);
    ks.sort();
    ks
}

fn by_origin<'a>(ws: &[&'a Merged], o: Origin) -> Vec<&'a Merged> {
    ws.iter().copied().filter(|m| m.stmt.origin == o).collect()
}

/// `entryOf`: the resolved entry of a key of a readable graph: the newest owner-origin write wins,
/// else the newest node-origin write.
#[must_use]
pub fn entry_of(ms: &[Merged], graph: &str, key: &str) -> Option<Resolved> {
    if shredded_in(ms, graph) {
        return None;
    }
    let ws = writes_of(ms, graph, key);
    let m = newest(&by_origin(&ws, Origin::Owner)).or_else(|| newest(&ws))?;
    Some(Resolved {
        graph: graph.into(),
        key: key.into(),
        value: value_of(&m.stmt.op).cloned(),
    })
}

/// `resolve`: the resolved partition, sorted by key, so equal sets of statements give equal lists.
// @tg: implements:: [[openspec:owner-sync#Owner and relay converge]]
#[must_use]
pub fn resolve(ms: &[Merged]) -> Vec<Resolved> {
    sorted_keys(ms)
        .iter()
        .filter_map(|(g, k)| entry_of(ms, g, k))
        .collect()
}

// @tg: implements:: [[openspec:owner-sync#Conflicts arise only on node-custody records]]
/// `conflictOf`: a node-custody key of a readable graph whose newest owner-origin and newest
/// node-origin writes differ.
#[must_use]
pub fn conflict_of(ms: &[Merged], graph: &str, key: &str) -> Option<Conflict> {
    if shredded_in(ms, graph) {
        return None;
    }
    let ws = writes_of(ms, graph, key);
    let a = newest(&by_origin(&ws, Origin::Owner))?;
    let b = newest(&by_origin(&ws, Origin::Node))?;
    (a.stmt.part == Part::NodeRecord
        && b.stmt.part == Part::NodeRecord
        && value_of(&a.stmt.op) != value_of(&b.stmt.op))
    .then(|| Conflict {
        graph: graph.into(),
        key: key.into(),
        part: Part::NodeRecord,
        owner_value: value_of(&a.stmt.op).cloned(),
        node_value: value_of(&b.stmt.op).cloned(),
        owner_bundle: a.bundle.clone(),
        owner_tx: a.stmt.origin_tx,
        node_bundle: b.bundle.clone(),
        node_tx: b.stmt.origin_tx,
    })
}

/// `conflicts`: every conflict, in the order its key is last written (`View::conflicts` evidence).
// @tg: implements:: [[openspec:owner-sync#Owner origin takes precedence in conflicts]]
#[must_use]
pub fn conflicts(ms: &[Merged]) -> Vec<Conflict> {
    keys_of(ms)
        .iter()
        .filter_map(|(g, k)| conflict_of(ms, g, k))
        .collect()
}

/// `contentReadable`: no shred statement and no signed erasure request covers `g`.
#[must_use]
pub fn content_readable(sd: &Side, g: &str) -> bool {
    !shredded_in(&sd.stmts, g) && !sd.erasure_log.iter().any(|e| e.graph == g)
}
