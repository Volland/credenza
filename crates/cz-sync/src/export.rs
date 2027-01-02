//! Exports and local operations of the model (`Credenza.Sync`, "Exports" and "Local writes,
//! exchange and restore"), definition by definition. The store-backed export over tiramemsu's
//! filtered export waits for `m0-tiramemsu-contract`; here the change set is built from the side's
//! statements, with signatures abstracted as in the model.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use cz_model::sync::{ChangeSet, ErasureReq, Merged, Op, Origin, Part, Side, Stmt};
use cz_model::{Hash, Time};

use crate::import::{gate_open, import_cs_state, merge_log};
use crate::partition::{allowed_from, in_relay_partition};

/// `inRange`: the statement was recorded in `(c, last]`.
#[must_use]
pub fn in_range(c: Time, last: Time, m: &Merged) -> bool {
    c < m.local_tx && m.local_tx <= last
}

/// `mkCS`: the change set a side signs over `ms` and `es`, after cursor `c`.
#[must_use]
pub fn mk_cs(sd: &Side, c: Time, ms: &[&Merged], es: Vec<ErasureReq>) -> ChangeSet {
    ChangeSet {
        sender: sd.me.clone(),
        signer: sd.me.clone(),
        sig_ok: true,
        key_at: sd.my_key.clone(),
        since: c,
        upto: c.max(sd.last),
        bundle: format!("bundle:{}:{}:{}", sd.me, c, sd.last),
        stmts: ms.iter().map(|m| m.stmt.clone()).collect(),
        erasures: es,
    }
}

/// `exportOwner`: the owner's export to the relay: the relay partition in `(c, last]` and the
/// erasure log beyond `c`.
// @tg: implements:: [[openspec:owner-sync#Owner export to the relay is exact]]
#[must_use]
pub fn export_owner(o: &Side, c: Time) -> ChangeSet {
    let ms: Vec<&Merged> = o
        .stmts
        .iter()
        .filter(|m| in_range(c, o.last, m) && in_relay_partition(&m.stmt))
        .collect();
    let es = o.erasure_log.iter().filter(|e| c < e.tx).cloned().collect();
    mk_cs(o, c, &ms, es)
}

/// `exportRelay`: the relay's export to the owner: node-origin node records and receipts in
/// `(c, last]`.
// @tg: implements:: [[openspec:owner-sync#Relay exports only node records and receipts]]
#[must_use]
pub fn export_relay(r: &Side, c: Time) -> ChangeSet {
    let ms: Vec<&Merged> = r
        .stmts
        .iter()
        .filter(|m| {
            in_range(c, r.last, m)
                && m.stmt.origin == Origin::Node
                && allowed_from(Origin::Node, m.stmt.part)
        })
        .collect();
    mk_cs(r, c, &ms, Vec::new())
}

/// The export of a side by its role.
#[must_use]
pub fn export_of(sd: &Side, since: Time) -> ChangeSet {
    match sd.role {
        Origin::Owner => export_owner(sd, since),
        Origin::Node => export_relay(sd, since),
    }
}

/// `exportGate`: exports need the same open gate as imports.
#[must_use]
pub fn export_gate(sd: &Side, t: Time) -> bool {
    gate_open(sd, t)
}

/// `returnErasures`: what the relay returns over TSP on request (D3).
#[must_use]
pub fn return_erasures(r: &Side) -> Vec<ErasureReq> {
    r.erasure_log.clone()
}

/// `write`: a local write at node time `t`; its origin is the side's role.
#[must_use]
pub fn write(sd: &Side, st: &Stmt, t: Time) -> Side {
    let mut out = sd.clone();
    let mut stmt = st.clone();
    stmt.origin = sd.role;
    stmt.origin_tx = t;
    out.stmts.push(Merged {
        stmt,
        local_tx: t,
        bundle: String::from("local"),
    });
    out.last = sd.last.max(t);
    out
}

// @tg: implements:: [[openspec:owner-sync#Erasure propagates through sync]]
/// `erase`: a signed erasure of graph `g` (of part `p`) at node time `t`: a shred statement and a
/// log entry.
#[must_use]
pub fn erase(sd: &Side, g: &Hash, p: Part, t: Time) -> Side {
    let st = Stmt {
        sid: format!("shred:{g}:{t}"),
        graph: g.clone(),
        part: p,
        op: Op::Shred,
        origin: sd.role,
        origin_tx: t,
        valid: (None, None),
    };
    let mut out = write(sd, &st, t);
    out.erasure_log = merge_log(
        &out.erasure_log,
        &[ErasureReq {
            graph: g.clone(),
            tx: t,
            sig: format!("erase:{g}:{t}"),
        }],
    );
    out
}

// @tg: implements:: [[openspec:owner-sync#The erasure log reaches the relay]]
/// `restore`: replay a returned erasure log on a restored side.
#[must_use]
pub fn restore(sd: &Side, log: &[ErasureReq]) -> Side {
    let mut out = sd.clone();
    out.erasure_log = merge_log(&sd.erasure_log, log);
    out
}

/// `fullExchange`: one round trip: the owner's export to the relay, then the relay's export back,
/// each imported at node time `t` of the receiving side (refused imports leave the side unchanged).
#[must_use]
pub fn full_exchange(o: &Side, r: &Side, t: Time) -> (Side, Side) {
    let r2 = import_cs_state(r, &export_owner(o, r.cursor_in), t);
    let o2 = import_cs_state(o, &export_relay(&r2, o.cursor_in), t);
    (o2, r2)
}
