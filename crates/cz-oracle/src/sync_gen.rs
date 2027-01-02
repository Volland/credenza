//! Generators of the sync kinds (m3-sync design "Oracle", Generators): an owner side and a relay
//! side joined by one node delegation grant, statements over four graphs, four parts and two keys
//! (so that conflicts are frequent), both origins, and traces of up to 40 steps mixing writes,
//! erasures, exports, deliveries (dropped, duplicated and reordered by which wire indices a trace
//! delivers), forged imports, revocations, snapshots and restores, usually ending in a full exchange.
//!
//! Change-set signatures are abstracted as in the model (`sigOk`, `keyAt`).

use cz_model::sync::{ChangeSet, ErasureReq, Merged, Op, Origin, Part, Side, Step, Stmt};
use cz_model::{
    Action, CaseBody, Cond, Filter, Grant, GrantKind, Hash, Scope, State, Time, Vid, Window,
};
use proptest::prelude::*;
use proptest::strategy::BoxedStrategy;

pub const OWNER_VID: &str = "did:webvh:owner.example";
pub const RELAY_VID: &str = "did:web:relay.example";
pub const THIRD_VID: &str = "did:web:third.example";
const GRAPHS: [&str; 4] = ["diary", "profile", "inbox", "notes"];
const KEYS: [&str; 2] = ["k1", "k2"];
const VALS: [&str; 3] = ["a", "b", "c"];
const DELEGATION: &str = "gNode";

/// `a[i]`, or the empty string when `i` is out of range (the strategies only draw valid indices).
fn nth(a: &[&'static str], i: usize) -> &'static str {
    a.get(i).copied().unwrap_or_default()
}

fn s(v: &str) -> String {
    v.to_string()
}

fn authz(revoked: Vec<(Hash, Time)>) -> State {
    State {
        owner: s(OWNER_VID),
        protocols: vec![],
        grants: vec![Grant {
            id: s(DELEGATION),
            kind: GrantKind::Delegation,
            issuer: s(OWNER_VID),
            grantee: s(RELAY_VID),
            scope: Scope {
                protocol: s("https://example.org/profile"),
                path: vec![s("profile")],
                actions: vec![Action::Create, Action::Read, Action::Update],
                window: Window {
                    start: 0,
                    stop: None,
                },
                depth: 0,
                history: true,
                condition: Cond::Always,
                filter: Filter::Any,
            },
            parent: None,
            proof_ok: true,
        }],
        revoked,
        records: vec![],
        relationships: vec![],
        facts: vec![],
        max_depth: 3,
    }
}

/// A side of the pair: the owner or the relay (`Origin::Node`).
pub fn side(role: Origin) -> Side {
    let (me, my_key, peer, peer_key) = match role {
        Origin::Owner => (OWNER_VID, "ownerKey", RELAY_VID, "relayKey"),
        Origin::Node => (RELAY_VID, "relayKey", OWNER_VID, "ownerKey"),
    };
    Side {
        role,
        me: s(me),
        my_key: s(my_key),
        peer: s(peer),
        peer_key: s(peer_key),
        authz: authz(vec![]),
        delegation: s(DELEGATION),
        stmts: vec![],
        last: 0,
        cursor_in: 0,
        erasure_log: vec![],
        bad_graphs: vec![],
    }
}

fn role() -> BoxedStrategy<Origin> {
    prop_oneof![Just(Origin::Owner), Just(Origin::Node)].boxed()
}

fn part() -> BoxedStrategy<Part> {
    prop_oneof![
        1 => Just(Part::System),
        4 => Just(Part::NodeRecord),
        2 => Just(Part::Receipt),
        2 => Just(Part::OwnerRecord),
    ]
    .boxed()
}

fn valid() -> BoxedStrategy<(Option<u64>, Option<u64>)> {
    prop_oneof![
        5 => Just((None, None)),
        1 => (0u64..50, 0u64..50).prop_map(|(a, b)| (Some(a), Some(a + b))),
        1 => (0u64..50).prop_map(|a| (Some(a), None)),
    ]
    .boxed()
}

/// What a statement is, before it has an id or an origin.
#[derive(Debug, Clone)]
struct Spec {
    graph: usize,
    part: Part,
    op: Op,
    valid: (Option<u64>, Option<u64>),
}

fn op() -> BoxedStrategy<Op> {
    prop_oneof![
        8 => (0..KEYS.len(), 0..VALS.len())
            .prop_map(|(k, v)| Op::Assert { key: s(nth(&KEYS, k)), val: s(nth(&VALS, v)) }),
        2 => (0..KEYS.len()).prop_map(|k| Op::Retract { key: s(nth(&KEYS, k)) }),
        1 => Just(Op::Shred),
    ]
    .boxed()
}

fn spec() -> BoxedStrategy<Spec> {
    (0..GRAPHS.len(), part(), op(), valid())
        .prop_map(|(graph, part, op, valid)| Spec {
            graph,
            part,
            op,
            valid,
        })
        .boxed()
}

fn stmt(sid: String, sp: &Spec, origin: Origin, origin_tx: Time) -> Stmt {
    Stmt {
        sid,
        graph: s(nth(&GRAPHS, sp.graph)),
        part: sp.part,
        op: sp.op.clone(),
        origin,
        origin_tx,
        valid: sp.valid,
    }
}

fn erasures() -> BoxedStrategy<Vec<ErasureReq>> {
    prop::collection::vec((0..GRAPHS.len(), 1u64..60), 0..=2)
        .prop_map(|v| {
            v.into_iter()
                .map(|(g, tx)| ErasureReq {
                    graph: s(nth(&GRAPHS, g)),
                    tx,
                    sig: format!("erase:{}:{tx}", nth(&GRAPHS, g)),
                })
                .collect()
        })
        .boxed()
}

/// A side holding generated statements: each with a generated origin, local time and bundle.
fn held(role: Origin) -> BoxedStrategy<Side> {
    (
        prop::collection::vec((spec(), role_w(), 1u64..60, 0u8..3), 0..=8),
        0u64..70,
        0u64..40,
        erasures(),
    )
        .prop_map(move |(ms, extra, cursor, log)| {
            let mut sd = side(role);
            sd.stmts = ms
                .iter()
                .enumerate()
                .map(|(i, (sp, origin, tx, b))| Merged {
                    stmt: stmt(format!("h{i}"), sp, *origin, *tx),
                    local_tx: *tx,
                    bundle: format!("b{b}"),
                })
                .collect();
            sd.last = sd
                .stmts
                .iter()
                .map(|m| m.local_tx)
                .max()
                .unwrap_or(0)
                .max(extra.min(30));
            sd.cursor_in = cursor;
            sd.erasure_log = log;
            sd
        })
        .boxed()
}

fn role_w() -> BoxedStrategy<Origin> {
    prop_oneof![3 => Just(Origin::Owner), 3 => Just(Origin::Node)].boxed()
}

/// `sync-export` cases.
pub fn export_body() -> BoxedStrategy<CaseBody> {
    (
        role().prop_flat_map(held),
        prop_oneof![3 => Just(0u64), 2 => 0u64..70],
    )
        .prop_map(|(side, since)| CaseBody::SyncExport { side, since })
        .boxed()
}

/// `sync-import` cases.
pub fn import_body() -> BoxedStrategy<CaseBody> {
    (
        role().prop_flat_map(held),
        prop::collection::vec((spec(), 0u8..6, any::<bool>()), 0..=4),
        (
            prop_oneof![9 => Just(0u8), 1 => 1u8..3],
            prop_oneof![9 => Just(0u8), 1 => 1u8..3],
            prop_oneof![10 => Just(true), 1 => Just(false)],
            prop_oneof![10 => Just(0u8), 1 => 1u8..2],
            prop_oneof![8 => Just(0u64), 1 => 1u64..5],
            0u64..30,
        ),
        prop::collection::vec(0..GRAPHS.len(), 0..=1),
        prop::option::weighted(0.08, 0u64..100),
        1u64..120,
    )
        .prop_map(
            |(mut side, sts, (snd, sgn, sig_ok, key, ahead, len), bad, revoked, at)| {
                let peer_origin = match side.role {
                    Origin::Owner => Origin::Node,
                    Origin::Node => Origin::Owner,
                };
                let pick = |n: u8, peer: &str| match n {
                    0 => s(peer),
                    1 => s(if peer == OWNER_VID {
                        RELAY_VID
                    } else {
                        OWNER_VID
                    }),
                    _ => s(THIRD_VID),
                };
                let since = if ahead == 0 {
                    side.cursor_in / 2
                } else {
                    side.cursor_in + ahead
                };
                let stmts = sts
                    .iter()
                    .enumerate()
                    .map(|(i, (sp, dup, owner_origin))| {
                        let sid = match side.stmts.get(usize::from(*dup)) {
                            Some(m) if *dup < 2 => m.stmt.sid.clone(),
                            _ => format!("c{i}"),
                        };
                        let origin = if *owner_origin {
                            Origin::Owner
                        } else {
                            peer_origin
                        };
                        stmt(sid, sp, origin, 5 + i as u64)
                    })
                    .collect();
                let cs = ChangeSet {
                    sender: pick(snd, &side.peer),
                    signer: pick(sgn, &side.peer),
                    sig_ok,
                    key_at: if key == 0 {
                        side.peer_key.clone()
                    } else {
                        s("badKey")
                    },
                    since,
                    upto: since + len,
                    bundle: format!("bundle:{}:{since}", side.peer),
                    stmts,
                    erasures: vec![],
                };
                side.bad_graphs = bad.iter().map(|g| s(nth(&GRAPHS, *g))).collect();
                if let Some(tr) = revoked {
                    side.authz.revoked = vec![(s(DELEGATION), tr)];
                }
                CaseBody::SyncImport {
                    side,
                    change_set: cs,
                    at,
                }
            },
        )
        .boxed()
}

/// One step of a trace, before times and wire indices are known.
#[derive(Debug, Clone)]
enum Draw {
    Write(Origin, Spec),
    Erase(Origin, usize, Part),
    Publish(Origin, bool),
    Deliver(u8),
    Inject(Origin, Spec, u8),
    Revoke(Origin),
    Snapshot(Origin),
    Restore(u8, Origin),
    Exchange,
}

fn draw() -> BoxedStrategy<Draw> {
    prop_oneof![
        9 => (role(), spec()).prop_map(|(r, sp)| Draw::Write(r, sp)),
        2 => (role(), 0..GRAPHS.len(), part()).prop_map(|(r, g, p)| Draw::Erase(r, g, p)),
        6 => (role(), any::<bool>()).prop_map(|(r, z)| Draw::Publish(r, z)),
        9 => any::<u8>().prop_map(Draw::Deliver),
        2 => (role(), spec(), 0u8..4).prop_map(|(r, sp, k)| Draw::Inject(r, sp, k)),
        1 => role().prop_map(Draw::Revoke),
        1 => role().prop_map(Draw::Snapshot),
        1 => (any::<u8>(), role()).prop_map(|(i, r)| Draw::Restore(i, r)),
        3 => Just(Draw::Exchange),
    ]
    .boxed()
}

/// `sync-trace` cases: 5 to 40 steps; node times rise by 1 to 10 per step.
pub fn trace_body() -> BoxedStrategy<CaseBody> {
    (
        prop::collection::vec((draw(), 1u64..10, 0u64..30), 5..=40),
        prop_oneof![7 => Just(true), 3 => Just(false)],
    )
        .prop_map(|(draws, end)| {
            let (mut t, mut pubs, mut snaps, mut n) = (0u64, 0u8, 0u8, 0usize);
            let mut steps = Vec::new();
            for (d, gap, since) in draws {
                t += gap;
                let (tm, stp) = (t, since.min(t));
                match d {
                    Draw::Write(side, sp) => {
                        n += 1;
                        steps.push(Step::Write {
                            side,
                            stmt: stmt(format!("w{n}"), &sp, side, tm),
                            time: tm,
                        });
                    }
                    Draw::Erase(side, g, p) => steps.push(Step::Erase {
                        side,
                        graph: s(nth(&GRAPHS, g)),
                        part: p,
                        time: tm,
                    }),
                    Draw::Publish(side, from_zero) => {
                        pubs = pubs.saturating_add(1);
                        steps.push(Step::Publish {
                            side,
                            since: if from_zero { 0 } else { stp },
                            time: tm,
                        });
                    }
                    Draw::Deliver(i) => steps.push(Step::Deliver {
                        wire: u64::from(i % pubs.max(1)),
                        time: tm,
                    }),
                    Draw::Inject(to, sp, k) => {
                        n += 1;
                        let sender: Vid = match (to, k) {
                            (_, 3) => s(THIRD_VID),
                            (Origin::Owner, _) => s(RELAY_VID),
                            (Origin::Node, _) => s(OWNER_VID),
                        };
                        let from = match to {
                            Origin::Owner => Origin::Node,
                            Origin::Node => Origin::Owner,
                        };
                        let key = match to {
                            Origin::Owner => "relayKey",
                            Origin::Node => "ownerKey",
                        };
                        steps.push(Step::Inject {
                            to,
                            change_set: ChangeSet {
                                sender: sender.clone(),
                                signer: sender,
                                sig_ok: k != 2,
                                key_at: s(key),
                                since: 0,
                                upto: tm,
                                bundle: format!("inj{n}"),
                                stmts: vec![stmt(format!("i{n}"), &sp, from, tm)],
                                erasures: vec![],
                            },
                            time: tm,
                        });
                    }
                    Draw::Revoke(side) => steps.push(Step::Revoke { side, time: tm }),
                    Draw::Snapshot(side) => {
                        snaps = snaps.saturating_add(1);
                        steps.push(Step::Snapshot { side });
                    }
                    Draw::Restore(i, source) => steps.push(Step::Restore {
                        snapshot: u64::from(i % snaps.max(1)),
                        source,
                    }),
                    Draw::Exchange => steps.push(Step::Exchange { time: tm }),
                }
            }
            if end {
                steps.push(Step::Exchange { time: t + 1 });
            }
            CaseBody::SyncTrace {
                owner: side(Origin::Owner),
                relay: side(Origin::Node),
                steps,
            }
        })
        .boxed()
}
