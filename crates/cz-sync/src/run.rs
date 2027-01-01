//! The step interpreter of the model (`Credenza.Sync.Run`, design "Oracle"): an owner side and a
//! relay side with a wire of exported change sets, observed after every step; and the single-case
//! results `export_out` and `import_out`. A trace delivers change sets by index, so a test drops one
//! by never delivering it, duplicates one by delivering it twice, and reorders by delivering out of
//! order. Mirrors the Lean definitions one by one.

use alloc::string::String;
use alloc::vec::Vec;
use cz_model::sync::{
    ChangeSet, ExportOut, ImportOut, Obs, Origin, Readable, Side, SideObs, Step, StepOut,
};
use cz_model::{Hash, Time};

use crate::conflicts::{conflicts, content_readable, resolve};
use crate::export::{
    erase, export_gate, export_of, full_exchange, restore, return_erasures, write,
};
use crate::import::{import_cs, revoke_delegation};
use crate::partition::partition;

/// `Origin.other`: the other end of the sync pair.
#[must_use]
pub const fn other(o: Origin) -> Origin {
    match o {
        Origin::Owner => Origin::Node,
        Origin::Node => Origin::Owner,
    }
}

/// `World`: the owner, the relay, the exported change sets, snapshots and restored sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct World {
    pub owner: Side,
    pub relay: Side,
    pub wire: Vec<(Origin, ChangeSet)>,
    pub snaps: Vec<Side>,
    pub restored: Vec<Side>,
}

impl World {
    #[must_use]
    pub fn new(owner: Side, relay: Side) -> Self {
        Self {
            owner,
            relay,
            wire: Vec::new(),
            snaps: Vec::new(),
            restored: Vec::new(),
        }
    }

    fn get(&self, o: Origin) -> &Side {
        match o {
            Origin::Owner => &self.owner,
            Origin::Node => &self.relay,
        }
    }

    fn set(&mut self, o: Origin, sd: Side) {
        match o {
            Origin::Owner => self.owner = sd,
            Origin::Node => self.relay = sd,
        }
    }
}

/// `sortStrs`: strings in code point order (UTF-8 byte order is the same order).
#[must_use]
pub fn sort_strs(mut l: Vec<String>) -> Vec<String> {
    l.sort();
    l
}

fn import_into(w: &mut World, target: Origin, cs: &ChangeSet, time: Time) -> StepOut {
    match import_cs(w.get(target), cs, time) {
        Ok(sd) => {
            w.set(target, sd);
            StepOut::Imported
        }
        Err(e) => StepOut::Refused {
            rule: e.rule().into(),
        },
    }
}

/// `step`: one step of a trace.
#[must_use]
pub fn step(w: &mut World, s: &Step) -> StepOut {
    match s {
        Step::Write { side, stmt, time } => {
            let sd = write(w.get(*side), stmt, *time);
            w.set(*side, sd);
            StepOut::Silent
        }
        Step::Erase {
            side,
            graph,
            part,
            time,
        } => {
            let sd = erase(w.get(*side), graph, *part, *time);
            w.set(*side, sd);
            StepOut::Silent
        }
        Step::Publish { side, since, time } => {
            let sd = w.get(*side);
            if export_gate(sd, *time) {
                let cs = export_of(sd, *since);
                let ids = sort_strs(cs.stmts.iter().map(|s| s.sid.clone()).collect());
                w.wire.push((*side, cs));
                StepOut::Exported { ids }
            } else {
                StepOut::Refused {
                    rule: "sync/delegation-revoked".into(),
                }
            }
        }
        Step::Deliver { wire, time } => {
            let entry = usize::try_from(*wire)
                .ok()
                .and_then(|i| w.wire.get(i))
                .cloned();
            match entry {
                Some((side, cs)) => import_into(w, other(side), &cs, *time),
                None => StepOut::Silent,
            }
        }
        Step::Inject {
            to,
            change_set,
            time,
        } => import_into(w, *to, change_set, *time),
        Step::Revoke { side, time } => {
            let sd = revoke_delegation(w.get(*side), *time);
            w.set(*side, sd);
            StepOut::Silent
        }
        Step::Snapshot { side } => {
            let sd = w.get(*side).clone();
            w.snaps.push(sd);
            StepOut::Silent
        }
        Step::Restore { snapshot, source } => {
            let snap = usize::try_from(*snapshot)
                .ok()
                .and_then(|i| w.snaps.get(i))
                .cloned();
            if let Some(b) = snap {
                let r = restore(&b, &return_erasures(w.get(*source)));
                w.restored.push(r);
            }
            StepOut::Silent
        }
        Step::Exchange { time } => {
            let (o, r) = full_exchange(&w.owner, &w.relay, *time);
            w.owner = o;
            w.relay = r;
            StepOut::Silent
        }
    }
}

/// `graphsOf`: every graph either side holds a statement or an erasure for, sorted, once each.
#[must_use]
pub fn graphs_of(w: &World) -> Vec<Hash> {
    let mut gs: Vec<Hash> = Vec::new();
    for sd in [&w.owner, &w.relay] {
        gs.extend(sd.stmts.iter().map(|m| m.stmt.graph.clone()));
        gs.extend(sd.erasure_log.iter().map(|e| e.graph.clone()));
    }
    gs.sort();
    gs.dedup();
    gs
}

fn readable_of(gs: &[Hash], sd: &Side) -> Vec<Readable> {
    gs.iter()
        .map(|g| Readable {
            graph: g.clone(),
            readable: content_readable(sd, g),
        })
        .collect()
}

/// `observeSide`: what a side shows after a step.
#[must_use]
pub fn observe_side(gs: &[Hash], sd: &Side) -> SideObs {
    let ms: Vec<_> = partition(sd).into_iter().cloned().collect();
    SideObs {
        cursor_in: sd.cursor_in,
        last: sd.last,
        resolved: resolve(&ms),
        conflicts: conflicts(&ms),
        readable: readable_of(gs, sd),
    }
}

/// `observe`: both sides after `s` gave `out`.
#[must_use]
pub fn observe(w: &World, s: &Step, out: StepOut) -> Obs {
    let gs = graphs_of(w);
    let restored = match (s, w.restored.last()) {
        (Step::Restore { .. }, Some(sd)) => readable_of(&gs, sd),
        _ => Vec::new(),
    };
    Obs {
        out,
        owner: observe_side(&gs, &w.owner),
        relay: observe_side(&gs, &w.relay),
        restored,
    }
}

/// `run`: a trace from an owner side and a relay side.
#[must_use]
pub fn run(o: &Side, r: &Side, steps: &[Step]) -> Vec<Obs> {
    let mut w = World::new(o.clone(), r.clone());
    steps
        .iter()
        .map(|s| {
            let out = step(&mut w, s);
            observe(&w, s, out)
        })
        .collect()
}

/// `exportOut`: the result of kind `sync-export`.
#[must_use]
pub fn export_out(sd: &Side, since: Time) -> ExportOut {
    let cs = export_of(sd, since);
    ExportOut {
        since: cs.since,
        upto: cs.upto,
        ids: sort_strs(cs.stmts.iter().map(|s| s.sid.clone()).collect()),
        erasures: cs.erasures,
    }
}

/// `importOut`: the result of kind `sync-import`.
#[must_use]
pub fn import_out(sd: &Side, cs: &ChangeSet, t: Time) -> ImportOut {
    match import_cs(sd, cs, t) {
        Ok(after) => {
            let ms: Vec<_> = partition(&after).into_iter().cloned().collect();
            ImportOut::Ok {
                added: after
                    .stmts
                    .get(sd.stmts.len()..)
                    .unwrap_or_default()
                    .to_vec(),
                cursor_in: after.cursor_in,
                last: after.last,
                conflicts: conflicts(&ms),
                resolved: resolve(&ms),
            }
        }
        Err(e) => ImportOut::Refused {
            rule: e.rule().into(),
            cursor_in: sd.cursor_in,
        },
    }
}
