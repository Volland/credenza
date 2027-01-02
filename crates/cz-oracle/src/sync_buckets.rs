//! Coverage buckets of the sync kinds (`lean/oracle/kinds.toml`, m3-sync task 4.1), as the
//! registry's comments define them, computed with the Rust model on the case (both sides agreed on
//! the result before buckets are counted).
//!
//! `range:` is `empty` when the export holds no statement, `full` when it starts at cursor 0 and
//! `partial` when it starts later.

use cz_model::sync::{ChangeSet, ExportOut, ImportOut, Obs, Origin, Part, Side, Step, StepOut};

fn role_name(o: Origin) -> &'static str {
    match o {
        Origin::Owner => "owner",
        Origin::Node => "relay",
    }
}

fn part_name(p: Part) -> &'static str {
    match p {
        Part::System => "system",
        Part::NodeRecord => "nodeRecord",
        Part::Receipt => "receipt",
        Part::OwnerRecord => "ownerRecord",
    }
}

/// The buckets of a `sync-export` case.
pub fn export(side: &Side, since: u64, out: &ExportOut) -> Vec<String> {
    let mut b = vec![format!("side:{}", role_name(side.role))];
    b.push(
        if out.ids.is_empty() {
            "range:empty"
        } else if since == 0 {
            "range:full"
        } else {
            "range:partial"
        }
        .to_string(),
    );
    for m in &cz_sync::export_of(side, since).stmts {
        let p = format!("part:{}", part_name(m.part));
        if !b.contains(&p) {
            b.push(p);
        }
    }
    if side
        .stmts
        .iter()
        .any(|m| m.stmt.part == Part::OwnerRecord && cz_sync::export::in_range(since, side.last, m))
    {
        b.push("excluded:ownerRecord".into());
    }
    if !out.erasures.is_empty() {
        b.push("erasures:present".into());
    }
    b
}

/// The buckets of a `sync-import` case.
pub fn import(side: &Side, cs: &ChangeSet, out: &ImportOut) -> Vec<String> {
    let mut b = vec![format!("side:{}", role_name(side.role))];
    b.push(match out {
        ImportOut::Ok { .. } => "outcome:ok".to_string(),
        ImportOut::Refused { rule, .. } => {
            format!(
                "outcome:refused:{}",
                rule.strip_prefix("sync/").unwrap_or(rule)
            )
        }
    });
    if cs
        .stmts
        .iter()
        .any(|s| side.stmts.iter().any(|m| m.stmt.sid == s.sid))
    {
        b.push("merged:duplicate".into());
    }
    if cs.stmts.iter().any(|s| s.valid != (None, None)) {
        b.push("merged:valid-time".into());
    }
    if matches!(out, ImportOut::Ok { conflicts, .. } if !conflicts.is_empty()) {
        b.push("conflicts:present".into());
    }
    b
}

fn step_name(s: &Step) -> &'static str {
    match s {
        Step::Write { .. } => "write",
        Step::Erase { .. } => "erase",
        Step::Publish { .. } => "export",
        Step::Deliver { .. } => "deliver",
        Step::Inject { .. } => "inject",
        Step::Revoke { .. } => "revoke",
        Step::Snapshot { .. } => "snapshot",
        Step::Restore { .. } => "restore",
        Step::Exchange { .. } => "exchange",
    }
}

/// The buckets of a `sync-trace` case: the steps it runs, the faults in its deliveries (a change
/// set exported and never delivered, delivered twice, or delivered after a later one), how it ends
/// and what its observations show.
pub fn trace(steps: &[Step], obs: &[Obs]) -> Vec<String> {
    let mut b: Vec<String> = Vec::new();
    let mut add = |s: String| {
        if !b.contains(&s) {
            b.push(s);
        }
    };
    let (mut wire, mut delivered): (usize, Vec<usize>) = (0, Vec::new());
    for (s, o) in steps.iter().zip(obs) {
        add(format!("step:{}", step_name(s)));
        match (s, &o.out) {
            (Step::Publish { .. }, StepOut::Exported { .. }) => wire += 1,
            (Step::Deliver { wire: i, .. }, _) => {
                if let Some(i) = usize::try_from(*i).ok().filter(|i| *i < wire) {
                    delivered.push(i);
                }
            }
            _ => {}
        }
    }
    if (0..wire).any(|i| !delivered.contains(&i)) {
        add("fault:drop".into());
    }
    if delivered
        .iter()
        .enumerate()
        .any(|(k, i)| delivered.iter().take(k).any(|j| j == i))
    {
        add("fault:duplicate".into());
    }
    if delivered
        .iter()
        .zip(delivered.iter().skip(1))
        .any(|(a, b)| b < a)
    {
        add("fault:reorder".into());
    }
    if matches!(steps.last(), Some(Step::Exchange { .. })) {
        add("ends:exchange".into());
    }
    for o in obs {
        for side in [&o.owner, &o.relay] {
            for c in &side.conflicts {
                add(format!("conflict:{}", part_name(c.part)));
            }
            if side.readable.iter().any(|r| !r.readable) {
                add("readable:false".into());
            }
        }
        if o.restored.iter().any(|r| !r.readable) {
            add("restored:unreadable".into());
        }
    }
    b
}
