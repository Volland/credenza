//! The explicit, logged migration of layout 1 to layout 2 (`m3-part-graphs`): every legacy
//! statement that is in no named graph joins the graph of its part, in one transaction.

use std::collections::BTreeSet;
use std::sync::Arc;

use tiramemsu::{AssertOpts, TxOptions, Valid, Value};

use crate::error::StoreError;
use crate::graph::{self, iri};
use crate::host::StoreHost;
use crate::name::StoreName;
use crate::part::PartGraph;
use crate::store::{LAYOUT_VERSION, LOCK_WAIT};
use crate::vocab;

/// The predicate of the migration log statement: the layout the store was migrated from.
pub const MIGRATED_FROM: &str = "urn:cz:p:migratedFrom";

/// What a migration did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MigrationReport {
    /// The layout the store recorded before (equal to the current one when nothing was done).
    pub from: u64,
    /// Statements added to a part graph.
    pub grouped: u64,
}

/// Migrates the store of `vid` to the current layout, or does nothing when it is there already.
///
/// # Errors
///
/// `OwnerNotFound`, `UnsupportedLayout` for a layout that is neither 1 nor the current one, or a
/// host or graph failure.
// @tg: implements:: [[openspec:owner-storage#Stores written before the part graphs are migrated explicitly]]
pub fn migrate(host: &Arc<dyn StoreHost>, vid: &str) -> Result<MigrationReport, StoreError> {
    let name = StoreName::for_vid(vid);
    if !host.exists(&name)? {
        return Err(StoreError::OwnerNotFound);
    }
    let _lock = host.lock(&name, LOCK_WAIT)?;
    let db = host.open_graph(&name, false)?;
    let found = graph::layout(&db.now())?;
    if found == LAYOUT_VERSION {
        return Ok(MigrationReport {
            from: found,
            grouped: 0,
        });
    }
    if found != 1 {
        return Err(StoreError::UnsupportedLayout {
            found,
            supported: LAYOUT_VERSION,
        });
    }
    let plan = {
        let view = db.now();
        let mut grouped = BTreeSet::new();
        for g in view.graphs()? {
            grouped.extend(view.graph_members(g)?);
        }
        let mut plan = Vec::new();
        for t in view.triples(None, None, None)? {
            if grouped.contains(&t.eid) {
                continue;
            }
            let (s, p) = (view.decode(t.s)?, view.decode(t.p)?);
            if s == iri(vocab::STORE)
                || matches!(&p, Value::Iri(i) if i.starts_with("urn:tiramemsu:sys:"))
            {
                continue;
            }
            let item = crate::part::item_iri(&s);
            let part = match &s {
                Value::Iri(i) if i.starts_with("urn:cz:record:") => PartGraph::ItemOf(&item),
                Value::Iri(i) if i.starts_with("urn:cz:receipt:") => PartGraph::Receipt,
                _ => PartGraph::System,
            };
            plan.push((t.eid, part.iri()));
        }
        plan
    };
    let grouped = u64::try_from(plan.len()).unwrap_or(u64::MAX);
    db.transact(TxOptions::default(), |tx| {
        for (eid, graph) in &plan {
            tx.add_to_graph(*eid, iri(graph), AssertOpts::default())?;
        }
        let s = tx.encode(iri(vocab::STORE))?;
        let p = tx.encode(iri(vocab::LAYOUT_VERSION))?;
        tx.retract_matching(Some(s), Some(p), None)?;
        tx.assert(
            s,
            p,
            Value::Int(i64::try_from(LAYOUT_VERSION).unwrap_or(2)),
            Valid::ALWAYS,
        )?;
        tx.assert(s, iri(MIGRATED_FROM), Value::Int(1), Valid::ALWAYS)?;
        Ok(())
    })?;
    Ok(MigrationReport { from: 1, grouped })
}
