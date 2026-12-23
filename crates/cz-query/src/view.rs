//! The grantee view (design D1): the entries present at `asAt` that the principal may see at the
//! evaluation node time, in key order. It holds copies of those entries only, with no path back
//! to the owner file, so evaluation over it cannot read an invisible record.
// The one place, beside the store loader and the entry point, that names the owner file.
#![allow(clippy::disallowed_types)]

use cz_core::watchdog::{Guard, Overrun};
use cz_model::Time;
use cz_model::query::{Entry, Principal};

use crate::OwnerFile;
use crate::filter::{can_see, present_at};

/// The entries a principal sees, in `(addedAt, id)` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GranteeView {
    entries: Vec<Entry>,
}

impl GranteeView {
    /// `viewSet s p t asAt`: the entries of `file` present at `as_at`, visible to `p` at `t`,
    /// stably sorted by key. Polls `guard` once per entry.
    ///
    /// # Errors
    ///
    /// [`Overrun`] when the watchdog stops the build.
    // @tg: implements:: [[openspec:record-queries#Query results are visible to the caller]] {note: "viewSet"}
    // @tg: implements:: [[openspec:record-queries#Owner queries see every present record]]
    // @tg: implements:: [[openspec:record-queries#Transaction-time travel never revives access]]
    // @tg: implements:: [[openspec:record-queries#Grant start clips query results]] {note: "through visible"}
    // @tg: implements:: [[openspec:record-queries#Revocation ends query access]] {note: "through visible"}
    pub fn build(
        file: &OwnerFile,
        p: &Principal,
        t: Time,
        as_at: Time,
        guard: &Guard<'_>,
    ) -> Result<GranteeView, Overrun> {
        let mut out = Vec::new();
        for e in &file.entries {
            guard.check()?;
            if present_at(e, as_at) && can_see(&file.authz, p, e, t) {
                out.push(e.clone());
            }
        }
        Ok(GranteeView::of_selected(out))
    }

    /// A view of entries already selected by presence and visibility; sorted here (stably, as
    /// Lean's `mergeSort`).
    pub(crate) fn of_selected(mut entries: Vec<Entry>) -> GranteeView {
        entries.sort_by(|a, b| {
            (a.record.added_at, &a.record.id).cmp(&(b.record.added_at, &b.record.id))
        });
        GranteeView { entries }
    }

    /// The entries, in key order.
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// Whether the view holds no entry.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
