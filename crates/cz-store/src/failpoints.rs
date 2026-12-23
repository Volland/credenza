//! Named failpoints at every write point (task 2.6, feature `failpoints`). Arming a point makes
//! the next operation on this thread that reaches it stop there with
//! [`StoreError::InjectedCrash`], as if the process had been killed: nothing after the point runs,
//! and the store must be dropped and reopened.

use std::cell::RefCell;

use crate::error::StoreError;

/// Every failpoint, in the order an operation reaches them.
pub const POINTS: &[&str] = &[
    // commit: blob first, then the graph (design D3)
    "commit:before-blob",
    "commit:after-blob",
    "commit:before-graph-commit",
    "commit:after-graph-commit",
    // erasure: log entry, graph (shred + erasedAt), blob deletion
    "erase:after-log",
    "erase:after-graph-commit",
    // retention sweep: graph (shred + expiredAt), blob deletion
    "expire:after-graph-commit",
    // orphan collection on open, between two deletions
    "open:collecting",
];

thread_local! {
    static ARMED: RefCell<Option<&'static str>> = const { RefCell::new(None) };
}

/// Arms `point` for the next operation on this thread (one shot).
pub fn arm(point: &'static str) {
    ARMED.with(|a| *a.borrow_mut() = Some(point));
}

/// Disarms any armed point on this thread.
pub fn disarm() {
    ARMED.with(|a| *a.borrow_mut() = None);
}

/// Whether a point is still armed (it was not reached).
pub fn armed() -> Option<&'static str> {
    ARMED.with(|a| *a.borrow())
}

pub(crate) fn hit(point: &'static str) -> Result<(), StoreError> {
    let fire = ARMED.with(|a| {
        let mut a = a.borrow_mut();
        if *a == Some(point) {
            *a = None;
            true
        } else {
            false
        }
    });
    if fire {
        Err(StoreError::InjectedCrash { point })
    } else {
        Ok(())
    }
}
