//! Stage-one rate windows (policy-records "Rate limits use node-time windows", design D22 of
//! `m1-protocols-grants-policy`, D15 of `m2-relay-relationships`).
//!
//! A rate rule counts, per sender VID, the messages received in the sliding window
//! `(at − w, at]` of node time; `rate-exceeded` holds when that count, this message included,
//! exceeds the rule's maximum. The window is fed only node times the host assigns: no field of
//! the message (its `dateCreated` included) reaches it. Only messages that passed stage one are
//! recorded, so a refused message does not keep its sender refused.
//!
//! The windows live in memory: they span one rate window, and keeping them out of any file keeps
//! correspondents' VIDs out of it. A restart forgets them, which can only let messages through.

use std::collections::{BTreeMap, VecDeque};

use cz_policy::compile::Rate;

/// Per-sender arrival times in node time, for one owner.
#[derive(Debug, Default, Clone)]
pub struct SenderWindows {
    arrivals: BTreeMap<String, VecDeque<i64>>,
}

impl SenderWindows {
    /// The messages `sender` passed with in `(at − window_ms, at]`, dropping the ones that left
    /// the window.
    // @tg: implements:: [[openspec:policy-records#Rate limits use node-time windows]]
    pub fn recent(&mut self, sender: &str, at: i64, window_ms: u64) -> u64 {
        let Some(q) = self.arrivals.get_mut(sender) else {
            return 0;
        };
        let start = at.saturating_sub(i64::try_from(window_ms).unwrap_or(i64::MAX));
        while q.front().is_some_and(|t| *t <= start) {
            q.pop_front();
        }
        let n = q.iter().filter(|t| **t <= at).count();
        if q.is_empty() {
            self.arrivals.remove(sender);
        }
        u64::try_from(n).unwrap_or(u64::MAX)
    }

    /// Records that `sender`'s message at node time `at` passed stage one.
    pub fn record(&mut self, sender: &str, at: i64) {
        self.arrivals
            .entry(sender.to_string())
            .or_default()
            .push_back(at);
    }

    /// Whether a message of `sender` at `at` exceeds `rate`: the passed messages in the window,
    /// this one included, number more than `rate.count`.
    pub fn exceeds(&mut self, sender: &str, at: i64, rate: Rate) -> bool {
        self.recent(sender, at, rate.window_ms).saturating_add(1) > rate.count
    }
}
