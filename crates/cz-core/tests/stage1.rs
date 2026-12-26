//! Stage-one rate windows in node time (task 5.18 of `m2-relay-relationships`): the sliding
//! `(at − w, at]` window at the `w − 1`, `w` and `w + 1` ms boundaries.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use cz_core::stage1::SenderWindows;
use cz_policy::compile::Rate;

const RATE: Rate = Rate {
    count: 10,
    window_ms: 60_000,
};
const T0: i64 = 1_800_000_000_000;

/// Ten passed messages of `sender`, the first at `T0` and the rest within the next second.
fn ten(w: &mut SenderWindows, sender: &str) {
    for i in 0..10 {
        assert!(!w.exceeds(sender, T0 + i * 100, RATE));
        w.record(sender, T0 + i * 100);
    }
}

// @tg: verifies:: [[openspec:policy-records#Rate limits use node-time windows#Limit reached]]
#[test]
fn stage1_limit_reached_at_w_minus_1() {
    let mut w = SenderWindows::default();
    ten(&mut w, "did:example:bob");
    // the 11th, 59999 ms after the first: eleven in the window
    assert!(w.exceeds("did:example:bob", T0 + 59_999, RATE));
    // another sender has its own window
    assert!(!w.exceeds("did:example:carol", T0 + 59_999, RATE));
}

// @tg: verifies:: [[openspec:policy-records#Rate limits use node-time windows#Window slides]]
#[test]
fn stage1_window_slides_at_w_and_w_plus_1() {
    let mut w = SenderWindows::default();
    ten(&mut w, "did:example:bob");
    // a refused 11th is not recorded, so it does not keep the sender refused
    assert!(w.exceeds("did:example:bob", T0 + 59_999, RATE));
    // at exactly w the first message is out: the window is (at − w, at]
    assert!(!w.exceeds("did:example:bob", T0 + 60_000, RATE));
    assert_eq!(w.recent("did:example:bob", T0 + 60_000, 60_000), 9);
    // and at w + 1
    assert!(!w.exceeds("did:example:bob", T0 + 60_001, RATE));
    w.record("did:example:bob", T0 + 60_001);
    assert_eq!(w.recent("did:example:bob", T0 + 60_001, 60_000), 10);
}

// @tg: verifies:: [[openspec:policy-records#Rate limits use node-time windows#Backdated header]]
#[test]
fn stage1_counts_node_time_only() {
    // The window is fed node times only: `recent`, `record` and `exceeds` take no field of the
    // message, so a `dateCreated` an hour in the past cannot move a message out of the window.
    // Eleven messages the node receives within one second are counted as such.
    let mut w = SenderWindows::default();
    ten(&mut w, "did:example:bob");
    assert!(w.exceeds("did:example:bob", T0 + 1_000, RATE));
    // an arrival time before the window's start (a clock that went back) never counts later
    assert_eq!(w.recent("did:example:bob", T0 - 3_600_000, 60_000), 0);
}
