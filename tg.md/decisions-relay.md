---
type: Decision
status: accepted
date: 2026-12-25
openspec: [relationships]
---
# M2 relay and relationship decisions

Decisions of the `m2-relay-relationships` change. Its design decisions D1–D17 are recorded here with task 9.1; the sections below were made while building the Lean relationship model.

## Nested relationships are one level deep

A nested (pairwise) request is accepted only when its outer peer is accepted and has no outer peer of its own. The book invariant `Inv` states the same, so a cancel's cascade reaches every peer nested under the cancelled one.

- motivated_by:: [[decisions#Lean-guided specification]] {since: "m2-relay-relationships"}

The design's table accepted a nested request under any accepted outer peer. With nesting under nested peers, cancelling the middle peer would leave the inner one accepted under a cancelled outer peer, and `inv_preserved` would not hold without a transitive cascade.

<option id="one-level" outcome="chosen">

The outer peer must be accepted and not nested. TSP nested mode forms pairwise VIDs inside a direct relationship, so nothing reachable needs a deeper chain.

</option>

<option id="transitive-cascade" outcome="rejected">

Cascade a cancel through every level. That makes `nestedUnder` a closure, so `step_local` and the Rust mirror get harder to state and to check, for chains nobody forms.

</option>

## Cancels cascade whatever the outer peer's state

`cancel`, `recvCancel` and `block` cancel every live peer nested under the named peer, even when that peer is not live itself.

- motivated_by:: [[decisions#Lean-guided specification]] {since: "m2-relay-relationships"}

A cancel that changes nothing is ignored with `relationship-duplicate`. Every non-nested transition writes a fresh entry with no outer peer.

In reachable books the two readings agree: only accepted nested peers carry an outer VID, and `Inv` puts their outer peer in `accepted`. The cascade-always reading makes `outer_cancel_cascades` hold for any book, which the oracle generates. The theorem gains one premise, `v ≠ b.owner`, because events naming the owner are ignored before any cascade.

## Unlisted table cells are ignored with a named rule

Where the design's transition table names no outcome, the model ignores the event and names the rule, so the Rust mirror and the oracle have one answer for every cell.

- motivated_by:: [[decisions#Lean-guided specification]] {since: "m2-relay-relationships"}

Outbound requests from `requested`, `pending` or `accepted`, and nested requests from any state but `none` or `cancelled`, get `relationship-duplicate`; outbound requests inside a decline's cooldown get `relationship-cooldown`. `Allowed` also requires `authOk = true` for control messages.
