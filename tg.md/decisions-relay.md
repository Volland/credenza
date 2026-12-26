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

## Relay owner files take the node origin

Every owner file the relay holds has tiramemsu origin 2, the node origin; the owner's core file takes origin 1, the owner origin. The relay sets it when it creates the file, and again, idempotently, before an export.

- motivated_by:: [[architecture#Relay host]] {since: "m2-relay-relationships", note: "task 5.15"}

A tiramemsu change set names each statement by `<origin>.<counter>`, so a file must have an origin number to export, and two files merge each other's change sets only when their numbers differ. The relay file and the core file are separate roots, not forks, so each takes its own number with `set_origin`. The owner-sync capability (M3) speaks of the same two origins, owner and node, when it resolves conflicts.

<option id="fixed-numbers" outcome="chosen">

Fixed numbers per side: 1 for the owner's core, 2 for the relay. Simple, and the same for every owner, so no registry exchange is needed before the first export.

</option>

<option id="make-peer" outcome="rejected">

Create the relay file as a fork of the core file (`make_peer`). The relay file is created at onboarding from the owner's DID log and delegation, not copied from the core, so there is no fork to make.

</option>

## Introduced peer VIDs are bound by their keys

A relationship request may name its sender by the `did:peer:4` VID that TSP introduced it with. The relay accepts it as the peer's request only when that VID carries the peer's own signing and sealing keys, then records the peer under its own VID.

- motivated_by:: [[architecture#Relay host]] {since: "m2-relay-relationships", note: "task 5.17"}
- motivated_by:: [[decisions-tsp#Envelopes use tsp_sdk's post-quantum suites]]

`tsp_sdk` introduces a `did:peer` sender in its long `did:peer:4` form, so an endpoint that has never seen it can resolve it, and names it by the short form after opening. Credenza peers author records under their `did:peer:2` VID, and `decide` relates peers by that VID, so the book must name the peer as Credenza knows it. The accept goes to that VID too, because the peer's wallet refuses an accept addressed to the introduced form. The SDK exports its `did:peer:4` encoders only under its `resolve` feature, which the fork keeps off (`decisions-tsp#tsp_sdk is patched to keep the clock optional`), so the relay compares keys rather than recomputing the identifier.

<option id="compare-keys" outcome="chosen">

Compare the introduced VID's keys with the peer's resolved keys, using `SecureStore::get_verified_vid`, which needs no SDK change.

</option>

<option id="recompute-identifier" outcome="rejected">

Recompute the `did:peer:4` form from the peer's keys and compare identifiers. Needs the SDK's `resolve` feature, or another patch to the fork.

</option>

