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

## The owner nests its relationship over the node's, through a patched tsp_sdk

The owner's core makes its own `did:peer:4` nested VID and the signed inner request; the relay carries it in an outer message from the node VID to the peer. The peer's nested accept is held for the owner like owner-custody traffic.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[decisions-tsp#tsp_sdk is patched to keep the clock optional]] {note: "the fork it extends with a second patch"}

Upstream `tsp_sdk` 0.16 builds and checks a nested relationship's inner message only in the wallet that holds the outer relationship. On a relay that wallet would be the node's, so the node would hold the nested VID's keys. The fork adds `make_detached_nested_relationship_request` and `open_detached_nested_relationship_accept` to `SecureStore`. A private `NestedGate` keeps every existing path on upstream's checks, and the detached path checks the thread and the receiver the caller names instead of the outer relationship. The owner's VID is an SDK `did:peer:4`, so the peer, the relay's routing table and the owner's wallet all name it by the same identifier. Settled with the owner on 2026-12-26.

<option id="patch-fork" outcome="chosen">

Two public methods in the fork (`third_party/tsp_sdk/PATCHES.md`). The owner's keys stay with the owner, as D9 requires.

</option>

<option id="node-held-pairwise" outcome="rejected">

The relay makes the nested VID with the SDK's own nested API. No patch, but the relay would hold the keys of the owner's relationship.

</option>

<option id="defer" outcome="rejected">

Leave the nested relationship to a later owner-side change. Scenario "Owner completes the nested relationship" would stay unverified in M2.

</option>

## Unsealed inner messages reach the owner only as nested relationship control

The relay holds an unsealed inner message for an owner only when it is a nested relationship request or accept (`RelationProposal`, `RelationAffirm`) signed with ML-DSA-65. Any other unsealed inner message is refused `seal-suite`.

- motivated_by:: [[decisions-tsp#Envelopes use tsp_sdk's post-quantum suites]]

TSP requires the inner message of a nested relationship request or accept to be signed and not sealed (spec 7.2.5), so the relay's suite check would refuse the peer's nested accept. Its payload is plaintext by the protocol, so reading its type opens nothing of the owner's. `cz_tsp::envelope::nested_relationship_control` makes the exception, and `tests/node_accept.rs` shows signed-only content is still refused.


## The owner's envelope rules run after the operator's quotas

At the envelope stage the relay checks the operator's quotas first, then the owner's compiled envelope rules on an `EnvelopeView` of that envelope alone. Either refusal writes the same receipt.

- motivated_by:: [[decisions-protocols#M1 protocol, grant and policy decisions#Stage 1 runs on the relay before decryption (M2); stages 2–3 in the core (M1)]] {weight: primary}
- motivated_by:: [[decisions-protocols#M1 protocol, grant and policy decisions#Stage-1 envelope rules wait for TSP]]

The operator's limits protect the host, so they come first. `quota-exceeded` compares the owner's file and blobs with the owner's own limit, which is separate from the operator's. The rate rule counts the sender's passed messages in the window `(at − w, at]` of node time (`cz_core::stage1::SenderWindows`). A refused message is not counted, so a refusal does not keep a sender locked out. The windows are kept in memory only, which keeps correspondents' VIDs out of any file. A restart forgets them, and that can only let messages through. The owner VID is never refused by a rate rule. Tests are in `cz-core/tests/stage1.rs`, `credenza-relay/tests/stage_one.rs` and `tests/node_accept.rs`.

## Peer cancels reach the relay through the thread kept in the book

The relay records each applied relationship request's TSP thread digest on the peer's entry in the owner file. A cancel names its relationship by that digest, so the relay restores it before opening the cancel with the node's keys.

- motivated_by:: [[decisions-relay#Relay owner files take the node origin]] {note: "the book is in the owner file"}
- motivated_by:: [[decisions-relay#The owner's envelope rules run after the operator's quotas]] {note: "no correspondent VIDs in the system file"}

The relay builds a fresh `tsp_sdk` endpoint for every message, so no relationship lives in TSP state. `tsp_sdk` refuses a cancel for a relationship it does not know (spec 7.3), which leaves the book as the only record. `Endpoint::relate` restores the relationship through `tsp_sdk`'s public `set_relation_and_status_for_vid`, so no third fork patch is needed. `Relay::relationship_cancel` then steps `recvCancel` as host `node`, and the machine cascades the cancel to nested VIDs. A cancel that does not open with the named peer's keys, or that names a peer with no recorded thread, changes nothing. `tests/e2e.rs` runs it between two owners and three correspondents.

<option id="book-thread" outcome="chosen">

The thread digest goes on the peer's entry in the owner file, next to the state it belongs to. It leaves with the owner's export and is deleted with the owner.

</option>

<option id="system-file" outcome="rejected">

A thread table in the system file. It would put correspondents' VIDs in the system file, which the quota decision keeps free of them.

</option>

<option id="persist-wallet" outcome="rejected">

Persisting the node's `tsp_sdk` wallet state. That makes a second record of every relationship, which can drift from the book the machine decides on.

</option>

## The facade steps the owner's book and returns the TSP message to send

The `credenza` facade exposes the owner's relationship book on its `Store`: request, receive, approve, decline, cancel and block. Each step returns its receipt and the sealed TSP message for the host to send.

- motivated_by:: [[decisions-bindings#M0 bindings decisions#One facade for every binding]] {weight: primary}
- motivated_by:: [[decisions-relay#Peer cancels reach the relay through the thread kept in the book]] {note: "the same thread record on the owner's core"}

The facade opens no socket, so a step that the machine says sends something (`SendRequest`, `SendAccept`, `SendCancel`) returns the message sealed with the owner's party. Each request's thread digest is recorded on the peer's entry, as on the relay, so an accept or cancel made later opens in a fresh endpoint. `relationship_receive` takes the VID the message claims to come from, as the relay's `RelationshipRequest` does: TSP introduces a requester by a long-form VID that does not resolve, while the book names the peer by its own VID. The message must open with that VID's keys, or nothing is recorded. `OwnerDid::onboard_payload` and `OwnerDid::offboard_payload` build what the relay's onboarding and offboarding take. The relay's `tests/onboarding.rs` checks the round trip, and `crates/credenza/tests/relationships.rs` covers the book.
