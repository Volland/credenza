---
type: Decision
status: accepted
date: 2026-12-25
openspec: [relationships]
---
# M2 relay and relationship decisions

Decisions of the `m2-relay-relationships` change: its design decisions D1–D17 first, then those made while building it, from the Lean relationship model to the facade.

## One core instance per owner, plus a system file

D1: The relay embeds the same core as the device. Each owner's data lives in its own tiramemsu file and blob directory. The relay's own state (registry, quotas, routing) lives in a separate system file that holds no owner content.

- motivated_by:: [[decisions#File per owner VID]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="core-per-owner" outcome="chosen">

Physical isolation. Backup, export and erasure work per file, and owner files are not read across tenants.

</option>

<option id="shared-database" outcome="rejected">

One database with an owner column. Cross-tenant leaks become one missing `WHERE` away, and per-owner erasure gets harder.

</option>

## Open on demand with an LRU of handles

D2: At most `maxOpenOwners` files (default 1024) are open. Busy files, those with an open transaction or a live subscription, are never evicted.

- motivated_by:: [[decisions#File per owner VID]]

<option id="lru-handles" outcome="chosen">

Bounded file descriptors and memory for thousands of owners.

</option>

<option id="all-open" outcome="rejected">

Keep every file open. Runs out of file descriptors past a few thousand owners.

</option>

## Subscriptions hold leases in the owner file

A live subscription is a P11 lease on `(urn:cz:relay:subscriptions, holder)` in the owner file. The pool never evicts a file while one is live at its node clock; a subscriber that stops renewing lets it expire.

- motivated_by:: [[decisions-relay#Open on demand with an LRU of handles]] {weight: primary, since: "m2-relay-relationships 5.6"}
- motivated_by:: [[constraints#Tiramemsu single writer]] {note: "claims and releases run through the tenant's writer, at its node time"}

An in-process handle alone would pin a file forever after a subscriber crashed, and it would be lost on a restart. A lease lives in the file's volatile table, so it outlives a close and a restart, and it carries its own expiry. It is not a statement and has no history. But each claim or release commits a transaction, and the transaction records an empty `tx` row. So transaction numbers are not dense over records, and a mailbox sequence that uses them has to tolerate gaps. The key is the holder, so subscribers never contend. Leases came with tiramemsu v0.15.1 (task 1.3).

## Onboarding is a TSP message carrying the node delegation grant

D3: The owner grants the node VID `process` and `read` on chosen node-custody protocols. Revoking that grant turns off node processing from that node time on.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#TSP only]]

<option id="grant-onboarding" outcome="chosen">

The node delegation is "just a grant" (ADR 0006), so the authorization model already covers it.

</option>

<option id="web-signup" outcome="rejected">

A web sign-up form. It is a second, non-TSP API, and it would leave no signed evidence of what the owner delegated.

</option>

## Quotas at the envelope stage

D4: Bytes, messages per rolling 24 hours of node time, and per-sender rate are all checked before decryption, so they apply equally to owner-custody messages. The owner is exempt from the rate limit but not from the byte quota.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary}

## Indistinguishable unknown owners

D5: A VID that was never hosted and one that has offboarded get byte-identical refusals and no receipt, so the relay is not an oracle for who it hosts.

- motivated_by:: [[decisions#File per owner VID]]

## Consistent per-owner backups

D6: Each backup is a file snapshot at transaction `t` plus the blob set referenced up to `t`. Because blobs are written before the commit, any extra blobs are orphans, collected on restore.

- motivated_by:: [[decisions#Receipts and blobs]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]]

## Offboarded owners leave a keyed tombstone

D7: After the grace period the system file keeps `HMAC-SHA-256(relay tombstone key, owner VID)` with the offboarding and deletion times, so the operator can confirm when an owner left (disputes, abuse reports).

- motivated_by:: [[decisions#Node VID and custody]]
- -contradicts:: [[constraints#Right to erasure]] {reason: "a keyed tombstone of the owner VID outlives deletion; accepted for operator accountability"}

No routing or refusal reads it, so unknown-owner refusals stay identical. The tombstone is pseudonymous, not erased: it remains personal data while the relay holds the key. Settled with the owner on 2026-12-23.

<option id="hmac-tombstone" outcome="chosen">

Keep a keyed hash and the times, indefinitely.

</option>

<option id="no-tombstone" outcome="rejected">

Delete everything and log an anonymous deletion event. Full erasure, but the operator cannot show when an owner left.

</option>

<option id="tombstone-ttl" outcome="rejected">

Keep the tombstone for a fixed period, then delete it. Needs a second deletion job.

</option>

## Refused messages count toward the message quota

D8: Every message that passes the envelope stage counts, admitted or not: decryption and checks cost the relay the same, and refusal must not be a free way to spend relay CPU. The counter lives in the system file, outside the owner transaction.

- motivated_by:: [[decisions#File per owner VID]]

Settled with the owner on 2026-12-23.

## Node acceptance forms a node-VID relationship

D9: Under `nodeMayAccept`, the relay forms the TSP relationship between the peer and the node VID and records `accepted` in the owner's book; the owner's core nests the owner-to-peer relationship over it when next online.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

It works with standard TSP and never needs an owner key on the relay (adr:0010). Until the nested relationship exists, the peer can send node-custody types only. Settled with the owner on 2026-12-23.

<option id="node-vid-then-nest" outcome="chosen">

Standard TSP, no owner key on the relay.

</option>

<option id="intermediary-accept" outcome="rejected">

The relay sends the accept for the owner VID as its intermediary. Needs an SDK feature that may not exist.

</option>

## Relationship book in the owner file, stepped by a verified machine

D10: Relationship state lives in the owner's tiramemsu file under the system protocol `credenza:relationships`, as receipts written by `Credenza.Relationship.step`. The accepted set is what `decide` reads as `State.relationships`.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary, note: "first contact needs a TSP relationship"}
- motivated_by:: [[constraints#TSP wire protocol]]
- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[constraints#Tiramemsu never forgets]]

<option id="book-in-owner-file" outcome="chosen">

One book per owner file, a closed state machine with one receipt per event. History is a transaction-time query, and the refinement into admission is a single definitional equation (`withRelationships`).

</option>

<option id="tsp-sdk-store-only" outcome="rejected">

Rely on `tsp_sdk`'s own relationship store. It has no acceptance modes, no block list and no history, and its state would have to be mirrored into the Lean model anyway.

</option>

## Who accepts while the owner is offline

D11: Inbound requests usually reach the relay first.

- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[decisions#Agents as delegated VIDs]]

The relay's core may approve under `auto` or `vpGated` only if the owner delegated relationship acceptance to the node (`nodeMayAccept`, set by policy and backed by the node's delegation grant including `process` on `credenza:relationships`). Otherwise the request waits as `pending` for an owner device. Under `ownerApproved` the node never accepts.

<option id="node-accepts-under-delegation" outcome="chosen">

Strangers get a timely answer when the owner opts in, and owner keys stay off the relay: the accept is sent by the relay as the owner's TSP intermediary under the node delegation.

</option>

<option id="owner-only-accept" outcome="rejected">

Only an owner device accepts. Simple, but `auto` mode would mean "auto when the phone is online".

</option>

<option id="relay-accepts-always" outcome="rejected">

The relay accepts on any `auto` policy without a delegation. That gives the node authority the owner never granted.

</option>

## Declines are rate limited by a cooldown in node time; blocks are absolute

D12: A declined peer may retry after `cooldown` (policy, default 24 h of node time). A blocked VID can never be accepted, and unblocking does not restore a relationship.

- motivated_by:: [[decisions#Restrict-only policy]]

<option id="cooldown-and-block" outcome="chosen">

Cheap, observable, and provable as two theorems.

</option>

<option id="permanent-decline" outcome="rejected">

A decline that lasts forever turns a mistaken click into a permanent block; the block list already serves that purpose.

</option>

## Nested (pairwise) relationships hang off an accepted outer relationship

D13: A `did:peer:2` pairwise VID formed in TSP nested mode is accepted only under an accepted outer VID and is cancelled with it.

- motivated_by:: [[decisions#VID methods and TSP stack]]

## Failed VP-gated requests write a receipt only

D14: A request refused under `vpGated` leaves an `ignored` receipt in `credenza:relationships` and does not notify the owner, so strangers cannot make the owner's device buzz. An owner who wants a notification adds a post-stage effect in policy.

- motivated_by:: [[decisions#Restrict-only policy]]

Settled with the owner on 2026-12-23.

## Stage-one policy runs here

D15: The two stage-1 policy-records requirements ("Rate limits use node-time windows", "Size, quota and block list at the envelope") are carried here because the envelope first exists on the relay.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary}

Their design is `m1-protocols-grants-policy` D21 (stage 1 runs on the relay before decryption) and D22 (sliding per-sender windows in node time). `m1-protocols-grants-policy` already compiles and checks envelope rules (`Policy.wf`); this change evaluates them.

## Built on `m2-tsp-identity`

D16: The relay receives through `cz-tsp`, resolves through `cz-resolve` and wakes devices through `cz-push`. Relationship control messages come from the pinned `tsp_sdk` (P10).

- motivated_by:: [[decisions#TSP only]]

The node-VID acceptance of D9 uses ordinary TSP relationships between the peer and the node VID.

## Lean first for relationships

D17: `relationships` is critical path. Its model, the 21 theorems and the three oracle kinds come before `cz-relationship`. `relay-host` and stage-1 policy are ordinary: they refine M0 `route` and `decide` and are checked through those kinds.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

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
