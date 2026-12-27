# relationships Specification

## Purpose

The TSP relationship book each owner keeps per peer: a closed state machine stepped by authenticated control messages, where an event moves only its own peer; outbound requests complete on the peer's accept and inbound ones follow the owner's acceptance mode, including VP-gated acceptance; approve, decline with cooldown, cancel and block; idempotent duplicates, nested relationships over an accepted outer one, accepted peers that are exactly the admission relationships, and every event recorded at node time.

## Requirements

### Requirement: Relationship state is a closed machine per peer
Each owner file SHALL hold, per peer VID, exactly one relationship state from `RState` (`none`, `requested`, `pending`, `accepted`, `declined`, `cancelled`), changed only by `Credenza.Relationship.step` on an `Event`; a peer never seen is `none`, and the owner's own VID never has an entry (`relationship-self`). Milestone: M2.

#### Scenario: Unknown peer starts at none
- **WHEN** the owner file has no relationship entry for `did:peer:2.Ez6Mk…a`
- **THEN** its relationship state is `none` and it is not in the accepted set

#### Scenario: Request from the owner's own VID
- **WHEN** a relationship request arrives whose sender is the owner VID
- **THEN** the book is unchanged and the receipt is `ignored "relationship-self"`

#### Scenario: Only listed transitions change state
- **WHEN** any event changes a peer's state from `a` to `b`
- **THEN** `(a, b)` is a row of the transition table in the design, for that event

#### Scenario: Machine-checked transitions are closed
- **WHEN** the proofs library builds
- **THEN** `transition_allowed` and `self_ignored` hold as theorems whose axioms satisfy the proof policy: every state change is a table row and the owner never gets an entry

#### Scenario: Differential single steps
- **WHEN** the oracle runs kind `relationship-step` cases (generated and corpus)
- **THEN** Rust and the Lean model agree on the resulting book and the receipt, compared in JCS

### Requirement: Control messages must be authenticated
An inbound relationship control message (request, accept, cancel, nested request) SHALL change the book only when its TSP envelope signature from the claimed peer VID verified (`authOk = true`); otherwise the book SHALL be unchanged and the receipt SHALL be `ignored "relationship-unauthenticated"`. Milestone: M2.

#### Scenario: Forged accept
- **WHEN** an accept claiming to come from `did:web:bob.example` arrives with a signature that fails verification against Bob's key at node time
- **THEN** Bob's state stays `requested` and the receipt is `ignored "relationship-unauthenticated"`

#### Scenario: Forged cancel cannot end a relationship
- **WHEN** an unauthenticated cancel names an accepted peer
- **THEN** the peer stays `accepted`

#### Scenario: Machine-checked unauthenticated messages are inert
- **WHEN** the proofs library builds
- **THEN** `unauthenticated_ignored` holds: `authOf e = some false → (step b h t e).1 = b`

#### Scenario: Differential authentication
- **WHEN** the oracle runs `relationship-step` cases with `authOk` generated both ways
- **THEN** Rust and the Lean model agree on the book and receipt for every case

### Requirement: An event moves only its own peer
An event SHALL change the state of its own peer VID and, for a cancel or block, of the pairwise VIDs nested under that peer; no other peer's entry SHALL change. A control message from VID `x` SHALL never move the relationship of a VID `y ≠ x`. Milestone: M2.

#### Scenario: Accept from the wrong VID
- **WHEN** the owner requested a relationship with Bob and an authenticated accept arrives from Carol, who has no outbound request
- **THEN** Bob stays `requested`, Carol stays `none`, and the receipt is `ignored "relationship-no-request"`

#### Scenario: Machine-checked locality
- **WHEN** the proofs library builds
- **THEN** `step_local` holds: for `v ≠ peerOf e` and `v` not nested under `peerOf e`, `stateOf (step b h t e).1 v = stateOf b v`

#### Scenario: Differential locality
- **WHEN** the oracle runs `relationship-trace` cases over four peers and two nested pairwise VIDs
- **THEN** Rust and the Lean model agree on every peer's state after every step

### Requirement: Outbound requests complete only on the peer's accept
A relationship the owner requested SHALL become `accepted` only on an authenticated accept from that same peer while the state is `requested`, or when that peer's own authenticated request crosses ours; an accept for a peer not in `requested` SHALL be `ignored "relationship-no-request"`. Milestone: M2.

#### Scenario: Accept completes the request
- **WHEN** the owner requested Bob at node time 100 and Bob's authenticated accept arrives at node time 140
- **THEN** Bob is `accepted` since 140 and the receipt is `applied accepted` at 140

#### Scenario: Crossed requests
- **WHEN** the owner requested Bob and an authenticated request from Bob arrives before his accept
- **THEN** Bob is `accepted` without waiting for the acceptance mode

#### Scenario: Unsolicited accept
- **WHEN** an authenticated accept arrives from a peer in state `none`
- **THEN** the book is unchanged and the receipt is `ignored "relationship-no-request"`

#### Scenario: Machine-checked acceptance has a cause
- **WHEN** the proofs library builds
- **THEN** `accept_justified` holds: a peer enters `accepted` only through a matching accept after `requested`, a mode-admitted inbound request, a crossed request, an authorized approval or a nested request under an accepted outer peer

#### Scenario: Differential outbound handshake
- **WHEN** the oracle runs `relationship-trace` corpus cases of request → accept, request → foreign accept and crossed requests
- **THEN** Rust and the Lean model agree on receipts and final books

### Requirement: Inbound requests follow the acceptance mode
An authenticated inbound request from a peer in `none`, `cancelled` or `declined` (past cooldown) SHALL, by the policy's `Mode`: under `auto`, become `accepted`; under `vpGated`, become `accepted` only per the VP-gated requirement; under `ownerApproved`, become `pending`. A host without acceptance delegation SHALL make it `pending`. Milestone: M2.

#### Scenario: Auto acceptance
- **WHEN** the policy mode is `auto` and an authenticated request arrives from a new peer at node time 50
- **THEN** the peer is `accepted` since 50 and an accept control message is sent to it

#### Scenario: Owner-approved mode queues
- **WHEN** the policy mode is `ownerApproved` and an authenticated request arrives
- **THEN** the peer is `pending`, no accept is sent, and the owner is notified through the mailbox

#### Scenario: Relay without delegation queues
- **WHEN** the mode is `auto`, the request is processed by the relay's core and the owner has not delegated relationship acceptance to the node
- **THEN** the peer is `pending` until an owner device approves

#### Scenario: Machine-checked acceptance modes
- **WHEN** the proofs library builds
- **THEN** `auto_accepts` and `owner_approved_waits` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential acceptance modes
- **WHEN** the oracle runs `relationship-step` cases generated over all three modes and both hosts
- **THEN** Rust and the Lean model agree on the resulting state and receipt

### Requirement: VP-gated acceptance requires a verified presentation
Under mode `vpGated pred`, an inbound request SHALL become `accepted` only if it carries a VP that verified at ingest and satisfies the named predicate `pred` (`vpOk = some true`); a missing VP SHALL leave the state unchanged with `ignored "relationship-vp-required"`, a failing one with `ignored "relationship-vp-invalid"`. Milestone: M2.

#### Scenario: Request without a presentation
- **WHEN** the mode is `vpGated "over-18"` and an authenticated request carries no VP
- **THEN** the peer stays in its prior state and the receipt is `ignored "relationship-vp-required"`

#### Scenario: Presentation fails the predicate
- **WHEN** the request carries a VP whose proof verifies but whose credential does not satisfy `over-18`
- **THEN** the receipt is `ignored "relationship-vp-invalid"` and the peer is not accepted

#### Scenario: Presentation satisfies the predicate
- **WHEN** the request carries a VP that verifies with `proofStrength: hybrid` and satisfies `over-18`
- **THEN** the peer is `accepted`

#### Scenario: Machine-checked VP gate
- **WHEN** the proofs library builds
- **THEN** `vp_gated_needs_vp` holds: under `vpGated`, acceptance from an inbound request implies `vpOk = some true`

#### Scenario: Differential VP gate
- **WHEN** the oracle runs `relationship-step` cases with `vpOk` ∈ {none, some false, some true}
- **THEN** Rust and the Lean model agree on every resulting state and receipt

### Requirement: Pending requests are approved or declined
A `pending` peer SHALL become `accepted` on an `approve` by the owner, or by the node only when the owner delegated acceptance (`nodeMayAccept`) and the mode is not `ownerApproved`; it SHALL become `declined` (recording `declinedAt` at node time) on the owner's `decline`. Approve or decline of a non-pending peer SHALL be `ignored "relationship-not-pending"`. Milestone: M2.

#### Scenario: Owner approves from a device
- **WHEN** the owner approves a pending peer at node time 300
- **THEN** the peer is `accepted` since 300 and an accept control message is sent

#### Scenario: Node approval without delegation
- **WHEN** the node attempts to approve a pending peer and `nodeMayAccept = false`
- **THEN** the book is unchanged and the receipt is `ignored "relationship-node-not-delegated"`

#### Scenario: Decline of an accepted peer
- **WHEN** the owner declines a peer that is `accepted`
- **THEN** the receipt is `ignored "relationship-not-pending"`; ending it requires a cancel

#### Scenario: Machine-checked approval authority
- **WHEN** the proofs library builds
- **THEN** `node_approve_needs_delegation` and `decline_only_pending` hold as theorems whose axioms satisfy the proof policy

#### Scenario: Differential approvals
- **WHEN** the oracle runs `relationship-step` cases of approve and decline by owner and node over all states
- **THEN** Rust and the Lean model agree on every resulting state and receipt

### Requirement: Cancel ends a relationship immediately
An authenticated cancel from the peer, or a cancel by the owner, SHALL move a `requested`, `pending` or `accepted` peer to `cancelled` at the event's node time, together with every pairwise VID nested under it; a message from that peer with a later node time SHALL then be refused `(envelope, "relationship-required")`. Milestone: M2.

#### Scenario: Peer cancels, then writes
- **WHEN** Bob cancels at node time 500 and sends a `create` at node time 501
- **THEN** the create is refused with stage `envelope` and rule `relationship-required`

#### Scenario: Owner cancel cascades to nested VIDs
- **WHEN** the owner cancels Bob, under whom pairwise VID `did:peer:2.Bob-pairwise` is nested
- **THEN** both are `cancelled` and neither is in the accepted set

#### Scenario: Messages admitted before the cancel stay
- **WHEN** Bob's record was admitted at node time 400 and Bob cancels at 500
- **THEN** the record and its `admittedUnder` layer are unchanged

#### Scenario: Machine-checked cancel
- **WHEN** the proofs library builds
- **THEN** `cancel_removes` and `outer_cancel_cascades` hold, and with `no_write_before_accept` they imply that the next message from a cancelled peer is refused

#### Scenario: Differential cancel
- **WHEN** the oracle runs `relationship-trace` cases ending in a cancel followed by a message
- **THEN** Rust and the Lean model agree on the book and on the `decide` result of the message

### Requirement: Declined peers wait out a cooldown
After a decline at node time `d`, an inbound request from that peer at node time `t < d + cooldown` SHALL leave the book unchanged with `ignored "relationship-cooldown"`; at `t ≥ d + cooldown` it SHALL be treated as a new inbound request. The cooldown comes from policy (default 86 400 000 ms of node time). Milestone: M2.

#### Scenario: Retry inside the cooldown
- **WHEN** Mallory is declined at node time 1 000 with cooldown 10 000 and requests again at 5 000
- **THEN** Mallory stays `declined` and the receipt is `ignored "relationship-cooldown"`

#### Scenario: Retry at the boundary
- **WHEN** Mallory requests again at exactly node time 11 000
- **THEN** the request is handled under the acceptance mode

#### Scenario: Machine-checked cooldown
- **WHEN** the proofs library builds
- **THEN** `decline_cooldown` holds: within the cooldown an inbound request leaves the book unchanged

#### Scenario: Differential cooldown
- **WHEN** the oracle runs `relationship-step` cases with node times generated around `declinedAt + cooldown`, including both sides of the boundary
- **THEN** Rust and the Lean model agree on every state and receipt

### Requirement: Blocked VIDs never reach accepted
A VID on the owner's block list SHALL never be `accepted`: blocking SHALL cancel a live relationship at the event's node time, and requests, accepts and approvals for a blocked VID SHALL be `ignored "relationship-blocked"`. Unblocking SHALL leave the state `cancelled` or `none`, never restore `accepted`. Milestone: M2.

#### Scenario: Block an accepted peer
- **WHEN** the owner blocks accepted peer Eve at node time 700
- **THEN** Eve is `cancelled` since 700 and her next message is refused `relationship-required`

#### Scenario: Blocked VID requests under auto mode
- **WHEN** the mode is `auto` and a blocked VID sends an authenticated request
- **THEN** the receipt is `ignored "relationship-blocked"` and no accept is sent

#### Scenario: Unblock does not restore
- **WHEN** the owner unblocks Eve
- **THEN** Eve is `cancelled` and must complete a new handshake

#### Scenario: Machine-checked block invariant
- **WHEN** the proofs library builds
- **THEN** `inv_preserved` and `inv_blocked` hold: the invariant `Inv` (blocked peers are not accepted, nested peers have an accepted outer peer) is preserved by every step

#### Scenario: Differential blocking
- **WHEN** the oracle runs `relationship-trace` cases interleaving block, unblock, request and approve
- **THEN** Rust and the Lean model agree on every state and receipt

### Requirement: Duplicate control messages are idempotent
Applying the same event twice at the same node time SHALL leave the book as after the first application; the second receipt SHALL be `ignored "relationship-duplicate"` when the event would not change the state. TSP retransmissions SHALL therefore never create a second transition or a second accept message. Milestone: M2.

#### Scenario: Retransmitted request
- **WHEN** the same authenticated request from Bob is delivered twice under `ownerApproved`
- **THEN** Bob is `pending` once and the second receipt is `ignored "relationship-duplicate"`

#### Scenario: Retransmitted accept
- **WHEN** Bob's accept is delivered twice
- **THEN** Bob is `accepted` with the `since` time of the first delivery

#### Scenario: Machine-checked idempotence
- **WHEN** the proofs library builds
- **THEN** `step_idempotent` holds: `(step (step b h t e).1 h t e).1 = (step b h t e).1`

#### Scenario: Differential duplicates
- **WHEN** the oracle runs `relationship-trace` cases in which every generated event is repeated
- **THEN** Rust and the Lean model agree on receipts and final books

### Requirement: Nested relationships require an accepted outer relationship
A nested relationship request for a pairwise VID (`did:peer:2`, TSP nested mode) SHALL be accepted only when its outer VID is `accepted`, and the entry SHALL record that outer VID; otherwise it SHALL be `ignored "relationship-outer-required"`. A nested peer SHALL never be accepted while its outer peer is not. Milestone: M2.

#### Scenario: Pairwise VID under an accepted peer
- **WHEN** accepted peer Bob sends an authenticated nested request for pairwise VID `P`
- **THEN** `P` is `accepted` with outer `Bob`

#### Scenario: Pairwise VID under a stranger
- **WHEN** a nested request for pairwise VID `Q` names outer VID Carol, who is `pending`
- **THEN** the receipt is `ignored "relationship-outer-required"` and `Q` stays `none`

#### Scenario: Machine-checked nesting
- **WHEN** the proofs library builds
- **THEN** `nested_requires_outer` holds as a theorem whose axioms satisfy the proof policy

#### Scenario: Differential nesting
- **WHEN** the oracle runs `relationship-trace` cases with nested requests under outer peers in every state
- **THEN** Rust and the Lean model agree on every state and receipt

### Requirement: Accepted peers are exactly the admission relationships
The `relationships` field of the `Credenza.Authz.State` passed to `decide` and `route` SHALL equal `accepted b` for the owner's current book at the message's node time, so that a sender not accepted is refused `(envelope, "relationship-required")` per `[[openspec:authorization-model#Relationship required before admission]]`. Milestone: M2.

#### Scenario: Pending peer writes
- **WHEN** a peer whose state is `pending` sends a `create` to an `inbox: open` path
- **THEN** the decision is `refuse envelope "relationship-required"`

#### Scenario: Accepted peer writes
- **WHEN** the same peer is approved and then sends the `create`
- **THEN** the relationship check passes and evaluation continues to envelope policy

#### Scenario: Machine-checked refinement into admission
- **WHEN** the proofs library builds
- **THEN** `accepted_is_authz_relationships` and `no_write_before_accept` hold: for `v ∉ accepted b`, `v ≠ s.owner`, `m.sender = v`, `decide (withRelationships s b) p m = .refuse .envelope "relationship-required"`

#### Scenario: Differential admission over books
- **WHEN** the oracle runs kind `relationship-admission` cases: a generated book, a state built with `withRelationships`, and a message
- **THEN** Rust and the Lean model agree on the `decide` result

### Requirement: Every relationship event is recorded at node time
Every event processed SHALL produce exactly one receipt naming the peer, the node time and `applied <state>` or `ignored <rule>`, written to the owner file under the system protocol `credenza:relationships`; past transitions SHALL never be deleted (never forget). Milestone: M2.

#### Scenario: History of a relationship
- **WHEN** Bob is requested at 100, accepted at 140, cancelled at 500 and re-requested at 900
- **THEN** a transaction-time query for Bob returns four receipts in that order with those node times

#### Scenario: Ignored events are recorded too
- **WHEN** a forged accept is ignored
- **THEN** a receipt with `ignored "relationship-unauthenticated"` and its node time is written

#### Scenario: Machine-checked receipts
- **WHEN** the proofs library builds
- **THEN** `step_receipt_at` and `run_receipts_length` hold: each step's receipt carries its node time and peer, and a run of `n` events yields `n` receipts

#### Scenario: Differential receipts
- **WHEN** the oracle runs `relationship-trace` cases
- **THEN** Rust and the Lean model agree on the full receipt list, compared in JCS
