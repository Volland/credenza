# Design

## Context

This change puts Credenza on a relay. One host serves many owners, each in its own file. Strangers must form a TSP relationship before they can write, and stage-1 policy is enforced on envelopes before anything is decrypted. Its 32 requirements (16 relay-host, 14 relationships, 2 policy-records stage 1) were carved unchanged from `product-spec`. Its decisions are the product-spec relay-host and relationships decisions (D1–D14), including those settled with the owner on 2026-12-23, plus three the carve needed (D15–D17). It is the second M2 change.

## Goals / Non-Goals

**Goals:**
- The relationship machine is proven in Lean: only `accepted` peers write, every event leaves exactly one receipt at node time, cooldowns and blocks hold, nested relationships need an accepted outer one.
- The relay holds no owner key, isolates tenants, and routes by custody with the refinement of M0 `route`.
- Quotas, rate limits, size limits and block lists act on the envelope only.

**Non-Goals:**
- Mailbox pull, ack and remote subscriptions: `m2-mailbox`.
- Owner-sync of relay partitions: `m3-sync`.
- Full erasure of offboarded owners: a keyed tombstone stays (D7).

## Decisions

### D1. One core instance per owner, plus a system file

The relay embeds the same core as the device. Each owner's data lives in its own tiramemsu file and blob directory. The relay's own state (registry, quotas, routing) lives in a separate system file that holds no owner content.

- motivated_by:: [[decisions#File per owner VID]] {weight: primary}
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="core-per-owner" outcome="chosen">

Physical isolation. Backup, export and erasure work per file, and owner files are not read across tenants.

</option>

<option id="shared-database" outcome="rejected">

One database with an owner column. Cross-tenant leaks become one missing `WHERE` away, and per-owner erasure gets harder.

</option>

### D2. Open on demand with an LRU of handles

At most `maxOpenOwners` files (default 1024) are open. Busy files, those with an open transaction or a live subscription, are never evicted.

- motivated_by:: [[decisions#File per owner VID]]

<option id="lru-handles" outcome="chosen">

Bounded file descriptors and memory for thousands of owners.

</option>

<option id="all-open" outcome="rejected">

Keep every file open. Runs out of file descriptors past a few thousand owners.

</option>

### D3. Onboarding is a TSP message carrying the node delegation grant

The owner grants the node VID `process` and `read` on chosen node-custody protocols. Revoking that grant turns off node processing from that node time on.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}
- motivated_by:: [[decisions#Grants as VCs]]
- motivated_by:: [[decisions#TSP only]]

<option id="grant-onboarding" outcome="chosen">

The node delegation is "just a grant" (ADR 0006), so the authorization model already covers it.

</option>

<option id="web-signup" outcome="rejected">

A web sign-up form. It is a second, non-TSP API, and it would leave no signed evidence of what the owner delegated.

</option>

### D4. Quotas at the envelope stage

Bytes, messages per rolling 24 hours of node time, and per-sender rate are all checked before decryption, so they apply equally to owner-custody messages. The owner is exempt from the rate limit but not from the byte quota.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary}

### D5. Indistinguishable unknown owners

A VID that was never hosted and one that has offboarded get byte-identical refusals and no receipt, so the relay is not an oracle for who it hosts.

- motivated_by:: [[decisions#File per owner VID]]

### D6. Consistent per-owner backups

Each backup is a file snapshot at transaction `t` plus the blob set referenced up to `t`. Because blobs are written before the commit, any extra blobs are orphans, collected on restore.

- motivated_by:: [[decisions#Receipts and blobs]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]]

### D7. Offboarded owners leave a keyed tombstone

After the grace period the system file keeps `HMAC-SHA-256(relay tombstone key, owner VID)` with the offboarding and deletion times, so the operator can confirm when an owner left (disputes, abuse reports). No routing or refusal reads it, so unknown-owner refusals stay identical. The tombstone is pseudonymous, not erased: it remains personal data while the relay holds the key. Settled with the owner on 2026-12-23.

- motivated_by:: [[decisions#Node VID and custody]]
- -contradicts:: [[constraints#Right to erasure]] {reason: "a keyed tombstone of the owner VID outlives deletion; accepted for operator accountability"}

<option id="hmac-tombstone" outcome="chosen">

Keep a keyed hash and the times, indefinitely.

</option>

<option id="no-tombstone" outcome="rejected">

Delete everything and log an anonymous deletion event. Full erasure, but the operator cannot show when an owner left.

</option>

<option id="tombstone-ttl" outcome="rejected">

Keep the tombstone for a fixed period, then delete it. Needs a second deletion job.

</option>

### D8. Refused messages count toward the message quota

Every message that passes the envelope stage counts, admitted or not: decryption and checks cost the relay the same, and refusal must not be a free way to spend relay CPU. The counter lives in the system file, outside the owner transaction. Settled with the owner on 2026-12-23.

- motivated_by:: [[decisions#File per owner VID]]

### D9. Node acceptance forms a node-VID relationship

Under `nodeMayAccept`, the relay forms the TSP relationship between the peer and the node VID and records `accepted` in the owner's book; the owner's core nests the owner-to-peer relationship over it when next online. It works with standard TSP and never needs an owner key on the relay (adr:0010). Until the nested relationship exists, the peer can send node-custody types only. Settled with the owner on 2026-12-23.

- motivated_by:: [[decisions#Node VID and custody]] {weight: primary}

<option id="node-vid-then-nest" outcome="chosen">

Standard TSP, no owner key on the relay.

</option>

<option id="intermediary-accept" outcome="rejected">

The relay sends the accept for the owner VID as its intermediary. Needs an SDK feature that may not exist.

</option>

### D10. Relationship book in the owner file, stepped by a verified machine

Relationship state lives in the owner's tiramemsu file under the system protocol `credenza:relationships`, as receipts written by `Credenza.Relationship.step`. The accepted set is what `decide` reads as `State.relationships`.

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

### D11. Who accepts while the owner is offline

Inbound requests usually reach the relay first. The relay's core may approve under `auto` or `vpGated` only if the owner delegated relationship acceptance to the node (`nodeMayAccept`, set by policy and backed by the node's delegation grant including `process` on `credenza:relationships`). Otherwise the request waits as `pending` for an owner device. Under `ownerApproved` the node never accepts.

- motivated_by:: [[decisions#Node VID and custody]]
- motivated_by:: [[decisions#Agents as delegated VIDs]]

<option id="node-accepts-under-delegation" outcome="chosen">

Strangers get a timely answer when the owner opts in, and owner keys stay off the relay: the accept is sent by the relay as the owner's TSP intermediary under the node delegation.

</option>

<option id="owner-only-accept" outcome="rejected">

Only an owner device accepts. Simple, but `auto` mode would mean "auto when the phone is online".

</option>

<option id="relay-accepts-always" outcome="rejected">

The relay accepts on any `auto` policy without a delegation. That gives the node authority the owner never granted.

</option>

### D12. Declines are rate limited by a cooldown in node time; blocks are absolute

A declined peer may retry after `cooldown` (policy, default 24 h of node time). A blocked VID can never be accepted, and unblocking does not restore a relationship.

- motivated_by:: [[decisions#Restrict-only policy]]

<option id="cooldown-and-block" outcome="chosen">

Cheap, observable, and provable as two theorems.

</option>

<option id="permanent-decline" outcome="rejected">

A decline that lasts forever turns a mistaken click into a permanent block; the block list already serves that purpose.

</option>

### D13. Nested (pairwise) relationships hang off an accepted outer relationship

A `did:peer:2` pairwise VID formed in TSP nested mode is accepted only under an accepted outer VID and is cancelled with it.

- motivated_by:: [[decisions#VID methods and TSP stack]]

### D14. Failed VP-gated requests write a receipt only

A request refused under `vpGated` leaves an `ignored` receipt in `credenza:relationships` and does not notify the owner, so strangers cannot make the owner's device buzz. An owner who wants a notification adds a post-stage effect in policy. Settled with the owner on 2026-12-23.

- motivated_by:: [[decisions#Restrict-only policy]]

### D15. Stage-one policy runs here

The two stage-1 policy-records requirements ("Rate limits use node-time windows", "Size, quota and block list at the envelope") are carried here because the envelope first exists on the relay. Their design is `m1-protocols-grants-policy` D21 (stage 1 runs on the relay before decryption) and D22 (sliding per-sender windows in node time). `m1-protocols-grants-policy` already compiles and checks envelope rules (`Policy.wf`); this change evaluates them.

- motivated_by:: [[decisions#Restrict-only policy]] {weight: primary}

### D16. Built on `m2-tsp-identity`

The relay receives through `cz-tsp`, resolves through `cz-resolve` and wakes devices through `cz-push`. Relationship control messages come from the pinned `tsp_sdk` (P10). The node-VID acceptance of D9 uses ordinary TSP relationships between the peer and the node VID.

- motivated_by:: [[decisions#TSP only]]

### D17. Lean first for relationships

`relationships` is critical path. Its model, the 21 theorems and the three oracle kinds come before `cz-relationship`. `relay-host` and stage-1 policy are ordinary: they refine M0 `route` and `decide` and are checked through those kinds.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

## Rust shape

- **`credenza-relay`** (binary):
  - `system` (system file: registry, quotas, routing);
  - `tenants` (`TenantPool` with LRU, `TenantHandle`);
  - `ingress` (TSP receive, routing lookup, envelope checks, `route`);
  - `onboard`, `backup`, `offboard`, `push`.
- **`cz-relay-core`**, a library so the logic is testable without a binary:
  - `RelayRouter::route(envelope, tenant) -> Outcome` refines the Lean `route .relay`;
  - `QuotaLedger`.
- The keystore is node keys only. There is no `OwnerKey` type in the relay crates; a compile-time check asserts that `cz-relay-core` does not depend on `cz-keystore-owner`.

- Crate `cz-relationship` (`forbid(unsafe_code)`), module `machine`: `Book`, `Entry`, `RState`, `Mode`, `Actor`, `Event`, `Receipt`, `Result`, and `fn step(&Book, Actor, NodeTime, &Event) -> (Book, Receipt)`; `Book::accepted() -> BTreeSet<Vid>` feeds `cz_authz::State::relationships`.
- Module `tsp`: maps `tsp_sdk` relationship control messages to `Event`: request → `recvRequest` (VP from the request's attachment, verified by `cz-crypto` at ingest, predicate evaluated by the protocol predicate engine → `vpOk`), accept → `recvAccept`, cancel → `recvCancel`, nested request/accept → `recvRequest … (some outer)`; `authOk` is `tsp_sdk`'s envelope verification against the peer's key resolved at node time (identity-resolution capability). Outbound effects (send accept, send request, send cancel) are derived from `applied` receipts, never from the event alone.
- Module `store`: persists receipts and entries in the owner file under `credenza:relationships`; `Mode`, `nodeMayAccept` and `cooldown` come from the compiled policy record (policy-records capability).
- Lean ↔ Rust mapping is one-to-one on names; `Time` is node time (`u64` ms).
- `credenza-relay` module `tombstone`: `HMAC-SHA-256` under a relay tombstone key kept in the relay keystore; module `quota`: rolling counters in the system file, written outside the owner transaction.

## Evidence

- **Differential:** the authorization-model `route` corpus replayed through `RelayRouter` with in-memory tenants, comparing outcomes in JCS.
- **Integration tests:**
  - two-owner isolation;
  - LRU eviction and reopen;
  - quota refusals;
  - delegation revoked;
  - system-protocol refusal.
- **Crash injection:** kill the process between blob write and commit, and after commit; then reopen and assert orphan deletion and duplicate handling.
- **Backup:** restore under concurrent writes, checking that every referenced blob is present.
- **Offboarding:** a time-travel test with a node-time-controlled clock for the 30-day grace period.
- **Audits:** a keystore audit test (only node keys) and a system-file content scan (no CIDs or paths of owner messages).

## Capability model

### relationships

#### Lean model

```lean
namespace Credenza.Relationship
open Credenza.Authz

inductive RState | none | requested | pending | accepted | declined | cancelled
inductive Mode | auto | vpGated (pred : String) | ownerApproved
inductive Actor | owner | node

inductive Event
  | request     (peer : Vid)                                   -- outbound, by the owner
  | recvRequest (peer : Vid) (authOk : Bool) (vpOk : Option Bool) (outer : Option Vid)
  | recvAccept  (peer : Vid) (authOk : Bool)
  | approve     (peer : Vid) (by_ : Actor)
  | decline     (peer : Vid)                                   -- owner only
  | recvCancel  (peer : Vid) (authOk : Bool)
  | cancel      (peer : Vid)                                   -- owner
  | block       (peer : Vid)
  | unblock     (peer : Vid)

structure Entry where
  state : RState; since : Time; declinedAt : Option Time; outer : Option Vid
structure Book where
  owner : Vid; entries : List (Vid × Entry); blocked : List Vid
  mode : Mode; nodeMayAccept : Bool; cooldown : Time

inductive Result | applied (s : RState) | ignored (rule : String)
structure Receipt where peer : Vid; at : Time; result : Result

def peerOf : Event → Vid
def authOf : Event → Option Bool               -- `some authOk` for recv* events, `none` for local ones
def stateOf (b : Book) (v : Vid) : RState      -- `none` when absent
def nestedUnder (b : Book) (v : Vid) : List Vid
def accepted (b : Book) : List Vid             -- peers whose state is `accepted`
def step (b : Book) (h : Actor) (t : Time) (e : Event) : Book × Receipt
def run (b : Book) (h : Actor) : List (Time × Event) → Book × List Receipt
def withRelationships (s : Authz.State) (b : Book) : Authz.State := { s with relationships := accepted b }

/-- `Allowed a b e`: the transition table below, as a decidable predicate. -/
def Allowed : RState → RState → Event → Prop
/-- Invariant: blocked peers are not accepted; an accepted nested peer has an accepted, non-nested
    outer peer; the owner has no entry. -/
def Inv (b : Book) : Prop
/-- The ways a peer may enter `accepted`. -/
def AcceptCause (b : Book) (h : Actor) (e : Event) (v : Vid) : Prop
def ModeAdmits (b : Book) (h : Actor) (vp : Option Bool) : Bool
```

Transition table (`stateOf` before → after; anything else is `ignored` with the rule shown):

| Event | From | To | Otherwise |
|---|---|---|---|
| `request v` | none, cancelled, declined (past cooldown) | requested | `relationship-duplicate` from requested, pending, accepted; `relationship-cooldown` inside the cooldown; `relationship-blocked` |
| `recvRequest v true vp none` | none, cancelled, declined (past cooldown) | accepted if `ModeAdmits`, else pending | `relationship-cooldown`, `relationship-vp-required`, `relationship-vp-invalid`, `relationship-blocked`, `relationship-duplicate` (pending, accepted) |
| `recvRequest v true vp none` | requested (crossed) | accepted | — |
| `recvRequest v true vp (some o)` | none, cancelled | accepted with `outer := o` if `o` accepted and not nested itself | `relationship-outer-required`; `relationship-duplicate` from other states |
| `recvAccept v true` | requested | accepted | `relationship-no-request`; `relationship-duplicate` from accepted |
| `approve v owner` | pending | accepted | `relationship-not-pending` |
| `approve v node` | pending, if `nodeMayAccept ∧ mode ≠ ownerApproved` | accepted | `relationship-node-not-delegated` |
| `decline v` | pending | declined (`declinedAt := t`) | `relationship-not-pending` |
| `recvCancel v true`, `cancel v` | requested, pending, accepted | cancelled (with the live peers of `nestedUnder v`, whatever `v`'s state) | `relationship-duplicate` when nothing changes |
| `block v` | any | cancelled if live, else unchanged; `v ∈ blocked` | — |
| `unblock v` | any | unchanged; `v ∉ blocked` | — |
| any `recv*` with `authOk = false` | any | unchanged | `relationship-unauthenticated` |
| any event with `peer = owner` | — | unchanged | `relationship-self` |

`ModeAdmits b h vp`: `(mode = auto ∨ (mode = vpGated _ ∧ vp = some true)) ∧ (h = owner ∨ nodeMayAccept)`; under `vpGated` a missing or failing VP is ignored with its rule, not queued. Under `ownerApproved`, or when the host is the node without delegation, the result is `pending`.

Theorems (in `CredenzaProofs.Relationship`):

```lean
-- Relationship state is a closed machine per peer
theorem transition_allowed : stateOf (step b h t e).1 v ≠ stateOf b v →
  Allowed (stateOf b v) (stateOf (step b h t e).1 v) e
theorem self_ignored : peerOf e = b.owner → step b h t e = (b, ⟨b.owner, t, .ignored "relationship-self"⟩)
-- Control messages must be authenticated
theorem unauthenticated_ignored : authOf e = some false → (step b h t e).1 = b
-- An event moves only its own peer
theorem step_local : v ≠ peerOf e → v ∉ nestedUnder b (peerOf e) →
  stateOf (step b h t e).1 v = stateOf b v
-- Outbound requests complete only on the peer's accept
theorem accept_justified : stateOf b v ≠ .accepted → stateOf (step b h t e).1 v = .accepted →
  AcceptCause b h e v
-- Inbound requests follow the acceptance mode
theorem auto_accepts : b.mode = .auto → (h = .owner ∨ b.nodeMayAccept = true) → v ≠ b.owner →
  v ∉ b.blocked → stateOf b v ∈ [.none, .cancelled] →
  stateOf (step b h t (.recvRequest v true vp none)).1 v = .accepted
theorem owner_approved_waits : b.mode = .ownerApproved → v ≠ b.owner → v ∉ b.blocked →
  stateOf b v ∈ [.none, .cancelled] →
  stateOf (step b h t (.recvRequest v true vp none)).1 v = .pending
-- VP-gated acceptance requires a verified presentation
theorem vp_gated_needs_vp : b.mode = .vpGated p → stateOf b v ≠ .requested → stateOf b v ≠ .accepted →
  stateOf (step b h t (.recvRequest v true vp none)).1 v = .accepted → vp = some true
-- Pending requests are approved or declined
theorem node_approve_needs_delegation : stateOf b v ≠ .accepted →
  stateOf (step b h t (.approve v .node)).1 v = .accepted →
  b.nodeMayAccept = true ∧ b.mode ≠ .ownerApproved
theorem decline_only_pending : stateOf b v ≠ .pending → (step b h t (.decline v)).1 = b
-- Cancel ends a relationship immediately
theorem cancel_removes : (e = .recvCancel v true ∨ e = .cancel v) → v ≠ b.owner →
  v ∉ accepted (step b h t e).1
theorem outer_cancel_cascades : (e = .recvCancel v true ∨ e = .cancel v ∨ e = .block v) →
  v ≠ b.owner → w ∈ nestedUnder b v → w ∉ accepted (step b h t e).1
-- Declined peers wait out a cooldown
theorem decline_cooldown : stateOf b v = .declined → (entryOf b v).declinedAt = some d →
  t < d + b.cooldown → (step b h t (.recvRequest v a vp o)).1 = b
-- Blocked VIDs never reach accepted
theorem inv_preserved : Inv b → Inv (step b h t e).1
theorem inv_blocked : Inv b → v ∈ b.blocked → stateOf b v ≠ .accepted
-- Duplicate control messages are idempotent
theorem step_idempotent : (step (step b h t e).1 h t e).1 = (step b h t e).1
-- Nested relationships require an accepted outer relationship
theorem nested_requires_outer : Inv b → v ∈ accepted b → (entryOf b v).outer = some o → o ∈ accepted b
-- Accepted peers are exactly the admission relationships
theorem accepted_is_authz_relationships : (withRelationships s b).relationships = accepted b
theorem no_write_before_accept : v ∉ accepted b → v ≠ s.owner → m.sender = v →
  decide (withRelationships s b) p m = .refuse .envelope "relationship-required"
-- Every relationship event is recorded at node time
theorem step_receipt_at : (step b h t e).2.at = t ∧ (step b h t e).2.peer = peerOf e
theorem run_receipts_length : (run b h es).2.length = es.length
```

Three choices were made while proving the model (2026-12-25, `tg.md/decisions-relay.md`): nesting is one level deep, cancels cascade whatever the outer peer's state (so `outer_cancel_cascades` holds for any book, given `v ≠ b.owner`), and the cells above that the first draft left open are ignored with the rules shown.

`no_write_before_accept` is a corollary of M0's `stranger_refused` with `accepted_is_authz_relationships`; it is stated separately so the theorem index records the refinement link.

#### Oracle

Kinds registered in `lean/oracle/kinds.toml`:
- `relationship-step`: `{book, host, now, event}` → `{book, receipt}`.
- `relationship-trace`: `{book, host, events: [[now, event]…]}` → `{book, receipts, accepted}`.
- `relationship-admission`: `{book, state, policy, message}` → `{decision}` (runs `decide (withRelationships state book)`).

Generators: proptest over four peers plus two pairwise VIDs, all modes, both hosts, `authOk` and `vpOk` both ways, node times non-decreasing with steps chosen around `declinedAt + cooldown`; every generated trace is also replayed with each event duplicated. Lean fixed corpus `lean/oracle/cases/relationships/*.jsonl` covers each table row and each ignore rule at least once.

## Pins

- **M0 model:** `Credenza.Authz` (`State.relationships`, `decide`, `route`, `stranger_refused`), as archived in `m0-authz-model`.
- **P10:** `tsp_sdk =0.16.0`, pinned by `m2-tsp-identity`; its relationship control messages map to `Event` in `cz-relationship::tsp`.
- **P11:** the tiramemsu volatile table with leases, for open-on-demand owner files (tiramemsu, M2 part of P11).

## Risks / Trade-offs

- **Keyed tombstones are not erasure.** Recorded as a known conflict with `[[constraints#Right to erasure]]`; an owner who needs full erasure must be told the relay keeps an HMAC of its VID.
- **P11 leases** landed in tiramemsu v0.15.1 (task 1.3). A subscription lease that is claimed or released records an empty `tx` row in the owner file, so tiramemsu transaction numbers are not dense over records. Anything that numbers entries by transaction (the M2 mailbox sequence) has to tolerate gaps.
- **Node-VID relationships** let a peer write node-custody types before the owner has seen it; policy (`nodeMayAccept`, `mode`) is the owner's control.

## Migration Plan

Greenfield on the relay. Owner stores from M1 onboard over TSP with a node delegation; their DID documents gain a `CredenzaTSPRoute` entry (`m2-tsp-identity`).

## Open Questions

None. The five questions of this change were settled on 2026-12-23.
