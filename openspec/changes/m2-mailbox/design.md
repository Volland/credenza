# Design

## Context

See proposal.md, "Why". The pieces this change builds on already exist:
- `cz-ingest` admits each message in its own tiramemsu transaction and writes its receipt (`receivedAt`, the outcome, `held` for opaque relay mail). It writes `urn:cz:p:timedOut` on a request whose reply deadline passed (protocol-definitions).
- `cz-store` deletes blobs after the graph commit (adr:0007's order). Since `m2-relay-relationships` it passes tiramemsu's volatile leases through (`claim_lease`, `release_lease`, `live_leases`).
- `credenza-relay` hosts one tenant per owner file. A live subscription holds a lease on `(urn:cz:relay:subscriptions, holder)` in that file.
- M0 `Credenza.Authz` gives `route`, `visible`, `revokedB` and `resolve`. The mailbox model imports them unchanged.

Constraints the design must respect:
- **Tiramemsu single writer** (`[[constraints#Tiramemsu single writer]]`): one writer per owner file makes the transaction number a total order. It constrains "The mailbox sequence is the transaction number".
- **Tiramemsu never forgets** (`[[constraints#Tiramemsu never forgets]]`): no entry is removed and leases carry no history. It constrains "Every accepted arrival has exactly one entry" and "Leases are exclusive and expire at node time".
- **Right to erasure** (`[[constraints#Right to erasure]]`): payloads are deleted (ack, retention, `unfetchedTtl`) while receipts stay. It constrains "Ack keeps the receipt and applies retention" and "Unfetched owner-custody payloads expire on the relay".
- **Tiramemsu leases carry no value**: a tiramemsu `Lease` is `(holder, claimed_at, expires_at)` on `(subject, key)`, and tiramemsu judges liveness by expiry alone. It constrains D7.

## Goals / Non-Goals

**Goals:**
- A verified operation log, `Credenza.Mailbox.apply`, with every requirement a theorem about it, and a Rust `cz-mailbox` that agrees with it on every generated case.
- One code path on the owner core and on the relay. The host decides only opacity and `unfetchedTtl`.

**Non-goals:**
- A second store for mailbox entries. Entries are read from ingest's receipts (D2).
- Push delivery, and timeout notices to requesters (proposal, "Non-goals").

## Decisions

### D1. The mailbox is a verified operation log over receipts

Entries are receipt statements in the owner file. The sequence is the tiramemsu transaction number, and leases live in the volatile table. `Credenza.Mailbox.apply` defines every operation, and Rust refines it.

- motivated_by:: [[decisions#Mailbox delivery]] {weight: primary}
- motivated_by:: [[decisions#Lean-guided specification]]
- motivated_by:: [[constraints#Tiramemsu single writer]]

<option id="seq-is-tx" outcome="chosen">

Sequence = transaction number, one entry per transaction. It increases for free under the single writer, and gaps are harmless to cursors.

</option>

<option id="dense-counter" outcome="rejected">

A separate dense counter: a second source of truth to keep in step with transactions across crashes.

</option>

### D2. An arrival is the ingest transaction; the mailbox adds no write of its own

`arrive tx t a` in Rust is the transaction ingest already commits for an admitted or receipt-only message. The entry's sequence is that transaction's number, read back from the receipt's `receivedAt` statement. The mailbox's own writes are the `acked` statement, the `timedOut` entry and the refusal receipt.

- motivated_by:: [[decisions#Single enforcement path]] {note: "ingest stays the only write path for messages (adr:0024)"}
- motivated_by:: [[decisions#Receipts and blobs]]

<option id="receipts-are-entries" outcome="chosen">

No duplicated state, and "exactly one entry per arrival" follows from ingest's idempotent assert.

</option>

<option id="entry-table" outcome="rejected">

A separate entry record written after ingest. It needs a second transaction per message, which breaks seq = tx, and a crash between the two would lose mail.

</option>

### D3. Ack and claim need `process`; pull needs `read`

A grantee pulls what `visible` allows. Acking deletes `until-ack` payloads for everyone, and claiming withholds an entry from other consumers, so both also need `process` in the grant's leaf scope.

- motivated_by:: [[decisions#Grants as VCs]]

<option id="process-for-ack" outcome="chosen">

Reuses `Action.process`, so the M0 model is unchanged.

</option>

<option id="new-ack-action" outcome="rejected">

A new `Action.ack` changes the M0 vocabulary, the grant schema and every oracle case for one bit of meaning.

</option>

<option id="read-implies-ack" outcome="rejected">

Anyone who may read may ack, so a read-only auditor could erase the owner's mail.

</option>

### D4. Pull returns every visible entry; claims arbitrate

Pull does not hide entries leased by others. Competing consumers pull, then claim, and the loser gets `lease-held`. Pull stays a pure function of the box.

- motivated_by:: [[decisions#Mailbox delivery]]

<option id="pull-hides-leased" outcome="rejected">

Hiding leased entries makes pull depend on the volatile table and node time, and an expiring lease would make entries flicker in and out of pages.

</option>

### D5. Pull takes a filter, applied after `mayPull`

The filter (`PullFilter`) names at most one protocol and at most one sender. It runs after `mayPull`, so it only narrows. `pull_no_gap` covers filtered pulls. Paths are narrowed through the grant's scope. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Mailbox delivery]] {weight: primary, note: "adr:0012 pull(after, filter, limit)"}

<option id="grant-is-the-filter" outcome="rejected">

The grant's scope as the only filter. A broad agent would page through everything to find one sender's mail.

</option>

### D6. Timeouts are entries, refusals are not; replies are judged by deadline

A `timedOut` entry is something consumers must see, so it gets a sequence number. It is written by the tick in the same transaction as ingest's `urn:cz:p:timedOut` statement, at the deadline from the type's `response.ttl`: one deadline, one transaction. Refusal receipts stay outside the sequence, so refused floods cannot push real mail out of pages. A reply at `t ≥ d` is refused whether or not the tick ran. The requester is not notified over TSP (settled 2026-12-27).

- motivated_by:: [[decisions#Restrict-only policy]] {note: "every refusal is recorded"}
- motivated_by:: [[decisions#Mailbox delivery]]

### D7. Entry leases live in the volatile table, and the holder names the grant

An entry lease is the tiramemsu lease on `(urn:cz:mailbox:leases, <message hash IRI>)`. The holder IRI is the owner VID for the owner, and `urn:cz:grant:<grant id>` for a grantee, because a grant has one grantee. That is how the model's `Lease.grant` survives in a lease that carries no value. Because tiramemsu judges liveness by expiry alone, `claim` and `ack` first read the current holder. If its grant's chain is revoked at `t`, they release that lease in the same transaction and then proceed. This is exactly `leaseLive`. Durations are capped at `maxLease` (policy, default 300 000 ms).

- motivated_by:: [[decisions#Mailbox delivery]]
- motivated_by:: [[constraints#Tiramemsu never forgets]] {note: "leases are volatile and leave no history"}

<option id="grant-in-holder" outcome="chosen">

No tiramemsu change: the grant is recoverable from the holder, and revocation is checked where the model checks it.

</option>

<option id="side-table" outcome="rejected">

A statement mapping lease to grant. It writes history for volatile state and must be kept in step with the lease.

</option>

<option id="tiramemsu-lease-value" outcome="rejected">

A value field on tiramemsu leases: a new upstream prerequisite for one id.

</option>

### D8. Leases end when their grant is revoked

A grantee's lease stops being live at the node time its grant, or any link of its chain, is revoked. agent-access requires the release, and waiting for expiry would let a revoked agent withhold an entry for up to `maxLease`. Besides the claim-time check (D7), ingesting a revocation releases the leases held under that grant and under the grants below it, in the revocation's transaction. That is hygiene only: correctness does not depend on it. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Grants as VCs]] {weight: primary, note: "revocation is local and immediate"}

<option id="expire-only" outcome="rejected">

Leases end only at expiry, and agent-access is relaxed.

</option>

### D9. Subscriptions use `read` and the relay's subscription leases

`subscribe` delivers what `pull` would, with the same filter, so `mayPull` (`visible`, which needs `read`) gates it. Grants do not list `subscribe` separately. On the relay, a live subscription holds the lease from `[[decisions-relay#Subscriptions hold leases in the owner file]]`, so its owner file stays open. The stream re-runs `pull` from its last sequence on each commit and closes with `grant-revoked`. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions-relay#Subscriptions hold leases in the owner file]]
- motivated_by:: [[decisions#Grants as VCs]]

### D10. The first permitted ack counts

The first ack covering an entry sets `acked`, whether it acks that entry or `upTo` a sequence that covers it, and whether it comes from the owner or from a grantee who may ack it. That ack also starts storage's blob deletion. Later acks are no-ops. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Receipts and blobs]]

### D11. Unfetched owner-custody payloads expire after `unfetchedTtl`

On the relay, the tick deletes the blob of an unacked opaque entry once `addedAt + unfetchedTtl ≤ t` and keeps the entry and receipt. `unfetchedTtl` is a relay setting (default 30 days, 1 to 365), kept with the inline size limit and the chunk window. No envelope field carries a lifetime. Settled with the owner on 2026-12-27.

- motivated_by:: [[decisions#Receipts and blobs]] {weight: primary}
- motivated_by:: [[constraints#Right to erasure]]

<option id="envelope-hint" outcome="rejected">

A retention hint on the outer envelope leaks the protocol's retention to the relay and lets a sender pin relay storage.

</option>

<option id="ack-only" outcome="rejected">

Waiting for the owner's ack forever: an owner who never returns fills the relay.

</option>

### D12. Lean first

The tasks put the model, the 30 theorems and the oracle kind before any `cz-mailbox` code. `lake exe policy-check --change m2-mailbox` lists the theorems as pending until they are proven, and the final gate runs it with `--strict`.

- motivated_by:: [[decisions#Lean-guided specification]] {weight: primary}

## Rust shape

- **`cz-mailbox`** (new core crate: `forbid(unsafe_code)`, no I/O, builds for wasm32):
  - `Entry`, `Kind`, `Retention`, `Lease`, `Refusal`, `Arrival`, `PullFilter`, `AckTarget`, `Op` and `Reply` mirror the Lean names.
  - `Mailbox<'a>` over an `&OwnerStore` and the tenant's writer: `pull`, `ack`, `claim`, `release`, `tick` and `subscribe_from`. Each writing op is one transaction at the writer's node time.
  - `entries_after(cursor, filter)` reads receipts by transaction number.
- **`cz-ingest`:** `arrive` is the existing admission. The hook does three things:
  - returns the transaction number to the caller;
  - writes the refusal receipt outside the sequence;
  - on a revocation, releases the leases of the revoked grant and the grants below it (D8).
- **`cz-store`:** `release_blob` after the ack's commit, as for `until-ack` retention today.
- **`credenza-relay`:**
  - the tick scheduler per open tenant (timeouts, ttl, `unfetchedTtl`);
  - the `unfetchedTtl` setting;
  - `subscribe` holding a `Tenant::subscribe` lease while the stream lives.
- **`credenza` facade and bindings:** `Store.mailbox_pull(cursor, filter, limit)`, `mailbox_ack`, `mailbox_claim`, `mailbox_release` and `mailbox_subscribe`. On the wire, these arrive as Credenza TSP payload operations from owner or agent VIDs (tsp-messaging).

| Lean | Rust |
|---|---|
| `Box` | the owner file's receipts, the `urn:cz:mailbox:leases` volatile entries and `Mailbox` settings |
| `Box.last`, `lastAt` | the last transaction number and the tenant writer's node time |
| `Lease.grant` | the holder IRI `urn:cz:grant:<id>` (D7) |
| `apply s b op` | `Mailbox::apply(&State, Op) -> Reply`, used by the oracle; the public methods call it |
| `Host` | `.core` on devices, `.relay` in `credenza-relay` |

## Evidence

- `cargo test -p cz-mailbox` has one test per non-proof scenario, named after it.
- `cargo test -p cz-oracle mailbox` compares Rust with the Lean model on `mailbox-trace` cases.
- `credenza-relay` has end-to-end tests: two agents compete for one owner's entries on the relay, an agent's grant is revoked mid-lease, and an owner who never fetches has its opaque blob expire.

## Capability model

### mailbox

#### Lean model

```lean
namespace Credenza.Mailbox
open Credenza.Authz

inductive Kind | message | timedOut (request : Hash)
inductive Retention | forever | ttl (until : Time) | untilAck

structure Entry where
  seq : Nat; hash : Hash; kind : Kind; sender : Vid
  record : Record                      -- protocol, path, author, recipient, parent, addedAt (= arrival node time)
  custody : Custody; opaque : Bool; retention : Retention
  deadline : Option Time               -- reply deadline of a request (node time)
  acked : Bool; blob : Bool

structure Lease where hash : Hash; holder : Vid; expires : Time; grant : Option Hash  -- grant id; none for the owner
structure PullFilter where protocol : Option Hash; sender : Option Vid  -- {} matches every entry (Authz.Filter is the grant filter)
structure Refusal where hash : Hash; stage : Stage; rule : String; at : Time

structure Box where
  owner : Vid; host : Host; last : Nat; lastAt : Time; maxLease : Time
  unfetchedTtl : Time                  -- relay setting; deletes unacked opaque blobs
  entries : List Entry                 -- in sequence order
  leases : List Lease                  -- volatile: never part of history
  refused : List Refusal               -- refusal receipts, outside the sequence

structure Arrival where
  hash : Hash; sender : Vid; record : Record; custody : Custody; retention : Retention
  deadline : Option Time; replyTo : Option Hash; outcome : Outcome   -- from `route`

inductive AckTarget | one (h : Hash) | upTo (seq : Nat)
inductive Op
  | arrive  (tx : Nat) (t : Time) (a : Arrival)
  | pull    (who : Vid) (g : Option Grant) (cursor : Nat) (f : PullFilter) (limit : Nat) (t : Time)
  | ack     (who : Vid) (g : Option Grant) (target : AckTarget) (t : Time)
  | claim   (who : Vid) (g : Option Grant) (h : Hash) (dur : Time) (t : Time)
  | release (who : Vid) (h : Hash) (t : Time)
  | tick    (tx : Nat) (t : Time)      -- times out the earliest expired, unanswered request, if any;
                                       -- expires ttl and unfetched opaque blobs
inductive Reply
  | appended (seq : Nat) | existing (seq : Nat) | refused (stage : Stage) (rule : String)
  | entries (es : List Entry) | acked (n : Nat) | leased (expires : Time) | released | idle
  | error (rule : String)

def mayPull (s : State) (b : Box) (who : Vid) (g : Option Grant) (e : Entry) (t : Time) : Bool :=
  who = b.owner ∨ (match g with
    | some g => g.grantee = who ∧ !e.opaque ∧ visible s g e.record t
    | none => false)
def mayAck (s : State) (b : Box) (who : Vid) (g : Option Grant) (e : Entry) (t : Time) : Bool :=
  who = b.owner ∨ (mayPull s b who g e t ∧ g.any (fun g => .process ∈ g.scope.actions))
def matches (f : PullFilter) (e : Entry) : Bool :=
  f.protocol.all (· = e.record.protocol) ∧ f.sender.all (· = e.sender)
/-- some link of `gid`'s chain was revoked at or before `t` -/
def chainRevoked (s : State) (gid : Hash) (t : Time) : Bool :=
  (resolve s gid).any (·.any (fun g => revokedB s g.id t))
def leaseLive (s : State) (l : Lease) (t : Time) : Bool :=
  l.expires > t ∧ !(l.grant.any (fun id => chainRevoked s id t))
def leasedByOther (s : State) (b : Box) (who : Vid) (h : Hash) (t : Time) : Bool :=
  b.leases.any (fun l => l.hash = h ∧ leaseLive s l t ∧ l.holder ≠ who)
def hasReply (b : Box) (r : Entry) : Bool      -- some message entry with record.parent = some r.hash
def hasTimeout (b : Box) (r : Entry) : Bool    -- some entry with kind = timedOut r.hash
def apply (s : State) (b : Box) : Op → Box × Reply
/-- strictly increasing seq ≤ last; unique hashes; addedAt non-decreasing with seq and ≤ lastAt;
    at most one timedOut per request; at most one lease per hash;
    host = relay ∧ custody = owner → opaque -/
def Wf (b : Box) : Prop
```

`apply` on `arrive tx t a`, in order: an existing hash → `existing seq` (box unchanged); `tx ≤ last ∨ t < lastAt` → `error "sequence-regression"`; outcome `refused st r` → append a `Refusal`, reply `refused st r`; `replyTo = some h` with no entry `h` → refusal `reply-unknown-request`; the request's `deadline = some d ∧ d ≤ t` → refusal `reply-after-timeout`; otherwise append an entry with `seq := tx`, `opaque := host = relay ∧ custody = owner`, `blob := true`, and reply `appended tx`. Ack sets `acked := true` and `blob := false` when the retention is `untilAck` or the entry is opaque; a tick sets `blob := false` on a ttl entry once `until ≤ t`, and on an unacked opaque entry once `addedAt + unfetchedTtl ≤ t`. A claim records the claimer's grant id in the lease (none for the owner).

Theorems (in `CredenzaProofs.Mailbox`):

```lean
-- The mailbox sequence is the transaction number
theorem seq_is_tx : (apply s b (.arrive tx t a)).2 = .appended n → n = tx
theorem wf_preserved : Wf b → Wf (apply s b op).1
-- Every accepted arrival has exactly one entry
theorem arrive_exactly_once : Wf b → tx > b.last → t ≥ b.lastAt → Accepted a →
  (apply s b (.arrive tx t a)).2 ≠ .refused .admission "reply-after-timeout" →
  (apply s b (.arrive tx t a)).2 ≠ .refused .admission "reply-unknown-request" →
  ((apply s b (.arrive tx t a)).1.entries.filter (·.hash = a.hash)).length = 1
theorem entries_never_removed : e ∈ b.entries →
  ∃ e' ∈ (apply s b op).1.entries, e'.seq = e.seq ∧ e'.hash = e.hash ∧ e'.sender = e.sender ∧ e'.kind = e.kind
-- Duplicate arrivals are idempotent
theorem duplicate_existing : Wf b → e ∈ b.entries → e.hash = a.hash → apply s b (.arrive tx t a) = (b, .existing e.seq)
-- Order is FIFO per sender only
theorem fifo_per_sender : Wf b → e₁ ∈ b.entries → e₂ ∈ b.entries → e₁.sender = e₂.sender →
  e₁.record.addedAt < e₂.record.addedAt → e₁.seq < e₂.seq
-- Pull returns visible entries after the cursor
theorem pull_spec : (apply s b (.pull who g c f n t)).2 =
  .entries ((b.entries.filter (fun e => e.seq > c ∧ mayPull s b who g e t ∧ filterMatches f e)).take n)
theorem pull_no_mutation : (apply s b (.pull who g c f n t)).1 = b
-- Paging from the last sequence loses nothing
theorem pull_no_gap : Wf b → (apply s b (.pull who g c f n t)).2 = .entries es → (h : es ≠ []) →
  e ∈ b.entries → mayPull s b who g e t = true → filterMatches f e = true → c < e.seq → e.seq ≤ (es.getLast h).seq → e ∈ es
-- Ack keeps the receipt and applies retention
theorem ack_until_ack_releases_blob : (apply s b (.ack who g (.one h) t)).2 = .acked 1 →
  e ∈ (apply s b (.ack who g (.one h) t)).1.entries → e.hash = h →
  (e.retention = .untilAck ∨ e.isOpaque = true) → e.acked = true ∧ e.blob = false
theorem ack_requires_permission : Wf b → e ∈ b.entries → e.hash = h → mayAck s b who g e t = false →
  apply s b (.ack who g (.one h) t) = (b, .error "ack-not-permitted")
theorem ack_idempotent : (apply s (apply s b (.ack who g x t)).1 (.ack who g x t)).1 = (apply s b (.ack who g x t)).1
-- Ack up to a cursor covers only what the acker may ack
theorem ack_upto_exact : Wf b → e ∈ b.entries → e' ∈ (apply s b (.ack who g (.upTo n) t)).1.entries → e'.seq = e.seq →
  (e'.acked ≠ e.acked ↔ (e.seq ≤ n ∧ mayAck s b who g e t = true ∧ leasedByOther s b who e.hash t = false ∧ e.acked = false))
-- Leases are exclusive and expire at node time
theorem claim_exclusive : (apply s b (.claim w g h d t)).2 = .leased x →
  ∀ l ∈ b.leases, l.hash = h → leaseLive s l t = true → l.holder = w
theorem claim_after_expiry : Wf b → e ∈ b.entries → e.hash = h → mayAck s b w g e t = true → 0 < min d b.maxLease →
  (∀ l ∈ b.leases, l.hash = h → leaseLive s l t = false ∨ l.holder = w) →
  (apply s b (.claim w g h d t)).2 = .leased (t + min d b.maxLease)
theorem lease_bounded : (apply s b (.claim w g h d t)).2 = .leased x → x ≤ t + b.maxLease
theorem lease_no_history : (op = .claim w g h d t ∨ op = .release w h t) →
  (apply s b op).1.entries = b.entries ∧ (apply s b op).1.refused = b.refused
-- Leases end when their grant is revoked
theorem revoked_lease_not_live : l.grant = some id → chainRevoked s id t = true → leaseLive s l t = false
theorem claim_after_revocation : Wf b → e ∈ b.entries → e.hash = h → mayAck s b w g e t = true → 0 < min d b.maxLease →
  (∀ l ∈ b.leases, l.hash = h → l.holder ≠ w → l.expires ≤ t ∨ ∃ id, l.grant = some id ∧ chainRevoked s id t = true) →
  (apply s b (.claim w g h d t)).2 = .leased (t + min d b.maxLease)
-- Requests time out at their deadline
theorem tick_times_out : Wf b → tx > b.last → t ≥ b.lastAt → r ∈ b.entries → r.deadline = some d → d ≤ t →
  hasReply b r = false → hasTimeout b r = false → EarliestExpired b t r →
  ∃ e ∈ (apply s b (.tick tx t)).1.entries, e.kind = .timedOut r.hash ∧ e.seq = tx
theorem timeout_once : Wf b → r ∈ b.entries →
  ((apply s b op).1.entries.filter (·.kind = .timedOut r.hash)).length ≤ 1
-- Late and unmatched replies are refused
theorem late_reply_refused : Wf b → (∀ e ∈ b.entries, e.hash ≠ a.hash) → tx > b.last → t ≥ b.lastAt →
  Accepted a → a.replyTo = some h → r ∈ b.entries → r.hash = h → r.deadline = some d → d ≤ t →
  (apply s b (.arrive tx t a)).2 = .refused .admission "reply-after-timeout"
theorem reply_unknown_refused : (∀ e ∈ b.entries, e.hash ≠ a.hash) → tx > b.last → t ≥ b.lastAt →
  Accepted a → a.replyTo = some h → (∀ e ∈ b.entries, e.hash ≠ h) →
  (apply s b (.arrive tx t a)).2 = .refused .admission "reply-unknown-request"
-- Refused arrivals get a receipt but no entry
theorem refused_no_entry : (∀ e ∈ b.entries, e.hash ≠ a.hash) → tx > b.last → t ≥ b.lastAt →
  a.outcome = .refused st r → (apply s b (.arrive tx t a)).1.entries = b.entries ∧
  (apply s b (.arrive tx t a)).1.refused = b.refused ++ [⟨a.hash, st, r, t⟩]
-- Subscriptions end when their grant is revoked
theorem revoked_pull_empty : who ≠ b.owner → g = some g' → revokedBy s g'.id t →
  (apply s b (.pull who g c f n t)).2 = .entries []
theorem subscription_sound : e ∈ subscriptionDeliveries s b who g c f → mayPull s b who g e e.record.addedAt = true
-- Owner-custody entries stay opaque on the relay
theorem relay_owner_custody_opaque : Wf b → b.host = .relay → e ∈ b.entries → e.custody = .owner → e.isOpaque = true
theorem opaque_only_owner : e.isOpaque = true → mayPull s b who g e t = true → who = b.owner
-- Unfetched owner-custody payloads expire on the relay
theorem unfetched_blob_expires : Wf b → b.host = .relay → e ∈ b.entries → e.isOpaque = true → e.acked = false →
  e.record.addedAt + b.unfetchedTtl ≤ t → e' ∈ (apply s b (.tick tx t)).1.entries → e'.seq = e.seq → e'.blob = false
theorem unfetched_blob_kept : Wf b → e ∈ b.entries → e.isOpaque = true → e.retention = .untilAck →
  t < e.record.addedAt + b.unfetchedTtl → e' ∈ (apply s b (.tick tx t)).1.entries → e'.seq = e.seq → e'.blob = e.blob
```

`subscriptionDeliveries s b who g c f` is the list of entries a subscription opened on `b` at cursor `c` with filter `f` pushes: each entry `e` after `c` that `f` matches, checked with `mayPull` at `e.record.addedAt`; the stream stops at the first entry for which the grant's chain is revoked at or before that time. `EarliestExpired b t r`: `r` is the least-sequence request with an expired deadline, no reply and no timeout.

As built (task group 3): `Accepted a` is `∀ st r, a.outcome ≠ .refused st r`; the field and filter are `isOpaque` and `filterMatches`, because `opaque` and `matches` are Lean keywords. Five theorems gained a `Wf b` premise: `duplicate_existing`, `ack_requires_permission`, `ack_upto_exact`, `late_reply_refused` and `unfetched_blob_kept`. Each needs either unique hashes (so `findEntry` returns the given entry) or unique sequences (so the entry with `e.seq` after the step is the image of `e`). The two claim theorems take `0 < min d b.maxLease`, because a lease of length 0 is refused with `invalid-lease`. `EarliestExpired` does not depend on the policy state, so it takes no `s`. The model names the box updates it proves against: `ackOneBox`, `ackUpToBox` and `expireBlobs`. The proofs are in `CredenzaProofs/Mailbox/{Basic,Arrive,Pull,Ack,Wf,Tick}.lean`.

#### Oracle

Kind `mailbox-trace`, registered in `lean/oracle/kinds.toml`: `{state, box, ops: [Op…]}` → `{replies: [Reply…], box}`. `pull` replies compare entry lists in order, and the volatile lease table is part of the compared box. Buckets: `op:<constructor>`, `reply:<constructor>`, `error:<rule>`, `host:relay|core` and `filter:empty|protocol|sender|both`.

Generators: proptest strategies, mirrored by a Lean `Gen` for the fixed corpus.
- Three senders, and two agents with generated grants: with and without `process`, `history` both ways, and chains of depth 1 to 3.
- Revocations at generated node times, of leaves and of chain links, including the grants of lease holders.
- Both hosts and both custodies.
- Transaction numbers that skip, and node times that never decrease.
- Deadlines, lease expiries and `addedAt + unfetchedTtl` chosen near the op times.
- Empty and generated filters, and every arrival replayed once.

The fixed corpus `lean/oracle/cases/mailbox/*.jsonl` covers every reply constructor and every error rule.

## Pins

- tiramemsu `67d546c` (v0.15.1) for P11 leases, already pinned in the workspace `Cargo.toml`. A newer tiramemsu is taken only by a later change that reruns the lease tests.
- The Lean toolchain stays at `lean/lean-toolchain` (v4.34.0, the same release as `../lean-tiramemsu`), with no new Lean packages.
- No new external crates. `cz-mailbox` uses the workspace's `serde` and `thiserror` only.

## Risks / Trade-offs

- **Gaps in the sequence:** lease claims and releases each record an empty `tx` row → cursors compare with `<` and `>`, never `+1`, and `pull_no_gap` is stated over the sequence, not over a count.
- **Revocation sweep races:** a release on revocation can miss a lease claimed in a concurrent transaction → none: the single writer orders them, and the claim-time check (D7) makes correctness independent of the sweep.
- **The tick is per open tenant:** a relay owner file that stays closed is not ticked → the tick runs on open and judges by node time, so an expired deadline or `unfetchedTtl` is applied at the next open with the same result.
- **Long subscriptions keep files open:** each holds a lease → leases expire unless renewed, and `maxOpenOwners` still warns when every file is busy.

## Migration Plan

Additive. Owner files gain no schema change: entries are existing receipts, and `acked` is a new statement. Relays add `unfetchedTtl` with its default. Rollback: remove the operations from the facade. The receipts are unchanged.

## Open Questions

None. The eight `m2-mailbox` questions in `product-spec` were settled on 2026-12-27.
