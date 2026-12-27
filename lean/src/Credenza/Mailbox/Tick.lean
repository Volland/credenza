/-
`tick`, the full `apply`, subscription deliveries and the box invariant `Wf`
(m2-mailbox design D6, D9, D11).

Verified module: imports `Credenza.Mailbox.Apply` (Init only).
-/
import Credenza.Mailbox.Apply

namespace Credenza.Mailbox
open Credenza.Authz

/-- The payload is due for deletion at node time `t`: a ttl that passed, or on the relay an unacked
opaque entry older than `unfetchedTtl` (D11). -/
def blobExpired (b : Box) (t : Time) (e : Entry) : Bool :=
  (match e.retention with | .ttl u => decide (u ≤ t) | _ => false) ||
  (b.host == .relay && e.isOpaque && !e.acked && decide (e.record.addedAt + b.unfetchedTtl ≤ t))

/-- Request `r` is due a timeout at `t`: a message with a passed deadline, no reply and no timeout. -/
def timeoutDue (b : Box) (t : Time) (r : Entry) : Bool :=
  r.kind == .message && deadlinePassed r t &&
  !hasReply b r && !hasTimeout b r

/-- `r` is the least-sequence request due a timeout. -/
def EarliestExpired (b : Box) (t : Time) (r : Entry) : Prop :=
  b.entries.find? (timeoutDue b t) = some r

/-- The timeout entry of request `r`, written at transaction `tx` and node time `t` (D6). -/
def timeoutEntry (b : Box) (tx : Nat) (t : Time) (r : Entry) : Entry :=
  { seq := tx, hash := timeoutHash r.hash, kind := .timedOut r.hash, sender := b.owner,
    record := { r.record with addedAt := t }, custody := r.custody, isOpaque := r.isOpaque,
    retention := .forever, deadline := none, acked := false, blob := false }

/-- `b` with every expired payload blob dropped (D3, D11); the entries stay. -/
def expireBlobs (b : Box) (t : Time) : Box :=
  { b with entries := b.entries.map fun e => if blobExpired b t e then { e with blob := false } else e }

def tick (b : Box) (tx : Nat) (t : Time) : Box × Reply :=
  let b1 := expireBlobs b t
  match b1.entries.find? (timeoutDue b1 t) with
  | some r =>
    if tx ≤ b.last ∨ t < b.lastAt then (b1, .idle) else
    ({ b1 with entries := b1.entries ++ [timeoutEntry b1 tx t r], last := tx, lastAt := t },
      .appended tx)
  | none => (b1, .idle)

def apply (s : State) (b : Box) : Op → Box × Reply
  | .arrive tx t a => arrive b tx t a
  | .pull who g c f n t => pull s b who g c f n t
  | .ack who g x t => ack s b who g x t
  | .claim who g h d t => claim s b who g h d t
  | .release who h _ => release b who h
  | .tick tx t => tick b tx t

/-- What a subscription opened at cursor `c` with filter `f` pushes (D9): the entries after `c` its
filter matches and `mayPull` allows at each entry's own node time, up to the first entry at whose
node time the grant's chain is revoked, where it closes with `grant-revoked`. -/
def subscriptionDeliveries (s : State) (b : Box) (who : Vid) (g : Option Grant) (c : Nat)
    (f : PullFilter) : List Entry :=
  ((b.entries.filter fun e => e.seq > c ∧ filterMatches f e).takeWhile fun e =>
      !(match g with | some g => chainRevoked s g.id e.record.addedAt | none => false)).filter
    fun e => mayPull s b who g e e.record.addedAt

/-- The box invariant: sequences strictly increase and node times never decrease along the list,
both bounded by the last write; hashes are unique; at most one timeout per request and one lease
per entry; owner custody on the relay is opaque. -/
def Wf (b : Box) : Prop :=
  b.entries.Pairwise (fun e₁ e₂ => e₁.seq < e₂.seq ∧ e₁.record.addedAt ≤ e₂.record.addedAt) ∧
  (∀ e ∈ b.entries, e.seq ≤ b.last ∧ e.record.addedAt ≤ b.lastAt) ∧
  (b.entries.map (·.hash)).Nodup ∧
  (∀ h, (b.entries.filter fun e => e.kind == .timedOut h).length ≤ 1) ∧
  (b.leases.map (·.hash)).Nodup ∧
  (∀ e ∈ b.entries, b.host = .relay → e.custody = .owner → e.isOpaque = true)

end Credenza.Mailbox
