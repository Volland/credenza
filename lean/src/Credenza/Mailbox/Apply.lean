/-
The mailbox operations other than `tick` (m2-mailbox design D1–D10): who may pull, ack and claim,
lease liveness under revocation, and `arrive`, `pull`, `ack`, `claim` and `release`.

Verified module: imports `Credenza.Authz` (Init only).
-/
import Credenza.Authz
import Credenza.Mailbox.Types

namespace Credenza.Mailbox
open Credenza.Authz

/-- The owner sees every entry; a grantee sees a non-opaque entry its grant makes visible (D3). -/
def mayPull (s : State) (b : Box) (who : Vid) (g : Option Grant) (e : Entry) (t : Time) : Bool :=
  who == b.owner || match g with
    | some g => g.grantee == who && !e.isOpaque && visible s g e.record t
    | none => false

/-- The grant's leaf scope lists `process`. -/
def hasProcess : Option Grant → Bool
  | some g => g.scope.actions.contains .process
  | none => false

/-- Ack and claim also need `process` (D3). -/
def mayAck (s : State) (b : Box) (who : Vid) (g : Option Grant) (e : Entry) (t : Time) : Bool :=
  who == b.owner || (mayPull s b who g e t && hasProcess g)

/-- The pull filter matches (D5). -/
def filterMatches (f : PullFilter) (e : Entry) : Bool :=
  (match f.protocol with | some p => p == e.record.protocol | none => true) &&
  (match f.sender with | some v => v == e.sender | none => true)

/-- Some link of `gid`'s chain was revoked at or before node time `t`. -/
def chainRevoked (s : State) (gid : Hash) (t : Time) : Bool :=
  match resolve s gid with
  | some c => c.any fun g => revokedB s g.id t
  | none => false

/-- A lease is live until it expires or its grant's chain is revoked (D8). -/
def leaseLive (s : State) (l : Lease) (t : Time) : Bool :=
  decide (t < l.expires) && !(match l.grant with | some gid => chainRevoked s gid t | none => false)

def leasedByOther (s : State) (b : Box) (who : Vid) (h : Hash) (t : Time) : Bool :=
  b.leases.any fun l => l.hash == h && leaseLive s l t && l.holder != who

/-- Some message entry replies to request `r`. -/
def hasReply (b : Box) (r : Entry) : Bool :=
  b.entries.any fun e => e.kind == .message && e.record.parent == some r.hash

/-- The hash of the timeout entry of the request with hash `h`. -/
def timeoutHash (h : Hash) : Hash := "timedOut:" ++ h

/-- Request `r` already has its timeout entry (or something holds that entry's hash). -/
def hasTimeout (b : Box) (r : Entry) : Bool :=
  b.entries.any fun e => e.kind == .timedOut r.hash || e.hash == timeoutHash r.hash

def findEntry (b : Box) (h : Hash) : Option Entry := b.entries.find? fun e => e.hash == h

/-- The request's reply deadline passed at node time `t` (D6: judged by deadline, not by tick). -/
def deadlinePassed (r : Entry) (t : Time) : Bool :=
  match r.deadline with | some d => decide (d ≤ t) | none => false

/-- Ack one entry: `acked`, and the payload is released for `until-ack` and opaque entries (D10). -/
def ackEntry (e : Entry) : Entry :=
  { e with acked := true, blob := if e.retention == .untilAck || e.isOpaque then false else e.blob }

def withRefusal (b : Box) (tx : Nat) (t : Time) (h : Hash) (st : Stage) (r : String) : Box × Reply :=
  ({ b with refused := b.refused ++ [⟨h, st, r, t⟩], last := tx, lastAt := t }, .refused st r)

def arrive (b : Box) (tx : Nat) (t : Time) (a : Arrival) : Box × Reply :=
  match findEntry b a.hash with
  | some e => (b, .existing e.seq)
  | none =>
    if tx ≤ b.last ∨ t < b.lastAt then (b, .error "sequence-regression") else
    match a.outcome with
    | .refused st r => withRefusal b tx t a.hash st r
    | _ =>
      match a.replyTo with
      | some h =>
        match findEntry b h with
        | none => withRefusal b tx t a.hash .admission "reply-unknown-request"
        | some r =>
          if deadlinePassed r t then
            withRefusal b tx t a.hash .admission "reply-after-timeout"
          else appendArrival b tx t a
      | none => appendArrival b tx t a
where
  appendArrival (b : Box) (tx : Nat) (t : Time) (a : Arrival) : Box × Reply :=
    let e : Entry :=
      { seq := tx, hash := a.hash, kind := .message, sender := a.sender,
        record := { a.record with addedAt := t }, custody := a.custody,
        isOpaque := b.host == .relay && a.custody == .owner, retention := a.retention,
        deadline := a.deadline, acked := false, blob := true }
    ({ b with entries := b.entries ++ [e], last := tx, lastAt := t }, .appended tx)

def pull (s : State) (b : Box) (who : Vid) (g : Option Grant) (c : Nat) (f : PullFilter) (n : Nat)
    (t : Time) : Box × Reply :=
  (b, .entries ((b.entries.filter fun e => e.seq > c ∧ mayPull s b who g e t ∧ filterMatches f e).take n))

/-- `upTo n` acks exactly the entries at most `n` the acker may ack and nobody else leases (D10). -/
def ackUpToPick (s : State) (b : Box) (who : Vid) (g : Option Grant) (n : Nat) (t : Time)
    (e : Entry) : Bool :=
  decide (e.seq ≤ n) && mayAck s b who g e t && !leasedByOther s b who e.hash t && !e.acked

/-- `b` with the entries of hash `h` acked. -/
def ackOneBox (b : Box) (h : Hash) : Box :=
  { b with entries := b.entries.map fun e => if e.hash == h then ackEntry e else e }

/-- `b` with the entries `pick` selects acked. -/
def ackUpToBox (pick : Entry → Bool) (b : Box) : Box :=
  { b with entries := b.entries.map fun e => if pick e then ackEntry e else e }

def ack (s : State) (b : Box) (who : Vid) (g : Option Grant) (x : AckTarget) (t : Time) :
    Box × Reply :=
  match x with
  | .one h =>
    match findEntry b h with
    | none => (b, .error "not-found")
    | some e =>
      if !mayAck s b who g e t then (b, .error "ack-not-permitted")
      else if who != b.owner && leasedByOther s b who h t then (b, .error "lease-held")
      else if e.acked then (b, .acked 0)
      else (ackOneBox b h, .acked 1)
  | .upTo n =>
    let pick := ackUpToPick s b who g n t
    (ackUpToBox pick b, .acked (b.entries.countP pick))

/-- The grant id a lease records: none for the owner (D7). -/
def leaseGrant (b : Box) (who : Vid) (g : Option Grant) : Option Hash :=
  if who == b.owner then none else g.map (·.id)

def claim (s : State) (b : Box) (who : Vid) (g : Option Grant) (h : Hash) (d : Time) (t : Time) :
    Box × Reply :=
  match findEntry b h with
  | none => (b, .error "not-found")
  | some e =>
    if !mayAck s b who g e t then (b, .error "ack-not-permitted")
    else if min d b.maxLease = 0 then (b, .error "invalid-lease")
    else if leasedByOther s b who h t then (b, .error "lease-held")
    else
      let l : Lease := ⟨h, who, t + min d b.maxLease, leaseGrant b who g⟩
      ({ b with leases := (b.leases.filter fun l' => l'.hash != h) ++ [l] }, .leased l.expires)

def release (b : Box) (who : Vid) (h : Hash) : Box × Reply :=
  ({ b with leases := b.leases.filter fun l => !(l.hash == h && l.holder == who) }, .released)

end Credenza.Mailbox
