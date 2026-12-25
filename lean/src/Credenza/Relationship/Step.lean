/-
The relationship machine (m2-relay-relationships design D10–D13 and its transition table): `step`
applies one event to the owner's book at node time and returns the receipt; `accepted` is what
`decide` reads as `State.relationships`.

Verified module: imports `Credenza.Relationship.Types` and `Credenza.Authz.Types` (Init only).
-/
import Credenza.Relationship.Types

namespace Credenza.Relationship
open Credenza.Authz

/-- The peer an event concerns. -/
def peerOf : Event → Vid
  | .request p | .recvRequest p _ _ _ | .recvAccept p _ | .approve p _ | .decline p
  | .recvCancel p _ | .cancel p | .block p | .unblock p => p

/-- `some authOk` for control messages from the peer, `none` for local events. -/
def authOf : Event → Option Bool
  | .recvRequest _ a _ _ | .recvAccept _ a | .recvCancel _ a => some a
  | _ => none

/-- The entry of a peer with no entry. -/
def Entry.empty : Entry := { state := .none, since := 0, declinedAt := none, outer := none }

/-- The first entry for `v`. -/
def lookup (v : Vid) : List (Vid × Entry) → Option Entry
  | [] => none
  | (k, e) :: rest => if k = v then some e else lookup v rest

def entryOf (b : Book) (v : Vid) : Entry := (lookup v b.entries).getD Entry.empty

/-- `none` when the peer has no entry. -/
def stateOf (b : Book) (v : Vid) : RState := (entryOf b v).state

/-- A live relationship: one a cancel or a block ends. -/
def live : RState → Bool
  | .requested | .pending | .accepted => true
  | _ => false

/-- The peers whose entry names `v` as outer VID. -/
def nestedUnder (b : Book) (v : Vid) : List Vid :=
  (b.entries.map Prod.fst).filter fun w => decide ((entryOf b w).outer = some v)

/-- The peers whose state is `accepted`. -/
def accepted (b : Book) : List Vid :=
  (b.entries.map Prod.fst).filter fun v => decide (stateOf b v = .accepted)

/-- The admission state for a book (refinement into M0 `decide`). -/
def withRelationships (s : Authz.State) (b : Book) : Authz.State :=
  { s with relationships := accepted b }

/-- Replace the entry of `p`. -/
def put (b : Book) (p : Vid) (e : Entry) : Book :=
  { b with entries := (p, e) :: b.entries.filter fun x => !decide (x.1 = p) }

/-- A fresh entry entered at node time `t`. -/
def entry (s : RState) (t : Time) (outer : Option Vid := none) : Entry :=
  { state := s, since := t, declinedAt := none, outer := outer }

/-- A declined peer's cooldown is over at node time `t` (D12). -/
def pastCooldown (b : Book) (e : Entry) (t : Time) : Bool :=
  match e.declinedAt with
  | none => true
  | some d => decide (d + b.cooldown ≤ t)

/-- The acceptance mode admits a first inbound request on host `h` (D11). -/
def ModeAdmits (b : Book) (h : Actor) (vp : Option Bool) : Bool :=
  (match b.mode with
   | .auto => true
   | .vpGated _ => decide (vp = some true)
   | .ownerApproved => false) && (decide (h = .owner) || b.nodeMayAccept)

/-- A cancel of `p` ends `w`: `p` itself or a peer nested under it, while live. -/
def cancels (b : Book) (p w : Vid) : Bool :=
  (decide (w = p) || decide ((entryOf b w).outer = some p)) && live (stateOf b w)

-- @tg: implements:: [[decisions-relay#Cancels cascade whatever the outer peer's state]]
/-- Cancel `p` and every peer nested under it at node time `t`. -/
def cancelAll (b : Book) (p : Vid) (t : Time) : Book :=
  { b with entries := b.entries.map fun x =>
      if cancels b p x.1 then (x.1, { entryOf b x.1 with state := .cancelled, since := t }) else x }

/-- What an event does: a new book, or the rule that leaves the book unchanged. -/
inductive Move
  | write (b : Book)
  | ignore (rule : String)
  deriving DecidableEq, Repr

/-- A first inbound request: no relationship, a cancelled one, or a decline past its cooldown.
Under `vpGated` a missing or failing presentation is ignored, not queued. -/
def fresh (b : Book) (h : Actor) (t : Time) (p : Vid) (vp : Option Bool) : Move :=
  match b.mode, vp with
  | .vpGated _, none => .ignore "relationship-vp-required"
  | .vpGated _, some false => .ignore "relationship-vp-invalid"
  | _, _ => .write (put b p (entry (if ModeAdmits b h vp then .accepted else .pending) t))

-- @tg: implements:: [[decisions-relay#Unlisted table cells are ignored with a named rule]]
/-- The transition table, for an event from a peer other than the owner that passed
authentication. -/
def apply (b : Book) (h : Actor) (t : Time) : Event → Move
  | .request p =>
    if p ∈ b.blocked then .ignore "relationship-blocked" else
    match stateOf b p with
    | .none | .cancelled => .write (put b p (entry .requested t))
    | .declined =>
      if pastCooldown b (entryOf b p) t then .write (put b p (entry .requested t))
      else .ignore "relationship-cooldown"
    | _ => .ignore "relationship-duplicate"
  | .recvRequest p _ vp none =>
    if p ∈ b.blocked then .ignore "relationship-blocked" else
    match stateOf b p with
    | .none | .cancelled => fresh b h t p vp
    | .declined =>
      if pastCooldown b (entryOf b p) t then fresh b h t p vp
      else .ignore "relationship-cooldown"
    | .requested => .write (put b p (entry .accepted t))
    | _ => .ignore "relationship-duplicate"
  | .recvRequest p _ _ (some o) =>
    if p ∈ b.blocked then .ignore "relationship-blocked" else
    match stateOf b p with
    | .none | .cancelled =>
      if stateOf b o = .accepted ∧ (entryOf b o).outer = none then
        .write (put b p (entry .accepted t (some o)))
      else .ignore "relationship-outer-required"
    | _ => .ignore "relationship-duplicate"
  | .recvAccept p _ =>
    if p ∈ b.blocked then .ignore "relationship-blocked" else
    match stateOf b p with
    | .requested => .write (put b p (entry .accepted t))
    | .accepted => .ignore "relationship-duplicate"
    | _ => .ignore "relationship-no-request"
  | .approve p a =>
    if p ∈ b.blocked then .ignore "relationship-blocked"
    else if stateOf b p ≠ .pending then .ignore "relationship-not-pending"
    else if a = .owner ∨ (b.nodeMayAccept = true ∧ b.mode ≠ .ownerApproved) then
      .write (put b p (entry .accepted t))
    else .ignore "relationship-node-not-delegated"
  | .decline p =>
    if stateOf b p = .pending then .write (put b p { entry .declined t with declinedAt := some t })
    else .ignore "relationship-not-pending"
  | .recvCancel p _ | .cancel p =>
    if cancelAll b p t = b then .ignore "relationship-duplicate" else .write (cancelAll b p t)
  | .block p =>
    let b' := cancelAll b p t
    .write { b' with blocked := if p ∈ b'.blocked then b'.blocked else b'.blocked ++ [p] }
  | .unblock p => .write { b with blocked := b.blocked.filter fun w => !decide (w = p) }

/-- One event on host `h` at node time `t`: the new book and its receipt. -/
def step (b : Book) (h : Actor) (t : Time) (e : Event) : Book × Receipt :=
  if peerOf e = b.owner then (b, ⟨peerOf e, t, .ignored "relationship-self"⟩)
  else if authOf e = some false then (b, ⟨peerOf e, t, .ignored "relationship-unauthenticated"⟩)
  else match apply b h t e with
    | .write b' => (b', ⟨peerOf e, t, .applied (stateOf b' (peerOf e))⟩)
    | .ignore r => (b, ⟨peerOf e, t, .ignored r⟩)

/-- Events in order, one receipt each. -/
def run (b : Book) (h : Actor) : List (Time × Event) → Book × List Receipt
  | [] => (b, [])
  | (t, e) :: es =>
    let r := step b h t e
    let rest := run r.1 h es
    (rest.1, r.2 :: rest.2)

/-- `Allowed a c e`: `a → c` is a row of the transition table for `e` (for the event's peer, or
for a peer nested under it on a cancel or block). -/
def Allowed : RState → RState → Event → Prop
  | a, c, .request _ => a ∈ [.none, .cancelled, .declined] ∧ c = .requested
  | a, c, .recvRequest _ auth _ none =>
    auth = true ∧ ((a ∈ [.none, .cancelled, .declined] ∧ c ∈ [.accepted, .pending]) ∨
      (a = .requested ∧ c = .accepted))
  | a, c, .recvRequest _ auth _ (some _) => auth = true ∧ a ∈ [.none, .cancelled] ∧ c = .accepted
  | a, c, .recvAccept _ auth => auth = true ∧ a = .requested ∧ c = .accepted
  | a, c, .approve _ _ => a = .pending ∧ c = .accepted
  | a, c, .decline _ => a = .pending ∧ c = .declined
  | a, c, .recvCancel _ auth => auth = true ∧ live a = true ∧ c = .cancelled
  | a, c, .cancel _ => live a = true ∧ c = .cancelled
  | a, c, .block _ => live a = true ∧ c = .cancelled
  | _, _, .unblock _ => False

instance (a c : RState) (e : Event) : Decidable (Allowed a c e) := by
  cases e with
  | recvRequest _ _ _ o => cases o <;> (unfold Allowed; infer_instance)
  | _ => unfold Allowed; infer_instance

/-- The ways `v` may enter `accepted` on event `e`: a matching accept after `requested`, a
mode-admitted or crossed inbound request, an authorized approval, or a nested request under an
accepted outer peer. -/
def AcceptCause (b : Book) (h : Actor) (e : Event) (v : Vid) : Prop :=
  v ≠ b.owner ∧ v ∉ b.blocked ∧ peerOf e = v ∧
  match e with
  | .recvAccept _ auth => auth = true ∧ stateOf b v = .requested
  | .recvRequest _ auth vp none =>
    auth = true ∧ (stateOf b v = .requested ∨ ModeAdmits b h vp = true)
  | .recvRequest _ auth _ (some o) =>
    auth = true ∧ stateOf b o = .accepted ∧ (entryOf b o).outer = none
  | .approve _ a =>
    stateOf b v = .pending ∧ (a = .owner ∨ (b.nodeMayAccept = true ∧ b.mode ≠ .ownerApproved))
  | _ => False

-- @tg: implements:: [[decisions-relay#Nested relationships are one level deep]]
/-- The book invariant: blocked peers are not accepted; an accepted nested peer has an accepted,
non-nested outer peer; the owner has no entry. -/
def Inv (b : Book) : Prop :=
  (∀ v ∈ b.blocked, stateOf b v ≠ .accepted) ∧
  (∀ v o, stateOf b v = .accepted → (entryOf b v).outer = some o →
    stateOf b o = .accepted ∧ (entryOf b o).outer = none) ∧
  lookup b.owner b.entries = none

end Credenza.Relationship
